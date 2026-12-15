from __future__ import annotations

import gzip
import json
import re
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

import yaml
from rich.console import Console
from rich.prompt import IntPrompt, Prompt

from wz.provision import (
    AGENT_MEMORY_DEFAULT,
    OS_DISTROS,
    agent_memory_tiers,
    container_exists,
    container_state,
    get_ip,
    host_run,
    launch_container,
    parse_custom_memory,
    push_and_run_script,
)

AGENT_DIR = Path.home() / "Escritorio" / "wz" / "agents"

# Same distro list environments use — kept as one shared source of truth in
# provision.py (OS_DISTROS) so agents and environments never drift apart.
AGENT_DISTROS = OS_DISTROS

# Incus's bridge is dual-stack (assigns both an IPv4 and an fd42::/64 ULA
# IPv6 address), so resolving '<environment>.incus' can return the IPv6
# address. Wazuh's wazuh-authd/wazuh-remoted only bind 0.0.0.0 (confirmed
# directly via 'ss -tlnp' on a real manager) -- an agent that resolves and
# connects over IPv6 gets 'Unable to connect to enrollment service' forever,
# even though the manager is up and the name resolves "successfully".
# Disabling IPv6 inside the agent container forces DNS resolution down to
# the IPv4 address the manager actually listens on. Verified end-to-end on
# a real stuck agent: enrollment succeeded and it went Active within
# seconds of this alone.
# Writes directly to /proc/sys rather than shelling out to 'sysctl' --
# confirmed directly that a real Amazon Linux 2023 base image doesn't ship
# the procps package at all, so 'sysctl' isn't on PATH; the original
# 'sysctl -p ... || true' swallowed that failure silently (command not
# found, but the "|| true" hid it) and IPv6 was never actually disabled
# there, reproducing the exact enrollment bug this block exists to prevent.
# Also persisted via sysctl.d for anything that reboots/restarts networking
# and re-reads it later, but the procfs write is what actually takes effect
# immediately within this same boot, with zero dependency on any package
# being present on the base image.
#
# Real gap found 2026-11-16 (Diego: an Ubuntu agent never showed Active):
# 'all'/'default' alone don't actually touch eth0 once eth0 already exists.
# 'conf.default.X' is only the TEMPLATE copied into a NEW interface's own
# entry at the moment it's created -- Incus brings eth0 up before this
# script ever runs, so eth0 had already inherited the ORIGINAL (enabled)
# value and kept it, regardless of 'all'/'default' being flipped to 1
# afterward. Confirmed directly on a real stuck agent: conf/all and
# conf/default both read 1, conf/eth0 still read 0, eth0 still had a live
# global IPv6 address, and wazuh-agentd was using exactly that address
# ('Transport endpoint is not connected' -- IPv6 routing refused even
# though the address itself was still assigned). Writing 1 directly to
# eth0's own entry dropped the address immediately and the agent went
# Active within seconds, no other change needed. The wildcard loop below
# covers whatever interface(s) actually exist at the moment this script
# runs, not just a hardcoded 'eth0'.
_DISABLE_IPV6 = """echo "== disabling IPv6 (Incus's bridge is dual-stack; Wazuh's manager binds IPv4-only) =="
echo 1 > /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || true
echo 1 > /proc/sys/net/ipv6/conf/default/disable_ipv6 2>/dev/null || true
for i in /proc/sys/net/ipv6/conf/*/disable_ipv6; do echo 1 > "$i" 2>/dev/null || true; done
mkdir -p /etc/sysctl.d
cat > /etc/sysctl.d/99-wz-disable-ipv6.conf <<'SYSCTL_EOF'
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
SYSCTL_EOF
"""

APT_SCRIPT = """#!/bin/bash
set -uo pipefail

__DISABLE_IPV6__
echo "== adding the Wazuh apt repo =="
apt-get update -q || { echo WZ_FAILED:apt-update; exit 1; }
DEBIAN_FRONTEND=noninteractive apt-get install -y -q curl gnupg apt-transport-https || { echo WZ_FAILED:apt-deps; exit 1; }
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import || { echo WZ_FAILED:gpg; exit 1; }
chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] __APT_REPO_URL__ stable main" > /etc/apt/sources.list.d/wazuh.list
apt-get update -q || { echo WZ_FAILED:apt-update2; exit 1; }

echo "== installing wazuh-agent __TAG__ =="
__ENROLLMENT_ENV__DEBIAN_FRONTEND=noninteractive apt-get install -y -q wazuh-agent=__TAG__-* || { echo WZ_FAILED:install; exit 1; }

__GROUP_CONFIG__
echo "== starting the agent =="
systemctl daemon-reload
systemctl enable wazuh-agent || { echo WZ_FAILED:enable; exit 1; }
systemctl start wazuh-agent || { echo WZ_FAILED:start; exit 1; }

echo WZ_DONE
"""

DNF_SCRIPT = """#!/bin/bash
set -uo pipefail

__DISABLE_IPV6__
echo "== adding the Wazuh yum repo =="
rpm --import https://packages.wazuh.com/key/GPG-KEY-WAZUH || { echo WZ_FAILED:gpg; exit 1; }
cat > /etc/yum.repos.d/wazuh.repo <<'EOF'
[wazuh]
gpgcheck=1
gpgkey=https://packages.wazuh.com/key/GPG-KEY-WAZUH
enabled=1
name=EL-$releasever - Wazuh
baseurl=__YUM_REPO_URL__
protect=1
EOF

echo "== installing wazuh-agent __TAG__ =="
# procps-ng (confirmed missing on a real Amazon Linux 2023 base image, where
# its absence made the agent's own stale-PID cleanup during startup hang for
# the full 45s systemd timeout instead of completing in ~8s) -- harmless to
# always include even on distros that already ship it (Rocky/Alma/CentOS
# Stream all do, confirmed directly), dnf just no-ops on an already-satisfied package.
__ENROLLMENT_ENV__dnf install -y procps-ng wazuh-agent-__TAG__-* || { echo WZ_FAILED:install; exit 1; }

__GROUP_CONFIG__
echo "== starting the agent =="
systemctl daemon-reload
systemctl enable wazuh-agent || { echo WZ_FAILED:enable; exit 1; }
systemctl start wazuh-agent || { echo WZ_FAILED:start; exit 1; }

echo WZ_DONE
"""

ZYPPER_SCRIPT = """#!/bin/bash
set -uo pipefail

__DISABLE_IPV6__
echo "== adding the Wazuh zypper repo =="
rpm --import https://packages.wazuh.com/key/GPG-KEY-WAZUH || { echo WZ_FAILED:gpg; exit 1; }
cat > /etc/zypp/repos.d/wazuh.repo <<'EOF'
[wazuh]
gpgcheck=1
gpgkey=https://packages.wazuh.com/key/GPG-KEY-WAZUH
enabled=1
name=Wazuh repository
baseurl=__YUM_REPO_URL__
autorefresh=1
EOF

echo "== installing wazuh-agent __TAG__ =="
# zypper doesn't accept apt/dnf's 'name-version-*' wildcard-revision form at
# all ('not found in package names') -- confirmed directly. 'name=version'
# (without the package release suffix) is the correct zypper syntax and
# resolves to the matching release on its own (verified: 'wazuh-agent=4.14.10'
# correctly installed 4.14.10-1).
__ENROLLMENT_ENV__zypper --non-interactive --gpg-auto-import-keys install wazuh-agent=__TAG__ || { echo WZ_FAILED:install; exit 1; }

__GROUP_CONFIG__
echo "== starting the agent =="
systemctl daemon-reload
systemctl enable wazuh-agent || { echo WZ_FAILED:enable; exit 1; }
systemctl start wazuh-agent || { echo WZ_FAILED:start; exit 1; }

echo WZ_DONE
"""

SCRIPT_BY_FAMILY = {"apt": APT_SCRIPT, "dnf": DNF_SCRIPT, "zypper": ZYPPER_SCRIPT}


def version_tuple(v: str) -> tuple[int, ...]:
    """Strips any -rc1/-beta2 style suffix and parses the numeric core, so
    4.14.9 and 4.14.10 compare correctly (not as strings) and pre-release
    tags don't break the comparison."""
    core = v.split("-")[0]
    return tuple(int(p) for p in core.split(".") if p.isdigit())


def agent_version_allowed(agent_version: str, manager_version: str) -> bool:
    """Wazuh's real constraint: agents may be older than the manager, never newer."""
    return version_tuple(agent_version) <= version_tuple(manager_version)


# apt and the two rpm families (dnf/zypper) all point at the same two
# physical repos -- yum is shared between dnf and zypper (both scripts above
# use the identical baseurl), so there are really only two package indexes
# to check, not three.
# 5.x lives under /production/5.x/ (confirmed directly from
# documentation.wazuh.com/current/installation-guide/packages-list.html).
_APT_REPO_URL_BY_MAJOR = {
    "4": "https://packages.wazuh.com/4.x/apt/",
    "5": "https://packages.wazuh.com/production/5.x/apt/",
}
_YUM_REPO_URL_BY_MAJOR = {
    "4": "https://packages.wazuh.com/4.x/yum/",
    "5": "https://packages.wazuh.com/production/5.x/yum/",
}
_APT_PACKAGES_URL_BY_MAJOR = {
    "4": "https://packages.wazuh.com/4.x/apt/dists/stable/main/binary-amd64/Packages",
    "5": "https://packages.wazuh.com/production/5.x/apt/dists/stable/main/binary-amd64/Packages",
}
_YUM_REPOMD_URL_BY_MAJOR = {
    "4": "https://packages.wazuh.com/4.x/yum/repodata/repomd.xml",
    "5": "https://packages.wazuh.com/production/5.x/yum/repodata/repomd.xml",
}
_YUM_BASE_URL_BY_MAJOR = {
    "4": "https://packages.wazuh.com/4.x/yum/",
    "5": "https://packages.wazuh.com/production/5.x/yum/",
}


def fetch_available_agent_versions(pkg_family: str, major: str = "4") -> set[str]:
    """Real, currently-published wazuh-agent versions for this package
    family, read directly from Wazuh's own repo metadata.

    This is deliberately NOT the same check used for environments
    (versions.py fetches the wazuh/wazuh GitHub releases list) -- a Wazuh
    version having a GitHub release doesn't mean its agent package has
    actually been published. Confirmed directly: 5.0.0-rc2 has a real
    GitHub release and the server installs fine (built from source via
    wazuh-installation-assistant, which works off any git tag), but the
    public apt/yum repos only go up to 4.14.10 -- there is no wazuh-agent
    package for 5.0.0-rc2 anywhere yet, which is exactly what produced
    'Package wazuh-agent is not available' deep in a background install."""
    if pkg_family == "apt":
        url = _APT_PACKAGES_URL_BY_MAJOR.get(major, _APT_PACKAGES_URL_BY_MAJOR["4"])
        text = urllib.request.urlopen(url, timeout=15).read().decode(errors="replace")
        versions = set()
        current_package = None
        for line in text.splitlines():
            if line.startswith("Package: "):
                current_package = line.split(": ", 1)[1].strip()
            elif line.startswith("Version: ") and current_package == "wazuh-agent":
                versions.add(line.split(": ", 1)[1].strip().split("-")[0])
        return versions

    # dnf and zypper: parse the yum repo's primary.xml.gz package metadata.
    repomd_url = _YUM_REPOMD_URL_BY_MAJOR.get(major, _YUM_REPOMD_URL_BY_MAJOR["4"])
    repomd = urllib.request.urlopen(repomd_url, timeout=15).read().decode()
    m = re.search(r'<data type="primary">.*?<location href="([^"]+)"', repomd, re.S)
    if not m:
        return set()
    yum_base = _YUM_BASE_URL_BY_MAJOR.get(major, _YUM_BASE_URL_BY_MAJOR["4"])
    primary_url = f"{yum_base}{m.group(1)}"
    raw = urllib.request.urlopen(primary_url, timeout=30).read()
    root = ET.fromstring(gzip.decompress(raw).decode())
    ns = {"c": "http://linux.duke.edu/metadata/common"}
    versions = set()
    for pkg in root.findall("c:package", ns):
        name = pkg.find("c:name", ns)
        if name is not None and name.text == "wazuh-agent":
            v = pkg.find("c:version", ns)
            if v is not None and v.attrib.get("ver"):
                versions.add(v.attrib["ver"])
    return versions


def agent_version_unavailable_message(pkg_family: str, version: str, available: set[str]) -> str:
    """Shared across the TUI's AddAgentScreen/AgentDetailScreen retry and the
    plain-CLI wizard -- a version missing from the package repo isn't
    something retrying can ever fix, so every caller needs to say so the
    same way and point at what IS installable."""
    newest = (
        max(available, key=lambda v: tuple(int(p) for p in v.split(".") if p.isdigit()))
        if available else None
    )
    hint = f" The newest published {pkg_family} agent version is {newest}." if newest else ""
    return (
        f"[red]wazuh-agent {version} isn't published in the {pkg_family} repo "
        f"(common right after a new/pre-release Wazuh version -- the server builds from source "
        f"so it isn't limited this way, but agents install from pre-built packages). Retrying "
        f"won't help until it's actually published.{hint}[/red]"
    )


# 4.x enrollment: WAZUH_MANAGER + optional WAZUH_REGISTRATION_PASSWORD.
# The password is auto-generated at install time and stored on the manager.
_AUTHD_PASS_PATHS = ["/etc/wazuh-manager/authd.pass", "/var/ossec/etc/authd.pass"]


def fetch_registration_password(manager_name: str) -> str | None:
    """4.x managers only: returns the authd enrollment password if configured.
    Returns None if the manager doesn't require one or isn't running."""
    if not container_exists(manager_name) or container_state(manager_name) != "RUNNING":
        return None
    for path in _AUTHD_PASS_PATHS:
        rc, out = host_run(["incus", "exec", manager_name, "--", "cat", path])
        if rc == 0 and out.strip():
            return out.strip()
    return None


def fetch_enrollment_token(manager_name: str, manager_ip: str) -> str | None:
    """5.x managers only: mint a one-time enrollment token via
    wazuh-manager-authd --create-enrollment-token. The token encodes the
    manager address so WAZUH_MANAGER is not needed at install time.
    --embed-ca bundles the manager's CA so the agent can verify TLS on its
    own without a manual CA distribution step (confirmed: without it, the
    agent logs 'ERROR: Enrollment request was rejected: unable to verify CA'
    at startup). --max-uses 1 limits the token to a single enrollment --
    retry_agent_provisioning mints a fresh one on each retry."""
    if not container_exists(manager_name) or container_state(manager_name) != "RUNNING":
        return None
    rc, out = host_run([
        "incus", "exec", manager_name, "--",
        "/var/wazuh-manager/bin/wazuh-manager-authd",
        "--create-enrollment-token",
        "--address", manager_ip,
        "--max-uses", "1",
        "--ttl", "1h",
        "--embed-ca",
    ])
    if rc != 0:
        return None
    # Output is several metadata lines (id:, endpoint:, expires:, WARNING:)
    # followed by the actual base64 token on the last line.
    for line in reversed(out.splitlines()):
        line = line.strip()
        if line and not line.startswith(("id:", "endpoint:", "expires:", "credential:", "WARNING:")):
            return line
    return None


# Wazuh 5.x dropped every legacy /var/ossec/bin/* CLI tool (agent_control,
# manage_agents, agent_groups -- confirmed directly, none of them exist
# there), so anything that needs manager-side state on a 5.x box goes
# through its REST API instead. The API binds 127.0.0.1:55000 only, so
# every call runs inside the manager container via incus exec; the admin
# password (installer-written to /etc/wazuh-manager/export/credentials.env
# as WAZUH_MANAGER_API_PASSWORD, user 'wazuh', same export-file pattern as
# the indexer admin password) is read into a shell variable in that same
# exec and never passes through Python or the host.
_API_AUTH_PREFIX = (
    'PASS=$(grep "^WAZUH_MANAGER_API_PASSWORD=" /etc/wazuh-manager/export/credentials.env | cut -d= -f2-) && '
    'TOKEN=$(curl -sk -u "wazuh:$PASS" -X POST '
    '"https://127.0.0.1:55000/security/user/authenticate?raw=true" --max-time 10) && '
)


def _deregister_agent_via_api(manager_name: str, agent_name: str) -> tuple[bool, str]:
    """Wazuh 5.x path for removing an agent -- see _API_AUTH_PREFIX above."""
    quoted_name = urllib.parse.quote(agent_name)
    rc, out = host_run([
        "incus", "exec", manager_name, "--", "bash", "-c",
        _API_AUTH_PREFIX + 'curl -sk -H "Authorization: Bearer $TOKEN" '
        f'"https://127.0.0.1:55000/agents?name={quoted_name}&select=id" --max-time 10',
    ])
    if rc != 0:
        return False, f"couldn't query the manager's API for the agent id: {out}"
    try:
        items = json.loads(out)["data"]["affected_items"]
    except (json.JSONDecodeError, KeyError) as e:
        return False, f"unexpected API response looking up the agent: {e}: {out[:200]}"
    if not items:
        return True, "agent was never registered on the manager"
    agent_id = items[0]["id"]

    rc, out = host_run([
        "incus", "exec", manager_name, "--", "bash", "-c",
        _API_AUTH_PREFIX + 'curl -sk -H "Authorization: Bearer $TOKEN" -X DELETE '
        f'"https://127.0.0.1:55000/agents?agents_list={agent_id}&status=all&older_than=0s" --max-time 15',
    ])
    if rc != 0:
        return False, f"the API delete call failed: {out}"
    try:
        deleted = json.loads(out)["data"]["affected_items"]
    except (json.JSONDecodeError, KeyError) as e:
        return False, f"unexpected API response deleting the agent: {e}: {out[:200]}"
    if agent_id in deleted:
        return True, f"removed agent id {agent_id} via the manager's REST API"
    return False, f"the API accepted the request but didn't delete agent {agent_id}: {out[:200]}"


def wazuh_status_color(status: str) -> str:
    """Color for a raw Wazuh agent connection status -- used for external
    agents, which only have this (no container state to fall back on).
    Handles both the 4.x CLI's phrasing ('Active', 'Never connected') and
    the 5.x API's snake_case ('never_connected')."""
    normalized = status.lower().replace("_", "")
    if normalized.startswith("active"):
        return "#00ff41"
    if normalized.startswith("disconnected"):
        return "red"
    return "yellow"


# How long a disconnected external agent stays visible before it's hidden
# entirely. Diego's call: wz doesn't own these (no container to clean up,
# nothing to act on), so unlike a wz-managed agent -- which stays listed
# stopped/disconnected indefinitely, since that's something you might
# restart -- a disconnected external agent is just noise once you've had a
# moment to notice it went away.
EXTERNAL_AGENT_HIDE_AFTER_SECONDS = 15

# manager_name -> {agent_name -> first-seen-disconnected timestamp}. Module-
# level and keyed by manager so both UI surfaces (the dashboard panel's own
# poll loop and the Manage agents screen's on-demand refresh) see the exact
# same hide/show state -- there's only one list_external_agents() call site
# that matters, this dict just needs to survive across repeated calls to it.
_disconnected_since: dict[str, dict[str, float]] = {}


def _filter_stale_disconnected(manager_name: str, external: list[dict]) -> list[dict]:
    tracker = _disconnected_since.setdefault(manager_name, {})
    now = time.time()
    seen_names = {a["name"] for a in external}
    # Drop tracking for anything that's no longer in the manager's own
    # agent list at all (deregistered) -- otherwise this dict grows forever.
    for stale_name in list(tracker):
        if stale_name not in seen_names:
            del tracker[stale_name]

    visible = []
    for agent in external:
        is_disconnected = agent["status"].lower() == "disconnected"
        if not is_disconnected:
            tracker.pop(agent["name"], None)
            visible.append(agent)
            continue
        first_seen = tracker.setdefault(agent["name"], now)
        if now - first_seen < EXTERNAL_AGENT_HIDE_AFTER_SECONDS:
            visible.append(agent)
        # else: been disconnected long enough -- just don't include it.
    return visible


def list_external_agents(manager_name: str) -> list[dict]:
    """Agents registered on the manager that wz didn't create -- e.g. a
    Windows machine enrolled by hand outside this app (Vagrant, a real
    laptop, whatever). Diffed against wz's own known agent spec names so
    they're never confused with agents wz can actually start/stop/destroy.
    Agent 000 (the manager reporting itself as its own first entry, always
    present in both the CLI and API agent lists) is always excluded.
    Each dict's 'version' is the plain number (e.g. '4.14.5') or None --
    the 'Wazuh v' prefix both the CLI and API report it with is stripped
    here once, rather than in every UI call site that displays it."""
    if not container_exists(manager_name) or container_state(manager_name) != "RUNNING":
        return []
    known_names = {p.stem for p in list_existing_agent_specs()}

    rc, _ = host_run(["incus", "exec", manager_name, "--", "test", "-x", "/var/ossec/bin/agent_control"])
    if rc == 0:
        external = _list_external_agents_cli(manager_name, known_names)
    else:
        external = _list_external_agents_via_api(manager_name, known_names)
    for agent in external:
        if agent.get("version"):
            agent["version"] = agent["version"].removeprefix("Wazuh v").removeprefix("Wazuh ")
    return _filter_stale_disconnected(manager_name, external)


def _agent_version_cli(manager_name: str, agent_id: str) -> str | None:
    """'-l' doesn't include version -- only the per-agent '-i' detail call
    does. One extra incus exec per external agent, acceptable at the scale
    this is ever used at (a handful of external agents, not hundreds)."""
    rc, out = host_run(["incus", "exec", manager_name, "--", "/var/ossec/bin/agent_control", "-i", agent_id, "-j"])
    if rc != 0:
        return None
    try:
        return json.loads(out)["data"].get("version")
    except (json.JSONDecodeError, KeyError):
        return None


def _list_external_agents_cli(manager_name: str, known_names: set[str]) -> list[dict]:
    rc, out = host_run(["incus", "exec", manager_name, "--", "/var/ossec/bin/agent_control", "-l"])
    if rc != 0:
        return []
    external = []
    for line in out.splitlines():
        m = re.search(r"ID:\s*(\d+),\s*Name:\s*(.+?),\s*IP:\s*[^,]+,\s*(.+)$", line.strip())
        if not m:
            continue
        agent_id, name, status = m.groups()
        if agent_id == "000" or name in known_names:
            continue
        external.append({"id": agent_id, "name": name, "status": status, "version": _agent_version_cli(manager_name, agent_id)})
    return external


def _list_external_agents_via_api(manager_name: str, known_names: set[str]) -> list[dict]:
    """Wazuh 5.x path -- see _API_AUTH_PREFIX above."""
    rc, out = host_run([
        "incus", "exec", manager_name, "--", "bash", "-c",
        _API_AUTH_PREFIX + 'curl -sk -H "Authorization: Bearer $TOKEN" '
        '"https://127.0.0.1:55000/agents?select=id,name,status,version" --max-time 10',
    ])
    if rc != 0:
        return []
    try:
        items = json.loads(out)["data"]["affected_items"]
    except (json.JSONDecodeError, KeyError):
        return []
    external = []
    for item in items:
        if item.get("id") == "000" or item.get("name") in known_names:
            continue
        external.append({"id": item.get("id"), "name": item.get("name"), "status": item.get("status"), "version": item.get("version")})
    return external


def deregister_agent_from_manager(manager_name: str, agent_name: str) -> tuple[bool, str]:
    """Removes agent_name's registration from manager_name's own agent
    database, so destroying/recreating an agent doesn't leave a stale
    Active/Disconnected entry on the manager forever. Wazuh never does this
    on its own -- it only notices an agent stopped sending heartbeats, it
    doesn't forget the registration. No-op (returns True) if the manager
    isn't running or the agent was never actually registered there --
    neither is a failure worth blocking destroy over.

    4.x managers: 'manage_agents -r' (the legacy CLI). 5.x managers dropped
    those tools entirely, so removal goes through the REST API instead --
    see _deregister_agent_via_api."""
    if not container_exists(manager_name) or container_state(manager_name) != "RUNNING":
        return True, "manager not running — nothing to clean up there"

    rc, out = host_run(["incus", "exec", manager_name, "--", "test", "-x", "/var/ossec/bin/agent_control"])
    if rc != 0:
        return _deregister_agent_via_api(manager_name, agent_name)

    rc, out = host_run(["incus", "exec", manager_name, "--", "/var/ossec/bin/agent_control", "-l"])
    if rc != 0:
        return False, out

    agent_id = None
    for line in out.splitlines():
        m = re.search(r"ID:\s*(\d+),\s*Name:\s*" + re.escape(agent_name) + r",", line)
        if m:
            agent_id = m.group(1)
            break
    if agent_id is None:
        return True, "agent was never registered on the manager"

    rc, out = host_run([
        "incus", "exec", manager_name, "--", "bash", "-c",
        f"echo y | /var/ossec/bin/manage_agents -r {agent_id}",
    ])
    return (rc == 0 and "removed" in out.lower()), out


def _ensure_single_group_via_api(manager_name: str, group: str) -> tuple[bool, str]:
    """Wazuh 5.x path for creating one group -- see _API_AUTH_PREFIX above."""
    rc, out = host_run([
        "incus", "exec", manager_name, "--", "bash", "-c",
        _API_AUTH_PREFIX + 'curl -sk -H "Authorization: Bearer $TOKEN" -X POST '
        '"https://127.0.0.1:55000/groups" -H "Content-Type: application/json" '
        f"-d '{{\"group_id\": \"{group}\"}}' --max-time 10",
    ])
    if rc != 0:
        return False, f"couldn't reach the manager's API to create group '{group}': {out}"
    try:
        error_code = json.loads(out).get("error")
    except json.JSONDecodeError:
        return False, f"unexpected API response creating group '{group}': {out[:200]}"
    # error 0 = created; error 1711 = already exists -- confirmed directly
    # against a real 5.x manager that both are a successful "ensure", not a
    # real failure.
    if error_code in (0, 1711):
        return True, f"group '{group}' ready"
    return False, f"the API rejected creating group '{group}': {out[:200]}"


def ensure_agent_group_exists(manager_name: str, groups: str) -> tuple[bool, str]:
    """Creates each of 'groups' (comma-separated) on the manager if it
    doesn't already exist, so an agent can enroll into a brand-new group
    without a separate manual step first. 4.x managers: 'agent_groups -a -g
    <name> -q' (confirmed directly: exits 0 whether the group is newly
    created or already existed, just prints a different message either
    way). 5.x managers dropped that tool, same as
    agent_control/manage_agents -- goes through the REST API instead, where
    creating an already-existing group returns a distinct 'error: 1711'
    rather than failing outright (also confirmed directly)."""
    if not container_exists(manager_name) or container_state(manager_name) != "RUNNING":
        return False, f"'{manager_name}' isn't running — can't create groups there"

    rc, _ = host_run(["incus", "exec", manager_name, "--", "test", "-x", "/var/ossec/bin/agent_groups"])
    use_cli = rc == 0

    for group in [g.strip() for g in groups.split(",") if g.strip()]:
        if use_cli:
            rc, out = host_run([
                "incus", "exec", manager_name, "--",
                "/var/ossec/bin/agent_groups", "-a", "-g", group, "-q",
            ])
            if rc != 0:
                return False, f"couldn't create group '{group}': {out}"
        else:
            ok, note = _ensure_single_group_via_api(manager_name, group)
            if not ok:
                return False, note
    return True, "groups ready"


def list_existing_agent_specs() -> list[Path]:
    if not AGENT_DIR.exists():
        return []
    return sorted(AGENT_DIR.glob("*.yaml"))


# Wazuh group names, validated before they ever reach a shell command or an
# XML config file -- alnum/dash/underscore only. This is also exactly what
# the manager's own tools accept; nothing lab-specific about the charset.
GROUP_NAME_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def render_agent_script(
    pkg_family: str, version: str, manager_ip: str,
    registration_password: str | None = None,
    enrollment_token: str | None = None,
    groups: str | None = None,
) -> str:
    major = version.split(".")[0]
    script = SCRIPT_BY_FAMILY[pkg_family]
    script = script.replace("__DISABLE_IPV6__", _DISABLE_IPV6)
    script = script.replace("__TAG__", version)
    script = script.replace("__APT_REPO_URL__", _APT_REPO_URL_BY_MAJOR.get(major, _APT_REPO_URL_BY_MAJOR["4"]))
    script = script.replace("__YUM_REPO_URL__", _YUM_REPO_URL_BY_MAJOR.get(major, _YUM_REPO_URL_BY_MAJOR["4"]))
    if major == "5" and enrollment_token:
        # 5.x: token encodes the manager address — WAZUH_MANAGER is gone.
        enrollment_env = f"WAZUH_ENROLLMENT_TOKEN='{enrollment_token}' "
    else:
        # 4.x: manager IP + optional registration password.
        password_env = f"WAZUH_REGISTRATION_PASSWORD='{registration_password}' " if registration_password else ""
        enrollment_env = f"WAZUH_MANAGER={manager_ip} {password_env}"
    script = script.replace("__ENROLLMENT_ENV__", enrollment_env)
    if groups:
        # <enrollment> has to live INSIDE <client>...</client>, not as a
        # sibling -- confirmed directly: wazuh-agentd rejects it as 'Invalid
        # element in the configuration' when placed alongside <client>
        # instead of inside it. GNU sed's 's///' replacement text supports
        # literal '\n' as a newline escape (a GNU extension, confirmed
        # working directly), which is what builds the multi-line block here.
        group_config = (
            f'echo "== configuring enrollment group(s): {groups} =="\n'
            f"sed -i 's#</client>#    <enrollment>\\n      <groups>{groups}</groups>\\n"
            f"    </enrollment>\\n  </client>#' /var/ossec/etc/ossec.conf "
            "|| { echo WZ_FAILED:group-config; exit 1; }\n"
        )
    else:
        group_config = ""
    script = script.replace("__GROUP_CONFIG__", group_config)
    return script


def start_agent_provisioning(console: Console, spec: dict) -> bool:
    """Launch a fresh container for this agent and kick off the install
    detached in the background — same pattern as environments."""
    name = spec["name"]
    image = spec["image"]
    pkg_family = spec["pkg_family"]
    version = spec["version"]
    environment = spec["environment"]
    # .get() default keeps specs created before RAM tiers existed working.
    memory_limit = spec.get("memory_limit", AGENT_MEMORY_DEFAULT)

    manager_ip = get_ip(environment)
    if not manager_ip:
        console.print(
            f"[red]'{environment}' isn't running right now — can't resolve its IP. "
            f"Start it first, then retry.[/red]"
        )
        return False

    groups = spec.get("groups")
    if groups:
        ok, note = ensure_agent_group_exists(environment, groups)
        if not ok:
            console.print(f"[red]Couldn't prepare group(s) '{groups}' on '{environment}': {note}[/red]")
            return False

    if not launch_container(console, image, name, memory_limit=memory_limit):
        return False

    # Use the manager's IPv4 address directly — bypasses DNS entirely at agent
    # startup, so wazuh-agentd never has a chance to resolve the .incus name
    # to the IPv6 address Incus's dual-stack bridge also hands out. The
    # _DISABLE_IPV6 sysctl block reduces the risk but isn't 100% reliable
    # (wildcard write timing, distro differences) — a hardcoded IPv4 is the
    # only way to guarantee wazuh-agentd never touches IPv6.
    major = version.split(".")[0]
    if major == "5":
        enrollment_token = fetch_enrollment_token(environment, manager_ip)
        if not enrollment_token:
            console.print(f"[red]Couldn't mint an enrollment token from '{environment}' — is wazuh-manager-authd running?[/red]")
            return False
        script = render_agent_script(pkg_family, version, manager_ip, enrollment_token=enrollment_token, groups=groups)
    else:
        registration_password = fetch_registration_password(environment)
        script = render_agent_script(pkg_family, version, manager_ip, registration_password=registration_password, groups=groups)
    group_note = f", group(s): {groups}" if groups else ""
    return push_and_run_script(
        console, name, script,
        f"Installing wazuh-agent {version}, enrolling against '{environment}' ({manager_ip}){group_note}. "
        f"Check progress from 'Manage existing environments' → '{name}' → 'Check install status'.",
    )


def retry_agent_provisioning(console: Console, spec: dict) -> bool:
    """Re-run the install on an agent container that already exists and is
    running (e.g. after a failed attempt)."""
    name = spec["name"]
    environment = spec["environment"]
    manager_ip = get_ip(environment)
    if not manager_ip:
        console.print(f"[red]'{environment}' isn't running right now — can't resolve its IP.[/red]")
        return False
    groups = spec.get("groups")
    if groups:
        ok, note = ensure_agent_group_exists(environment, groups)
        if not ok:
            console.print(f"[red]Couldn't prepare group(s) '{groups}' on '{environment}': {note}[/red]")
            return False
    major = spec["version"].split(".")[0]
    if major == "5":
        enrollment_token = fetch_enrollment_token(environment, manager_ip)
        if not enrollment_token:
            console.print(f"[red]Couldn't mint an enrollment token from '{environment}'.[/red]")
            return False
        script = render_agent_script(spec["pkg_family"], spec["version"], manager_ip, enrollment_token=enrollment_token, groups=groups)
    else:
        registration_password = fetch_registration_password(environment)
        script = render_agent_script(spec["pkg_family"], spec["version"], manager_ip, registration_password=registration_password, groups=groups)
    console.print(f"\n[bold]Retrying install on '{name}'...[/bold]")
    return push_and_run_script(
        console, name, script, f"Re-installing wazuh-agent {spec['version']} on '{name}'.",
    )


def agent_provisioning_status(name: str) -> str:
    """Returns 'installing' | 'done' | 'failed:<step>' | 'unknown'."""
    rc, out = host_run(["incus", "exec", name, "--", "tail", "-n", "30", "/root/provision.log"])
    if rc != 0:
        return "unknown"
    if "WZ_DONE" in out:
        return "done"
    m = re.search(r"WZ_FAILED:(\S+)", out)
    if m:
        return f"failed:{m.group(1)}"
    return "installing"


def _running_environments_cli() -> list[dict]:
    """Environments that are actually up -- agents need a live manager to
    enroll against. Local import of environments.list_existing_specs avoids
    a module-level import cycle (environments.py's own wizard does a local
    import of list_existing_agent_specs from here for the same reason)."""
    from wz.environments import list_existing_specs

    result = []
    for path in list_existing_specs():
        if container_exists(path.stem) and container_state(path.stem) == "RUNNING":
            result.append(yaml.safe_load(path.read_text()))
    return result


def create_agent_wizard(console: Console) -> Path | None:
    """Plain-terminal equivalent of the TUI's 'Add agent' screen -- same
    validation chain (duplicate name, version availability, version vs
    manager compatibility), just driven by Rich prompts instead of widgets."""
    from wz.environments import list_existing_specs

    environments = _running_environments_cli()
    if not environments:
        console.print("[yellow]No running environments to enroll against — start one first.[/yellow]")
        return None

    while True:
        name = Prompt.ask("\n[bold]Agent name[/bold]")
        taken = {p.stem for p in list_existing_agent_specs()} | {p.stem for p in list_existing_specs()}
        if name in taken or container_exists(name):
            console.print(
                f"[red]'{name}' is already in use by an existing agent or environment — "
                f"pick a different name.[/red]"
            )
            continue
        break

    console.print("\n[bold]Operating system?[/bold]")
    for i, (label, _image, _family) in enumerate(AGENT_DISTROS, start=1):
        console.print(f"  [bold cyan]{i}[/bold cyan]) {label}")
    distro_choice = IntPrompt.ask("Select", choices=[str(i) for i in range(1, len(AGENT_DISTROS) + 1)], show_choices=False)
    distro_label, image, pkg_family = AGENT_DISTROS[distro_choice - 1]

    console.print("\n[bold]Connect to which environment?[/bold]")
    for i, spec in enumerate(environments, start=1):
        console.print(f"  [bold cyan]{i}[/bold cyan]) {spec['name']}  (Wazuh {spec['version']})")
    env_choice = IntPrompt.ask("Select", choices=[str(i) for i in range(1, len(environments) + 1)], show_choices=False)
    environment_spec = environments[env_choice - 1]
    environment_name = environment_spec["name"]
    manager_version = environment_spec["version"]

    console.print("\n[bold]Agent version?[/bold]")
    console.print(f"  [bold cyan]1[/bold cyan]) Match the environment's version ({manager_version})")
    console.print("  [bold cyan]2[/bold cyan]) Choose a different version")
    version_choice = IntPrompt.ask("Select", choices=["1", "2"], show_choices=False)
    if version_choice == 2:
        from wz.versions import load_versions

        versions = load_versions()
        for i, (ver, note) in enumerate(versions, start=1):
            suffix = f"  [dim]({note})[/dim]" if note else ""
            console.print(f"  [bold cyan]{i}[/bold cyan]) {ver}{suffix}")
        v_choice = IntPrompt.ask("Select", choices=[str(i) for i in range(1, len(versions) + 1)], show_choices=False)
        version = versions[v_choice - 1][0]
        if not agent_version_allowed(version, manager_version):
            console.print(
                f"[red]Agent version {version} is newer than the manager's {manager_version} — "
                f"Wazuh doesn't support that.[/red]"
            )
            return None
    else:
        version = manager_version

    memory_tiers = agent_memory_tiers(pkg_family)
    console.print("\n[bold]RAM for this agent?[/bold]")
    for i, (label, limit) in enumerate(memory_tiers, start=1):
        console.print(f"  [bold cyan]{i}[/bold cyan]) {label} ({limit})")
    custom_idx = len(memory_tiers) + 1
    console.print(f"  [bold cyan]{custom_idx}[/bold cyan]) Custom")
    mem_choice = IntPrompt.ask("Select", choices=[str(i) for i in range(1, custom_idx + 1)], show_choices=False)
    if mem_choice == custom_idx:
        while True:
            raw = Prompt.ask("How many MiB of RAM")
            memory_limit = parse_custom_memory(raw, "MiB")
            if memory_limit:
                break
            console.print(f"[red]'{raw}' isn't a positive number.[/red]")
    else:
        memory_limit = memory_tiers[mem_choice - 1][1]

    raw_groups = Prompt.ask(
        "\n[bold]Group(s) to enroll into[/bold] (comma-separated, created automatically if they "
        "don't exist yet; leave blank for the default group)",
        default="",
    ).strip()
    groups = None
    if raw_groups:
        parsed = [g.strip() for g in raw_groups.split(",") if g.strip()]
        invalid = [g for g in parsed if not GROUP_NAME_RE.match(g)]
        if invalid:
            console.print(f"[red]Invalid group name(s): {', '.join(invalid)} — letters, digits, '-' and '_' only.[/red]")
            return None
        groups = ",".join(parsed)

    console.print("\n[dim]Checking available agent package versions...[/dim]")
    try:
        available = fetch_available_agent_versions(pkg_family, major=version.split(".")[0])
    except Exception as e:
        console.print(f"[red]Couldn't check available agent package versions ({e}) — try again.[/red]")
        return None
    if version not in available:
        console.print(agent_version_unavailable_message(pkg_family, version, available))
        return None

    spec_path = write_agent_spec(name, distro_label, image, pkg_family, environment_name, version, memory_limit, groups)
    console.print(f"\n[green]Spec saved:[/green] {spec_path}")
    spec = yaml.safe_load(spec_path.read_text())
    start_agent_provisioning(console, spec)
    return spec_path


def write_agent_spec(
    name: str, distro_label: str, image: str, pkg_family: str, environment: str, version: str,
    memory_limit: str = AGENT_MEMORY_DEFAULT, groups: str | None = None,
) -> Path:
    AGENT_DIR.mkdir(parents=True, exist_ok=True)
    spec_path = AGENT_DIR / f"{name}.yaml"
    spec = {
        "name": name,
        "distro_label": distro_label,
        "image": image,
        "pkg_family": pkg_family,
        "environment": environment,
        "version": version,
        "memory_limit": memory_limit,
        "groups": groups,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    spec_path.write_text(yaml.safe_dump(spec, sort_keys=False))
    return spec_path
