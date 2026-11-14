from __future__ import annotations

import ipaddress
import json
import re
import shlex
import shutil
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console

INSTALLER_REPO = "wazuh/wazuh-installation-assistant"
BRIDGE_NAME = "incusbr0"

# The Wazuh installer sizes the indexer's JVM heap as a quarter of whatever
# RAM `free -m` reports *inside the container* on an all-in-one install
# (install_functions/indexer.sh: `ram=$(( ram_mb / 4 ))`). Without a memory
# limit, an unprivileged container sees the full host, so every environment
# independently grabs ~1/4 of the HOST's RAM as heap -- confirmed directly:
# on this 30GB host that was a 7.6GB heap, ~10GB RSS for that one process
# alone. Capping the container's own visible RAM makes that same formula
# produce a sane lab-sized heap instead.
#
# (label, incus memory limit). Wazuh's own docs say an AIO host needs "at
# least 8 GB of RAM" (5.0 install guide) -- but these environments are
# disposable test labs, not production, so these tiers are picked from
# actually testing fresh end-to-end installs at each size (5.0.0-rc2 AIO),
# not from the production-oriented doc minimum:
#   4GiB -> real cgroup OOM-kill on the indexer's java process (confirmed
#           via dmesg) during the concurrent indexer+manager+dashboard
#           startup peak -- steady-state RSS looked fine, peak wasn't.
#   5GiB -> WZ_DONE, no OOM, real login verified -- but only ~330MB of
#           headroom over the cap, thin for anything beyond a quick test.
#   6GiB -> WZ_DONE, no OOM, real login verified, ~700MB headroom -- the
#           lightest size with a comfortable margin, not just a bare pass.
# "Minimum" is the lightest value that actually completed a real install
# (5GiB) -- it works, but don't expect it to hold up under real agent
# traffic. "Recommended" (6GiB) is the lightest one with real margin.
# Custom is handled separately (free-text GiB) for anyone who wants more.
SERVER_MEMORY_TIERS: list[tuple[str, str]] = [
    ("Minimum", "5GiB"),
    ("Recommended", "6GiB"),
]
SERVER_MEMORY_DEFAULT = "6GiB"

# Agents don't run anything memory-hungry on apt-based distros (no JVM/
# indexer) -- these tiers are mostly about letting Diego bound a lab
# agent's footprint on request, not fixing an actual problem.
#
# RPM-based (dnf/zypper) installs are a different story, confirmed directly
# via real OOM kills: a real AlmaLinux 9 agent install got SIGKILLed by the
# kernel at BOTH 256MiB and 512MiB (journalctl -k: 'Memory cgroup out of
# memory: Killed process ... (dnf) ... anon-rss:229892kB' -- dnf's
# dependency/metadata resolution alone needs more headroom than apt ever
# does). 768MiB was the lightest value that actually completed in testing,
# 1GiB completed with real margin -- same "lightest that works" / "one step
# up for comfort" methodology already used for SERVER_MEMORY_TIERS above.
# Not separately verified for zypper, but applied the same elevated tiers
# there as a precaution rather than assuming apt-level footprint is safe.
AGENT_MEMORY_TIERS: list[tuple[str, str]] = [
    ("Minimum", "256MiB"),
    ("Recommended", "512MiB"),
]
AGENT_MEMORY_DEFAULT = "512MiB"

AGENT_MEMORY_TIERS_RPM: list[tuple[str, str]] = [
    ("Minimum", "768MiB"),
    ("Recommended", "1GiB"),
]
AGENT_MEMORY_DEFAULT_RPM = "1GiB"


def agent_memory_tiers(pkg_family: str) -> list[tuple[str, str]]:
    return AGENT_MEMORY_TIERS if pkg_family == "apt" else AGENT_MEMORY_TIERS_RPM


def agent_memory_default(pkg_family: str) -> str:
    return AGENT_MEMORY_DEFAULT if pkg_family == "apt" else AGENT_MEMORY_DEFAULT_RPM

# The Wazuh *indexer's* officially-supported OS list is narrower than, and
# changes between, major versions -- checked directly against the docs
# (installation-guide/wazuh-indexer) rather than assumed:
#   4.x (current):  Amazon Linux 2/2023, CentOS Stream 10, RHEL 7/8/9/10,
#                   Ubuntu 16.04/18.04/20.04/22.04/24.04
#   5.x (5.0-rc):   Amazon Linux 2023, RHEL 9/10, Ubuntu 24.04/26.04
# Of what OS_DISTROS actually offers images for, that narrows to the lists
# below. This only applies to ENVIRONMENTS (the indexer-bearing AIO
# server) -- agents keep the full OS_DISTROS list unfiltered, since the
# much lighter wazuh-agent package has its own, broader OS support that
# doesn't depend on the indexer's requirements.
#
# Ordered, not just a set -- the first entry is the recommended distro for
# that major and becomes the default pre-selected option when creating an
# environment (see supported_env_distros() below). Per Diego: 4.x should
# default to Ubuntu 24.04 (not jump straight to 26.04, which the indexer
# doesn't support there); 5.x should default to Ubuntu 26.04, now that an
# image for it actually exists.
_ENV_OS_ALLOWED_V4 = ["Ubuntu 24.04", "Ubuntu 22.04", "CentOS Stream 10", "Amazon Linux 2023"]
_ENV_OS_ALLOWED_V5 = ["Ubuntu 26.04", "Ubuntu 24.04", "Amazon Linux 2023"]


def supported_env_distros(version: str) -> list[tuple[str, str, str]]:
    """OS_DISTROS filtered to what's actually listed as supported for the
    indexer at this Wazuh version, ordered with the recommended distro
    first (that order is what makes it the default pre-selected option
    when creating an environment, not OS_DISTROS's own declaration order).
    Unknown/future majors fall back to the narrower 5.x-style set rather
    than assuming broad compatibility."""
    major = version.split(".")[0]
    allowed = _ENV_OS_ALLOWED_V4 if major == "4" else _ENV_OS_ALLOWED_V5
    by_label = {d[0]: d for d in OS_DISTROS}
    return [by_label[label] for label in allowed if label in by_label]


def parse_custom_memory(raw: str, unit: str) -> str | None:
    """A plain positive number (e.g. '6') into an Incus memory-limit string
    in the given unit ('GiB' for environments, 'MiB' for agents) -- or None
    if it's not a positive number. Keeps the custom-RAM prompt to a single
    plain number instead of asking the user to type/parse unit suffixes."""
    try:
        value = float(raw.strip())
    except ValueError:
        return None
    if value <= 0:
        return None
    return f"{value:g}{unit}"

# (label, incus image alias, package family). Shared by both environments
# (the all-in-one server) and agents — only Wazuh-supported distros that
# also have a real image on Incus's default `images:` remote (verified
# directly: Amazon Linux 2 and SLES are Wazuh-supported but have no free
# Incus image, so they're excluded; openSUSE Leap 15.x was replaced by 16.x
# on the image server, and 16.0 itself by 16.1 the same way -- a point
# release of a still-maintained major, not a separate line worth keeping
# both of, unlike e.g. Ubuntu 22.04 vs 24.04). Every alias below confirmed
# directly via 'incus image info images:<alias>' before being added.
OS_DISTROS: list[tuple[str, str, str]] = [
    ("Ubuntu 22.04", "images:ubuntu/22.04", "apt"),
    ("Ubuntu 24.04", "images:ubuntu/24.04", "apt"),
    ("Ubuntu 26.04", "images:ubuntu/26.04", "apt"),
    ("Debian 12", "images:debian/12", "apt"),
    ("Debian 13", "images:debian/13", "apt"),
    ("Rocky Linux 10", "images:rockylinux/10", "dnf"),
    ("Rocky Linux 9", "images:rockylinux/9", "dnf"),
    ("Rocky Linux 8", "images:rockylinux/8", "dnf"),
    ("AlmaLinux 10", "images:almalinux/10", "dnf"),
    ("AlmaLinux 9", "images:almalinux/9", "dnf"),
    ("AlmaLinux 8", "images:almalinux/8", "dnf"),
    ("CentOS Stream 10", "images:centos/10-Stream", "dnf"),
    ("CentOS Stream 9", "images:centos/9-Stream", "dnf"),
    ("Amazon Linux 2023", "images:amazonlinux/2023", "dnf"),
    ("openSUSE 16.1", "images:opensuse/16.1", "zypper"),
]

# Just enough to fetch/extract the installer tarball itself — the installer's
# own -id/--install-dependencies flag (below) handles everything else it
# needs (gawk, gnupg, etc.) per-distro, so we don't have to hardcode those
# package names ourselves for every package manager.
# The extra packages beyond curl/tar/ca-certificates are here (not left to
# -id/--install-dependencies below) because Wazuh's own offline-installation
# mode (-of, used with a golden image) checks every component's dependencies
# by exact package name upfront and refuses to run at all if any are
# missing -- confirmed directly from installVariables.sh's own dependency
# arrays (wia/wazuh/indexer/dashboard _apt_dependencies, unioned here):
# gawk, procps, apt-transport-https, libcap2-bin, gnupg, debconf, adduser,
# openssl, lsof. Unlike -id, offline mode never auto-installs anything
# itself (consistent with genuinely air-gapped use), so these have to
# already be present before wazuh-install.sh -of ever runs. Harmless to
# always install them even on a non-offline install, so this isn't
# conditional on whether a golden image is in use. The dnf/zypper lists are
# the equivalent union from the _yum_dependencies arrays.
#
# Confirmed directly (full offline-install sweep across every OS_DISTROS
# entry): Rocky/Alma/CentOS Stream all installed fine via -of with gnupg2 as
# named here -- the "RPM ships it as gnupg2" worry never actually broke
# anything. Real, distro-specific problems did turn up instead:
#
# - Amazon Linux 2023 ships "minimal" variants of curl and gnupg2 by default
#   (curl-minimal, gnupg2-minimal) that hard-conflict with the full package
#   this line explicitly asks for -- plain 'dnf install' refuses the whole
#   transaction. 'dnf swap' (narrow substitution: replace exactly this
#   package with exactly that one) resolves it; '--allowerasing' on the
#   main install line was tried first and also resolves the direct
#   conflict, but leaves dnf free to decide what ELSE to remove to make the
#   transaction work -- confirmed directly it is not a safe substitute,
#   see below. '|| true' makes the swap a no-op on Rocky/Alma/CentOS,
#   which don't ship -minimal variants at all and would otherwise fail the
#   swap with "package not installed".
# - Amazon Linux 2023's minimal container image also doesn't ship `find`
#   at all by default (confirmed directly: 'findutils' isn't installed,
#   'find' isn't on PATH) -- wazuh-install.sh's own builder.sh uses it
#   internally and fails outright without it ("find: command not found",
#   cascading into "main: command not found" further down the same
#   script). This is what the --allowerasing attempt's failure actually
#   was -- not cascade-removal, since the exact same failure reproduced
#   again with the narrower 'swap' fix in place, proving 'find' was never
#   present in the first place rather than removed by either approach.
#   Explicit 'findutils' below fixes it for good on every family (already
#   present on Rocky/Alma/CentOS/Debian-family images, so harmless there).
# - openSUSE/zypper: wazuh-install.sh itself doesn't recognize zypper as a
#   package manager at all ("Couldn't find YUM or APT package manager") --
#   not something a dependency-list fix can address, since the installer
#   never gets that far. Full ENVIRONMENT installs on openSUSE were never
#   actually possible; it's deliberately excluded from
#   _ENV_OS_ALLOWED_V4/V5 above for exactly this reason (agents install
#   wazuh-agent directly via zypper, a completely different code path from
#   wazuh-install.sh, confirmed working, and aren't affected by this).
DEPS_INSTALL_BY_FAMILY = {
    "apt": (
        "apt-get update -q || { echo WZ_FAILED:apt-update; exit 1; }\n"
        "DEBIAN_FRONTEND=noninteractive apt-get install -y -q curl tar ca-certificates gawk procps "
        "apt-transport-https libcap2-bin gnupg debconf adduser openssl lsof "
        "|| { echo WZ_FAILED:apt-install; exit 1; }"
    ),
    "dnf": (
        "dnf swap -y curl-minimal curl >/dev/null 2>&1 || true\n"
        "dnf swap -y gnupg2-minimal gnupg2 >/dev/null 2>&1 || true\n"
        "dnf install -y -q curl tar ca-certificates gawk procps-ng libcap gnupg2 openssl lsof findutils "
        "|| { echo WZ_FAILED:dnf-install; exit 1; }"
    ),
    "zypper": (
        "zypper --non-interactive install curl tar ca-certificates gawk procps libcap-progs gpg2 openssl lsof "
        "|| { echo WZ_FAILED:zypper-install; exit 1; }"
    ),
}

# Builds and runs the official Wazuh all-in-one installer, pinned to an exact
# patch version by fetching the matching git tag (each tag hardcodes that
# version's package pins in its own builder.sh/install_functions). -id tells
# the installer to auto-install whatever extra packages it needs (gawk,
# gnupg, ...) for the OS it's actually running on, rather than us guessing.
PROVISION_SCRIPT_TEMPLATE = """#!/bin/bash
set -uo pipefail

echo "== installing base tools =="
__DEPS_INSTALL__

echo "== fetching wazuh-installation-assistant __TAG__ =="
cd /root || exit 1
curl -sL "https://github.com/__REPO__/archive/refs/tags/__TAG__.tar.gz" -o assistant.tar.gz || { echo WZ_FAILED:fetch; exit 1; }
DIR=$(tar tzf assistant.tar.gz | head -1 | cut -d/ -f1)
tar xzf assistant.tar.gz || { echo WZ_FAILED:extract; exit 1; }
cd "${DIR}" || { echo WZ_FAILED:cd; exit 1; }

__OFFLINE_COPY__
echo "== building the installer, pinned to this exact version =="
bash builder.sh -i || { echo WZ_FAILED:build-installer; exit 1; }
bash builder.sh -p || { echo WZ_FAILED:build-passwords-tool; exit 1; }

echo "== running the all-in-one install (indexer + manager + dashboard) =="
# -id/--install-dependencies doesn't exist on older installer tags (confirmed:
# 4.14.10 prints 'Unknow option: -id' and bails) -- only pass it when this
# tag's own --help actually lists it, instead of assuming every version has it.
# wazuh-install.sh --help's own exit code is flaky (confirmed directly: same
# complete 74-line output every time, but the exit code varies run to run) --
# under 'set -o pipefail' that flakiness leaks into the if-pipeline's result
# regardless of whether grep actually matched, making -id detection succeed
# only ~1/3 of the time. Capturing the text first and grepping that (with the
# capture's own exit code explicitly discarded via '|| true') decouples
# detection from that flaky exit code entirely -- verified 20/20 reliable.
help_text=$(bash wazuh-install.sh --help 2>&1) || true
if echo "${help_text}" | grep -qE -- '-id,'; then
    id_flag="-id"
else
    id_flag=""
fi
bash wazuh-install.sh -a ${id_flag}__DEV_FLAG____OFFLINE_FLAG__ || { echo WZ_FAILED:install; exit 1; }

echo "== fixing dashboard startup ordering (avoids a one-time login race after reboot) =="
mkdir -p /etc/systemd/system/wazuh-dashboard.service.d
cat > /etc/systemd/system/wazuh-dashboard.service.d/wait-for-backend.conf <<'EOT'
[Unit]
After=wazuh-manager.service wazuh-indexer.service
EOT
systemctl daemon-reload
__PASSWORD_BLOCK__
echo WZ_DONE
"""

PASSWORD_BLOCK_TEMPLATE = """
echo "== setting the admin password you chose =="
bash wazuh-passwords-tool.sh -u admin -p __ADMIN_PASSWORD__ || { echo WZ_FAILED:set-password; exit 1; }

echo "== restarting services to apply the new password =="
systemctl restart wazuh-manager filebeat wazuh-dashboard || { echo WZ_FAILED:restart-services; exit 1; }
"""


def _render_script(
    version: str, admin_password: str | None, pkg_family: str, use_offline_bundle: bool = False
) -> str:
    script = PROVISION_SCRIPT_TEMPLATE
    script = script.replace("__DEPS_INSTALL__", DEPS_INSTALL_BY_FAMILY[pkg_family])
    script = script.replace("__REPO__", INSTALLER_REPO)
    script = script.replace("__TAG__", f"v{version}")
    # Pre-release versions (e.g. 5.0.0-rc2) only exist on the installer's
    # pre-release/staging bucket, never on the production one it defaults to
    # — '-d' tells it to use that bucket instead. A stable version like
    # 4.14.10 has no '-' suffix, so this leaves the default (production)
    # bucket alone, which is where those packages actually live.
    dev_flag = " -d" if "-" in version else ""
    script = script.replace("__DEV_FLAG__", dev_flag)
    # Golden-image fast path: a pre-downloaded offline bundle (see
    # prepare_golden_image below) has already been pushed to
    # /root/wazuh-offline.tar.gz by the caller -- copy it into this
    # installer's own directory under the exact name/location
    # wazuh-offline-installation.sh expects (base_path/wazuh-offline.tar.gz,
    # confirmed directly from installVariables.sh), then pass Wazuh's own
    # -of/--offline-installation flag so wazuh-install.sh -a installs from
    # it instead of downloading the packages fresh over the network. This is
    # Wazuh's own documented offline-install mechanism, not a workaround --
    # the actual install (certs, hostname, machine-id, passwords) still runs
    # completely fresh every time, only the package DOWNLOAD is skipped.
    script = script.replace(
        "__OFFLINE_COPY__",
        'echo "== using the cached offline package bundle =="\n'
        "cp /root/wazuh-offline.tar.gz ./wazuh-offline.tar.gz || { echo WZ_FAILED:offline-copy; exit 1; }\n"
        if use_offline_bundle else "",
    )
    script = script.replace("__OFFLINE_FLAG__", " -of" if use_offline_bundle else "")
    if admin_password:
        block = PASSWORD_BLOCK_TEMPLATE.replace("__ADMIN_PASSWORD__", shlex.quote(admin_password))
    else:
        block = ""
    script = script.replace("__PASSWORD_BLOCK__", block)
    return script


def host_run(cmd: list[str], timeout: int = 60) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr)
    except subprocess.TimeoutExpired as e:
        return 124, str(e)


def get_bridge_network() -> ipaddress.IPv4Interface | None:
    """The bridge's own address/subnet, e.g. 10.154.221.1/24 — .ip is the
    gateway (never assignable to a container), .network is the full subnet."""
    rc, out = host_run(["incus", "network", "get", BRIDGE_NAME, "ipv4.address"])
    if rc != 0 or not out.strip():
        return None
    try:
        return ipaddress.ip_interface(out.strip())
    except ValueError:
        return None


def check_container_connectivity(timeout: int = 4) -> str:
    """'ok' | 'blocked' | 'unknown' (no running container exists to test
    through right now). Tests through an existing running container rather
    than the host itself, since the host always has internet — the whole
    point is whether the Incus bridge's NAT/forwarding path works, which is
    exactly what broke repeatedly during setup (firewalld policy, Docker's
    iptables state, etc.)."""
    rc, out = host_run(["incus", "list", "-f", "csv", "-c", "ns"])
    if rc != 0:
        return "unknown"
    running = [line.split(",")[0] for line in out.strip().splitlines() if line.endswith(",RUNNING")]
    if not running:
        return "unknown"
    rc, _ = host_run(
        ["incus", "exec", running[0], "--", "curl", "-s", "-o", "/dev/null", "--max-time", str(timeout), "https://github.com"],
        timeout=timeout + 3,
    )
    return "ok" if rc == 0 else "blocked"


def hostname_resolution_configured() -> bool:
    """Whether the host is set up to resolve container names (e.g. 'wazuh')
    via incusbr0's own dnsmasq — a one-time host-level DNS setup, independent
    of any single environment."""
    rc, out = host_run(["resolvectl", "domain", BRIDGE_NAME])
    return rc == 0 and "~incus" in out


def get_container_memory_gb(name: str) -> float | None:
    rc, out = host_run(["incus", "info", name])
    if rc != 0:
        return None
    m = re.search(r"Memory \(current\):\s*([\d.]+)\s*(G|M)iB", out)
    if not m:
        return None
    value = float(m.group(1))
    return value / 1024 if m.group(2) == "M" else value


def environment_service_memory_gb(name: str) -> dict[str, float] | None:
    """Per-service RAM inside one AIO container -- indexer/manager/dashboard
    are separate OS processes sharing the same container (not separate
    containers), so this is the only way to see which of the three is
    actually using the RAM instead of the one combined number
    get_container_memory_gb() already gives. Grouped by each process's own
    binary path, confirmed directly against a real running environment:
    the indexer's own processes under /usr/share/wazuh-indexer, the
    dashboard's under /usr/share/wazuh-dashboard, and everything else under
    /var/ossec (4.x) or /var/wazuh-manager (5.x -- confirmed directly it
    moved there entirely, /var/ossec doesn't exist at all on a real 5.x
    install) plus filebeat (4.x only; 5.x has no filebeat process at all,
    ships data a different way) summed as 'manager'."""
    rc, out = host_run(["incus", "exec", name, "--", "ps", "-eo", "rss,args", "--no-headers"])
    if rc != 0:
        return None
    totals = {"indexer": 0.0, "dashboard": 0.0, "manager": 0.0}
    for line in out.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2:
            continue
        rss_kb_str, cmd = parts
        try:
            rss_kb = float(rss_kb_str)
        except ValueError:
            continue
        if "/wazuh-indexer/" in cmd:
            totals["indexer"] += rss_kb
        elif "/wazuh-dashboard/" in cmd:
            totals["dashboard"] += rss_kb
        elif "/var/ossec/" in cmd or "/var/wazuh-manager/" in cmd or "/filebeat" in cmd:
            totals["manager"] += rss_kb
    return {k: v / 1024 / 1024 for k, v in totals.items()}


def get_environment_disk_gb(name: str) -> float | None:
    """The environment's real disk footprint, read from inside the
    container via 'du' -- Incus itself has no per-container usage figure
    on a shared btrfs pool without quotas enabled (confirmed directly:
    'incus info' never reports it, and 'df' from inside the container just
    shows the whole host pool's size, not this container's own). Not meant
    to be polled on every refresh -- du over a real AIO install's full
    rootfs takes a couple of real seconds (confirmed directly), too slow
    for a 5s loop.

    Deliberately ignores the exit code: 'du' exits non-zero whenever it
    can't stat even one transient file (confirmed directly -- scanning a
    live container's /proc always hits a few, e.g. a /proc/<pid>/fd entry
    that disappeared mid-scan), even though its actual summary line is
    still correct. The real total lands on stdout first, the "cannot
    access" noise on stderr after it (host_run concatenates stdout+stderr
    in that order), so the first line is reliably the real figure
    regardless of the misleading exit status."""
    _, out = host_run(["incus", "exec", name, "--", "du", "-sm", "/"], timeout=15)
    m = re.match(r"(\d+)", out.strip())
    if not m:
        return None
    return int(m.group(1)) / 1024


def _exact_name_filter(name: str) -> str:
    """'incus list <name>' matches any instance whose name CONTAINS <name> as
    a substring, not just an exact match -- confirmed directly: 'incus list
    Wazuh' also returned 'Wazuh5'. That silently merges two containers'
    output into one (e.g. container_state() returning 'stopped\\nstopped'
    for a single query). This anchored regex filter is the exact-match form."""
    return f"name=^{re.escape(name)}$"


def container_exists(name: str) -> bool:
    rc, out = host_run(["incus", "list", _exact_name_filter(name), "-f", "csv", "-c", "n"])
    return rc == 0 and out.strip() == name


def container_state(name: str) -> str:
    """Returns 'RUNNING', 'STOPPED', or 'UNKNOWN' (the container's power state)."""
    rc, out = host_run(["incus", "list", _exact_name_filter(name), "-f", "csv", "-c", "s"])
    state = out.strip()
    if rc == 0 and state:
        return state.upper()
    return "UNKNOWN"


def days_since_last_used(name: str) -> float | None:
    """Days since the instance was last started/stopped (Incus's own
    last_used_at) -- None if it doesn't exist. Used only for the
    stale-resource hint, so day-level precision is plenty; no reason to
    round-trip through container_state/container_exists separately when
    this one JSON call already tells us whether the instance exists."""
    rc, out = host_run(["incus", "list", _exact_name_filter(name), "--format=json"])
    if rc != 0 or not out.strip():
        return None
    try:
        items = json.loads(out)
        last_used = items[0]["last_used_at"]
    except (json.JSONDecodeError, KeyError, IndexError):
        return None
    last_used_dt = datetime.fromisoformat(last_used.replace("Z", "+00:00"))
    return (datetime.now(timezone.utc) - last_used_dt).total_seconds() / 86400


def start_container(name: str) -> tuple[bool, str]:
    rc, out = host_run(["incus", "start", name], timeout=60)
    return rc == 0, out


def stop_container(name: str) -> tuple[bool, str]:
    rc, out = host_run(["incus", "stop", name], timeout=60)
    return rc == 0, out


def _wait_for_network(console: Console, name: str, timeout: int = 60) -> bool:
    """Plain Incus container images (unlike the 'cloud' variants) don't ship
    cloud-init, so we can't wait on cloud-init status — poll for real DNS/internet
    reachability instead."""
    console.print("[dim]Waiting for the container's network to come up...[/dim]")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rc, _ = host_run(["incus", "exec", name, "--", "getent", "hosts", "github.com"], timeout=10)
        if rc == 0:
            return True
        time.sleep(2)
    return False


def extract_installer_password(name: str) -> str | None:
    """Wazuh's auto-generated admin password, surfaced back to the user when
    we didn't override it ourselves. Wazuh 4.x's installer prints it directly
    in its final summary block ('Password: <value>'); Wazuh 5.x no longer
    does ('Password: to read it from /etc/wazuh-indexer/export/credentials.env,
    run: ...') and only writes it to that credentials file instead — so that's
    tried first, with the old log-parsing as a fallback for 4.x installs."""
    rc, out = host_run([
        "incus", "exec", name, "--", "bash", "-c",
        "grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' /etc/wazuh-indexer/export/credentials.env 2>/dev/null",
    ])
    if rc == 0 and "=" in out:
        return out.strip().split("=", 1)[1]

    rc, out = host_run(["incus", "exec", name, "--", "cat", "/root/provision.log"])
    if rc != 0:
        return None
    m = re.search(r"Password:\s*(\S+)", out)
    if m and m.group(1) != "to":
        return m.group(1)
    return None


def get_ip(name: str) -> str | None:
    rc, out = host_run(["incus", "list", _exact_name_filter(name), "-f", "json"])
    if rc != 0:
        return None
    try:
        data = json.loads(out)
    except Exception:
        return None
    for inst in data:
        network = (inst.get("state") or {}).get("network") or {}
        for iface, info in network.items():
            if iface == "lo":
                continue
            for addr in info.get("addresses", []):
                if addr.get("family") == "inet":
                    return addr.get("address")
    return None


def launch_container(
    console: Console,
    image: str,
    name: str,
    static_ip: str | None = None,
    privileged: bool = False,
    memory_limit: str | None = None,
) -> bool:
    """Generic launch + network-up wait, reused by both environments and agents.

    privileged=True is needed for the Wazuh server (indexer): its systemd unit
    sets PrivateTmp/ReadOnlyPaths/etc, which makes systemd build a private
    mount namespace at startup -- an unprivileged Incus container can't do
    that even with security.nesting enabled (confirmed directly: nesting
    alone still hit 'Failed to set up mount namespacing', only
    security.privileged=true actually starts it). Agents don't run an
    indexer, so they stay unprivileged -- better isolation, no need for it.

    memory_limit caps the container's own visible RAM (see SERVER_MEMORY_LIMIT
    above for why this matters for the indexer specifically).
    """
    launch_cmd = ["incus", "launch", image, name]
    if static_ip:
        launch_cmd += ["--device", f"eth0,ipv4.address={static_ip}"]
    if privileged:
        launch_cmd += ["--config", "security.privileged=true"]
    if memory_limit:
        launch_cmd += ["--config", f"limits.memory={memory_limit}"]
    console.print(
        f"\n[bold]Launching container '{name}' ({image}"
        f"{f', static IP {static_ip}' if static_ip else ''}"
        f"{', privileged' if privileged else ''}"
        f"{f', memory capped at {memory_limit}' if memory_limit else ''})...[/bold]"
    )
    rc, out = host_run(launch_cmd, timeout=120)
    if rc != 0:
        console.print(f"[red]Failed to launch container:[/red]\n{out}")
        return False

    if not _wait_for_network(console, name):
        console.print("[red]Container never came up (network timeout).[/red]")
        return False
    return True


# Golden-image caching (environments only -- agents install a single ~13MB
# package in under a minute already, confirmed directly from a real install
# log, so there's nothing worth caching there). Deliberately scoped to just
# the package DOWNLOAD, not a fully-installed Wazuh clone: confirmed
# directly that Wazuh's own certs embed the container's hostname/IP as
# CN/SAN, so publishing a fully-installed container as a reusable image and
# cloning it under a new name would ship wrong certs and a duplicated
# machine-id. Caching the download only (via Wazuh's own documented
# -dw/-of offline-install flags) has none of that risk -- the real install
# still runs fully fresh every time.
GOLDEN_IMAGE_CACHE_DIR = Path.home() / "Escritorio" / "wz" / ".cache" / "golden-images"


def golden_image_path(version: str, pkg_family: str) -> Path:
    """Wazuh's own -dw/--download-wazuh flag only distinguishes deb vs rpm
    (not individual distros -- rpm covers both dnf and zypper families), so
    the cache key is just (version, archive type), not every OS combo."""
    archive_type = "deb" if pkg_family == "apt" else "rpm"
    return GOLDEN_IMAGE_CACHE_DIR / f"wazuh-offline-{version}-{archive_type}.tar.gz"


def golden_image_exists(version: str, pkg_family: str) -> bool:
    return golden_image_path(version, pkg_family).exists()


def list_golden_images() -> list[Path]:
    if not GOLDEN_IMAGE_CACHE_DIR.exists():
        return []
    return sorted(GOLDEN_IMAGE_CACHE_DIR.glob("wazuh-offline-*.tar.gz"))


def delete_golden_image(version: str, pkg_family: str) -> None:
    golden_image_path(version, pkg_family).unlink(missing_ok=True)


def golden_build_container_name(version: str, pkg_family: str) -> str:
    """Shared with the UI (which needs to know this name to offer 'View live
    log' while a build is running, pointed at the same throwaway container's
    /root/provision.log via the existing LogScreen) -- a single source of
    truth instead of duplicating the naming formula in two places."""
    archive_type = "deb" if pkg_family == "apt" else "rpm"
    return f"wz-golden-build-{version.replace('.', '-')}-{archive_type}"


def prepare_golden_image(console: Console, version: str, pkg_family: str) -> bool:
    """Pre-downloads Wazuh's own official offline-install bundle (every
    manager/indexer/dashboard/filebeat package for this exact version) once,
    via a throwaway container, so future installs of this version can skip
    the network download using wazuh-install.sh's own -of/--offline-installation
    flag. Any distro works for the throwaway container -- downloading
    doesn't install or run anything OS-specific, it just needs curl/tar/gpg,
    present on any base image -- so this always uses a fixed lightweight one
    regardless of which distro the golden image is actually FOR (the cache
    key is deb-vs-rpm, not a specific distro, per golden_image_path above)."""
    archive_type = "deb" if pkg_family == "apt" else "rpm"
    # wazuh-install.sh -dw refuses to run at all without an explicit -da
    # (confirmed directly: 'To download the packages it is necessary to set
    # the architecture') -- deb packages use the Debian arch name, rpm
    # packages use the RPM one, standard convention for each format.
    download_arch = "amd64" if archive_type == "deb" else "x86_64"
    build_name = golden_build_container_name(version, pkg_family)

    if container_exists(build_name):
        host_run(["incus", "delete", build_name, "--force"], timeout=30)

    if not launch_container(console, "images:ubuntu/24.04", build_name):
        return False

    dev_flag = " -d" if "-" in version else ""
    script = f"""#!/bin/bash
set -uo pipefail

echo "== installing base tools =="
{DEPS_INSTALL_BY_FAMILY["apt"]}

echo "== fetching wazuh-installation-assistant v{version} =="
cd /root || exit 1
curl -sL "https://github.com/{INSTALLER_REPO}/archive/refs/tags/v{version}.tar.gz" -o assistant.tar.gz || {{ echo WZ_FAILED:fetch; exit 1; }}
DIR=$(tar tzf assistant.tar.gz | head -1 | cut -d/ -f1)
tar xzf assistant.tar.gz || {{ echo WZ_FAILED:extract; exit 1; }}
cd "${{DIR}}" || {{ echo WZ_FAILED:cd; exit 1; }}

echo "== building the installer =="
bash builder.sh -i || {{ echo WZ_FAILED:build-installer; exit 1; }}

echo "== downloading the offline package bundle ({archive_type}/{download_arch}) =="
bash wazuh-install.sh -dw {archive_type} -da {download_arch}{dev_flag} || {{ echo WZ_FAILED:download; exit 1; }}
echo WZ_DONE
"""
    ok = push_and_run_script(
        console, build_name, script,
        f"Downloading the {archive_type} offline bundle for Wazuh {version} -- check progress the same "
        f"way as a regular install.",
    )
    if not ok:
        host_run(["incus", "delete", build_name, "--force"], timeout=30)
        return False

    # push_and_run_script runs detached (nohup) -- wait here for real since
    # this whole function is meant to be a single blocking "prepare" action,
    # not something the caller has to separately poll like a live install.
    deadline = time.monotonic() + 600
    status = "installing"
    while time.monotonic() < deadline:
        status = provisioning_status(build_name)
        if status != "installing":
            break
        time.sleep(5)

    if status != "done":
        console.print(f"[red]Golden image build failed or timed out ({status}).[/red]")
        host_run(["incus", "delete", build_name, "--force"], timeout=30)
        return False

    # The bundle lands at /root/<extracted-dir>/wazuh-offline.tar.gz -- find
    # it rather than hardcoding the extracted directory name (it's derived
    # from the tag's tarball contents, not something we control directly).
    rc, out = host_run(
        ["incus", "exec", build_name, "--", "bash", "-c", "find /root -maxdepth 2 -name wazuh-offline.tar.gz"],
        timeout=10,
    )
    bundle_path_in_container = out.strip().splitlines()[0] if rc == 0 and out.strip() else None
    if not bundle_path_in_container:
        console.print("[red]Couldn't find the downloaded offline bundle inside the build container.[/red]")
        host_run(["incus", "delete", build_name, "--force"], timeout=30)
        return False

    GOLDEN_IMAGE_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    dest = golden_image_path(version, pkg_family)
    rc, out = host_run(["incus", "file", "pull", f"{build_name}{bundle_path_in_container}", str(dest)], timeout=180)
    host_run(["incus", "delete", build_name, "--force"], timeout=30)
    if rc != 0:
        console.print(f"[red]Failed to pull the offline bundle to the host:[/red]\n{out}")
        dest.unlink(missing_ok=True)
        return False

    console.print(f"[green]Golden image ready:[/green] {dest}")
    return True


def push_and_run_script(console: Console, name: str, script_text: str, start_message: str) -> bool:
    """Push a script and background-run it detached inside the container (nohup),
    so it survives independently of this CLI process and any single command's
    timeout. Reused by both environments and agents — only the script content
    and the printed message differ."""
    with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as f:
        f.write(script_text)
        local_path = f.name

    rc, out = host_run(["incus", "file", "push", local_path, f"{name}/root/provision.sh"])
    Path(local_path).unlink(missing_ok=True)
    if rc != 0:
        console.print(f"[red]Failed to push the provisioning script:[/red]\n{out}")
        return False

    rc, out = host_run([
        "incus", "exec", name, "--",
        "bash", "-c",
        "chmod +x /root/provision.sh && nohup bash /root/provision.sh > /root/provision.log 2>&1 & echo launched",
    ])
    if rc != 0:
        console.print(f"[red]Failed to start provisioning:[/red]\n{out}")
        return False

    console.print(f"[green]Provisioning started in the background.[/green] {start_message}")
    return True


def _push_and_run_script(console: Console, name: str, version: str, admin_password: str, pkg_family: str) -> bool:
    use_offline = golden_image_exists(version, pkg_family)
    if use_offline:
        bundle = golden_image_path(version, pkg_family)
        rc, out = host_run(["incus", "file", "push", str(bundle), f"{name}/root/wazuh-offline.tar.gz"], timeout=180)
        if rc != 0:
            console.print(
                f"[yellow]Couldn't push the cached golden image ({out}) — falling back to a normal "
                f"download install.[/yellow]"
            )
            use_offline = False

    script = _render_script(version, admin_password, pkg_family, use_offline)
    speed_note = "using the cached golden image, should be noticeably faster" if use_offline else "this takes several minutes"
    return push_and_run_script(
        console, name, script,
        f"Installing Wazuh {version} (all-in-one) — {speed_note}. Check progress from "
        f"'Manage existing environments' → '{name}' → 'Check install status'.",
    )


def start_provisioning(console: Console, spec: dict) -> bool:
    """Launch a fresh container and kick off the install detached in the background,
    so it survives independently of this CLI process and any single command's timeout."""
    name = spec["name"]
    version = spec["version"]
    admin_password = spec["credentials"]["admin_password"]
    static_ip = (spec.get("network") or {}).get("ip")
    # .get() defaults keep specs created before OS selection/RAM tiers existed working.
    image = spec.get("image", "images:ubuntu/22.04")
    pkg_family = spec.get("pkg_family", "apt")
    memory_limit = spec.get("memory_limit", SERVER_MEMORY_DEFAULT)

    if not launch_container(console, image, name, static_ip, privileged=True, memory_limit=memory_limit):
        return False

    return _push_and_run_script(console, name, version, admin_password, pkg_family)


def retry_provisioning(console: Console, spec: dict) -> bool:
    """Re-run the install on a container that already exists and is running
    (e.g. after a failed attempt, once whatever blocked it — usually host
    networking — has been fixed). Skips launch and the network-up wait."""
    name = spec["name"]
    version = spec["version"]
    admin_password = spec["credentials"]["admin_password"]
    pkg_family = spec.get("pkg_family", "apt")
    console.print(f"\n[bold]Retrying install on '{name}'...[/bold]")
    return _push_and_run_script(console, name, version, admin_password, pkg_family)


def provisioning_status(name: str) -> str:
    """Returns 'installing' | 'done' | 'failed:<step>' | 'unknown'.

    Named 'installing' rather than 'running' on purpose: 'running' is also the
    container's power state (see container_state()), and the two are easy to
    confuse — this is specifically about the Wazuh install script's progress."""
    rc, out = host_run(["incus", "exec", name, "--", "tail", "-n", "30", "/root/provision.log"])
    if rc != 0:
        return "unknown"
    if "WZ_DONE" in out:
        return "done"
    m = re.search(r"WZ_FAILED:(\S+)", out)
    if m:
        return f"failed:{m.group(1)}"
    return "installing"


def check_wazuh_services(name: str) -> dict[str, bool]:
    """{'indexer': bool, 'manager': bool, 'dashboard': bool} -- whether each
    service is actually active right now, not just whether the container
    itself is running. 'systemctl is-active a b c' exits non-zero if ANY of
    them aren't active, but still prints every service's own status on its
    own line regardless -- so this reads the output, not the exit code."""
    _, out = host_run([
        "incus", "exec", name, "--", "systemctl", "is-active",
        "wazuh-indexer", "wazuh-manager", "wazuh-dashboard",
    ])
    lines_out = out.strip().splitlines()
    keys = ["indexer", "manager", "dashboard"]
    return {k: (lines_out[i].strip() == "active" if i < len(lines_out) else False) for i, k in enumerate(keys)}


def manager_daemon_status(name: str) -> list[tuple[str, bool]]:
    """Per-daemon breakdown for a manager container, straight from the
    control script's own status output (not hardcoded -- different Wazuh
    versions ship a different daemon set, confirmed directly: 4.14.10's
    output here has no wazuh-reportd, even though the Wazuh dashboard's own
    UI shows one). 5.x moved the whole manager out of /var/ossec entirely
    (confirmed directly: that path doesn't exist at all on a real 5.x
    install) and renamed the control script itself
    (wazuh-manager-control, under /var/wazuh-manager/bin/) -- but its
    'status' output uses the identical '<name> is/not running...' format,
    so the same parsing works for both once the right binary is found.
    Returns (daemon_name, is_running) pairs in the control script's own
    order."""
    rc, _ = host_run(["incus", "exec", name, "--", "test", "-x", "/var/ossec/bin/wazuh-control"])
    control_bin = "/var/ossec/bin/wazuh-control" if rc == 0 else "/var/wazuh-manager/bin/wazuh-manager-control"
    _, out = host_run(["incus", "exec", name, "--", control_bin, "status"])
    daemons = []
    for line in out.strip().splitlines():
        m = re.match(r"(wazuh-\S+)\s+(is running|not running)", line.strip())
        if m:
            daemon, state = m.groups()
            daemons.append((daemon, state == "is running"))
    return daemons


def restart_wazuh_service(name: str, service: str) -> tuple[bool, str]:
    """Restarts one of 'manager'/'indexer'/'dashboard', or all three at
    once ('all'). A plain 'systemctl restart' -- no stop/start sequencing
    needed, systemd handles that for a single unit."""
    units = ["wazuh-indexer", "wazuh-manager", "wazuh-dashboard"] if service == "all" else [f"wazuh-{service}"]
    rc, out = host_run(["incus", "exec", name, "--", "systemctl", "restart", *units])
    return rc == 0, out


def restart_agent_service(name: str) -> tuple[bool, str]:
    rc, out = host_run(["incus", "exec", name, "--", "systemctl", "restart", "wazuh-agent"])
    return rc == 0, out


def tail_provision_log(name: str, lines: int = 20) -> str:
    rc, out = host_run(["incus", "exec", name, "--", "tail", "-n", str(lines), "/root/provision.log"])
    return out if rc == 0 else "(log not available yet)"


def read_provision_log(name: str) -> str:
    """Whole log, not just a tail -- these are small text files, so fetching
    all of it each poll (for the in-UI live log viewer) is cheap and avoids
    the line-count bookkeeping going stale once a growing log outgrows a
    fixed tail window."""
    rc, out = host_run(["incus", "exec", name, "--", "cat", "/root/provision.log"])
    return out if rc == 0 else ""


def follow_provision_log(name: str) -> None:
    """Stream the log live (like tail -f) until the user interrupts with Ctrl+C."""
    proc = subprocess.Popen(["incus", "exec", name, "--", "tail", "-n", "20", "-f", "/root/provision.log"])
    try:
        proc.wait()
    except KeyboardInterrupt:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


# Tried in order; first binary found in PATH wins. Each builder gets the full
# shell command (already quoted) and a title, and returns the argv to spawn.
# Confirmed directly on this host: Fedora Workstation's default terminal is
# now Ptyxis (not gnome-terminal), and its '--tab' opens a new tab in the
# existing window rather than a whole new window -- exactly what was asked
# for. The rest are kept for portability (colleagues' machines), not tested
# here since none of them are actually installed on this one.
#
# Ptyxis's own '-x'/'--execute' does basic whitespace/quote tokenizing on
# the string itself, NOT a real shell -- ';' isn't a statement separator to
# it, so a multi-command string like 'echo a; echo b' gets torn into literal
# tokens ('echo', 'a;', 'echo', 'b'), and it tries to exec a program named
# "a;" ('Failed to find executable echo;' is this exact failure, confirmed
# directly when show_password_in_new_terminal's multi-echo command hit it).
# '--' passthrough avoids this entirely: everything after it becomes literal
# argv with no re-tokenizing, the same way subprocess.Popen already hands
# argv to every other builder here -- verified directly that a semicolon-
# bearing command now actually executes end to end through this form.
EXTERNAL_TERMINAL_BUILDERS = [
    ("ptyxis", lambda cmd, title: ["ptyxis", "--tab", "--title", title, "--", "bash", "-c", cmd]),
    ("gnome-terminal", lambda cmd, title: ["gnome-terminal", "--tab", "--title", title, "--", "bash", "-c", cmd]),
    ("konsole", lambda cmd, title: ["konsole", "--new-tab", "-p", f"tabtitle={title}", "-e", "bash", "-c", cmd]),
    ("kitty", lambda cmd, title: ["kitty", "-T", title, "bash", "-c", cmd]),
    ("alacritty", lambda cmd, title: ["alacritty", "-T", title, "-e", "bash", "-c", cmd]),
    ("xterm", lambda cmd, title: ["xterm", "-T", title, "-e", "bash", "-c", cmd]),
]


def _launch_in_new_terminal(shell_cmd: str, title: str) -> tuple[bool, str]:
    """Shared by launch_shell_in_new_terminal() and
    show_password_in_new_terminal() -- detects and launches whichever
    supported terminal emulator is actually installed, fully detached from
    wz (start_new_session=True) so it keeps running independently of this
    process and isn't killed if wz exits."""
    for binary, build_args in EXTERNAL_TERMINAL_BUILDERS:
        if not shutil.which(binary):
            continue
        try:
            subprocess.Popen(
                build_args(shell_cmd, title),
                start_new_session=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except OSError as e:
            return False, f"Failed to launch {binary}: {e}"
        return True, f"Opened in a new {binary} tab."
    tried = ", ".join(b for b, _ in EXTERNAL_TERMINAL_BUILDERS)
    return False, f"No supported terminal emulator found (tried: {tried})."


def open_url_in_browser(url: str) -> tuple[bool, str]:
    """Shared by open_in_browser() and the Advise panel's 'new wz version'
    nudge -- both just need to hand a URL to whatever the desktop's default
    browser is."""
    if not shutil.which("xdg-open"):
        return False, "No 'xdg-open' found to launch a browser."
    try:
        subprocess.Popen(["xdg-open", url], start_new_session=True,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError as e:
        return False, f"Failed to open browser: {e}"
    return True, f"Opened {url}"


def open_in_browser(name: str) -> tuple[bool, str]:
    """Opens the environment's dashboard via its Incus DNS name
    (<name>.incus), not its raw IP -- stays correct even if the
    environment's IP ever changes (same reasoning already used for agent
    enrollment). Relies on the one-time host DNS setup from healthcheck's
    'hostname resolution' check."""
    return open_url_in_browser(f"https://{name}.incus/")


def launch_shell_in_new_terminal(name: str) -> tuple[bool, str]:
    """Opens 'incus exec <name> -- bash' in a new terminal tab."""
    ok, message = _launch_in_new_terminal(f"incus exec {shlex.quote(name)} -- bash", f"wz: {name}")
    return ok, (f"Opened '{name}' in a new terminal tab." if ok else message)


def show_password_in_new_terminal(name: str, username: str, password: str) -> tuple[bool, str]:
    """Opens a new terminal tab that just prints the username/password and
    waits for Enter -- lets mouse text-selection work normally (it doesn't
    reliably inside the TUI, which captures mouse events for its own widgets).
    Password/username are shell-quoted; Wazuh's own password policy only
    allows symbols from '.*+?-' (no quotes/backslashes), but quoting
    defensively costs nothing and doesn't rely on that holding forever."""
    display_cmd = (
        f"echo; echo User: {shlex.quote(username)}; echo Password: {shlex.quote(password)}; echo; "
        f"echo 'Select the password above with your mouse to copy it.'; "
        f"read -p 'Press Enter to close...'"
    )
    ok, message = _launch_in_new_terminal(display_cmd, f"wz: {name} password")
    return ok, (f"Password for '{name}' opened in a new terminal tab." if ok else message)


def show_command_in_new_terminal(title: str, command: str) -> tuple[bool, str]:
    """Same 'select to copy' pattern as show_password_in_new_terminal(),
    generalized for arbitrary (often multi-line) command blocks from the
    Help manual. Written to a temp file and cat'd rather than inlined into
    the display command itself -- manual commands routinely contain quotes,
    '$', and heredocs that would otherwise need fragile re-escaping just to
    survive being passed through bash -c."""
    with tempfile.NamedTemporaryFile(mode="w", prefix="wz-help-", suffix=".txt", delete=False) as f:
        f.write(command.strip() + "\n")
        path = f.name
    display_cmd = (
        f"cat {shlex.quote(path)}; echo; "
        f"echo 'Select the text above with your mouse to copy it.'; "
        f"read -p 'Press Enter to close...'; rm -f {shlex.quote(path)}"
    )
    ok, message = _launch_in_new_terminal(display_cmd, f"wz help: {title}")
    return ok, (f"'{title}' opened in a new terminal tab." if ok else message)


# Instance snapshots are a native Incus feature -- on this host's btrfs-backed
# storage pool they're real copy-on-write filesystem snapshots, not copies:
# confirmed directly, a snapshot of a real multi-GB Wazuh environment took
# 94ms and changed disk usage by nothing. Nothing in this module tries to be
# clever about "incremental" storage itself -- that's just what btrfs
# snapshots already are.


def list_snapshots(name: str) -> list[dict]:
    """Returns [{'name': ..., 'taken_at': ...}], newest first."""
    rc, out = host_run(["incus", "snapshot", "list", name, "-f", "json"])
    if rc != 0:
        return []
    try:
        data = json.loads(out)
    except Exception:
        return []
    snaps = [{"name": s["name"], "taken_at": s.get("created_at", "")} for s in data]
    snaps.sort(key=lambda s: s["taken_at"], reverse=True)
    return snaps


def create_snapshot(name: str, snapshot_name: str) -> tuple[bool, str]:
    rc, out = host_run(["incus", "snapshot", "create", name, snapshot_name], timeout=60)
    return rc == 0, out


def restore_snapshot(name: str, snapshot_name: str) -> tuple[bool, str]:
    """Restores the instance's disk to the given snapshot. If the instance is
    currently running, restarts it afterward -- confirmed directly that
    restoring a live container's disk out from under its running processes
    can leave services in a transient 'activating' state for up to ~15s
    before self-recovering; restarting guarantees a clean recovery instead
    of hoping every restore self-heals as fast as that one did."""
    was_running = container_state(name) == "RUNNING"
    rc, out = host_run(["incus", "snapshot", "restore", name, snapshot_name], timeout=120)
    if rc != 0:
        return False, out
    if was_running:
        host_run(["incus", "restart", name], timeout=60)
    return True, out


def delete_snapshot(name: str, snapshot_name: str) -> tuple[bool, str]:
    rc, out = host_run(["incus", "snapshot", "delete", name, snapshot_name], timeout=60)
    return rc == 0, out
