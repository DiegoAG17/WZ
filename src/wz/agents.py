from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

import yaml
from rich.console import Console

from wz.provision import (
    AGENT_MEMORY_DEFAULT,
    OS_DISTROS,
    get_ip,
    host_run,
    launch_container,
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
_DISABLE_IPV6 = """echo "== disabling IPv6 (Incus's bridge is dual-stack; Wazuh's manager binds IPv4-only) =="
cat > /etc/sysctl.d/99-wz-disable-ipv6.conf <<'SYSCTL_EOF'
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
SYSCTL_EOF
sysctl -p /etc/sysctl.d/99-wz-disable-ipv6.conf >/dev/null || true
"""

APT_SCRIPT = """#!/bin/bash
set -uo pipefail

__DISABLE_IPV6__
echo "== adding the Wazuh apt repo =="
apt-get update -q || { echo WZ_FAILED:apt-update; exit 1; }
DEBIAN_FRONTEND=noninteractive apt-get install -y -q curl gnupg apt-transport-https || { echo WZ_FAILED:apt-deps; exit 1; }
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import || { echo WZ_FAILED:gpg; exit 1; }
chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
apt-get update -q || { echo WZ_FAILED:apt-update2; exit 1; }

echo "== installing wazuh-agent __TAG__ =="
WAZUH_MANAGER=__MANAGER_IP__ DEBIAN_FRONTEND=noninteractive apt-get install -y -q wazuh-agent=__TAG__-* || { echo WZ_FAILED:install; exit 1; }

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
baseurl=https://packages.wazuh.com/4.x/yum/
protect=1
EOF

echo "== installing wazuh-agent __TAG__ =="
WAZUH_MANAGER=__MANAGER_IP__ dnf install -y wazuh-agent-__TAG__-* || { echo WZ_FAILED:install; exit 1; }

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
baseurl=https://packages.wazuh.com/4.x/yum/
autorefresh=1
EOF

echo "== installing wazuh-agent __TAG__ =="
WAZUH_MANAGER=__MANAGER_IP__ zypper --non-interactive --gpg-auto-import-keys install wazuh-agent-__TAG__-* || { echo WZ_FAILED:install; exit 1; }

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


def list_existing_agent_specs() -> list[Path]:
    if not AGENT_DIR.exists():
        return []
    return sorted(AGENT_DIR.glob("*.yaml"))


def render_agent_script(pkg_family: str, version: str, manager_ip: str) -> str:
    script = SCRIPT_BY_FAMILY[pkg_family]
    script = script.replace("__DISABLE_IPV6__", _DISABLE_IPV6)
    script = script.replace("__TAG__", version)
    script = script.replace("__MANAGER_IP__", manager_ip)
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

    if not launch_container(console, image, name, memory_limit=memory_limit):
        return False

    # Enroll against the environment's Incus DNS name, not its raw IP — Incus's
    # own bridge dnsmasq always answers with that container's *current* address,
    # so if 'environment' is ever switched to DHCP (or just gets a new lease),
    # the agent keeps reconnecting instead of going stale against a dead IP.
    manager_address = f"{environment}.incus"
    script = render_agent_script(pkg_family, version, manager_address)
    return push_and_run_script(
        console, name, script,
        f"Installing wazuh-agent {version}, enrolling against '{environment}' ({manager_address}). "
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
    manager_address = f"{environment}.incus"
    script = render_agent_script(spec["pkg_family"], spec["version"], manager_address)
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


def write_agent_spec(
    name: str, distro_label: str, image: str, pkg_family: str, environment: str, version: str,
    memory_limit: str = AGENT_MEMORY_DEFAULT,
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
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    spec_path.write_text(yaml.safe_dump(spec, sort_keys=False))
    return spec_path
