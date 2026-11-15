from __future__ import annotations

import grp
import os
import shutil
import subprocess
from dataclasses import dataclass

from rich.console import Console
from rich.table import Table


@dataclass
class Check:
    name: str
    ok: bool
    detail: str
    fix: str | None = None
    # Only set for checks whose real fix genuinely differs by host package
    # manager (so far just check_incus_installed) -- lets the Healthcheck
    # screen offer a tab per family (apt/dnf/zypper/pacman) instead of only
    # ever showing the one auto-detected for THIS host. 'fix' above stays
    # the single auto-detected command, used as-is by the plain-terminal
    # 'wz healthcheck' path, which has no concept of tabs.
    fix_by_family: dict[str, str] | None = None


def _run(cmd: list[str]) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        return p.returncode, (p.stdout + p.stderr).strip()
    except FileNotFoundError:
        return 127, ""
    except Exception as e:
        return 1, str(e)


def _read_os_release() -> dict[str, str]:
    """Parses /etc/os-release into a plain dict -- the standard, portable way
    to identify the HOST's own distro. Not to be confused with OS_DISTROS in
    provision.py, which is about the guest containers wz creates -- a
    completely separate concern from what wz itself runs on."""
    values: dict[str, str] = {}
    try:
        with open("/etc/os-release") as f:
            for line in f:
                line = line.strip()
                if not line or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                values[key] = value.strip().strip('"')
    except Exception:
        pass
    return values


def _version_at_least(value: str, minimum: tuple[int, ...]) -> bool:
    try:
        parts = tuple(int(p) for p in value.split(".") if p.isdigit())
    except ValueError:
        return False
    return parts >= minimum


_INCUS_DOCS_URL = "https://linuxcontainers.org/incus/docs/main/installing/"

# Named so both the per-family tab text below and the single auto-detected
# Check.fix can reference the exact same command instead of one re-deriving
# it from the other's formatted text.
_INCUS_FEDORA_FIX = "sudo dnf install incus incus-tools"
_INCUS_RHEL_EL9_FIX = (
    "sudo dnf -y install epel-release && sudo dnf copr enable -y neelc/incus && "
    "sudo dnf config-manager --enable crb && sudo dnf install -y incus incus-tools"
    "  # community COPR repo, not official Incus/Rocky packaging"
)
_INCUS_RHEL_EL10_FIX = (
    "sudo dnf -y install epel-release && "
    "sudo wget -P /etc/yum.repos.d "
    "https://copr.fedorainfracloud.org/coprs/neelc/incus/repo/rhel+epel-10/neelc-incus-rhel+epel-10.repo && "
    "sudo dnf install -y incus incus-tools  # community COPR repo, not official Incus/Rocky packaging"
)
_INCUS_APT_NATIVE_FIX = "sudo apt install incus"
_INCUS_ZYPPER_FIX = "sudo zypper install incus"
_INCUS_PACMAN_FIX = "sudo pacman -S incus"

# Every branch confirmed directly against the upstream docs (_INCUS_DOCS_URL),
# not guessed -- a wrong package manager/command is worse than no suggestion
# at all. Keyed by host package manager (apt/dnf/zypper/pacman) so the
# Healthcheck screen can offer one as a tab per family, not just whichever
# this one host happens to auto-detect as. Several families only have a
# non-trivial, version-dependent answer (Debian/Ubuntu's native package only
# exists from a specific release onward; RHEL-family distros have no
# official package at all, not even in EPEL) -- the text spells both cases
# out rather than picking one and hiding the other.
INCUS_INSTALL_FIX_BY_FAMILY: dict[str, str] = {
    "apt": (
        f"Debian 13+ / Ubuntu 24.04+:\n  {_INCUS_APT_NATIVE_FIX}\n"
        f"Older Debian/Ubuntu -- no native package, see the Zabbly repo instructions:\n  {_INCUS_DOCS_URL}"
    ),
    "dnf": (
        f"Fedora:\n  {_INCUS_FEDORA_FIX}\n"
        "RHEL-family (Rocky/AlmaLinux/CentOS Stream) -- no official package at all, "
        "via the community 'neelc/incus' COPR repo (EL9/pre-EL10 form shown; "
        f"EL10 uses a direct .repo download instead, see the docs):\n  {_INCUS_RHEL_EL9_FIX}"
    ),
    "zypper": _INCUS_ZYPPER_FIX,
    "pacman": _INCUS_PACMAN_FIX,
}


def detected_package_family() -> str:
    """Which of INCUS_INSTALL_FIX_BY_FAMILY's keys matches THIS host, for
    defaulting the Healthcheck screen's tab selection -- empty string if
    unrecognized (no family in particular is right, so no tab is favored)."""
    os_release = _read_os_release()
    os_id = os_release.get("ID", "")
    id_like = os_release.get("ID_LIKE", "").split()
    if os_id in ("fedora", "rocky", "almalinux", "centos") or "rhel" in id_like:
        return "dnf"
    if os_id in ("debian", "ubuntu"):
        return "apt"
    if os_id.startswith("opensuse"):
        return "zypper"
    if os_id == "arch":
        return "pacman"
    return ""


def _incus_install_fix_command() -> str:
    """The single best-guess command for THIS host specifically -- used as
    Check.fix (the plain-terminal 'wz healthcheck' path has no concept of
    tabs, so it only ever gets the one auto-detected answer)."""
    os_release = _read_os_release()
    os_id = os_release.get("ID", "")
    id_like = os_release.get("ID_LIKE", "").split()
    version_id = os_release.get("VERSION_ID", "")

    if os_id == "fedora":
        return _INCUS_FEDORA_FIX
    if os_id.startswith("opensuse"):
        return _INCUS_ZYPPER_FIX
    if os_id == "arch":
        return _INCUS_PACMAN_FIX
    if os_id == "debian":
        if _version_at_least(version_id, (13,)):
            return _INCUS_APT_NATIVE_FIX
        return f"Debian {version_id or '< 13'} has no native Incus package -- see {_INCUS_DOCS_URL} (Zabbly repo)"
    if os_id == "ubuntu":
        if _version_at_least(version_id, (24, 4)):
            return _INCUS_APT_NATIVE_FIX
        return f"Ubuntu {version_id or '< 24.04'} has no native Incus package -- see {_INCUS_DOCS_URL} (Zabbly repo)"
    if os_id in ("rocky", "almalinux", "centos") or "rhel" in id_like:
        return _INCUS_RHEL_EL10_FIX if _version_at_least(version_id, (10,)) else _INCUS_RHEL_EL9_FIX
    return f"See {_INCUS_DOCS_URL} for your distro's install instructions"


def check_incus_installed() -> Check:
    path = shutil.which("incus")
    if path:
        return Check("incus binary", True, path)
    return Check(
        "incus binary", False, "not found",
        fix=_incus_install_fix_command(),
        fix_by_family=INCUS_INSTALL_FIX_BY_FAMILY,
    )


def check_incus_service() -> Check:
    rc, out = _run(["systemctl", "is-active", "incus"])
    if rc == 0 and out.strip() == "active":
        return Check("incus service", True, "active")
    # incus.service is socket-activated — right after boot it's legitimately
    # "inactive" until something first touches the socket. That's fine as long
    # as the socket itself is enabled and will start it on demand.
    rc2, out2 = _run(["systemctl", "is-enabled", "incus.socket"])
    if rc2 == 0 and out2.strip() == "enabled":
        return Check("incus service", True, "inactive, but incus.socket is enabled (starts on first use)")
    return Check(
        "incus service", False, out or "inactive",
        fix="sudo systemctl enable --now incus",
    )


def check_incus_admin_group() -> Check:
    try:
        group = grp.getgrnam("incus-admin")
    except KeyError:
        return Check(
            "incus-admin group", False, "group does not exist yet (created on incus install)",
        )
    uid_name = os.environ.get("USER") or os.getlogin()
    in_group_file = uid_name in group.gr_mem
    live_member = group.gr_gid in os.getgroups()

    if live_member:
        return Check("incus-admin group", True, f"{uid_name} is a member (active in this session)")
    if in_group_file:
        return Check(
            "incus-admin group", False,
            f"{uid_name} is listed in /etc/group, but this shell's session hasn't picked it up yet",
            fix="newgrp incus-admin   # this shell only; log out/in to fix it everywhere",
        )
    return Check(
        "incus-admin group", False, f"{uid_name} not in incus-admin",
        fix="sudo usermod -aG incus-admin $USER   # then log out/in, or: newgrp incus-admin",
    )


def check_subuid() -> Check:
    ok = False
    for f in ("/etc/subuid", "/etc/subgid"):
        try:
            with open(f) as fh:
                if any(line.startswith("root:") for line in fh):
                    ok = True
                else:
                    ok = False
                    break
        except FileNotFoundError:
            ok = False
            break
    if ok:
        return Check("subuid/subgid", True, "root mapping present")
    return Check(
        "subuid/subgid", False, "no root mapping in /etc/subuid or /etc/subgid",
        fix='echo "root:1000000:1000000000" | sudo tee -a /etc/subuid /etc/subgid',
    )


def check_storage_pool() -> Check:
    rc, out = _run(["incus", "storage", "list", "-f", "csv"])
    if rc != 0:
        if "permission" in out.lower():
            return Check(
                "incus storage pool", False,
                "permission denied talking to the Incus socket — this shell's incus-admin "
                "membership hasn't refreshed yet",
                fix="newgrp incus-admin   # this shell only; log out/in to fix it everywhere",
            )
        return Check("incus storage pool", False, "incus not reachable (service down or not installed)")
    if "default" in out:
        return Check("incus storage pool", True, "pool 'default' exists")
    return Check(
        "incus storage pool", False, "no 'default' storage pool",
        fix="sudo incus admin init   # or the preseed from the setup notes",
    )


def check_btrfs_compression() -> Check:
    rc, out = _run(["findmnt", "-no", "OPTIONS", "/"])
    if rc == 0 and "compress=zstd" in out:
        return Check("btrfs zstd compression", True, "enabled on /")
    if rc == 0 and "btrfs" not in out and os.path.ismount("/"):
        pass
    return Check("btrfs zstd compression", False, out or "could not detect", fix=None)


def check_vm_max_map_count() -> Check:
    try:
        with open("/proc/sys/vm/max_map_count") as fh:
            val = int(fh.read().strip())
    except Exception:
        return Check("vm.max_map_count", False, "could not read")
    if val >= 262144:
        return Check("vm.max_map_count", True, str(val))
    return Check(
        "vm.max_map_count", False, f"{val} (indexer needs >= 262144)",
        fix="echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-wazuh.conf && sudo sysctl --system",
    )


def check_firewalld_bridge() -> Check:
    if not shutil.which("firewall-cmd"):
        return Check("firewalld / incusbr0", True, "firewalld not in use")
    rc, out = _run(["firewall-cmd", "--zone=trusted", "--list-interfaces"])
    if rc == 0 and "incusbr0" in out:
        return Check("firewalld / incusbr0", True, "incusbr0 is trusted")
    return Check(
        "firewalld / incusbr0", False, "incusbr0 not in the trusted zone (or not created yet)",
        fix="sudo firewall-cmd --permanent --zone=trusted --change-interface=incusbr0 && sudo firewall-cmd --reload",
    )


def check_masquerade_default_zone() -> Check:
    """The original saga's hardest-earned, most counterintuitive lesson:
    the host's actual default zone is often NOT literally called 'public'
    (confirmed directly on this exact host: it's 'FedoraWorkstation') --
    hardcoding that name anywhere, including in a healthcheck, would
    silently check/fix the wrong zone. Always ask firewalld for the real
    default zone name first, never assume it."""
    if not shutil.which("firewall-cmd"):
        return Check("firewalld masquerade (default zone)", True, "firewalld not in use")
    rc, zone = _run(["firewall-cmd", "--get-default-zone"])
    if rc != 0 or not zone.strip():
        return Check("firewalld masquerade (default zone)", False, "could not determine the default zone")
    zone = zone.strip()
    _, masquerade = _run(["firewall-cmd", f"--zone={zone}", "--query-masquerade"])
    if masquerade.strip() == "yes":
        return Check("firewalld masquerade (default zone)", True, f"enabled on '{zone}'")
    return Check(
        "firewalld masquerade (default zone)", False,
        f"masquerade disabled on the real default zone ('{zone}' -- not necessarily 'public')",
        fix=f"sudo firewall-cmd --zone={zone} --add-masquerade --permanent && sudo firewall-cmd --reload",
    )


def check_docker_conflict() -> Check:
    """Docker's own iptables/nftables manipulation silently broke Incus's
    bridge networking in this exact project once, even with otherwise-
    correct firewalld config -- the actual final blocker in the original
    saga. This can only check what's visible WITHOUT root: whether Docker
    is installed, and whether its daemon is active right now. A real
    leftover-ruleset check would need to read the nftables/iptables
    ruleset directly, which requires privileges wz doesn't have and
    shouldn't try to acquire just to look. Docker merely being installed
    but inactive isn't flagged as a failure -- the saga's own lesson was
    that stopping it is necessary but not always sufficient (a reboot
    cleared the stale state), which is a caveat worth surfacing, not
    something this check can fail on without false-alarming the common
    case where it's already been properly disabled."""
    if not shutil.which("docker"):
        return Check("Docker conflict", True, "Docker not installed")
    rc, out = _run(["systemctl", "is-active", "docker"])
    if rc == 0 and out.strip() == "active":
        return Check(
            "Docker conflict", False,
            "Docker is running — confirmed in this project to silently break Incus's bridge "
            "networking even with otherwise-correct firewalld config",
            fix="sudo systemctl disable --now docker docker.socket   # reboot too if networking is already broken",
        )
    return Check(
        "Docker conflict", True,
        "Docker installed but not running (can't fully rule out leftover iptables state without "
        "root -- if networking ever breaks after Docker runs again, try a reboot, not just stopping it)",
    )


def check_ip_forwarding() -> Check:
    """Without this, the host never routes packets between incusbr0 and the
    internet-facing interface at all -- environments launch fine but have no
    outbound network access, regardless of how correct the firewalld config
    is. Confirmed as one of the root causes in the original networking saga."""
    try:
        with open("/proc/sys/net/ipv4/ip_forward") as fh:
            val = fh.read().strip()
    except Exception:
        return Check("IP forwarding", False, "could not read /proc/sys/net/ipv4/ip_forward")
    if val == "1":
        return Check("IP forwarding", True, "enabled")
    return Check(
        "IP forwarding", False, f"disabled (ip_forward={val}) — environments won't reach the internet",
        fix="echo 'net.ipv4.ip_forward=1' | sudo tee /etc/sysctl.d/99-incus-forward.conf && sudo sysctl --system",
    )


def check_firewalld_policy() -> Check:
    """'incusbr0 is trusted' alone doesn't guarantee outbound internet access
    -- firewalld's newer policy-object model (the hard-to-discover part of
    the original networking saga) separately needs a policy allowing the
    trusted zone to forward+masquerade outward. Checks every existing
    policy's actual ingress/masquerade settings rather than looking for a
    specific policy name, since wz itself named its own 'incus-out' but
    anything satisfying the same two properties works just as well."""
    if not shutil.which("firewall-cmd"):
        return Check("firewalld forwarding policy", True, "firewalld not in use")
    rc, out = _run(["firewall-cmd", "--get-policies"])
    if rc != 0:
        return Check("firewalld forwarding policy", False, "could not query firewalld policies")
    for policy in out.split():
        _, ingress = _run(["firewall-cmd", f"--policy={policy}", "--list-ingress-zones"])
        _, masquerade = _run(["firewall-cmd", f"--policy={policy}", "--query-masquerade"])
        if "trusted" in ingress.split() and masquerade.strip() == "yes":
            return Check("firewalld forwarding policy", True, f"'{policy}' forwards+masquerades the trusted zone")
    return Check(
        "firewalld forwarding policy", False,
        "no firewalld policy forwards+masquerades the trusted zone — environments may have no "
        "internet access even though incusbr0 itself looks trusted",
        fix=(
            "sudo firewall-cmd --permanent --new-policy=incus-out "
            "&& sudo firewall-cmd --permanent --policy=incus-out --set-target=ACCEPT "
            "&& sudo firewall-cmd --permanent --policy=incus-out --add-ingress-zone=trusted "
            "&& sudo firewall-cmd --permanent --policy=incus-out --add-egress-zone=ANY "
            "&& sudo firewall-cmd --permanent --policy=incus-out --add-masquerade "
            "&& sudo firewall-cmd --reload"
        ),
    )


def check_hostname_resolution() -> Check:
    """Optional: lets you reach environments by name (e.g. 'wazuh') instead of
    IP. Incus already registers each container's hostname in its own dnsmasq —
    this just points the host's resolver at it. One-time, host-wide."""
    rc, out = _run(["resolvectl", "domain", "incusbr0"])
    if rc == 0 and "~incus" in out:
        return Check("hostname resolution (incusbr0)", True, "enabled — try https://<env-name>.incus")
    return Check(
        "hostname resolution (incusbr0)", False,
        "not set up — environments are only reachable by IP for now",
        fix=(
            "resolvectl dns incusbr0 $(incus network get incusbr0 ipv4.address | cut -d/ -f1) "
            "&& resolvectl domain incusbr0 '~incus'"
        ),
    )


def check_dns_persistence() -> Check:
    """The resolvectl dns/domain config above is live/in-memory only -- it
    isn't written to any config file, so a NetworkManager restart or reboot
    silently resets it (confirmed directly: this happened mid-session once
    already). A systemd unit re-applying it after incus.service starts is
    the fix; this just checks that unit is actually installed and enabled,
    not that the live config happens to be correct right now (the check
    above already covers that)."""
    rc, out = _run(["systemctl", "is-enabled", "wz-incus-dns.service"])
    if rc == 0 and out.strip() == "enabled":
        return Check("DNS routing survives reboots", True, "wz-incus-dns.service enabled")
    return Check(
        "DNS routing survives reboots", False,
        "wz-incus-dns.service not installed/enabled — hostname resolution above can silently reset",
        fix=(
            "sudo tee /etc/systemd/system/wz-incus-dns.service > /dev/null << UNIT\n"
            "[Unit]\n"
            "Description=Apply Incus bridge DNS routing for .incus hostnames\n"
            "After=incus.service\n"
            "Requires=incus.service\n\n"
            "[Service]\n"
            "Type=oneshot\n"
            "ExecStart=/usr/bin/resolvectl dns incusbr0 $(incus network get incusbr0 ipv4.address | cut -d/ -f1)\n"
            "ExecStart=/usr/bin/resolvectl domain incusbr0 '~incus'\n"
            "RemainAfterExit=yes\n\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n"
            "UNIT\n"
            "sudo systemctl daemon-reload && sudo systemctl enable --now wz-incus-dns.service"
        ),
    )


ALL_CHECKS = [
    check_incus_installed,
    check_incus_service,
    check_incus_admin_group,
    check_subuid,
    check_storage_pool,
    check_btrfs_compression,
    check_vm_max_map_count,
    check_firewalld_bridge,
    check_ip_forwarding,
    check_firewalld_policy,
    check_masquerade_default_zone,
    check_docker_conflict,
    check_hostname_resolution,
    check_dns_persistence,
]


def run_healthcheck(console: Console | None = None) -> list[Check]:
    console = console or Console()
    results = [c() for c in ALL_CHECKS]

    table = Table(title="wz healthcheck", show_lines=False)
    table.add_column("Check", style="bold")
    table.add_column("Status")
    table.add_column("Detail")

    for r in results:
        status = "[green]ok[/green]" if r.ok else "[red]fail[/red]"
        table.add_row(r.name, status, r.detail)
    console.print(table)

    fixes = [r for r in results if not r.ok and r.fix]
    if fixes:
        console.print("\n[bold yellow]Suggested commands (run these yourself):[/bold yellow]")
        for r in fixes:
            console.print(f"  [dim]# {r.name}[/dim]")
            console.print(f"  {r.fix}")
    else:
        console.print("\n[bold green]All checks passed.[/bold green]")

    return results
