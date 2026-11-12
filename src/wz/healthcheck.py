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


def _run(cmd: list[str]) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        return p.returncode, (p.stdout + p.stderr).strip()
    except FileNotFoundError:
        return 127, ""
    except Exception as e:
        return 1, str(e)


def check_incus_installed() -> Check:
    path = shutil.which("incus")
    if path:
        return Check("incus binary", True, path)
    return Check(
        "incus binary", False, "not found",
        fix="sudo dnf install incus incus-tools",
    )


def check_incus_service() -> Check:
    rc, out = _run(["systemctl", "is-active", "incus"])
    if rc == 0 and out.strip() == "active":
        return Check("incus service", True, "active")
    return Check(
        "incus service", False, out or "inactive",
        fix="sudo systemctl enable --now incus",
    )


def check_incus_admin_group() -> Check:
    try:
        members = grp.getgrnam("incus-admin").gr_mem
        uid_name = os.environ.get("USER") or os.getlogin()
        in_group = uid_name in members
    except KeyError:
        return Check(
            "incus-admin group", False, "group does not exist yet (created on incus install)",
        )
    if in_group:
        return Check("incus-admin group", True, f"{uid_name} is a member")
    return Check(
        "incus-admin group", False, f"{uid_name} not in incus-admin",
        fix=f"sudo usermod -aG incus-admin $USER   # then log out/in, or: newgrp incus-admin",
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


def check_docker_forward_conflict() -> Check:
    if not shutil.which("docker"):
        return Check("docker FORWARD policy", True, "docker not installed")
    rc, out = _run(["sudo", "-n", "iptables", "-L", "FORWARD"])
    if rc != 0:
        return Check(
            "docker FORWARD policy", True,
            "docker present — could not check iptables without a password prompt; "
            "if Incus containers can't reach the internet, check FORWARD policy manually",
        )
    if "policy DROP" in out or "DROP" in out.splitlines()[0]:
        return Check(
            "docker FORWARD policy", False,
            "FORWARD policy may DROP traffic from incusbr0 (Docker sets this)",
            fix="sudo iptables -I DOCKER-USER -i incusbr0 -j ACCEPT   # adjust to your setup",
        )
    return Check("docker FORWARD policy", True, "no obvious DROP policy")


ALL_CHECKS = [
    check_incus_installed,
    check_incus_service,
    check_incus_admin_group,
    check_subuid,
    check_storage_pool,
    check_btrfs_compression,
    check_vm_max_map_count,
    check_firewalld_bridge,
    check_docker_forward_conflict,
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
