from __future__ import annotations

import ipaddress
import re
import secrets
import string
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import yaml
from rich.console import Console
from rich.prompt import IntPrompt, Prompt

from wz.provision import (
    SERVER_MEMORY_TIERS,
    container_exists,
    get_bridge_network,
    parse_custom_memory,
    supported_env_distros,
)
from wz.versions import OTHER_VERSION_LABEL, load_versions, update_versions

ENV_DIR = Path.home() / "Escritorio" / "wz" / "environments"

# Wazuh's own wazuh-passwords-tool.sh enforces this unconditionally (passwordsFunctions.sh,
# passwords_checkPassword): 8-64 chars, at least one upper, one lower, one digit, and one
# symbol from this exact set. "admin" can never satisfy it — there's no bypass flag.
WAZUH_PASSWORD_SYMBOLS = ".*+?-"


def is_valid_wazuh_password(pw: str) -> bool:
    return (
        8 <= len(pw) <= 64
        and re.search(r"[A-Z]", pw) is not None
        and re.search(r"[a-z]", pw) is not None
        and re.search(r"[0-9]", pw) is not None
        and re.search(r"[.*+?\-]", pw) is not None
    )


def _generate_valid_password(length: int = 20) -> str:
    rng = secrets.SystemRandom()
    required = [
        rng.choice(string.ascii_uppercase),
        rng.choice(string.ascii_lowercase),
        rng.choice(string.digits),
        rng.choice(WAZUH_PASSWORD_SYMBOLS),
    ]
    pool = string.ascii_letters + string.digits + WAZUH_PASSWORD_SYMBOLS
    required += [rng.choice(pool) for _ in range(length - len(required))]
    rng.shuffle(required)
    return "".join(required)


@dataclass
class Credentials:
    admin_username: str = "admin"
    # None means: don't override anything — keep whatever password the Wazuh
    # installer generates on its own. Filled in after provisioning finishes.
    admin_password: str | None = None
    mode: str = "installer"  # installer | generated | custom | reused


def list_existing_specs() -> list[Path]:
    if not ENV_DIR.exists():
        return []
    return sorted(ENV_DIR.glob("*.yaml"))


# Which environment the "advise" panel's Wazuh-upgrade hint should watch --
# deliberately a loose pointer-by-name in its own small file, not a field
# inside the environment's own spec, since "primary" is a selection *among*
# environments (switching it shouldn't require editing two spec files to
# unset the old one and set the new one) rather than an intrinsic property
# of any single environment.
PRIMARY_ENV_PATH = Path.home() / "Escritorio" / "wz" / ".cache" / "primary_environment.txt"


def get_primary_environment() -> str | None:
    """The name of the designated primary environment, or None if unset or
    if it's since been destroyed (self-heals rather than pointing at a spec
    that no longer exists)."""
    if not PRIMARY_ENV_PATH.exists():
        return None
    name = PRIMARY_ENV_PATH.read_text().strip()
    if not name or name not in {p.stem for p in list_existing_specs()}:
        return None
    return name


def set_primary_environment(name: str | None) -> None:
    if name is None:
        PRIMARY_ENV_PATH.unlink(missing_ok=True)
        return
    PRIMARY_ENV_PATH.parent.mkdir(parents=True, exist_ok=True)
    PRIMARY_ENV_PATH.write_text(name)


def _pick_template(console: Console) -> dict | None:
    """Offer to reuse an existing environment's version + credentials."""
    specs = list_existing_specs()
    if not specs:
        return None

    console.print("\n[bold]Base this environment on an existing one's settings?[/bold]")
    console.print("  [bold cyan]1[/bold cyan]) No, start fresh")
    for i, path in enumerate(specs, start=2):
        console.print(f"  [bold cyan]{i}[/bold cyan]) {path.stem}  [dim](reuse its version + credentials)[/dim]")

    choice = IntPrompt.ask(
        "Select",
        choices=[str(i) for i in range(1, len(specs) + 2)],
        show_choices=False,
    )
    if choice == 1:
        return None
    return yaml.safe_load(specs[choice - 2].read_text())


def _pick_version(console: Console) -> str:
    versions = load_versions()
    while True:
        console.print("\n[bold]Wazuh version?[/bold]")
        for i, (ver, note) in enumerate(versions, start=1):
            suffix = f"  [dim]({note})[/dim]" if note else ""
            console.print(f"  [bold cyan]{i}[/bold cyan]) {ver}{suffix}")
        other_idx = len(versions) + 1
        refresh_idx = len(versions) + 2
        console.print(f"  [bold cyan]{other_idx}[/bold cyan]) {OTHER_VERSION_LABEL}")
        console.print(f"  [bold cyan]{refresh_idx}[/bold cyan]) Check for new Wazuh versions online")

        choice = IntPrompt.ask(
            "Select",
            choices=[str(i) for i in range(1, refresh_idx + 1)],
            show_choices=False,
        )
        if choice == refresh_idx:
            refreshed = update_versions(console)
            if refreshed:
                versions = refreshed
            continue
        if choice == other_idx:
            return Prompt.ask("Enter the version string (e.g. a staging branch name)")
        return versions[choice - 1][0]


def _pick_credentials(console: Console) -> Credentials:
    console.print("\n[bold]Admin credentials?[/bold]")
    console.print("  [bold cyan]1[/bold cyan]) Default — keep the password the Wazuh installer generates")
    console.print("  [bold cyan]2[/bold cyan]) Generate a random secure password (set explicitly)")
    console.print("  [bold cyan]3[/bold cyan]) Enter a custom password")
    console.print(
        "     [dim]If you set your own (2 or 3), Wazuh requires 8-64 chars with "
        f"upper+lower+digit+symbol ({WAZUH_PASSWORD_SYMBOLS}) — 'admin:admin' isn't "
        "possible, Wazuh's own tooling rejects it outright.[/dim]"
    )

    choice = IntPrompt.ask("Select", choices=["1", "2", "3"], show_choices=False)
    if choice == 1:
        return Credentials(admin_username="admin", admin_password=None, mode="installer")
    if choice == 2:
        password = _generate_valid_password()
        console.print(f"  [dim]Generated password: {password}[/dim]")
        return Credentials(admin_username="admin", admin_password=password, mode="generated")
    while True:
        password = Prompt.ask("Password", password=True)
        if is_valid_wazuh_password(password):
            break
        console.print(
            f"[red]Rejected by Wazuh's password policy[/red] — needs 8-64 chars with upper+lower+digit"
            f"+symbol ({WAZUH_PASSWORD_SYMBOLS}). Try again."
        )
    return Credentials(admin_username="admin", admin_password=password, mode="custom")


def _pick_os(console: Console, version: str) -> tuple[str, str, str]:
    """Returns (distro_label, image, pkg_family). Only offers OSes actually
    listed as supported for the indexer at this Wazuh version."""
    choices = supported_env_distros(version)
    console.print(f"\n[bold]Operating system for this environment?[/bold] [dim](supported for Wazuh {version})[/dim]")
    for i, (label, _image, _family) in enumerate(choices, start=1):
        console.print(f"  [bold cyan]{i}[/bold cyan]) {label}")
    choice = IntPrompt.ask("Select", choices=[str(i) for i in range(1, len(choices) + 1)], show_choices=False)
    return choices[choice - 1]


def _pick_memory(console: Console) -> str:
    """Returns an Incus memory-limit string, e.g. '4GiB'. Caps the container's
    own visible RAM, which is what the indexer's auto-sized JVM heap is based
    on -- see SERVER_MEMORY_TIERS in provision.py for why this matters."""
    console.print("\n[bold]RAM for this environment?[/bold] [dim](caps the indexer's auto-sized heap)[/dim]")
    for i, (label, limit) in enumerate(SERVER_MEMORY_TIERS, start=1):
        console.print(f"  [bold cyan]{i}[/bold cyan]) {label} ({limit})")
    custom_idx = len(SERVER_MEMORY_TIERS) + 1
    console.print(f"  [bold cyan]{custom_idx}[/bold cyan]) Custom")

    choice = IntPrompt.ask("Select", choices=[str(i) for i in range(1, custom_idx + 1)], show_choices=False)
    if choice != custom_idx:
        return SERVER_MEMORY_TIERS[choice - 1][1]

    while True:
        raw = Prompt.ask("How many GiB of RAM")
        limit = parse_custom_memory(raw, "GiB")
        if limit:
            return limit
        console.print(f"[red]'{raw}' isn't a positive number.[/red]")


def usable_ip_range_hint(iface: ipaddress.IPv4Interface | None) -> str:
    """Human-readable usable-address range for a bridge subnet, e.g.
    ' — usable range 10.154.221.2-10.154.221.254 within 10.154.221.0/24
    (private to this host, gateway .1 reserved)'. Used both to show the user
    what they can actually pick, and to note the range is private."""
    if iface is None:
        return ""
    hosts = [h for h in iface.network.hosts() if h != iface.ip]
    if not hosts:
        return f" (private subnet {iface.network}, no usable addresses found)"
    return (
        f" — usable range {hosts[0]}-{hosts[-1]} within {iface.network} "
        f"(private to this host only, gateway {iface.ip} reserved)"
    )


def _pick_network(console: Console) -> dict:
    iface = get_bridge_network()
    subnet = iface.network if iface else None
    gateway = iface.ip if iface else None
    hint = usable_ip_range_hint(iface)

    console.print("\n[bold]Networking?[/bold]")
    console.print("  [bold cyan]1[/bold cyan]) Automatic (DHCP) — IP may change if the container restarts")
    console.print(f"  [bold cyan]2[/bold cyan]) Static IP — reserve a fixed address{hint}")
    choice = IntPrompt.ask("Select", choices=["1", "2"], show_choices=False)
    if choice == 1:
        return {"mode": "dhcp"}

    while True:
        raw = Prompt.ask(f"IP address{hint}")
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            console.print(f"[red]'{raw}' isn't a valid IP address.[/red]")
            continue
        if subnet and ip not in subnet:
            console.print(f"[red]{ip} isn't inside the Incus bridge subnet {subnet}.[/red]")
            continue
        if gateway and ip == gateway:
            console.print(f"[red]{ip} is the bridge's own gateway address — pick another.[/red]")
            continue
        return {"mode": "static", "ip": str(ip)}


def create_environment_wizard(console: Console) -> Path:
    from wz.agents import list_existing_agent_specs  # local import avoids a module cycle

    template = _pick_template(console)
    while True:
        name = Prompt.ask("\n[bold]Environment name[/bold]")
        taken = {p.stem for p in list_existing_specs()} | {p.stem for p in list_existing_agent_specs()}
        if name in taken or container_exists(name):
            console.print(
                f"[red]'{name}' is already in use by an existing environment or agent — "
                f"pick a different name.[/red]"
            )
            continue
        break

    if template:
        version = template["version"]
        creds = Credentials(
            admin_username=template["credentials"]["admin_username"],
            admin_password=template["credentials"]["admin_password"],
            mode="reused",
        )
        default_distro = supported_env_distros(version)[0]
        distro_label, image, pkg_family = (
            template.get("distro_label", default_distro[0]),
            template.get("image", default_distro[1]),
            template.get("pkg_family", default_distro[2]),
        )
        console.print(
            f"[dim]Reusing version {version}, OS ({distro_label}), and credentials from "
            f"'{template['name']}'.[/dim]"
        )
    else:
        version = _pick_version(console)
        distro_label, image, pkg_family = _pick_os(console, version)
        creds = _pick_credentials(console)

    # Always asked fresh, even when reusing a template's version/credentials —
    # two environments can't share the same static IP, and RAM is a
    # per-instance resource decision too (how many of these you're running
    # concurrently varies independently of the template).
    network = _pick_network(console)
    memory_limit = _pick_memory(console)

    ENV_DIR.mkdir(parents=True, exist_ok=True)
    spec_path = ENV_DIR / f"{name}.yaml"
    spec = {
        "name": name,
        "version": version,
        "distro_label": distro_label,
        "image": image,
        "pkg_family": pkg_family,
        "memory_limit": memory_limit,
        "credentials": {
            "admin_username": creds.admin_username,
            "admin_password": creds.admin_password,
        },
        "network": network,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    spec_path.write_text(yaml.safe_dump(spec, sort_keys=False))

    console.print(f"\n[green]Spec saved:[/green] {spec_path}")
    if creds.mode == "installer":
        console.print(
            "[dim]Keeping the installer's own generated password — you'll see it once "
            "provisioning finishes.[/dim]"
        )
    console.print("[dim]This only saves the spec. Provision it from 'Manage existing environments'.[/dim]")
    return spec_path
