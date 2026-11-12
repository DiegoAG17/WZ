from __future__ import annotations

import re
import secrets
import string
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import yaml
from rich.console import Console
from rich.prompt import IntPrompt, Prompt

from wz.versions import OTHER_VERSION_LABEL, load_versions, update_versions

ENV_DIR = Path.home() / "Escritorio" / "wz" / "environments"

# Wazuh's own wazuh-passwords-tool.sh enforces this unconditionally (passwordsFunctions.sh,
# passwords_checkPassword): 8-64 chars, at least one upper, one lower, one digit, and one
# symbol from this exact set. "admin" can never satisfy it — there's no bypass flag.
WAZUH_PASSWORD_SYMBOLS = ".*+?-"
# Simplest fixed password that satisfies the policy — stands in for the "admin:admin" the
# user actually wants but Wazuh's own tooling rejects outright.
DEFAULT_PASSWORD = "Admin123."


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
    admin_password: str = DEFAULT_PASSWORD
    mode: str = "default"  # default | generated | custom | reused


def list_existing_specs() -> list[Path]:
    if not ENV_DIR.exists():
        return []
    return sorted(ENV_DIR.glob("*.yaml"))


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
    console.print(f"  [bold cyan]1[/bold cyan]) Default (admin / {DEFAULT_PASSWORD}) — fast, fine for a disposable lab")
    console.print("  [bold cyan]2[/bold cyan]) Generate a random secure password")
    console.print("  [bold cyan]3[/bold cyan]) Enter a custom password")
    console.print(
        "     [dim]Wazuh requires 8-64 chars with upper+lower+digit+symbol "
        f"({WAZUH_PASSWORD_SYMBOLS}) — 'admin:admin' isn't possible, Wazuh's own "
        "tooling rejects it.[/dim]"
    )

    choice = IntPrompt.ask("Select", choices=["1", "2", "3"], show_choices=False)
    if choice == 1:
        return Credentials(admin_username="admin", admin_password=DEFAULT_PASSWORD, mode="default")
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


def create_environment_wizard(console: Console) -> Path:
    template = _pick_template(console)
    name = Prompt.ask("\n[bold]Environment name[/bold]")

    if template:
        version = template["version"]
        creds = Credentials(
            admin_username=template["credentials"]["admin_username"],
            admin_password=template["credentials"]["admin_password"],
            mode="reused",
        )
        console.print(
            f"[dim]Reusing version {version} and credentials from '{template['name']}'.[/dim]"
        )
    else:
        version = _pick_version(console)
        creds = _pick_credentials(console)

    ENV_DIR.mkdir(parents=True, exist_ok=True)
    spec_path = ENV_DIR / f"{name}.yaml"
    if spec_path.exists():
        console.print(f"[yellow]'{name}' already has a spec — overwriting it.[/yellow]")
    spec = {
        "name": name,
        "version": version,
        "credentials": {
            "admin_username": creds.admin_username,
            "admin_password": creds.admin_password,
        },
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    spec_path.write_text(yaml.safe_dump(spec, sort_keys=False))

    console.print(f"\n[green]Spec saved:[/green] {spec_path}")
    if creds.admin_password == DEFAULT_PASSWORD:
        console.print(
            f"[yellow]Using the default password ({DEFAULT_PASSWORD}) — fine for a disposable lab, "
            "never reuse it anywhere real.[/yellow]"
        )
    console.print("[dim]This only saves the spec. Provision it from 'Manage existing environments'.[/dim]")
    return spec_path
