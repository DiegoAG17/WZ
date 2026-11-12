from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import yaml
from rich.console import Console
from rich.prompt import IntPrompt, Prompt

from wz.versions import OTHER_VERSION_LABEL, WAZUH_VERSIONS

ENV_DIR = Path.home() / "Escritorio" / "wz" / "environments"


@dataclass
class Credentials:
    admin_username: str = "admin"
    admin_password: str = "admin"
    mode: str = "default"  # default | generated | custom


def _pick_version(console: Console) -> str:
    console.print("\n[bold]Wazuh version?[/bold]")
    for i, (ver, note) in enumerate(WAZUH_VERSIONS, start=1):
        suffix = f"  [dim]({note})[/dim]" if note else ""
        console.print(f"  [bold cyan]{i}[/bold cyan]) {ver}{suffix}")
    other_idx = len(WAZUH_VERSIONS) + 1
    console.print(f"  [bold cyan]{other_idx}[/bold cyan]) {OTHER_VERSION_LABEL}")

    choice = IntPrompt.ask(
        "Select",
        choices=[str(i) for i in range(1, other_idx + 1)],
        show_choices=False,
    )
    if choice == other_idx:
        return Prompt.ask("Enter the version string (e.g. a staging branch name)")
    return WAZUH_VERSIONS[choice - 1][0]


def _pick_credentials(console: Console) -> Credentials:
    console.print("\n[bold]Admin credentials?[/bold]")
    console.print("  [bold cyan]1[/bold cyan]) Default (admin:admin) — fast, fine for a disposable lab")
    console.print("  [bold cyan]2[/bold cyan]) Generate a random secure password")
    console.print("  [bold cyan]3[/bold cyan]) Enter a custom password")

    choice = IntPrompt.ask("Select", choices=["1", "2", "3"], show_choices=False)
    if choice == 1:
        return Credentials(admin_username="admin", admin_password="admin", mode="default")
    if choice == 2:
        password = secrets.token_urlsafe(16)
        console.print(f"  [dim]Generated password: {password}[/dim]")
        return Credentials(admin_username="admin", admin_password=password, mode="generated")
    password = Prompt.ask("Password", password=True)
    return Credentials(admin_username="admin", admin_password=password, mode="custom")


def create_environment_wizard(console: Console) -> Path:
    name = Prompt.ask("\n[bold]Environment name[/bold]")
    version = _pick_version(console)
    creds = _pick_credentials(console)

    ENV_DIR.mkdir(parents=True, exist_ok=True)
    spec_path = ENV_DIR / f"{name}.yaml"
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
    if creds.mode == "default":
        console.print("[yellow]Using admin:admin — fine for a disposable lab, never reuse it anywhere real.[/yellow]")
    console.print("[dim]Provisioning via Incus isn't wired up yet — this saves the spec only, for now.[/dim]")
    return spec_path
