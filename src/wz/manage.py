from __future__ import annotations

import subprocess

import yaml
from rich.console import Console
from rich.prompt import Confirm, IntPrompt

from wz.environments import list_existing_specs
from wz.provision import container_exists, get_ip, provisioning_status, start_provisioning


def _destroy(console: Console, name: str) -> None:
    if not Confirm.ask(f"Destroy '{name}'? This deletes the container and all its data", default=False):
        return
    p = subprocess.run(["incus", "delete", name, "--force"], capture_output=True, text=True)
    if p.returncode == 0:
        console.print(f"[green]Destroyed '{name}'.[/green]")
    else:
        console.print(f"[red]Failed to destroy '{name}':[/red]\n{p.stdout + p.stderr}")


def manage_environments_menu(console: Console) -> None:
    specs = list_existing_specs()
    if not specs:
        console.print("[yellow]No saved environments yet — use 'Create environment' first.[/yellow]")
        return

    console.print("\n[bold]Environments[/bold]")
    for i, path in enumerate(specs, start=1):
        exists = container_exists(path.stem)
        status = "[green]provisioned[/green]" if exists else "[dim]spec only[/dim]"
        console.print(f"  [bold cyan]{i}[/bold cyan]) {path.stem}  ({status})")
    back_idx = len(specs) + 1
    console.print(f"  [bold cyan]{back_idx}[/bold cyan]) Back")

    choice = IntPrompt.ask("Select", choices=[str(i) for i in range(1, back_idx + 1)], show_choices=False)
    if choice == back_idx:
        return

    path = specs[choice - 1]
    spec = yaml.safe_load(path.read_text())
    name = spec["name"]
    exists = container_exists(name)

    if exists:
        console.print(f"\n[bold]{name}[/bold]")
        console.print("  1) Check install status")
        console.print("  2) Shell in")
        console.print("  3) Destroy")
        console.print("  4) Back")
        action = IntPrompt.ask("Select", choices=["1", "2", "3", "4"], show_choices=False)
        if action == 1:
            status = provisioning_status(name)
            ip = get_ip(name)
            ip_note = f"  (IP: {ip})" if ip else ""
            if status == "done" and ip:
                console.print(f"[green]done[/green] — dashboard: https://{ip}/")
            elif status.startswith("failed"):
                console.print(f"[red]{status}[/red]{ip_note} — check: incus exec {name} -- tail -n 50 /root/provision.log")
            else:
                console.print(f"[yellow]{status}[/yellow]{ip_note}")
        elif action == 2:
            console.print(f"[dim]Run this yourself:[/dim] incus exec {name} -- bash")
        elif action == 3:
            _destroy(console, name)
    else:
        console.print(f"\n[bold]{name}[/bold] — not provisioned yet (spec only)")
        console.print("  1) Provision now (install Wazuh)")
        console.print("  2) Delete spec")
        console.print("  3) Back")
        action = IntPrompt.ask("Select", choices=["1", "2", "3"], show_choices=False)
        if action == 1:
            start_provisioning(console, spec)
        elif action == 2:
            if Confirm.ask(f"Delete the spec for '{name}'?", default=False):
                path.unlink()
                console.print("[green]Deleted.[/green]")
