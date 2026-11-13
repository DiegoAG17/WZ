from __future__ import annotations

import subprocess

import yaml
from rich.console import Console
from rich.prompt import Confirm, IntPrompt

from wz.agents import (
    agent_provisioning_status,
    agent_version_unavailable_message,
    deregister_agent_from_manager,
    fetch_available_agent_versions,
    list_existing_agent_specs,
    retry_agent_provisioning,
    start_agent_provisioning,
)
from wz.environments import list_existing_specs
from wz.provision import (
    container_exists,
    container_state,
    extract_installer_password,
    follow_provision_log,
    get_ip,
    provisioning_status,
    retry_provisioning,
    start_container,
    start_provisioning,
    stop_container,
)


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
        if container_exists(path.stem):
            status = f"[green]{container_state(path.stem).lower()}[/green]"
        else:
            status = "[dim]spec only[/dim]"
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
        state = container_state(name)
        running = state == "RUNNING"

        last_status = provisioning_status(name) if running else "unknown"

        options: list[tuple[str, str]] = []
        if running:
            options.append(("Check install status", "status"))
            options.append(("View install log (live, Ctrl+C to stop)", "log"))
            if last_status.startswith("failed"):
                options.append(("Retry install", "retry"))
            options.append(("Shell in", "shell"))
            options.append(("Stop", "stop"))
        else:
            options.append(("Start", "start"))
        options.append(("Destroy", "destroy"))
        options.append(("Back", "back"))

        console.print(f"\n[bold]{name}[/bold]  ({state.lower()})")
        for i, (label, _) in enumerate(options, start=1):
            console.print(f"  [bold cyan]{i}[/bold cyan]) {label}")
        action = IntPrompt.ask(
            "Select", choices=[str(i) for i in range(1, len(options) + 1)], show_choices=False
        )
        _, key = options[action - 1]

        if key == "status":
            status = last_status
            ip = get_ip(name)
            ip_note = f"  (IP: {ip})" if ip else ""
            if status == "done" and ip:
                password = spec["credentials"].get("admin_password")
                if not password:
                    password = extract_installer_password(name)
                    if password:
                        spec["credentials"]["admin_password"] = password
                        path.write_text(yaml.safe_dump(spec, sort_keys=False))
                password_note = password or "(couldn't read it — check: incus exec " + name + " -- grep -A1 'User: admin' /root/provision.log)"
                console.print(f"[green]Installed[/green] — dashboard: https://{ip}/  (admin / {password_note})")
            elif status == "installing":
                console.print(f"[yellow]Still installing...[/yellow]{ip_note}")
            elif status.startswith("failed"):
                console.print(
                    f"[red]Install failed ({status.split(':', 1)[1]} step)[/red]{ip_note} — "
                    f"check: incus exec {name} -- tail -n 50 /root/provision.log"
                )
            else:
                console.print(f"[yellow]{status}[/yellow]{ip_note}")
        elif key == "retry":
            retry_provisioning(console, spec)
        elif key == "log":
            console.print(f"\n[dim]Following /root/provision.log on '{name}' — Ctrl+C to stop.[/dim]\n")
            follow_provision_log(name)
            console.print("\n[dim]Stopped following.[/dim]")
        elif key == "shell":
            console.print(f"\n[dim]Opening a shell in '{name}' — type 'exit' or Ctrl+D to return.[/dim]\n")
            subprocess.run(["incus", "exec", name, "--", "bash"])
            console.print("\n[dim]Back in wz.[/dim]")
        elif key == "stop":
            if provisioning_status(name) == "installing":
                if not Confirm.ask(
                    f"'{name}' may still be mid-install — stopping now could leave it "
                    f"half-installed. Stop anyway?",
                    default=False,
                ):
                    return
            console.print(f"[dim]Stopping '{name}'...[/dim]")
            ok, out = stop_container(name)
            console.print("[green]Stopped.[/green]" if ok else f"[red]Failed:[/red]\n{out}")
        elif key == "start":
            console.print(f"[dim]Starting '{name}'...[/dim]")
            ok, out = start_container(name)
            console.print("[green]Started.[/green]" if ok else f"[red]Failed:[/red]\n{out}")
        elif key == "destroy":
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


def _destroy_agent(console: Console, spec: dict, name: str) -> None:
    if not Confirm.ask(f"Destroy '{name}'? This deletes the container and all its data", default=False):
        return
    ok, note = deregister_agent_from_manager(spec["environment"], name)
    p = subprocess.run(["incus", "delete", name, "--force"], capture_output=True, text=True)
    if p.returncode == 0:
        console.print(f"[green]Destroyed '{name}'.[/green]")
        if not ok:
            console.print(f"[yellow]Couldn't deregister it from the manager: {note}[/yellow]")
    else:
        console.print(f"[red]Failed to destroy '{name}':[/red]\n{p.stdout + p.stderr}")


def manage_agents_menu(console: Console) -> None:
    specs = list_existing_agent_specs()
    if not specs:
        console.print("[yellow]No saved agents yet — use 'wz agent create' first.[/yellow]")
        return

    console.print("\n[bold]Agents[/bold]")
    for i, path in enumerate(specs, start=1):
        if container_exists(path.stem):
            status = f"[green]{container_state(path.stem).lower()}[/green]"
        else:
            status = "[dim]spec only[/dim]"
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
        state = container_state(name)
        running = state == "RUNNING"

        last_status = agent_provisioning_status(name) if running else "unknown"

        options: list[tuple[str, str]] = []
        if running:
            options.append(("Check install status", "status"))
            options.append(("View install log (live, Ctrl+C to stop)", "log"))
            if last_status.startswith("failed"):
                options.append(("Retry install", "retry"))
            options.append(("Shell in", "shell"))
            options.append(("Stop", "stop"))
        else:
            options.append(("Start", "start"))
        options.append(("Destroy", "destroy"))
        options.append(("Back", "back"))

        console.print(f"\n[bold]{name}[/bold]  ({state.lower()})  —  {spec.get('distro_label', '?')} → {spec.get('environment', '?')}")
        for i, (label, _) in enumerate(options, start=1):
            console.print(f"  [bold cyan]{i}[/bold cyan]) {label}")
        action = IntPrompt.ask(
            "Select", choices=[str(i) for i in range(1, len(options) + 1)], show_choices=False
        )
        _, key = options[action - 1]

        if key == "status":
            ip = get_ip(name)
            ip_note = f"  (IP: {ip})" if ip else ""
            if last_status == "done":
                console.print(f"[green]Installed and running[/green]{ip_note}")
            elif last_status == "installing":
                console.print(f"[yellow]Still installing...[/yellow]{ip_note}")
            elif last_status.startswith("failed"):
                console.print(
                    f"[red]Install failed ({last_status.split(':', 1)[1]} step)[/red]{ip_note} — "
                    f"check: incus exec {name} -- tail -n 50 /root/provision.log"
                )
            else:
                console.print(f"[yellow]{last_status}[/yellow]{ip_note}")
        elif key == "retry":
            try:
                available = fetch_available_agent_versions(spec["pkg_family"])
            except Exception as e:
                console.print(f"[red]Couldn't check available agent package versions ({e}) — try again.[/red]")
                return
            if spec["version"] not in available:
                console.print(agent_version_unavailable_message(spec["pkg_family"], spec["version"], available))
                return
            retry_agent_provisioning(console, spec)
        elif key == "log":
            console.print(f"\n[dim]Following /root/provision.log on '{name}' — Ctrl+C to stop.[/dim]\n")
            follow_provision_log(name)
            console.print("\n[dim]Stopped following.[/dim]")
        elif key == "shell":
            console.print(f"\n[dim]Opening a shell in '{name}' — type 'exit' or Ctrl+D to return.[/dim]\n")
            subprocess.run(["incus", "exec", name, "--", "bash"])
            console.print("\n[dim]Back in wz.[/dim]")
        elif key == "stop":
            if agent_provisioning_status(name) == "installing":
                if not Confirm.ask(
                    f"'{name}' may still be mid-install — stopping now could leave it "
                    f"half-installed. Stop anyway?",
                    default=False,
                ):
                    return
            console.print(f"[dim]Stopping '{name}'...[/dim]")
            ok, out = stop_container(name)
            console.print("[green]Stopped.[/green]" if ok else f"[red]Failed:[/red]\n{out}")
        elif key == "start":
            console.print(f"[dim]Starting '{name}'...[/dim]")
            ok, out = start_container(name)
            console.print("[green]Started.[/green]" if ok else f"[red]Failed:[/red]\n{out}")
        elif key == "destroy":
            _destroy_agent(console, spec, name)
    else:
        console.print(f"\n[bold]{name}[/bold] — not provisioned yet (spec only)")
        console.print("  1) Retry provisioning")
        console.print("  2) Delete spec")
        console.print("  3) Back")
        action = IntPrompt.ask("Select", choices=["1", "2", "3"], show_choices=False)
        if action == 1:
            start_agent_provisioning(console, spec)
        elif action == 2:
            if Confirm.ask(f"Delete the spec for '{name}'?", default=False):
                path.unlink()
                console.print("[green]Deleted.[/green]")
