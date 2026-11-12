from __future__ import annotations

import typer
from rich.console import Console
from rich.prompt import IntPrompt

from wz.banner import print_banner
from wz.environments import create_environment_wizard
from wz.healthcheck import run_healthcheck
from wz.incus_group import ensure_incus_admin_group
from wz.manage import manage_environments_menu
from wz.versions import update_versions

app = typer.Typer(
    name="wz",
    help="Lightweight Wazuh lab environments on Incus.",
    no_args_is_help=False,
    add_completion=False,
)
console = Console()


MAIN_MENU = [
    ("Create environment", "create"),
    ("Manage existing environments", "manage"),
    ("Add agents", "agents"),
    ("Connect (shell / ssh)", "connect"),
    ("Snapshots", "snapshots"),
    ("Check for new Wazuh versions", "check_versions"),
    ("Healthcheck", "healthcheck"),
    ("Exit", "exit"),
]


def _not_implemented(feature: str) -> None:
    console.print(f"[yellow]'{feature}' isn't wired up yet — coming soon.[/yellow]")


def _main_menu() -> None:
    while True:
        console.print()
        for i, (label, _) in enumerate(MAIN_MENU, start=1):
            console.print(f"  [bold cyan]{i}[/bold cyan]) {label}")
        choice = IntPrompt.ask(
            "\nWhat do you want to do",
            choices=[str(i) for i in range(1, len(MAIN_MENU) + 1)],
            show_choices=False,
        )
        _, action = MAIN_MENU[choice - 1]

        if action == "exit":
            console.print("[dim]Bye.[/dim]")
            raise typer.Exit()
        elif action == "healthcheck":
            run_healthcheck(console)
        elif action == "create":
            create_environment_wizard(console)
        elif action == "manage":
            manage_environments_menu(console)
        elif action == "check_versions":
            update_versions(console)
        else:
            _not_implemented(action)


@app.callback(invoke_without_command=True)
def main(ctx: typer.Context) -> None:
    ensure_incus_admin_group()
    if ctx.invoked_subcommand is not None:
        return
    print_banner(console)
    _main_menu()


@app.command()
def healthcheck() -> None:
    """Check the host is ready for Incus-based Wazuh labs."""
    run_healthcheck(console)


if __name__ == "__main__":
    app()
