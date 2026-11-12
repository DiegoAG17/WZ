from __future__ import annotations

import typer
from rich.console import Console

from wz.environments import create_environment_wizard
from wz.healthcheck import run_healthcheck
from wz.incus_group import ensure_incus_admin_group
from wz.manage import manage_environments_menu
from wz.tui import WzApp

app = typer.Typer(
    name="wz",
    help="Lightweight Wazuh lab environments on Incus.",
    no_args_is_help=False,
    add_completion=False,
)
console = Console()


@app.callback(invoke_without_command=True)
def main(ctx: typer.Context) -> None:
    ensure_incus_admin_group()
    if ctx.invoked_subcommand is not None:
        return
    WzApp().run()


@app.command()
def healthcheck() -> None:
    """Check the host is ready for Incus-based Wazuh labs."""
    run_healthcheck(console)


@app.command()
def create() -> None:
    """Create a new environment (plain terminal wizard — for scripting; the
    interactive dashboard's 'Create environment' is the same logic natively)."""
    create_environment_wizard(console)


@app.command()
def manage() -> None:
    """Manage existing environments (plain terminal menu — for scripting)."""
    manage_environments_menu(console)


if __name__ == "__main__":
    app()
