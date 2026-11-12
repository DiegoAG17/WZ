from __future__ import annotations

import typer
from rich.console import Console

from wz.healthcheck import run_healthcheck
from wz.incus_group import ensure_incus_admin_group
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


if __name__ == "__main__":
    app()
