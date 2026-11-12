from __future__ import annotations

import shutil

from rich.console import Console
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Footer, Header, OptionList, Static

from wz.environments import create_environment_wizard, list_existing_specs
from wz.healthcheck import run_healthcheck
from wz.manage import manage_environments_menu
from wz.provision import container_exists, container_state, get_ip
from wz.versions import update_versions

MENU_ITEMS = [
    ("Create environment", "create"),
    ("Manage existing environments", "manage"),
    ("Add agents", "agents"),
    ("Connect (shell / ssh)", "connect"),
    ("Snapshots", "snapshots"),
    ("Check for new Wazuh versions", "check_versions"),
    ("Healthcheck", "healthcheck"),
    ("Quit", "quit"),
]


def read_meminfo() -> tuple[int, int]:
    """Returns (total_kb, available_kb) from /proc/meminfo. Avoids a psutil
    dependency — this tool only targets Linux anyway (Incus requires it)."""
    total = available = 0
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    total = int(line.split()[1])
                elif line.startswith("MemAvailable:"):
                    available = int(line.split()[1])
    except OSError:
        pass
    return total, available


def render_bar(used_fraction: float, width: int = 20) -> str:
    used_fraction = max(0.0, min(1.0, used_fraction))
    filled = int(used_fraction * width)
    return "█" * filled + "░" * (width - filled)


class ResourcePanel(Static):
    """Host RAM + disk gauges — the btop-style side panel."""

    def on_mount(self) -> None:
        self.set_interval(2.0, self.refresh_stats)
        self.refresh_stats()

    def refresh_stats(self) -> None:
        total_kb, avail_kb = read_meminfo()
        used_kb = max(total_kb - avail_kb, 0)
        mem_fraction = (used_kb / total_kb) if total_kb else 0.0
        mem_used_gb = used_kb / 1024 / 1024
        mem_total_gb = total_kb / 1024 / 1024

        disk = shutil.disk_usage("/")
        disk_fraction = (disk.used / disk.total) if disk.total else 0.0
        disk_used_gb = disk.used / (1024**3)
        disk_total_gb = disk.total / (1024**3)

        self.update(
            "[bold]Host[/bold]\n\n"
            f"RAM  {render_bar(mem_fraction)}\n"
            f"     {mem_used_gb:.1f} / {mem_total_gb:.1f} GB\n\n"
            f"Disk {render_bar(disk_fraction)}\n"
            f"     {disk_used_gb:.0f} / {disk_total_gb:.0f} GB"
        )


class EnvironmentsPanel(Static):
    """Environments + agents status — the other btop-style side panel."""

    def on_mount(self) -> None:
        self.set_interval(3.0, self.refresh_envs)
        self.refresh_envs()

    def refresh_envs(self) -> None:
        specs = list_existing_specs()
        lines = ["[bold]Environments[/bold]\n"]
        if not specs:
            lines.append("[dim](none yet)[/dim]")
        for path in specs:
            name = path.stem
            if container_exists(name):
                state = container_state(name)
                color = "green" if state == "RUNNING" else "yellow"
                ip = get_ip(name) if state == "RUNNING" else ""
                lines.append(f"[{color}]{state.lower():9}[/{color}] {name}  [dim]{ip}[/dim]")
            else:
                lines.append(f"[dim]spec only [/dim] {name}")
        lines.append("\n[bold]Agents[/bold]\n")
        lines.append("[dim](not built yet)[/dim]")
        self.update("\n".join(lines))


class WzApp(App):
    TITLE = "wz"
    SUB_TITLE = "Wazuh lab environments on Incus"

    CSS = """
    Screen {
        layout: horizontal;
    }
    #left, #right {
        width: 34;
        border: round $primary;
        padding: 1;
    }
    #center {
        width: 1fr;
        border: round $primary;
        padding: 1;
    }
    """

    BINDINGS = [
        (str(i + 1), f"select({i})", label) for i, (label, _) in enumerate(MENU_ITEMS)
    ]

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Horizontal():
            yield ResourcePanel(id="left")
            with Vertical(id="center"):
                yield OptionList(*(label for label, _ in MENU_ITEMS), id="menu")
            yield EnvironmentsPanel(id="right")
        yield Footer()

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        if event.option_index is not None:
            self.run_menu_action(event.option_index)

    def action_select(self, index: int) -> None:
        self.run_menu_action(index)

    def run_menu_action(self, index: int) -> None:
        _, action = MENU_ITEMS[index]
        if action == "quit":
            self.exit()
            return

        console = Console()
        with self.suspend():
            console.print()
            if action == "create":
                create_environment_wizard(console)
            elif action == "manage":
                manage_environments_menu(console)
            elif action == "healthcheck":
                run_healthcheck(console)
            elif action == "check_versions":
                update_versions(console)
            else:
                console.print(f"[yellow]'{action}' isn't wired up yet — coming soon.[/yellow]")
            console.print("\n[dim]Press Enter to return to the dashboard...[/dim]")
            input()


def run() -> None:
    WzApp().run()
