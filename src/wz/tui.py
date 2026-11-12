from __future__ import annotations

import shutil
import subprocess
from collections import deque

from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.screen import Screen
from textual.widgets import Footer, Header, OptionList, Sparkline, Static

from wz.environments import list_existing_specs
from wz.provision import (
    container_exists,
    container_state,
    get_container_memory_gb,
    get_ip,
)
from wz.screens import CreateEnvironmentScreen, EnvironmentsScreen, HealthcheckScreen, VersionsScreen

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

LOGO = r"""[bold cyan] ██╗    ██╗███████╗
 ██║    ██║╚══███╔╝
 ██║ █╗ ██║  ███╔╝
 ██║███╗██║ ███╔╝
 ╚███╔███╔╝███████╗
  ╚══╝╚══╝ ╚══════╝[/bold cyan]
[dim]Wazuh lab environments on Incus — lightweight, fast, disposable.[/dim]"""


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


def read_uptime_seconds() -> float:
    try:
        with open("/proc/uptime") as f:
            return float(f.read().split()[0])
    except (OSError, ValueError):
        return 0.0


def format_uptime(seconds: float) -> str:
    days, rem = divmod(int(seconds), 86400)
    hours, rem = divmod(rem, 3600)
    minutes, _ = divmod(rem, 60)
    if days:
        return f"{days}d {hours}h {minutes}m"
    return f"{hours}h {minutes}m"


def get_incus_version() -> str:
    try:
        p = subprocess.run(["incus", "--version"], capture_output=True, text=True, timeout=5)
        return p.stdout.strip() or "?"
    except Exception:
        return "?"


def render_bar(fraction: float, width: int = 18) -> str:
    """A btop-style threshold-colored gauge: green/yellow/red by severity."""
    fraction = max(0.0, min(1.0, fraction))
    filled = round(fraction * width)
    color = "green" if fraction < 0.6 else "yellow" if fraction < 0.85 else "red"
    bar = "█" * filled + "░" * (width - filled)
    return f"[{color}]{bar}[/{color}]"


class ResourcePanel(Vertical):
    """Host RAM + disk — the btop-style 'host' corner panel."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.border_title = "1 host"
        self._ram_history: deque[float] = deque([0.0] * 40, maxlen=40)
        self._incus_version = "?"

    def compose(self) -> ComposeResult:
        yield Static(id="host_text")
        yield Static("[dim]RAM history (last ~80s)[/dim]", id="ram_spark_label")
        yield Sparkline([], id="ram_spark", summary_function=max)

    def on_mount(self) -> None:
        self._incus_version = get_incus_version()
        self.set_interval(2.0, self.refresh_stats)
        self.refresh_stats()

    def refresh_stats(self) -> None:
        total_kb, avail_kb = read_meminfo()
        used_kb = max(total_kb - avail_kb, 0)
        mem_fraction = (used_kb / total_kb) if total_kb else 0.0
        self._ram_history.append(mem_fraction * 100)

        disk = shutil.disk_usage("/")
        disk_fraction = (disk.used / disk.total) if disk.total else 0.0

        text = (
            f"[bold cyan]RAM[/bold cyan]  {render_bar(mem_fraction)} {mem_fraction * 100:3.0f}%\n"
            f"      {used_kb / 1024 / 1024:.1f} / {total_kb / 1024 / 1024:.1f} GB\n\n"
            f"[bold cyan]Disk[/bold cyan] {render_bar(disk_fraction)} {disk_fraction * 100:3.0f}%\n"
            f"      {disk.used / (1024 ** 3):.0f} / {disk.total / (1024 ** 3):.0f} GB\n\n"
            f"[dim]uptime[/dim]  {format_uptime(read_uptime_seconds())}\n"
            f"[dim]incus[/dim]   {self._incus_version}"
        )
        self.query_one("#host_text", Static).update(text)
        self.query_one("#ram_spark", Sparkline).data = list(self._ram_history)


class EnvironmentsPanel(Static):
    """Environments + agents status — the other btop-style corner panel."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.border_title = "environments"

    def on_mount(self) -> None:
        self.set_interval(3.0, self.refresh_envs)
        self.refresh_envs()

    def refresh_envs(self) -> None:
        specs = list_existing_specs()
        lines = []
        if not specs:
            lines.append("[dim](none yet)[/dim]")
        for path in specs:
            name = path.stem
            if container_exists(name):
                state = container_state(name)
                if state == "RUNNING":
                    ip = get_ip(name) or ""
                    mem = get_container_memory_gb(name)
                    mem_text = f"{mem:.1f} GB" if mem is not None else ""
                    lines.append(f"[bold green]●[/bold green] [bold]{name}[/bold]")
                    lines.append(f"    [dim]{ip}[/dim]  [cyan]{mem_text}[/cyan]")
                else:
                    lines.append(f"[yellow]●[/yellow] {name}  [dim](stopped)[/dim]")
            else:
                lines.append(f"[dim]○ {name}  (spec only)[/dim]")
        lines.append("")
        lines.append("[bold]agents[/bold]")
        lines.append("[dim](not built yet)[/dim]")
        self.update("\n".join(lines))


class DashboardScreen(Screen):
    """The home screen. Its BINDINGS (number-key shortcuts) are naturally
    scoped to when this screen is actually active — unlike putting them on
    the App class, which would make them fire globally, even while a sub-
    screen is open or while typing into an Input field."""

    CSS = """
    DashboardScreen {
        layout: horizontal;
        align: left top;
    }
    #left {
        width: 1fr;
        min-width: 28;
        height: auto;
        border: round cyan;
        padding: 1;
    }
    #left Static, #left Sparkline {
        margin-top: 1;
    }
    #center {
        width: 2fr;
        min-width: 30;
        height: auto;
        border: round $primary;
        padding: 1;
    }
    #logo {
        width: 100%;
        height: auto;
        content-align: center middle;
        text-align: center;
        margin-bottom: 1;
    }
    #menu {
        height: auto;
    }
    #right {
        width: 1fr;
        min-width: 28;
        height: auto;
        border: round magenta;
        padding: 1;
    }
    """

    BINDINGS = [
        (str(i + 1), f"select({i})", label) for i, (label, _) in enumerate(MENU_ITEMS)
    ]

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True, icon="")
        with Horizontal():
            yield ResourcePanel(id="left")
            with Vertical(id="center"):
                yield Static(LOGO, id="logo")
                yield OptionList(*(label for label, _ in MENU_ITEMS), id="menu")
            yield EnvironmentsPanel(id="right")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#menu", OptionList).highlighted = 0

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        if event.option_index is not None:
            self.run_menu_action(event.option_index)

    def action_select(self, index: int) -> None:
        self.run_menu_action(index)

    def run_menu_action(self, index: int) -> None:
        _, action = MENU_ITEMS[index]
        if action == "quit":
            self.app.exit()
            return
        elif action == "create":
            self.app.push_screen(CreateEnvironmentScreen())
        elif action == "manage":
            self.app.push_screen(EnvironmentsScreen())
        elif action == "healthcheck":
            self.app.push_screen(HealthcheckScreen())
        elif action == "check_versions":
            self.app.push_screen(VersionsScreen())
        else:
            self.notify(f"'{action}' isn't wired up yet — coming soon.", severity="warning")


class WzApp(App):
    TITLE = "wz"
    SUB_TITLE = "Wazuh lab environments on Incus"

    def on_mount(self) -> None:
        self.theme = "nord"
        self.push_screen(DashboardScreen())


def run() -> None:
    WzApp().run()
