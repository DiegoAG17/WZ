from __future__ import annotations

import shutil
import subprocess
import yaml
from collections import deque
from datetime import datetime

from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.screen import Screen
from textual.theme import Theme
from textual.widgets import Footer, Header, OptionList, RichLog, Sparkline, Static

from wz.agents import list_existing_agent_specs
from wz.environments import list_existing_specs
from wz.provision import (
    check_container_connectivity,
    container_exists,
    container_state,
    get_container_memory_gb,
    get_ip,
    provisioning_status,
)
from wz.screens import (
    AddAgentScreen,
    ConnectScreen,
    CreateEnvironmentScreen,
    EnvironmentsScreen,
    HealthcheckScreen,
    SnapshotsScreen,
    VersionsScreen,
)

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

LOGO_TAGLINE = "Wazuh lab environments on Incus — lightweight, fast, disposable."

_LOGO_ART = """ ██╗    ██╗███████╗
 ██║    ██║╚══███╔╝
 ██║ ██ ██║  ███╔╝ 
 ██║██████║ ███╔╝  
 ╚███╔███╔╝███████╗
  ╚══╝╚══╝ ╚══════╝"""


def rendered_logo(primary_hex: str) -> str:
    """Builds the logo markup with the given color baked in as an inline Rich
    span, same structure this project has used successfully all along --
    routing the color through the #logo widget's CSS instead (so it could
    react to theme changes purely via CSS) looked identical in a plain
    screenshot but made real terminals render the bold block characters with
    a doubled/outlined stroke (a classic synthetic-bold artifact some
    terminals apply when asked to bold glyphs that are already solid blocks).
    Rebuilding the string per theme change (DashboardScreen subscribes to
    app.theme_changed_signal) keeps the proven rendering path AND stays
    theme-reactive -- same technique already used for the chip labels."""
    return f"[bold {primary_hex}]{_LOGO_ART}[/bold {primary_hex}]\n[dim]{LOGO_TAGLINE}[/dim]"

# warning/error/success are deliberately NOT theme-colored -- they're
# semantic (same principle as the environment/agent status dots: a color
# that means something specific shouldn't change meaning when the user
# just wants a different 'skin'). Only primary/secondary/accent/background
# vary between themes; that's the whole visual personality of each one.
_SEMANTIC_COLORS = dict(warning="#ffbf00", error="#ff3333", success="#00ff41")

HACKER_THEME = Theme(
    name="hacker",
    primary="#00ff41",
    secondary="#00cc33",
    accent="#39ff14",
    foreground="#00ff41",
    background="#000000",
    surface="#001a00",
    panel="#002200",
    dark=True,
    **_SEMANTIC_COLORS,
)

RED_OPS_THEME = Theme(
    name="red-ops",
    primary="#ff2b2b",
    secondary="#cc2222",
    accent="#ff5555",
    foreground="#ff2b2b",
    background="#000000",
    surface="#1a0000",
    panel="#220000",
    dark=True,
    **_SEMANTIC_COLORS,
)

BLUE_OPS_THEME = Theme(
    name="blue-ops",
    primary="#2b8cff",
    secondary="#1f6fd1",
    accent="#55aaff",
    foreground="#2b8cff",
    background="#000000",
    surface="#00101a",
    panel="#001a2b",
    dark=True,
    **_SEMANTIC_COLORS,
)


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


# Status colors are fixed/semantic, not theme-driven -- they need to mean the
# same thing (running/problem/stopped) regardless of which theme ("skin")
# is active, so hardcoding them here is intentional, not an oversight the
# way the logo/chip colors elsewhere used to be.
STATUS_COLORS = {"running": "#00ff41", "installing": "yellow", "failed": "red"}


def status_dot(name: str) -> tuple[str, str]:
    """For a RUNNING container: (status_word, color). Checks actual
    provisioning progress, not just the container's power state, so a
    mid-install environment/agent shows 'installing'/yellow instead of
    looking indistinguishable from one that's actually done."""
    prov = provisioning_status(name)
    if prov == "installing":
        return "installing", STATUS_COLORS["installing"]
    if prov.startswith("failed"):
        return "failed", STATUS_COLORS["failed"]
    return "running", STATUS_COLORS["running"]


def format_mem_gb(mem: float | None) -> str:
    """Agents are usually well under 1GB -- '0.3 GB' loses precision that
    '300 MB' doesn't, so switch units instead of just truncating."""
    if mem is None:
        return ""
    if mem < 1:
        return f"{mem * 1024:.0f} MB"
    return f"{mem:.1f} GB"


def render_bar(fraction: float, width: int = 18) -> str:
    """A btop-style threshold-colored gauge: green/yellow/red by severity."""
    fraction = max(0.0, min(1.0, fraction))
    filled = round(fraction * width)
    color = "green" if fraction < 0.6 else "yellow" if fraction < 0.85 else "red"
    bar = "█" * filled + "░" * (width - filled)
    return f"[{color}]{bar}[/{color}]"


NET_STATUS_LABEL = {
    "ok": "[green]ok[/green]",
    "blocked": "[red]blocked[/red]",
    "unknown": "[dim]unknown (no running env to test through)[/dim]",
}


class ResourcePanel(Vertical):
    """Host RAM + disk — the btop-style 'host' corner panel."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.border_title = "1 host"
        self._ram_history: deque[float] = deque([0.0] * 40, maxlen=40)
        self._incus_version = "?"
        self._net_status = "unknown"

    def compose(self) -> ComposeResult:
        yield Static(id="host_text")
        yield Static("[dim]RAM history (last ~80s)[/dim]", id="ram_spark_label")
        yield Sparkline([], id="ram_spark", summary_function=max)

    def on_mount(self) -> None:
        self._incus_version = get_incus_version()
        self.set_interval(2.0, self.refresh_stats)
        self.set_interval(10.0, self.refresh_connectivity)
        self.refresh_stats()
        self.refresh_connectivity()

    def refresh_connectivity(self) -> None:
        self._net_status = check_container_connectivity()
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
            f"[dim]incus[/dim]   {self._incus_version}\n"
            f"[dim]net  [/dim]   {NET_STATUS_LABEL.get(self._net_status, self._net_status)}"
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

        total_kb, _ = read_meminfo()
        env_total_gb = 0.0
        for path in specs:
            if container_exists(path.stem) and container_state(path.stem) == "RUNNING":
                mem = get_container_memory_gb(path.stem)
                if mem is not None:
                    env_total_gb += mem
        host_total_gb = total_kb / 1024 / 1024 if total_kb else 0
        pct = (env_total_gb / host_total_gb * 100) if host_total_gb else 0
        lines.append(f"[bold]Wazuh total:[/bold] {env_total_gb:.1f} GB RAM ({pct:.0f}% of host)")
        lines.append("[dim](disk breakdown needs btrfs quotas — not enabled)[/dim]")
        lines.append("")

        if not specs:
            lines.append("[dim](none yet)[/dim]")
        for path in specs:
            name = path.stem
            try:
                spec = yaml.safe_load(path.read_text())
                os_version = f"{spec.get('distro_label', '?')}, v{spec.get('version', '?')}"
            except Exception:
                os_version = "?"
            if container_exists(name):
                state = container_state(name)
                if state == "RUNNING":
                    status_word, color = status_dot(name)
                    note = f"  [dim]({status_word})[/dim]" if status_word != "running" else ""
                    ip = get_ip(name) or ""
                    mem_text = format_mem_gb(get_container_memory_gb(name))
                    lines.append(f"[bold {color}]●[/bold {color}] [bold]{name}[/bold]{note}  [dim]({os_version})[/dim]")
                    lines.append(f"    [dim]{ip}[/dim]  [cyan]{mem_text}[/cyan]")
                else:
                    lines.append(f"[red]●[/red] {name}  [dim]({os_version}, stopped)[/dim]")
            else:
                lines.append(f"[dim]○ {name}  ({os_version}, spec only)[/dim]")

        lines.append("")
        lines.append("[bold]agents[/bold]")
        agent_specs = list_existing_agent_specs()
        if not agent_specs:
            lines.append("[dim](none yet)[/dim]")
        for path in agent_specs:
            name = path.stem
            try:
                target = yaml.safe_load(path.read_text()).get("environment", "?")
            except Exception:
                target = "?"
            if container_exists(name):
                state = container_state(name)
                if state == "RUNNING":
                    status_word, color = status_dot(name)
                    note = f"  [dim]({status_word})[/dim]" if status_word != "running" else ""
                    mem_text = format_mem_gb(get_container_memory_gb(name))
                    lines.append(f"[bold {color}]●[/bold {color}] [bold]{name}[/bold]{note}  [dim]→ {target}[/dim]  [cyan]{mem_text}[/cyan]")
                else:
                    lines.append(f"[red]●[/red] {name}  [dim](stopped, → {target})[/dim]")
            else:
                lines.append(f"[dim]○ {name}  (spec only, → {target})[/dim]")
        self.update("\n".join(lines))


class ActivityFeed(RichLog):
    """A running log of what wz has actually done, fed by WzApp.log_activity().
    Polls the app-level log list rather than being written to directly, so it
    stays correct even while it's in the background (a sub-screen pushed on
    top) when an action logs something."""

    def __init__(self, **kwargs) -> None:
        super().__init__(markup=True, **kwargs)
        self.border_title = "activity"
        self._shown = 0

    def on_mount(self) -> None:
        self.set_interval(1.0, self.catch_up)

    def catch_up(self) -> None:
        log = self.app.activity_log
        for ts, message in log[self._shown:]:
            self.write(f"[dim]{ts}[/dim]  {message}")
        self._shown = len(log)


class DashboardScreen(Screen):
    """The home screen. Its BINDINGS (number-key shortcuts) are naturally
    scoped to when this screen is actually active — unlike putting them on
    the App class, which would make them fire globally, even while a sub-
    screen is open or while typing into an Input field."""

    CSS = """
    DashboardScreen {
        align: left top;
    }
    #top_row {
        height: auto;
    }
    #left {
        width: 1fr;
        min-width: 28;
        height: auto;
        border: round $primary;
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
        text-align: center;
        margin-bottom: 1;
        padding-right: 2;
    }
    #menu {
        height: auto;
    }
    #right {
        width: 1fr;
        min-width: 28;
        height: auto;
        border: round $primary;
        padding: 1;
    }
    #activity {
        height: 10;
        border: round $primary;
        padding: 0 1;
    }
    """

    BINDINGS = [
        (str(i + 1), f"select({i})", label) for i, (label, _) in enumerate(MENU_ITEMS)
    ]

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True, icon="")
        with Horizontal(id="top_row"):
            yield ResourcePanel(id="left")
            with Vertical(id="center"):
                yield Static(rendered_logo(self.app.current_theme.primary), id="logo")
                yield OptionList(*(label for label, _ in MENU_ITEMS), id="menu")
            yield EnvironmentsPanel(id="right")
        yield ActivityFeed(id="activity")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#menu", OptionList).highlighted = 0
        self.app.theme_changed_signal.subscribe(self, self._on_theme_changed)

    def _on_theme_changed(self, theme) -> None:
        self.query_one("#logo", Static).update(rendered_logo(theme.primary))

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
        elif action == "agents":
            self.app.push_screen(AddAgentScreen())
        elif action == "connect":
            self.app.push_screen(ConnectScreen())
        elif action == "snapshots":
            self.app.push_screen(SnapshotsScreen())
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
        self.activity_log: list[tuple[str, str]] = []
        for theme in (HACKER_THEME, RED_OPS_THEME, BLUE_OPS_THEME):
            self.register_theme(theme)
        self.theme = "hacker"
        self.push_screen(DashboardScreen())

    def log_activity(self, message: str) -> None:
        self.activity_log.append((datetime.now().strftime("%H:%M:%S"), message))


def run() -> None:
    WzApp().run()
