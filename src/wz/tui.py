from __future__ import annotations

import shutil
import subprocess
import time
import yaml
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.events import Click
from textual.screen import Screen
from textual.theme import Theme
from textual.widgets import Footer, Header, OptionList, RichLog, Sparkline, Static

from wz import __version__ as WZ_VERSION
from wz.agents import list_existing_agent_specs, list_external_agents, version_tuple, wazuh_status_color
from wz.environments import get_primary_environment, list_existing_specs
from wz.versions import load_cached_wz_tag, load_versions, refresh_versions_if_stale, refresh_wz_version_if_stale
from wz.provision import (
    check_container_connectivity,
    check_wazuh_services,
    container_exists,
    container_state,
    days_since_last_used,
    get_container_memory_gb,
    get_ip,
    list_snapshots,
    open_url_in_browser,
    provisioning_status,
)
from wz.screens import (
    AgentDetailScreen,
    AgentsMenuScreen,
    ConnectScreen,
    DaemonStatusScreen,
    EnvironmentDetailScreen,
    EnvironmentsMenuScreen,
    GoldenImagesScreen,
    HealthcheckScreen,
    HelpMenuScreen,
    SnapshotManageScreen,
    SnapshotsScreen,
    VersionsScreen,
)


class ClickableLines(Static):
    """A Static panel whose text is built line-by-line, where specific lines
    can navigate somewhere on click. Tracks a line-number -> callback map
    rebuilt on every refresh. Known limitation: if a logical line wraps to
    more than one screen row (a long name in a narrow column), only its
    first row stays clickable -- acceptable here since names are short and
    the menu is always a working fallback, not engineering around for a
    dashboard convenience click."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self._line_actions: dict[int, Callable[[], None]] = {}

    def update_lines(self, lines: list[tuple[str, Callable[[], None] | None]]) -> None:
        self._line_actions = {i: action for i, (_, action) in enumerate(lines) if action is not None}
        self.update("\n".join(text for text, _ in lines))

    def on_click(self, event: Click) -> None:
        # event.y is relative to this widget's full border box (confirmed
        # directly: clicking at a known absolute screen row produced
        # event.y == that row minus self.region.y, i.e. it includes the
        # border+padding inset) -- but _line_actions keys are content-line
        # indices (0 = first line of actual text), so the border+padding
        # gutter has to be subtracted before the lookup. Without this,
        # every click landed 2 rows "high" of the line actually clicked
        # (1 border + 1 padding row), so real mouse clicks never matched
        # anything -- only an accidental offset in the original headless
        # Pilot test made it look like it worked.
        content_y = event.y - (self.content_region.y - self.region.y)
        action = self._line_actions.get(content_y)
        if action:
            action()


MENU_ITEMS = [
    ("Environments", "environments"),
    ("Agents", "agents"),
    ("Connect (shell / ssh)", "connect"),
    ("Snapshots", "snapshots"),
    ("Golden images", "golden_images"),
    ("Check for new Wazuh versions", "check_versions"),
    ("Healthcheck", "healthcheck"),
    ("Manual", "help"),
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


def read_cpu_times() -> tuple[int, int]:
    """(idle_jiffies, total_jiffies) from the first 'cpu' line of /proc/stat.
    /proc/stat only exposes cumulative counters since boot, so CPU usage %
    has to come from the delta between two readings, not a single snapshot
    -- the standard technique for this on Linux."""
    try:
        with open("/proc/stat") as f:
            parts = f.readline().split()
        values = [int(v) for v in parts[1:]]
        idle = values[3] + (values[4] if len(values) > 4 else 0)
        return idle, sum(values)
    except (OSError, ValueError, IndexError):
        return 0, 0


def read_cpu_temp_c() -> float | None:
    """CPU package temperature via the 'sensors' CLI (lm_sensors) -- looks
    specifically for the known CPU-package chip names (k10temp on AMD,
    coretemp on Intel) rather than just grabbing the first temperature
    found, since a host can have many sensors (GPU, NVMe, motherboard) and
    those aren't 'the CPU temperature'. 'sensors -u' separates each chip
    with a blank line (confirmed directly against real output), so each
    block's first line is the chip name. Returns None (not a guessed
    number) if sensors isn't installed or no matching chip is found --
    confirmed directly which chip name shows up on a real machine
    (k10temp/Tctl) rather than assumed from documentation."""
    try:
        out = subprocess.run(["sensors", "-u"], capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return None
    for block in out.split("\n\n"):
        lines = block.splitlines()
        if not lines or not lines[0].startswith(("k10temp", "coretemp")):
            continue
        for line in lines[1:]:
            if "_input" in line:
                try:
                    return float(line.split(":")[1].strip())
                except (ValueError, IndexError):
                    continue
    return None


def read_net_bytes() -> tuple[int, int]:
    """(rx_bytes, tx_bytes) summed across every real interface from
    /proc/net/dev, excluding loopback -- aggregated rather than naming one
    specific interface (e.g. wlp14s0), since NIC names vary across
    machines and a colleague running this tool may be on ethernet."""
    rx = tx = 0
    try:
        with open("/proc/net/dev") as f:
            for line in f.readlines()[2:]:
                iface, _, rest = line.partition(":")
                if iface.strip() == "lo":
                    continue
                fields = rest.split()
                if len(fields) >= 9:
                    rx += int(fields[0])
                    tx += int(fields[8])
    except (OSError, ValueError):
        pass
    return rx, tx


def format_rate_kbs(bytes_per_sec: float) -> str:
    if bytes_per_sec >= 1024 * 1024:
        return f"{bytes_per_sec / (1024 * 1024):.1f} MB/s"
    return f"{bytes_per_sec / 1024:.0f} KB/s"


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


def format_relative_time(iso_str: str) -> str:
    """'2026-11-13T15:16:15Z' -> '5m ago'. Falls back to the raw string if it
    doesn't parse, rather than hiding a real value behind an exception."""
    try:
        taken = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        seconds = (datetime.now(timezone.utc) - taken).total_seconds()
    except (ValueError, TypeError):
        return iso_str
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        return f"{int(seconds // 60)}m ago"
    if seconds < 86400:
        return f"{int(seconds // 3600)}h ago"
    return f"{int(seconds // 86400)}d ago"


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
    "unknown": "[dim]unknown (no env running)[/dim]",
}


def temp_color(celsius: float) -> str:
    """Generic thresholds (not chip-specific) -- fine for an at-a-glance
    dashboard gauge, not meant to replace real thermal monitoring."""
    if celsius >= 80:
        return "red"
    if celsius >= 60:
        return "yellow"
    return "#00ff41"


class ResourcePanel(VerticalScroll):
    """Host RAM/CPU/disk + network — the btop-style 'host' corner panel.
    Diego wants this panel and ServicesPanel each getting ~half the column
    (not host dominating it), which at smaller terminal sizes means this
    panel's content genuinely doesn't fit in the space it's given no matter
    how much is trimmed (measured directly: ~22 content rows needed vs ~11
    available at 80x24 with a true 50/50 split). Scrollable so that excess
    is reachable instead of silently clipped -- the scrollbar only actually
    appears when there isn't enough room, which stops being the case at
    reasonably sized terminals (confirmed fits with no scrollbar by 160x50)."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.border_title = "host"
        self._ram_history: deque[float] = deque([0.0] * 40, maxlen=40)
        self._cpu_history: deque[float] = deque([0.0] * 40, maxlen=40)
        self._incus_version = "?"
        self._net_status = "unknown"
        self._prev_cpu_idle, self._prev_cpu_total = read_cpu_times()
        self._prev_net_bytes = read_net_bytes()
        self._prev_net_time = time.monotonic()

    def compose(self) -> ComposeResult:
        yield Static(id="host_text")
        with Horizontal(classes="spark_row"):
            yield Static("[dim]RAM[/dim]", classes="spark_label")
            yield Sparkline([], id="ram_spark", summary_function=max)
        with Horizontal(classes="spark_row"):
            yield Static("[dim]CPU[/dim]", classes="spark_label")
            yield Sparkline([], id="cpu_spark", summary_function=max)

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

        idle, total = read_cpu_times()
        d_idle = idle - self._prev_cpu_idle
        d_total = total - self._prev_cpu_total
        cpu_fraction = (1 - d_idle / d_total) if d_total > 0 else 0.0
        self._prev_cpu_idle, self._prev_cpu_total = idle, total
        self._cpu_history.append(cpu_fraction * 100)

        now = time.monotonic()
        elapsed = max(now - self._prev_net_time, 0.001)
        rx, tx = read_net_bytes()
        prev_rx, prev_tx = self._prev_net_bytes
        rx_rate = max(rx - prev_rx, 0) / elapsed
        tx_rate = max(tx - prev_tx, 0) / elapsed
        self._prev_net_bytes = (rx, tx)
        self._prev_net_time = now

        cpu_temp = read_cpu_temp_c()
        temp_line = (
            f"[dim]temp[/dim]   [{temp_color(cpu_temp)}]{cpu_temp:.0f}°C[/{temp_color(cpu_temp)}]\n"
            if cpu_temp is not None else ""
        )

        disk = shutil.disk_usage("/")
        disk_fraction = (disk.used / disk.total) if disk.total else 0.0

        text = (
            f"[bold cyan]RAM[/bold cyan]  {render_bar(mem_fraction)} {mem_fraction * 100:3.0f}%\n"
            f"      {used_kb / 1024 / 1024:.1f} / {total_kb / 1024 / 1024:.1f} GB\n\n"
            f"[bold cyan]CPU[/bold cyan]  {render_bar(cpu_fraction)} {cpu_fraction * 100:3.0f}%\n"
            f"{temp_line}\n"
            f"[bold cyan]Disk[/bold cyan] {render_bar(disk_fraction)} {disk_fraction * 100:3.0f}%\n"
            f"      {disk.used / (1024 ** 3):.0f} / {disk.total / (1024 ** 3):.0f} GB\n\n"
            f"[dim]uptime[/dim]  {format_uptime(read_uptime_seconds())}\n"
            f"[dim]incus[/dim]   {self._incus_version}\n"
            f"[dim]net  [/dim]   {NET_STATUS_LABEL.get(self._net_status, self._net_status)}\n"
            f"[dim]traffic[/dim] ↓{format_rate_kbs(rx_rate)}  ↑{format_rate_kbs(tx_rate)}"
        )
        self.query_one("#host_text", Static).update(text)
        self.query_one("#ram_spark", Sparkline).data = list(self._ram_history)
        self.query_one("#cpu_spark", Sparkline).data = list(self._cpu_history)


def _read_agent_targets() -> tuple[list, list[str]]:
    """Returns (agent_specs, targets) -- shared by EnvironmentsPanel (for
    per-environment agent counts) and AgentsPanel (for each agent's own
    target display), so the spec files only get read once per refresh."""
    agent_specs = list_existing_agent_specs()
    targets = []
    for p in agent_specs:
        try:
            targets.append(yaml.safe_load(p.read_text()).get("environment", "?"))
        except Exception:
            targets.append("?")
    return agent_specs, targets


class EnvironmentsPanel(ClickableLines):
    """Environments only -- agents have their own AgentsPanel now, so this
    stays focused on one concept per panel instead of mixing both. Clicking
    an environment's row(s) opens its detail/management screen directly."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.border_title = "environments"

    def on_mount(self) -> None:
        self.set_interval(3.0, self.refresh_envs)
        self.refresh_envs()

    def refresh_envs(self) -> None:
        specs = list_existing_specs()
        _, agent_targets = _read_agent_targets()
        lines: list[tuple[str, Callable[[], None] | None]] = []

        total_kb, _ = read_meminfo()
        env_total_gb = 0.0
        for path in specs:
            if container_exists(path.stem) and container_state(path.stem) == "RUNNING":
                mem = get_container_memory_gb(path.stem)
                if mem is not None:
                    env_total_gb += mem
        host_total_gb = total_kb / 1024 / 1024 if total_kb else 0
        pct = (env_total_gb / host_total_gb * 100) if host_total_gb else 0
        lines.append((f"[bold]Wazuh total:[/bold] {env_total_gb:.1f} GB RAM ({pct:.0f}% of host)", None))
        lines.append(("[dim](disk breakdown needs btrfs quotas — not enabled)[/dim]", None))
        lines.append(("", None))

        if not specs:
            lines.append(("[dim](none yet)[/dim]", None))
        primary_name = get_primary_environment()
        for path in specs:
            name = path.stem
            primary_mark = " [yellow]★[/yellow]" if name == primary_name else ""
            open_detail = lambda p=path: self.app.push_screen(EnvironmentDetailScreen(p))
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
                    agent_count = agent_targets.count(name)
                    snap_count = len(list_snapshots(name))
                    extras = []
                    if agent_count:
                        extras.append(f"{agent_count} agent{'s' if agent_count != 1 else ''}")
                    if snap_count:
                        extras.append(f"{snap_count} snapshot{'s' if snap_count != 1 else ''}")
                    extra_text = f"  [dim]· {', '.join(extras)}[/dim]" if extras else ""
                    lines.append((f"[bold {color}]●[/bold {color}] [bold]{name}[/bold]{primary_mark}{note}  [dim]({os_version})[/dim]{extra_text}", open_detail))
                    lines.append((f"    [dim]{ip}[/dim]  [cyan]{mem_text}[/cyan]", open_detail))
                else:
                    lines.append((f"[red]●[/red] {name}{primary_mark}  [dim]({os_version}, stopped)[/dim]", open_detail))
            else:
                lines.append((f"[dim]○ {name}{primary_mark}  ({os_version}, spec only)[/dim]", open_detail))
        self.update_lines(lines)


class AgentsPanel(ClickableLines):
    """Agents only -- split out of the old combined EnvironmentsPanel so
    environments and agents each get their own clearly-labeled space,
    matching the same split now used in the main menu. Grouped by the
    environment each agent is enrolled against (environment name as a
    section header) instead of a per-row '→ env' suffix. Clicking an agent
    opens its detail screen; clicking an environment header opens that
    environment's detail screen (if its spec still exists)."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.border_title = "agents"

    def on_mount(self) -> None:
        self.set_interval(3.0, self.refresh_agents)
        self.refresh_agents()

    def refresh_agents(self) -> None:
        agent_specs, agent_targets = _read_agent_targets()
        env_order = [p.stem for p in list_existing_specs()]
        env_paths = {p.stem: p for p in list_existing_specs()}
        groups: dict[str, list[Path]] = {}
        for path, target in zip(agent_specs, agent_targets):
            groups.setdefault(target, []).append(path)

        # Agents enrolled against a manager by hand (outside wz entirely --
        # a real laptop, a Vagrant VM, whatever) -- surfaced read-only since
        # wz has no container of its own to start/stop/destroy for these.
        external_by_env: dict[str, list[dict]] = {}
        for env_name in env_order:
            if container_exists(env_name) and container_state(env_name) == "RUNNING":
                externals = list_external_agents(env_name)
                if externals:
                    external_by_env[env_name] = externals

        ordered_envs = [e for e in env_order if e in groups or e in external_by_env] + sorted(
            e for e in set(groups) | set(external_by_env) if e not in env_order
        )

        lines: list[tuple[str, Callable[[], None] | None]] = []
        if not agent_specs and not external_by_env:
            lines.append(("[dim](none yet)[/dim]", None))
        for env_name in ordered_envs:
            env_path = env_paths.get(env_name)
            open_env = (lambda p=env_path: self.app.push_screen(EnvironmentDetailScreen(p))) if env_path else None
            lines.append((f"[bold]{env_name}[/bold]", open_env))
            for path in groups.get(env_name, []):
                name = path.stem
                open_detail = lambda p=path: self.app.push_screen(AgentDetailScreen(p))
                try:
                    version = yaml.safe_load(path.read_text()).get("version", "?")
                except Exception:
                    version = "?"
                if container_exists(name):
                    state = container_state(name)
                    if state == "RUNNING":
                        status_word, color = status_dot(name)
                        note = f"  [dim]({status_word})[/dim]" if status_word != "running" else ""
                        mem_text = format_mem_gb(get_container_memory_gb(name))
                        lines.append((f"  [bold {color}]●[/bold {color}] [bold]{name}[/bold]{note}  [dim](v{version})[/dim]  [cyan]{mem_text}[/cyan]", open_detail))
                    else:
                        lines.append((f"  [red]●[/red] {name}  [dim](v{version}, stopped)[/dim]", open_detail))
                else:
                    lines.append((f"  [dim]○ {name}  (v{version}, spec only)[/dim]", open_detail))
            for ext in external_by_env.get(env_name, []):
                color = wazuh_status_color(ext["status"])
                status_label = ext["status"].replace("_", " ").lower()
                version_note = f", v{ext['version']}" if ext.get("version") else ""
                lines.append((f"  [{color}]●[/{color}] {ext['name']}  [dim]({status_label}{version_note}, external)[/dim]", None))
        self.update_lines(lines)


class SnapshotsSummaryPanel(ClickableLines):
    """Snapshot list per environment -- grouped the same way AgentsPanel
    groups agents (environment name as header). Stays completely empty when
    there are no snapshots anywhere yet, rather than listing every
    environment with 'no snapshots' -- this panel earns its space only once
    there's something to show. Clicking a header or a snapshot opens that
    instance's snapshot management screen. Polls slower than the other
    panels (snapshots don't change by themselves) and only looks at
    environments, since that's where the real multi-GB Wazuh state lives."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.border_title = "snapshots"

    def on_mount(self) -> None:
        self.set_interval(10.0, self.refresh_snapshots)
        self.refresh_snapshots()

    def refresh_snapshots(self) -> None:
        containers = [p.stem for p in list_existing_specs() if container_exists(p.stem)]
        lines: list[tuple[str, Callable[[], None] | None]] = []
        for name in containers:
            snaps = list_snapshots(name)
            if not snaps:
                continue
            open_manage = lambda n=name: self.app.push_screen(SnapshotManageScreen(n))
            lines.append((f"[bold]{name}[/bold]", open_manage))
            for snap in snaps:
                when = format_relative_time(snap["taken_at"])
                lines.append((f"  {snap['name']}  [dim]({when})[/dim]", open_manage))
        self.update_lines(lines)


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


STALE_THRESHOLD_DAYS = 7


class ServicesPanel(ClickableLines):
    """Per-environment Wazuh service health -- indexer/manager/dashboard,
    not just whether the container itself is running. This is real,
    non-obvious information: a container can be fully 'RUNNING' while one
    of its three Wazuh services is actually down inside it (confirmed
    directly earlier this session, e.g. the dashboard-before-manager boot
    race), and that was previously only visible by drilling into a specific
    environment's detail screen -- this surfaces it at a glance instead.
    Clicking a row drills into that manager's full daemon breakdown
    (DaemonStatusScreen) -- the indexer/dashboard dots above stay as the
    whole picture for those (single-process services, nothing to drill
    into), it's specifically the manager that has internal daemons worth
    seeing individually."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.border_title = "services"

    def on_mount(self) -> None:
        self.set_interval(5.0, self.refresh_services)
        self.refresh_services()

    def refresh_services(self) -> None:
        def dot(ok: bool) -> str:
            return "[#00ff41]●[/#00ff41]" if ok else "[red]●[/red]"

        running = [p.stem for p in list_existing_specs() if container_exists(p.stem) and container_state(p.stem) == "RUNNING"]
        if not running:
            self.update_lines([("[dim](no environments running)[/dim]", None)])
            return

        lines: list[tuple[str, Callable[[], None] | None]] = []
        for name in running:
            health = check_wazuh_services(name)
            text = (
                f"[bold]{name}[/bold]   indexer {dot(health['indexer'])}   "
                f"manager {dot(health['manager'])}   dashboard {dot(health['dashboard'])}"
            )
            lines.append((text, lambda n=name: self.app.push_screen(DaemonStatusScreen(n))))
        self.update_lines(lines)


class AdvisePanel(ClickableLines):
    """General advisory nudges, not just stale resources -- host running low
    on RAM/disk or hot, a running environment on an older Wazuh version than
    what's actually available, and stale stopped resources. Placed under
    'services' specifically because that one often has little to show once
    only one or two environments are running. Purely informational: nothing
    here ever acts automatically, every line either just states a fact or
    clicks through to wherever you'd actually go to do something about it."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.border_title = "advise"

    def on_mount(self) -> None:
        self.set_interval(15.0, self.refresh_advice)
        self.refresh_advice()

    def refresh_advice(self) -> None:
        lines: list[tuple[str, Callable[[], None] | None]] = []

        # Host resource warnings -- the exact same red-tier thresholds the
        # host panel's own gauges already use (render_bar/temp_color), so
        # "advised here" and "shown red up there" can never disagree.
        total_kb, avail_kb = read_meminfo()
        if total_kb:
            mem_fraction = max(total_kb - avail_kb, 0) / total_kb
            if mem_fraction >= 0.85:
                lines.append((f"[red]●[/red] Host RAM at {mem_fraction * 100:.0f}% — running low", None))
        disk = shutil.disk_usage("/")
        if disk.total:
            disk_fraction = disk.used / disk.total
            if disk_fraction >= 0.85:
                lines.append((f"[red]●[/red] Host disk at {disk_fraction * 100:.0f}% — running low", None))
        cpu_temp = read_cpu_temp_c()
        if cpu_temp is not None and cpu_temp >= 80:
            lines.append((f"[red]●[/red] CPU at {cpu_temp:.0f}°C — running hot", None))

        # Only the designated primary environment, not every environment --
        # Diego's own example: a second environment intentionally running a
        # pre-release for testing shouldn't be nagged about "upgrading" to
        # a stable release at all. Compared against the cached version list
        # (not a live GitHub fetch here -- refresh_versions_if_stale() keeps
        # that cache current once a day on its own, see WzApp.on_mount).
        primary = get_primary_environment()
        if primary is None:
            lines.append((
                "[dim]● set a primary environment for upgrade advice[/dim]",
                lambda: self.app.push_screen(EnvironmentsMenuScreen()),
            ))
        else:
            versions = load_versions()
            latest_stable = next((v for v, note in versions if note == "latest stable"), None)
            primary_path = next((p for p in list_existing_specs() if p.stem == primary), None)
            if latest_stable and primary_path:
                try:
                    current = yaml.safe_load(primary_path.read_text()).get("version")
                except Exception:
                    current = None
                if current and version_tuple(current) < version_tuple(latest_stable):
                    lines.append((
                        f"[yellow]●[/yellow] {primary} (primary) on Wazuh {current} — {latest_stable} available",
                        lambda: self.app.push_screen(VersionsScreen()),
                    ))

        # wz's own version, against the latest tag on github.com/DiegoAG17/WZ
        # (cache kept current once a day by refresh_wz_version_if_stale(), see
        # WzApp.on_mount -- same pattern as the Wazuh version cache above).
        latest_wz = load_cached_wz_tag()
        if latest_wz and version_tuple(WZ_VERSION) < version_tuple(latest_wz):
            lines.append((
                f"[yellow]●[/yellow] wz {WZ_VERSION} installed — {latest_wz} available on GitHub",
                lambda: open_url_in_browser("https://github.com/DiegoAG17/WZ/releases"),
            ))

        # Stale, stopped-a-while resources.
        stale = []
        for path, screen_cls in [(p, EnvironmentDetailScreen) for p in list_existing_specs()] + [
            (p, AgentDetailScreen) for p in list_existing_agent_specs()
        ]:
            name = path.stem
            if not container_exists(name) or container_state(name) == "RUNNING":
                continue
            age = days_since_last_used(name)
            if age is not None and age >= STALE_THRESHOLD_DAYS:
                stale.append((name, age, path, screen_cls))
        for name, age, path, screen_cls in sorted(stale, key=lambda s: -s[1]):
            lines.append((
                f"[dim]●[/dim] {name} stopped {age:.0f}d — maybe destroy?",
                lambda p=path, c=screen_cls: self.app.push_screen(c(p)),
            ))

        if not lines:
            lines.append(("[dim](nothing to flag)[/dim]", None))
        self.update_lines(lines)


class DashboardScreen(Screen):
    """The home screen. Its BINDINGS (number-key shortcuts) are naturally
    scoped to when this screen is actually active — unlike putting them on
    the App class, which would make them fire globally, even while a sub-
    screen is open or while typing into an Input field."""

    CSS = """
    #main_row {
        height: 1fr;
    }
    #col_left {
        width: 1fr;
        min-width: 28;
        height: 100%;
    }
    #col_center {
        width: 2fr;
        min-width: 30;
        height: 100%;
    }
    #col_right {
        width: 1fr;
        min-width: 28;
        height: 100%;
    }
    #left {
        height: auto;
        max-height: 100%;
        border: round $primary;
        padding: 1;
    }
    #host_text {
        margin-top: 1;
    }
    .spark_row {
        height: 3;
        margin-top: 1;
    }
    .spark_label {
        width: 5;
        content-align: left middle;
    }
    .spark_row Sparkline {
        width: 1fr;
    }
    #activity {
        height: 1fr;
        border: round $primary;
        padding: 0 1;
    }
    #center {
        height: 1fr;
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
    #services {
        height: auto;
        border: round $primary;
        padding: 0 1;
    }
    #advise {
        height: 1fr;
        border: round $primary;
        padding: 0 1;
    }
    #right {
        height: 1fr;
        border: round $primary;
        padding: 1;
    }
    #agents_panel {
        height: 1fr;
        border: round $primary;
        padding: 1;
    }
    #snapshots_panel {
        height: 1fr;
        border: round $primary;
        padding: 1;
    }
    """

    BINDINGS = [
        (str(i + 1), f"select({i})", label) for i, (label, _) in enumerate(MENU_ITEMS)
    ]

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True, icon="")
        with Horizontal(id="main_row"):
            with Vertical(id="col_left"):
                yield ResourcePanel(id="left")
                yield ServicesPanel(id="services")
                yield AdvisePanel(id="advise")
            with Vertical(id="col_center"):
                with Vertical(id="center"):
                    yield Static(rendered_logo(self.app.current_theme.primary), id="logo")
                    yield OptionList(*(label for label, _ in MENU_ITEMS), id="menu")
                yield ActivityFeed(id="activity")
            with Vertical(id="col_right"):
                yield EnvironmentsPanel(id="right")
                yield AgentsPanel(id="agents_panel")
                yield SnapshotsSummaryPanel(id="snapshots_panel")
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
        elif action == "environments":
            self.app.push_screen(EnvironmentsMenuScreen())
        elif action == "agents":
            self.app.push_screen(AgentsMenuScreen())
        elif action == "connect":
            self.app.push_screen(ConnectScreen())
        elif action == "snapshots":
            self.app.push_screen(SnapshotsScreen())
        elif action == "golden_images":
            self.app.push_screen(GoldenImagesScreen())
        elif action == "healthcheck":
            self.app.push_screen(HealthcheckScreen())
        elif action == "check_versions":
            self.app.push_screen(VersionsScreen())
        elif action == "help":
            self.app.push_screen(HelpMenuScreen())
        else:
            self.notify(f"'{action}' isn't wired up yet — coming soon.", severity="warning")


class WzApp(App):
    TITLE = "wz"
    SUB_TITLE = "Wazuh lab environments on Incus"

    def on_mount(self) -> None:
        # The terminal's own window title otherwise shows the full launch
        # command (python3 .../wz) rather than anything app-like -- this is
        # a standard OSC escape sequence, not a Textual/Rich feature, since
        # neither exposes a window-title hook on App itself. Must go through
        # the driver's own write() (same writer thread Textual itself uses
        # for all terminal output), not plain sys.stdout -- confirmed
        # directly in Textual's LinuxDriver source that it owns a dedicated
        # output channel separate from stdout, so a raw sys.stdout.write()
        # here doesn't reliably reach the real terminal at all. Most shells
        # don't restore the previous title on exit (confirmed: bash doesn't,
        # fish does) -- harmless in practice since most default .bashrc
        # prompts already set their own title on every new prompt anyway.
        if self._driver is not None:
            self._driver.write("\033]0;wz\007")
        self.activity_log: list[tuple[str, str]] = []
        for theme in (HACKER_THEME, RED_OPS_THEME, BLUE_OPS_THEME):
            self.register_theme(theme)
        self.theme = "hacker"
        self.push_screen(DashboardScreen())
        # Keeps the cached Wazuh version list (what the "advise" panel's
        # upgrade hint compares against) from silently going stale between
        # manual "Check for new Wazuh versions" visits -- a no-op if it was
        # already refreshed within the last day. Backgrounded since it's a
        # network call and nothing on screen needs to wait on it.
        self.run_worker(refresh_versions_if_stale, thread=True)
        # Same thing, for wz's own "new version available" advisory.
        self.run_worker(refresh_wz_version_if_stale, thread=True)

    def log_activity(self, message: str) -> None:
        self.activity_log.append((datetime.now().strftime("%H:%M:%S"), message))


def run() -> None:
    WzApp().run()
