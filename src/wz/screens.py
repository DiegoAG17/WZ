from __future__ import annotations

import ipaddress
import secrets
import string
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import yaml
from rich.cells import cell_len
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.binding import BindingsMap
from textual.screen import ModalScreen, Screen
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Header,
    Input,
    Label,
    ListItem,
    ListView,
    LoadingIndicator,
    Markdown,
    OptionList,
    RadioButton,
    RadioSet,
    RichLog,
    Static,
    Tab,
    Tabs,
)
from textual.widgets.option_list import Option

from wz.agents import (
    AGENT_DISTROS,
    GROUP_NAME_RE,
    agent_version_allowed,
    agent_version_unavailable_message,
    agent_provisioning_status,
    deregister_agent_from_manager,
    fetch_available_agent_versions,
    list_existing_agent_specs,
    list_external_agents,
    retry_agent_provisioning,
    start_agent_provisioning,
    wazuh_status_color,
    write_agent_spec,
)
from wz.environments import (
    ENV_DIR,
    WAZUH_PASSWORD_SYMBOLS,
    get_primary_environment,
    is_valid_wazuh_password,
    list_existing_specs,
    set_primary_environment,
    usable_ip_range_hint,
)
from wz.healthcheck import ALL_CHECKS, detected_package_family
from wz.provision import (
    SERVER_MEMORY_TIERS,
    agent_memory_tiers,
    container_exists,
    container_state,
    create_snapshot,
    delete_golden_image,
    delete_snapshot,
    environment_service_memory_gb,
    extract_installer_password,
    get_bridge_network,
    get_environment_disk_gb,
    get_ip,
    golden_build_container_name,
    golden_image_exists,
    launch_shell_in_new_terminal,
    list_golden_images,
    list_snapshots,
    manager_daemon_status,
    open_in_browser,
    parse_custom_memory,
    prepare_golden_image,
    provisioning_status,
    read_provision_log,
    restart_agent_service,
    restart_wazuh_service,
    restore_snapshot,
    retry_provisioning,
    show_command_in_new_terminal,
    show_password_in_new_terminal,
    start_container,
    start_provisioning,
    stop_container,
    supported_env_distros,
)
from wz.versions import OTHER_VERSION_LABEL, fetch_latest_versions, load_versions, save_versions


def generate_valid_password(length: int = 20) -> str:
    rng = secrets.SystemRandom()
    required = [
        rng.choice(string.ascii_uppercase),
        rng.choice(string.ascii_lowercase),
        rng.choice(string.digits),
        rng.choice(WAZUH_PASSWORD_SYMBOLS),
    ]
    pool = string.ascii_letters + string.digits + WAZUH_PASSWORD_SYMBOLS
    required += [rng.choice(pool) for _ in range(length - len(required))]
    rng.shuffle(required)
    return "".join(required)


def run_in_background(screen, status, spinner, blocking_fn, apply_result, working_text="Working...", disable=()):
    """Runs blocking_fn() (an incus/subprocess call) off the main thread so it
    can't freeze the TUI — container start/stop/launch routinely take several
    seconds, and the whole app is unresponsive for that long if run inline.
    apply_result(result) and re-enabling `disable` widgets happen back on the
    main thread once the worker finishes."""
    status.update(f"[dim]{working_text}[/dim]")
    spinner.display = True
    for widget in disable:
        widget.disabled = True

    def worker() -> None:
        result = blocking_fn()

        def finish() -> None:
            spinner.display = False
            for widget in disable:
                widget.disabled = False
            apply_result(result)

        screen.app.call_from_thread(finish)

    screen.run_worker(worker, thread=True)


# ---------------------------------------------------------------------------
# Reusable confirm modal
# ---------------------------------------------------------------------------


class ConfirmScreen(ModalScreen[bool]):
    CSS = """
    ConfirmScreen {
        align: center middle;
    }
    #confirm_box {
        width: 60;
        height: auto;
        border: round $warning;
        padding: 1 2;
        background: $surface;
    }
    #confirm_buttons {
        height: auto;
        align: right middle;
        margin-top: 1;
    }
    """

    def __init__(self, message: str) -> None:
        super().__init__()
        self._message = message

    def compose(self) -> ComposeResult:
        with Vertical(id="confirm_box"):
            yield Static(self._message, id="confirm_message")
            with Horizontal(id="confirm_buttons"):
                yield Button("Cancel", id="cancel")
                yield Button("Confirm", id="confirm", variant="error")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "confirm")


class RestartChoiceScreen(Screen[str | None]):
    """Which Wazuh service(s) to restart on a manager -- a full page rather
    than a centered modal, since a 4-button row didn't fit a modal's usual
    width (confirmed directly: it clipped "Dashboard" to "Das" at normal
    terminal sizes). Dismisses with 'manager'/'indexer'/'dashboard'/'all',
    or None on cancel/escape."""

    _CHOICES = [("Manager", "manager"), ("Indexer", "indexer"), ("Dashboard", "dashboard"), ("All", "all")]

    BINDINGS = [("escape", "cancel", "Cancel")] + [
        (str(i + 1), f"select({i})", label) for i, (label, _) in enumerate(_CHOICES)
    ]

    def __init__(self, env_name: str) -> None:
        super().__init__()
        self.env_name = env_name

    def compose(self) -> ComposeResult:
        yield Header(icon="")
        yield Static(f"[bold]Restart which service on '{self.env_name}'?[/bold]")
        yield OptionList(*(label for label, _ in self._CHOICES), id="restart_options")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#restart_options", OptionList).highlighted = 0

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        self.dismiss(self._CHOICES[event.option_index][1])

    def action_select(self, index: int) -> None:
        self.dismiss(self._CHOICES[index][1])

    def action_cancel(self) -> None:
        self.dismiss(None)


def rebuild_numbered_bindings(screen: Screen, actions: list[tuple[str, str]]) -> None:
    """Rebinds digit keys 1..N to whatever's currently in `actions`, so a
    detail screen's footer shows accurate numbered shortcuts for the
    actions actually available right now -- not just enabled/disabled via
    Textual's check_action, since what a given slot even means changes with
    state (slot 0 is 'Start' when stopped, 'Check install status' when
    running) -- a static per-slot label would be wrong half the time.
    Rebuilt fresh from the class's own bindings each call (not mutated in
    place) so stale entries from a previous state don't pile up."""
    screen._bindings = screen._merged_bindings.copy() if screen._merged_bindings else BindingsMap()
    for i, (label, _) in enumerate(actions):
        screen._bindings.bind(str(i + 1), f"select({i})", label)
    screen.refresh_bindings()


def start_shell(screen: Screen, name: str) -> None:
    """Shared entry point for 'connect to a shell' from anywhere in the app:
    always opens a new terminal tab (Diego found the in-app terminal not
    good enough to keep as an option at all), notifying success/failure."""
    ok, message = launch_shell_in_new_terminal(name)
    screen.notify(message, severity="information" if ok else "error")


class DaemonStatusScreen(Screen):
    """Per-daemon breakdown for one manager -- the drill-down behind
    clicking an environment on the dashboard's services panel, which only
    ever showed the indexer/manager/dashboard tri-state."""

    BINDINGS = [("escape", "app.pop_screen", "Back")]

    CSS = """
    #daemon_grid {
        height: auto;
    }
    """

    def __init__(self, name: str) -> None:
        super().__init__()
        self.env_name = name

    def compose(self) -> ComposeResult:
        yield Header(icon="")
        yield Static(f"[bold]Daemons: {self.env_name}[/bold]")
        yield Static(id="daemon_grid")
        yield Static(id="resource_section")
        yield Footer()

    def on_mount(self) -> None:
        self._disk_gb: float | None = None
        self.set_interval(5.0, self.refresh_daemons)
        self.set_interval(5.0, self.refresh_ram)
        # The widget has no real size yet at this point (layout hasn't run),
        # so an immediate call here would wrap against a fallback width
        # instead of the real one (confirmed directly) -- call_after_refresh
        # waits until the first layout pass has actually sized it.
        self.call_after_refresh(self.refresh_daemons)
        self.call_after_refresh(self.refresh_ram)
        # 'du' over a real AIO install's full rootfs takes a couple of real
        # seconds (confirmed directly) -- too slow to run on the main thread
        # without visibly freezing the screen, so this one goes through a
        # worker, unlike the cheap ps-based RAM check above.
        self.run_worker(self._fetch_disk, thread=True)

    def on_resize(self) -> None:
        self.refresh_daemons()

    def _fetch_disk(self) -> None:
        disk_gb = get_environment_disk_gb(self.env_name)
        self.app.call_from_thread(self._apply_disk, disk_gb)

    def _apply_disk(self, disk_gb: float | None) -> None:
        self._disk_gb = disk_gb
        self.refresh_ram()

    def refresh_ram(self) -> None:
        mem = environment_service_memory_gb(self.env_name)
        section = self.query_one("#resource_section", Static)
        if mem is None:
            section.update("")
            return
        disk_text = f"{self._disk_gb:.1f} GB (shared)" if self._disk_gb is not None else "[dim]measuring...[/dim]"
        section.update(
            f"[bold]Resources (AIO)[/bold]\n"
            f"  indexer    [cyan]{mem['indexer']:.2f} GB[/cyan] RAM\n"
            f"  manager    [cyan]{mem['manager']:.2f} GB[/cyan] RAM\n"
            f"  dashboard  [cyan]{mem['dashboard']:.2f} GB[/cyan] RAM\n"
            f"  disk       [cyan]{disk_text}[/cyan]"
        )

    def refresh_daemons(self) -> None:
        daemons = manager_daemon_status(self.env_name)
        grid = self.query_one("#daemon_grid", Static)
        if not daemons:
            grid.update("[dim](container not reachable)[/dim]")
            return

        # Rich's own word-wrap splits on any whitespace character -- including
        # a non-breaking space (confirmed directly: it's a plain `\s`-based
        # word-splitter, not real Unicode line-breaking) -- so "<dot> <name>"
        # can't be kept together just by picking a different space character.
        # Wrapping chip-by-chip ourselves is the only reliable way to get a
        # real, readable space in each chip while still letting the grid as a
        # whole wrap across lines.
        chips = [(f"{'[#00ff41]●[/#00ff41]' if running else '[red]●[/red]'} {name}", cell_len(f"● {name}"))
                 for name, running in daemons]
        width = grid.size.width or 100
        sep = "    "
        lines: list[str] = []
        current: list[str] = []
        current_len = 0
        for text, length in chips:
            add_len = length + (len(sep) if current else 0)
            if current and current_len + add_len > width:
                lines.append(sep.join(current))
                current, current_len, add_len = [], 0, length
            current.append(text)
            current_len += add_len
        if current:
            lines.append(sep.join(current))
        grid.update("\n".join(lines))


class LogScreen(Screen):
    """Live-tails /root/provision.log in-UI -- polls the whole log every
    second and writes only the lines not already shown, same pattern as the
    dashboard's ActivityFeed. No subprocess/PTY needed here (unlike the
    shell case): this is just scrolling text, which RichLog already does
    natively, so there was never a reason to suspend out for this one."""

    BINDINGS = [("escape", "app.pop_screen", "Back")]

    CSS = """
    #log_view {
        height: 1fr;
    }
    """

    def __init__(self, name: str) -> None:
        super().__init__()
        self.log_name = name
        self._shown = 0

    def compose(self) -> ComposeResult:
        yield Header(icon="")
        yield Static(f"[bold]Install log: {self.log_name}[/bold]  [dim](updates live — esc to go back)[/dim]")
        yield RichLog(id="log_view", wrap=True, markup=False, auto_scroll=True)
        yield Footer()

    def on_mount(self) -> None:
        self.set_interval(1.0, self.poll)
        self.poll()

    def poll(self) -> None:
        lines = read_provision_log(self.log_name).splitlines()
        log = self.query_one("#log_view", RichLog)
        for line in lines[self._shown:]:
            log.write(line)
        self._shown = len(lines)


# ---------------------------------------------------------------------------
# Healthcheck
# ---------------------------------------------------------------------------


class HealthcheckScreen(Screen):
    """Some fixes (so far just 'incus binary not found') genuinely differ by
    host package manager -- a tab per family (apt/dnf/zypper/pacman) lets
    you check what the command looks like on a distro other than whatever
    this host auto-detects as, instead of only ever seeing the one guess."""

    BINDINGS = [("escape", "app.pop_screen", "Back")]

    _FAMILY_TABS = ["apt", "dnf", "zypper", "pacman"]

    # No CSS override for #hc_family_tabs -- confirmed directly that Tabs'
    # own built-in default (height: 2) is correct, and overriding it to
    # 'auto' (the usual fix for this project's OTHER height-bug pattern,
    # e.g. #daemon_grid/#services elsewhere) instead made it balloon to
    # fill the whole remaining screen height, pushing #hc_fixes off-screen
    # entirely. A real, distinct Tabs-specific quirk, not the same bug.

    CSS = """
    #hc_fixes_scroll {
        height: 1fr;
    }
    #hc_fixes Button {
        width: 1fr;
        margin-bottom: 1;
    }
    """

    def compose(self) -> ComposeResult:
        yield Header(icon="")
        yield DataTable(id="hc_table")
        yield Tabs(*(Tab(fam, id=fam) for fam in self._FAMILY_TABS), id="hc_family_tabs")
        with VerticalScroll(id="hc_fixes_scroll"):
            yield Vertical(id="hc_fixes")
        yield Footer()

    async def on_mount(self) -> None:
        table = self.query_one(DataTable)
        table.add_columns("Check", "Status", "Detail")
        self._last_results: list = []
        self._current_fixes: list[tuple[str, str]] = []
        self._current_family = detected_package_family() or "apt"
        tabs = self.query_one("#hc_family_tabs", Tabs)
        tabs.display = False
        tabs.active = self._current_family
        await self.refresh_checks()

    async def refresh_checks(self) -> None:
        table = self.query_one(DataTable)
        table.clear()
        self._last_results = [c() for c in ALL_CHECKS]
        for r in self._last_results:
            status = "[green]ok[/green]" if r.ok else "[red]fail[/red]"
            table.add_row(r.name, status, r.detail)

        failing = [r for r in self._last_results if not r.ok and r.fix]
        has_family_variants = any(r.fix_by_family for r in failing)
        self.query_one("#hc_family_tabs", Tabs).display = has_family_variants
        await self._render_fixes()

        if failing:
            self.app.log_activity(f"Healthcheck: {len(failing)} failed")
        else:
            self.app.log_activity("Healthcheck: all ok")

    async def _render_fixes(self) -> None:
        container = self.query_one("#hc_fixes", Vertical)
        await container.remove_children()
        failing = [r for r in self._last_results if not r.ok and r.fix]
        self._current_fixes = []
        if not failing:
            await container.mount(Static("[bold green]All checks passed.[/bold green]"))
            return
        await container.mount(Static("[bold yellow]Suggested commands (run these yourself):[/bold yellow]"))
        for r in failing:
            command = r.fix_by_family.get(self._current_family, r.fix) if r.fix_by_family else r.fix
            await container.mount(Static(f"[dim]# {r.name}[/dim]"))
            await container.mount(Static(command))
            await container.mount(Button(f"Copy: {r.name}", classes="hc_copy_button"))
            self._current_fixes.append((r.name, command))

    async def on_tabs_tab_activated(self, event: Tabs.TabActivated) -> None:
        if event.tab is None or event.tabs.id != "hc_family_tabs":
            return
        self._current_family = event.tab.id
        await self._render_fixes()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if "hc_copy_button" not in event.button.classes:
            return
        index = list(self.query("#hc_fixes .hc_copy_button")).index(event.button)
        name, command = self._current_fixes[index]
        ok, message = show_command_in_new_terminal(name, command)
        self.notify(message, severity="information" if ok else "error")


# ---------------------------------------------------------------------------
# Wazuh versions
# ---------------------------------------------------------------------------


class VersionsScreen(Screen):
    BINDINGS = [("escape", "app.pop_screen", "Back")]

    CSS = """
    #versions_list {
        height: 12;
    }
    """

    def compose(self) -> ComposeResult:
        yield Header(icon="")
        yield Static("[bold]Wazuh versions[/bold] (cached locally; refresh to check GitHub)")
        yield OptionList(id="versions_list")
        yield Button("Check for new versions online", id="refresh_versions")
        yield Static(id="versions_status")
        yield Footer()

    def on_mount(self) -> None:
        self._populate(load_versions())

    def _populate(self, versions: list[tuple[str, str]]) -> None:
        opts = self.query_one("#versions_list", OptionList)
        opts.clear_options()
        for ver, note in versions:
            opts.add_option(f"{ver}" + (f"   ({note})" if note else ""))
        if versions:
            opts.highlighted = 0

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id != "refresh_versions":
            return
        status = self.query_one("#versions_status", Static)
        status.update("[dim]Checking github.com/wazuh/wazuh for new releases...[/dim]")
        try:
            versions = fetch_latest_versions()
        except Exception as e:
            status.update(f"[red]Could not reach GitHub: {e}[/red]")
            return
        if not versions:
            status.update("[yellow]No releases found.[/yellow]")
            return
        save_versions(versions)
        self._populate(versions)
        status.update(f"[green]Updated — {len(versions)} versions cached.[/green]")


# ---------------------------------------------------------------------------
# Help -- an in-app manual, reachable from the home page. Deliberately covers
# USE only (every screen/command/concept), never installation of wz itself --
# that lives wherever wz was set up from, not in the tool it's documenting.
# Content is grouped into three sections (shown as one browsable index with a
# search box, per how Diego asked for it): the UI manual, the command manual
# (the plain-terminal 'wz ...' subcommands), and external Windows agents --
# the one workflow with no in-app button at all, since enrollment happens
# entirely on the Windows/Vagrant side.
#
# Each entry is (group, title, body_markdown, commands), where commands is a
# list of (label, shell_text) pairs rendered as buttons under the body --
# clicking one opens that exact text in a new terminal tab via
# show_command_in_new_terminal() so it can be mouse-selected and copied (the
# TUI's own alt-screen swallows mouse selection, same reason
# show_password_in_new_terminal() already does this for admin passwords).
# ---------------------------------------------------------------------------

HELP_SECTIONS: list[tuple[str, str, str, list[tuple[str, str]]]] = [
    (
        "UI manual", "Dashboard overview",
        "The home screen has three columns.\n\n"
        "- **Left**: host Resources (RAM/disk/CPU), per-environment Services "
        "(daemon health), and Advise (warnings and suggestions).\n"
        "- **Center**: the logo, the main menu, and an Activity feed of what "
        "wz has done recently.\n"
        "- **Right**: Environments, Agents, and a Snapshots summary.\n\n"
        "Most lines across every panel are clickable — they jump straight to "
        "the relevant detail screen instead of making you go through the menu.",
        [],
    ),
    (
        "UI manual", "Environments",
        "**Environments** are full all-in-one Wazuh installs (indexer + "
        "manager + dashboard in one container). From the menu or the "
        "right-hand panel you can create a new one, or open an existing "
        "one to:\n\n"
        "- Shell in, restart service(s), stop/start, destroy\n"
        "- Set/unset it as the **primary environment** (see below)\n"
        "- Open its dashboard in a browser and copy its admin password into "
        "a new terminal tab (ready to paste into the login form)\n"
        "- Check daemon status and per-service resource usage (see "
        "'Per-environment resources')\n\n"
        "Agents enroll against an environment from the Agents menu.",
        [],
    ),
    (
        "UI manual", "Primary environment",
        "Exactly one environment can be marked **★ primary** at a time, from "
        "its detail screen ('Set as primary' / 'Unset as primary'). It only "
        "controls one thing: which environment the Advise panel checks for "
        "available Wazuh upgrades. There's no other behavior difference — "
        "unmarked environments work exactly the same.",
        [],
    ),
    (
        "UI manual", "Agents",
        "**Agents** created from this menu run as their own lightweight "
        "containers, installed and enrolled automatically against an "
        "environment you pick (optionally into one or more groups). The menu "
        "lets you create, retry a failed install, check install status, or "
        "deregister an agent.\n\n"
        "This is separate from **external agents** — see the next section.",
        [],
    ),
    (
        "UI manual", "External agents",
        "An **external agent** is any Wazuh agent enrolled against one of "
        "your environments from outside wz — a real machine, or a Vagrant/"
        "VirtualBox VM (Windows agents, in practice). wz doesn't create or "
        "manage these; it only shows them, read-only, in a dedicated "
        "'EXTERNAL AGENTS' section under the Agents menu and the "
        "Environments list — name, live connection status, and Wazuh "
        "version.\n\n"
        "Once an external agent disconnects, it stays visible for **15 "
        "seconds** and then drops off the list — it reappears instantly if "
        "it reconnects before that. The idea is that an external agent is "
        "noise once it's gone, not something wz needs to track forever.\n\n"
        "For how to actually set one up, see the General manual's "
        "'Connecting external Windows agents' topic.",
        [],
    ),
    (
        "UI manual", "Connect (shell / ssh)",
        "Opens a shell into any running environment or agent container in a "
        "new terminal tab, without going through its detail screen first — "
        "a shortcut for when you already know which one you want.",
        [],
    ),
    (
        "UI manual", "Snapshots",
        "Instant **btrfs copy-on-write filesystem snapshots** of an "
        "environment — taking one of a multi-GB install is near-instant and "
        "costs effectively no extra disk until something changes. Use them "
        "before a risky change (an upgrade, a config edit) so you can "
        "restore back in seconds if it goes wrong.",
        [],
    ),
    (
        "UI manual", "Golden images",
        "A golden image is a pre-downloaded Wazuh offline-install bundle for "
        "a given (version, package family). Prepare one once, and every "
        "future create/retry of an environment with that same version uses "
        "it automatically — no separate step needed afterward. Scoped to "
        "environments only (agent installs are a single ~13MB package "
        "already, not worth pre-caching).",
        [],
    ),
    (
        "UI manual", "Check for new Wazuh versions",
        "Shows the locally cached list of Wazuh versions. Press the button "
        "on that screen to refresh it against GitHub's real releases. This "
        "cache also refreshes automatically once a day in the background, "
        "and is what the Advise panel compares your primary environment "
        "against.",
        [],
    ),
    (
        "UI manual", "Healthcheck",
        "Runs a set of host-readiness checks (Incus itself, storage, "
        "kernel tunables, firewalld/networking, Docker conflicts, DNS) and "
        "shows pass/fail plus a suggested fix command for each failure, each "
        "with a **Copy** button that opens it in a new terminal tab ready to "
        "select and paste. **wz never runs a fix for you** — it only shows "
        "the command so you can read it and run it yourself. The same "
        "checks run from the terminal via `wz healthcheck`.\n\n"
        "If Incus itself isn't installed, a row of tabs (apt/dnf/zypper/"
        "pacman) appears above the suggested commands — it defaults to "
        "whichever matches this host, but you can click through the others "
        "to see (and copy) the install command for a different distro "
        "family.",
        [],
    ),
    (
        "UI manual", "Advise panel",
        "A running advisory panel on the home screen, refreshed every 15 "
        "seconds:\n\n"
        "- Host RAM/disk ≥85% or CPU temperature ≥80°C warnings\n"
        "- A Wazuh upgrade notice if your **primary environment** is behind "
        "the latest cached stable version\n"
        "- A notice if a newer `wz` version itself is available on "
        "[github.com/DiegoAG17/WZ](https://github.com/DiegoAG17/WZ) — "
        "clicking it opens the repo's releases page\n"
        "- Stopped environments nobody has touched in 7+ days, as a cleanup "
        "hint\n\n"
        "Every line is clickable straight through to the relevant screen "
        "(or page, for the two GitHub-backed checks).",
        [],
    ),
    (
        "UI manual", "Per-environment resources",
        "Open an environment → its daemon status screen to see, below the "
        "daemon grid, a live breakdown of RAM used by each service "
        "(indexer/manager/dashboard) and one shared disk figure for the "
        "whole container (all-in-one installs share one filesystem, so "
        "there's no meaningful per-service disk split). Disk usage takes a "
        "couple of seconds to measure and fills in once ready.",
        [],
    ),
    (
        "UI manual", "Keyboard shortcuts",
        "Every menu's options are numbered in on-screen order — press the "
        "digit instead of navigating with arrows+Enter. Numbers shift "
        "automatically if a menu's option list ever changes. **Escape** goes "
        "back a screen from anywhere. Clicking any line directly also works "
        "wherever the cursor shows it's clickable.",
        [],
    ),
    (
        "Command manual", "wz",
        "Running `wz` with no arguments launches this dashboard — the same "
        "thing a desktop-icon launch does. Every subcommand below is a "
        "plain-terminal equivalent of something the dashboard already does, "
        "meant for scripting or quick one-offs without opening the full UI.",
        [("Launch the dashboard", "wz")],
    ),
    (
        "Command manual", "wz healthcheck",
        "Runs the exact same checks as the dashboard's Healthcheck screen "
        "and prints pass/fail plus fix commands straight to the terminal — "
        "useful for scripting (e.g. running it before provisioning anything) "
        "or when you just want the output in your scrollback.",
        [("Run healthcheck", "wz healthcheck")],
    ),
    (
        "Command manual", "wz create",
        "A plain-terminal wizard that creates a new environment — the same "
        "logic as the dashboard's 'Create environment', just without the "
        "TUI, for scripting.",
        [("Create an environment", "wz create")],
    ),
    (
        "Command manual", "wz manage",
        "A plain-terminal menu for managing existing environments (start/"
        "stop/destroy/etc.) — the scripting equivalent of opening "
        "Environments in the dashboard.",
        [("Manage environments", "wz manage")],
    ),
    (
        "Command manual", "wz agent create",
        "A plain-terminal wizard that creates and enrolls a new agent "
        "container — the scripting equivalent of the dashboard's "
        "Agents → Create.",
        [("Create an agent", "wz agent create")],
    ),
    (
        "Command manual", "wz agent manage",
        "A plain-terminal menu for managing existing agent containers — the "
        "scripting equivalent of opening Agents in the dashboard.",
        [("Manage agents", "wz agent manage")],
    ),
    (
        "General manual", "Connecting external Windows agents",
        "A Windows machine (typically a Vagrant/VirtualBox VM, since that's "
        "what Windows usually runs under on this kind of host) isn't an "
        "Incus container, so wz can't create or control it — but a real "
        "Wazuh agent on it can still enroll against one of your wz-managed "
        "environments and show up in the dashboard as an **external agent** "
        "(see the UI manual section of that name).\n\n"
        "There are two parts to getting this working: a **one-time host "
        "network bridge** between Vagrant/VirtualBox's network and Incus's "
        "`incusbr0` bridge (so the two sides can even reach each other), and "
        "then the actual **agent install + enrollment** on the Windows side.",
        [],
    ),
    (
        "General manual", "One-time host network bridge",
        "VirtualBox VMs and Incus containers live on two separate virtual "
        "networks — the host has to act as a router between them. These are "
        "the real commands behind wz's own Healthcheck entries for this "
        "(`firewalld / incusbr0`, `IP forwarding`, `firewalld forwarding "
        "policy`, `firewalld masquerade (default zone)`); re-running "
        "Healthcheck is the fastest way to confirm all four are already in "
        "place before troubleshooting anything on the Windows side. **wz "
        "never runs these for you** — copy each one below into a real "
        "terminal and run it yourself, in order:\n\n"
        "1. Put `incusbr0` in firewalld's trusted zone.\n"
        "2. Turn on kernel IP forwarding, persistently.\n"
        "3. Add a firewalld policy that forwards+masquerades the trusted "
        "zone outward.\n"
        "4. Make sure masquerade is enabled on whatever your *real* default "
        "zone is (it's often **not** literally called 'public' — always ask "
        "firewalld, never assume).\n\n"
        "Your Vagrant VM's adapter (host-only or bridged, set in its "
        "Vagrantfile) then just needs an IP route to the host — check with "
        "a `ping` from inside the VM to `incusbr0`'s own gateway address "
        "(`incus network get incusbr0 ipv4.address`) once these are in "
        "place.",
        [
            ("1. Trust incusbr0 in firewalld",
             "sudo firewall-cmd --permanent --zone=trusted --change-interface=incusbr0 && sudo firewall-cmd --reload"),
            ("2. Enable IP forwarding (persistent)",
             "echo 'net.ipv4.ip_forward=1' | sudo tee /etc/sysctl.d/99-incus-forward.conf && sudo sysctl --system"),
            ("3. Add forwarding/masquerade policy",
             "sudo firewall-cmd --permanent --new-policy=incus-out "
             "&& sudo firewall-cmd --permanent --policy=incus-out --set-target=ACCEPT "
             "&& sudo firewall-cmd --permanent --policy=incus-out --add-ingress-zone=trusted "
             "&& sudo firewall-cmd --permanent --policy=incus-out --add-egress-zone=ANY "
             "&& sudo firewall-cmd --permanent --policy=incus-out --add-masquerade "
             "&& sudo firewall-cmd --reload"),
            ("4. Masquerade on the real default zone",
             "zone=$(firewall-cmd --get-default-zone) && sudo firewall-cmd --zone=\"$zone\" --add-masquerade --permanent && sudo firewall-cmd --reload"),
        ],
    ),
    (
        "General manual", "Installing & enrolling the agent",
        "Environments are reachable by DNS name (`<environment-name>.incus`) "
        "rather than raw IP — the same address form wz's own 'Open in "
        "browser' and internal agent enrollment both use, since it keeps "
        "working even if the container's IP ever changes. This needs the "
        "'hostname resolution' Healthcheck entry in place to resolve from "
        "the host itself; from inside a separate VM, use the environment's "
        "actual IP instead (`incus list <environment-name>`) unless that VM "
        "also uses the host as its DNS server.\n\n"
        "On Wazuh 5.x (and some 4.x managers with password-based "
        "enrollment turned on), authd needs a registration password — read "
        "it straight from the manager container with the command below "
        "(tries the 5.x path first, falls back to 4.x) before you enroll.\n\n"
        "Then, on the Windows VM (PowerShell, as Administrator): download "
        "the agent MSI matching your manager's Wazuh version, install it "
        "pointed at the manager address (and registration password, if any), "
        "and start the service. Adjust the version number in the download "
        "URL to match your manager.",
        [
            ("Read the manager's registration password",
             "incus exec <environment-name> -- sh -c 'cat /etc/wazuh-manager/authd.pass 2>/dev/null || cat /var/ossec/etc/authd.pass 2>/dev/null'"),
            ("Install + enroll (PowerShell, as Administrator)",
             "Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.5-1.msi -OutFile $env:tmp\\wazuh-agent.msi\n"
             "msiexec.exe /i $env:tmp\\wazuh-agent.msi /q "
             "WAZUH_MANAGER='<environment-name>.incus' "
             "WAZUH_REGISTRATION_PASSWORD='<password-from-above-if-any>'\n"
             "NET START WazuhSvc"),
        ],
    ),
    (
        "General manual", "Verifying & lifecycle",
        "Once enrolled, the agent appears within a few seconds under "
        "Agents → **EXTERNAL AGENTS** in the dashboard, with its live "
        "connection status and Wazuh version. If it doesn't show up, re-run "
        "Healthcheck first (networking is by far the most common cause), "
        "then double-check the manager address and registration password "
        "used during install.\n\n"
        "When you shut the Windows VM down or disconnect it, the agent "
        "stays visible for 15 seconds after Wazuh marks it disconnected, "
        "then drops off the list automatically — it's not deregistered from "
        "the manager, just hidden from this view once it's no longer live.",
        [],
    ),
]


class HelpMenuScreen(Screen):
    _ITEMS = ["UI manual", "Command manual", "General manual"]
    BINDINGS = [("escape", "app.pop_screen", "Back")] + [
        (str(i + 1), f"select({i})", label) for i, label in enumerate(_ITEMS)
    ]

    def compose(self) -> ComposeResult:
        yield Header(icon="")
        yield Static("[bold]Manual[/bold]")
        yield OptionList(*self._ITEMS, id="help_menu")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#help_menu", OptionList).highlighted = 0

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        if event.option_index is not None:
            self.run_menu_action(event.option_index)

    def action_select(self, index: int) -> None:
        self.run_menu_action(index)

    def run_menu_action(self, index: int) -> None:
        self.app.push_screen(HelpScreen(group=self._ITEMS[index]))


class HelpScreen(Screen):
    """An in-app manual: a searchable table of contents on the left, the
    selected section's text on the right, with any real shell commands that
    section mentions offered as 'open in a new terminal tab' buttons below
    the text (so they can be mouse-selected and copied — see
    show_command_in_new_terminal())."""

    BINDINGS = [("escape", "app.pop_screen", "Back")]

    CSS = """
    HelpScreen #help_row {
        height: 1fr;
    }
    HelpScreen #help_index {
        width: 36;
        border: round $primary;
    }
    HelpScreen #help_detail {
        border: round $primary;
        padding: 0 1;
    }
    HelpScreen #help_body_scroll {
        height: 1fr;
    }
    HelpScreen #help_commands {
        height: auto;
        padding-top: 1;
    }
    HelpScreen #help_commands Button {
        width: 1fr;
        margin-bottom: 1;
    }
    """

    def __init__(self, group: str | None = None, **kwargs) -> None:
        """group=None browses every manual; a specific group (e.g. 'UI
        manual') scopes both the index and the search box to just that one,
        for the per-manual entry points on HelpMenuScreen."""
        super().__init__(**kwargs)
        self._group = group

    def _all_sections(self) -> list[tuple[str, str, str, list[tuple[str, str]]]]:
        if self._group is None:
            return HELP_SECTIONS
        return [s for s in HELP_SECTIONS if s[0] == self._group]

    def compose(self) -> ComposeResult:
        yield Header(icon="")
        yield Input(placeholder="Search the manual...", id="help_search")
        with Horizontal(id="help_row"):
            yield ListView(id="help_index")
            with Vertical(id="help_detail"):
                with VerticalScroll(id="help_body_scroll"):
                    yield Markdown(id="help_body")
                yield Vertical(id="help_commands")
        yield Footer()

    async def on_mount(self) -> None:
        self.sub_title = self._group or "Manual"
        self._filtered: list[tuple[str, str, str, list[tuple[str, str]]]] = []
        await self._populate_index(self._all_sections())

    async def _populate_index(self, sections: list[tuple[str, str, str, list[tuple[str, str]]]]) -> None:
        # ListView.clear()/append() are async (items are real mounted
        # widgets, unlike OptionList's virtual options) -- awaiting each one
        # is required, otherwise a repopulate can mount a new 'help_item_N'
        # before the old one with the same id has actually been removed,
        # which Textual rejects as a duplicate widget id.
        self._filtered = sections
        list_view = self.query_one("#help_index", ListView)
        await list_view.clear()
        current_group = None
        for i, (group, title, _body, _commands) in enumerate(sections):
            if group != current_group:
                header = ListItem(Label(f"[bold]{group}[/bold]"), disabled=True)
                header.can_focus = False
                await list_view.append(header)
                current_group = group
            await list_view.append(ListItem(Label(title), id=f"help_item_{i}"))
        if sections:
            await self._show_section(sections[0])
            for index, item in enumerate(list_view.children):
                if isinstance(item, ListItem) and not item.disabled:
                    list_view.index = index
                    break

    async def _show_section(self, section: tuple[str, str, str, list[tuple[str, str]]]) -> None:
        group, title, body, commands = section
        await self.query_one("#help_body", Markdown).update(f"## {title}\n\n*{group}*\n\n{body}")
        commands_box = self.query_one("#help_commands", Vertical)
        await commands_box.remove_children()
        for label, command_text in commands:
            await commands_box.mount(Button(f"Copy: {label}", classes="help_copy_button"))
        self._current_commands = commands

    async def on_list_view_selected(self, event: ListView.Selected) -> None:
        if event.item.id is None or not event.item.id.startswith("help_item_"):
            return
        index = int(event.item.id.removeprefix("help_item_"))
        await self._show_section(self._filtered[index])

    async def on_input_changed(self, event: Input.Changed) -> None:
        query = event.value.strip().lower()
        sections = self._all_sections()
        if not query:
            await self._populate_index(sections)
            return
        matches = [
            s for s in sections
            if query in s[0].lower() or query in s[1].lower() or query in s[2].lower()
        ]
        await self._populate_index(matches)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if "help_copy_button" not in event.button.classes:
            return
        index = list(self.query("#help_commands Button")).index(event.button)
        label, command_text = self._current_commands[index]
        ok, message = show_command_in_new_terminal(label, command_text)
        self.notify(message, severity="information" if ok else "error")


# ---------------------------------------------------------------------------
# Golden images -- pre-downloaded Wazuh offline-install bundles. Scoped to
# environments only (agents install a single ~13MB package in under a
# minute already) and to just the package DOWNLOAD, not a fully-installed
# clone -- Wazuh's own certs embed the container's hostname/IP as CN/SAN, so
# cloning a fully-installed instance under a new name would ship wrong
# certs and a duplicated machine-id. Once prepared, a golden image is used
# automatically by every future create/retry of that same (version, package
# family) -- there's no per-create action needed here beyond preparing it
# once.
# ---------------------------------------------------------------------------


class GoldenImagesScreen(Screen):
    BINDINGS = [("escape", "app.pop_screen", "Back")]

    CSS = """
    #golden_list {
        height: 8;
    }
    #golden_version_choice, #golden_family_choice {
        height: auto;
        max-height: 12;
    }
    #golden_spinner {
        height: 1;
    }
    """

    def __init__(self) -> None:
        super().__init__()
        # Set while a build is actually running, to whatever throwaway
        # container name it's using -- lets 'View live log' reuse the same
        # LogScreen environments/agents already have, tailing that
        # container's /root/provision.log directly. Cleared once the build
        # finishes, since the container is deleted by then and there's
        # nothing left to tail.
        self._building_name: str | None = None

    def compose(self) -> ComposeResult:
        yield Header(icon="")
        yield Static(
            "[bold]Golden images[/bold] — pre-downloaded Wazuh packages for a version/OS family, "
            "used automatically by future creates of that same combo"
        )
        yield OptionList(id="golden_list")
        yield Static("[bold]Prepare a new one[/bold]")
        yield Static("Wazuh version")
        with RadioSet(id="golden_version_choice"):
            for ver, note in load_versions():
                yield RadioButton(f"{ver}" + (f"  ({note})" if note else ""), value=True)
        yield Static("Package family")
        with RadioSet(id="golden_family_choice"):
            yield RadioButton("deb — Ubuntu / Debian", value=True)
            yield RadioButton("rpm — Rocky / AlmaLinux / CentOS Stream / Amazon Linux / openSUSE")
        with Horizontal(id="golden_buttons"):
            yield Button("Prepare", id="golden_prepare", variant="success")
            yield Button("View live log", id="golden_view_log")
        yield LoadingIndicator(id="golden_spinner")
        yield Static(id="golden_status")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#golden_spinner", LoadingIndicator).display = False
        self.query_one("#golden_view_log", Button).display = False
        self.refresh_list()

    def refresh_list(self) -> None:
        opts = self.query_one("#golden_list", OptionList)
        opts.clear_options()
        images = list_golden_images()
        if not images:
            opts.add_option(Option("(none cached yet — prepare one below)", disabled=True))
            return
        for path in images:
            label = path.name.removeprefix("wazuh-offline-").removesuffix(".tar.gz")
            opts.add_option(Option(f"{label}   [dim]({path.stat().st_size / (1024 ** 2):.0f} MB)[/dim]", id=f"golden-{path.name}"))

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        if event.option_id is None:
            return
        filename = event.option_id.removeprefix("golden-")

        def do_delete(confirmed: bool) -> None:
            if not confirmed:
                return
            # filename is "wazuh-offline-<version>-<deb|rpm>.tar.gz"; recover
            # version/pkg_family by reversing golden_image_path's own format
            # rather than re-deriving it some other way.
            stem = filename.removeprefix("wazuh-offline-").removesuffix(".tar.gz")
            archive_type = stem.rsplit("-", 1)[-1]
            version = stem[: -(len(archive_type) + 1)]
            pkg_family = "apt" if archive_type == "deb" else "dnf"
            delete_golden_image(version, pkg_family)
            self.app.log_activity(f"Deleted golden image {filename}")
            self.refresh_list()

        self.app.push_screen(ConfirmScreen(f"Delete golden image '{filename}'?"), do_delete)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "golden_prepare":
            self._submit()
        elif event.button.id == "golden_view_log" and self._building_name:
            self.app.push_screen(LogScreen(self._building_name))

    def _submit(self) -> None:
        status = self.query_one("#golden_status", Static)
        versions = load_versions()
        version_set = self.query_one("#golden_version_choice", RadioSet)
        if version_set.pressed_index is None:
            status.update("[red]Pick a Wazuh version.[/red]")
            return
        version = versions[version_set.pressed_index][0]

        family_set = self.query_one("#golden_family_choice", RadioSet)
        if family_set.pressed_index is None:
            status.update("[red]Pick a package family.[/red]")
            return
        pkg_family = "apt" if family_set.pressed_index == 0 else "dnf"
        archive_type = "deb" if pkg_family == "apt" else "rpm"

        if golden_image_exists(version, pkg_family):
            status.update(f"[yellow]A golden image for {version} ({archive_type}) already exists.[/yellow]")
            return

        spinner = self.query_one("#golden_spinner", LoadingIndicator)
        prepare_btn = self.query_one("#golden_prepare", Button)
        view_log_btn = self.query_one("#golden_view_log", Button)
        self._building_name = golden_build_container_name(version, pkg_family)
        view_log_btn.display = True
        self.app.log_activity(f"Preparing golden image for Wazuh {version} ({archive_type})")

        def apply_result(ok: bool) -> None:
            self._building_name = None
            view_log_btn.display = False
            if ok:
                self.app.log_activity(f"Golden image ready for Wazuh {version} ({archive_type})")
                self.refresh_list()

        run_in_background(
            self, status, spinner,
            lambda: prepare_golden_image(_DummyConsole(status), version, pkg_family),
            apply_result,
            f"Downloading the {archive_type} offline bundle for Wazuh {version} — this can take a few minutes "
            f"depending on connection speed, but only needs to happen once. Use 'View live log' to follow "
            f"progress.",
            disable=(prepare_btn,),
        )


# ---------------------------------------------------------------------------
# Connect (shell) -- always opens a new terminal tab, no in-app terminal
# ---------------------------------------------------------------------------


class ConnectScreen(Screen):
    """Top-level 'Connect (shell / ssh)' menu: pick any RUNNING environment
    or agent and get a real shell into it, in-UI, via ShellScreen. Stopped
    ones aren't listed -- there's nothing to shell into."""

    BINDINGS = [("escape", "app.pop_screen", "Back")]

    CSS = """
    #connect_list {
        height: 18;
    }
    #connect_list > .option-list--option-highlighted {
        background: $primary-background-darken-1;
        color: $primary-lighten-3;
    }
    #connect_list:focus > .option-list--option-highlighted {
        background: $primary-background-darken-1;
        color: $primary-lighten-3;
    }
    """

    def compose(self) -> ComposeResult:
        yield Header(icon="")
        yield Static("[bold]Connect (shell)[/bold] — pick a running environment or agent")
        yield OptionList(id="connect_list")
        yield Footer()

    def on_mount(self) -> None:
        self.refresh_list()

    def refresh_list(self) -> None:
        opts = self.query_one("#connect_list", OptionList)
        opts.clear_options()
        running_envs = [p.stem for p in list_existing_specs() if container_exists(p.stem) and container_state(p.stem) == "RUNNING"]
        running_agents = [p.stem for p in list_existing_agent_specs() if container_exists(p.stem) and container_state(p.stem) == "RUNNING"]

        if not running_envs and not running_agents:
            opts.add_option(Option("(nothing running — start an environment or agent first)", disabled=True))
            return

        # Read the active theme's primary color fresh each refresh rather than
        # hardcoding a hex -- Rich markup embedded in option text is static
        # once built, so this is what makes these chips actually follow a
        # theme switch (CSS variables like $primary do this automatically for
        # real CSS rules, but not for plain text content like this).
        chip = self.app.current_theme.primary
        if running_envs:
            opts.add_option(Option(f"[black on {chip}] ENVIRONMENTS [/black on {chip}]", disabled=True))
            for name in running_envs:
                opts.add_option(Option(name, id=f"shell-{name}"))
        if running_agents:
            opts.add_option(Option(f"[black on {chip}] AGENTS [/black on {chip}]", disabled=True))
            for name in running_agents:
                opts.add_option(Option(name, id=f"shell-{name}"))

        for i in range(opts.option_count):
            if not opts.get_option_at_index(i).disabled:
                opts.highlighted = i
                break

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        if event.option_id is None:
            return
        name = event.option_id.removeprefix("shell-")
        start_shell(self, name)


# ---------------------------------------------------------------------------
# Snapshots -- real btrfs copy-on-write filesystem snapshots (confirmed
# directly: creating one takes ~100ms and changes disk usage by nothing),
# not full copies. Nothing here makes storage "incremental" -- that's just
# what Incus snapshots already are on this host's btrfs storage pool.
# ---------------------------------------------------------------------------


class SnapshotsScreen(Screen):
    """Top-level 'Snapshots' menu: pick any environment or agent that
    actually has a container (spec-only entries have nothing to snapshot)."""

    BINDINGS = [("escape", "app.pop_screen", "Back")]

    CSS = """
    #snapshot_targets {
        height: 18;
    }
    #snapshot_targets > .option-list--option-highlighted {
        background: $primary-background-darken-1;
        color: $primary-lighten-3;
    }
    #snapshot_targets:focus > .option-list--option-highlighted {
        background: $primary-background-darken-1;
        color: $primary-lighten-3;
    }
    """

    def compose(self) -> ComposeResult:
        yield Header(icon="")
        yield Static("[bold]Snapshots[/bold] — pick an environment or agent")
        yield OptionList(id="snapshot_targets")
        yield Footer()

    def on_mount(self) -> None:
        self.refresh_list()

    def refresh_list(self) -> None:
        opts = self.query_one("#snapshot_targets", OptionList)
        opts.clear_options()
        envs = [p.stem for p in list_existing_specs() if container_exists(p.stem)]
        agents = [p.stem for p in list_existing_agent_specs() if container_exists(p.stem)]

        if not envs and not agents:
            opts.add_option(Option("(nothing yet — create an environment or agent first)", disabled=True))
            return

        chip = self.app.current_theme.primary
        if envs:
            opts.add_option(Option(f"[black on {chip}] ENVIRONMENTS [/black on {chip}]", disabled=True))
            for name in envs:
                state = container_state(name).lower()
                opts.add_option(Option(f"{name}   [dim]({state})[/dim]", id=f"snapof-{name}"))
        if agents:
            opts.add_option(Option(f"[black on {chip}] AGENTS [/black on {chip}]", disabled=True))
            for name in agents:
                state = container_state(name).lower()
                opts.add_option(Option(f"{name}   [dim]({state})[/dim]", id=f"snapof-{name}"))

        for i in range(opts.option_count):
            if not opts.get_option_at_index(i).disabled:
                opts.highlighted = i
                break

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        if event.option_id is None:
            return
        name = event.option_id.removeprefix("snapof-")
        self.app.push_screen(SnapshotManageScreen(name), lambda _: self.refresh_list())


class SnapshotActionScreen(ModalScreen[str | None]):
    """Pick what to do with one existing snapshot: dismisses with 'restore',
    'delete', or None (cancelled)."""

    CSS = """
    SnapshotActionScreen {
        align: center middle;
    }
    #snap_action_box {
        width: 56;
        height: auto;
        border: round $warning;
        padding: 1 2;
        background: $surface;
    }
    #snap_action_buttons {
        height: auto;
        align: right middle;
        margin-top: 1;
    }
    """

    def __init__(self, instance_name: str, snapshot_name: str) -> None:
        super().__init__()
        self.instance_name = instance_name
        self.snapshot_name = snapshot_name

    def compose(self) -> ComposeResult:
        with Vertical(id="snap_action_box"):
            yield Static(f"[bold]{self.snapshot_name}[/bold] on '{self.instance_name}'")
            with Horizontal(id="snap_action_buttons"):
                yield Button("Cancel", id="cancel")
                yield Button("Delete", id="delete", variant="error")
                yield Button("Restore", id="restore", variant="success")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(None if event.button.id == "cancel" else event.button.id)


class SnapshotManageScreen(Screen):
    """Create/restore/delete snapshots for one specific environment or agent."""

    BINDINGS = [("escape", "app.pop_screen", "Back")]

    CSS = """
    #snap_list {
        height: 14;
    }
    #snap_spinner {
        height: 1;
    }
    """

    def __init__(self, name: str) -> None:
        super().__init__()
        self.instance_name = name

    def compose(self) -> ComposeResult:
        yield Header(icon="")
        yield Static(f"[bold]Snapshots: {self.instance_name}[/bold]")
        yield Button("+ Create new snapshot", id="create_snap", variant="success")
        yield OptionList(id="snap_list")
        yield LoadingIndicator(id="snap_spinner")
        yield Static(id="snap_status")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#snap_spinner", LoadingIndicator).display = False
        self.refresh_list()

    def refresh_list(self) -> None:
        opts = self.query_one("#snap_list", OptionList)
        opts.clear_options()
        snaps = list_snapshots(self.instance_name)
        if not snaps:
            opts.add_option(Option("(no snapshots yet)", disabled=True))
            return
        for s in snaps:
            opts.add_option(Option(f"{s['name']}   [dim]{s['taken_at']}[/dim]", id=f"snap-{s['name']}"))
        opts.highlighted = 0

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id != "create_snap":
            return
        snapshot_name = f"manual-{datetime.now():%Y%m%d-%H%M%S}"
        status = self.query_one("#snap_status", Static)
        spinner = self.query_one("#snap_spinner", LoadingIndicator)
        create_btn = self.query_one("#create_snap", Button)

        def apply_create(result) -> None:
            ok, out = result
            status.update(f"[green]Created '{snapshot_name}'.[/green]" if ok else f"[red]Failed:[/red] {out}")
            if ok:
                self.refresh_list()

        run_in_background(
            self, status, spinner, lambda: create_snapshot(self.instance_name, snapshot_name),
            apply_create, "Creating snapshot...", disable=(create_btn,),
        )

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        if event.option_id is None:
            return
        snapshot_name = event.option_id.removeprefix("snap-")

        def handle_choice(action: str | None) -> None:
            if action == "restore":
                self._restore(snapshot_name)
            elif action == "delete":
                self._delete(snapshot_name)

        self.app.push_screen(SnapshotActionScreen(self.instance_name, snapshot_name), handle_choice)

    def _restore(self, snapshot_name: str) -> None:
        def confirmed(yes: bool) -> None:
            if not yes:
                return
            status = self.query_one("#snap_status", Static)
            spinner = self.query_one("#snap_spinner", LoadingIndicator)

            def apply_restore(result) -> None:
                ok, out = result
                status.update(f"[green]Restored to '{snapshot_name}'.[/green]" if ok else f"[red]Failed:[/red] {out}")

            run_in_background(
                self, status, spinner, lambda: restore_snapshot(self.instance_name, snapshot_name),
                apply_restore, f"Restoring '{self.instance_name}' to '{snapshot_name}'...",
            )

        self.app.push_screen(
            ConfirmScreen(
                f"Restore '{self.instance_name}' to '{snapshot_name}'? "
                f"This discards any changes made since then. If it's running, it'll restart to apply cleanly."
            ),
            confirmed,
        )

    def _delete(self, snapshot_name: str) -> None:
        def confirmed(yes: bool) -> None:
            if not yes:
                return
            status = self.query_one("#snap_status", Static)
            spinner = self.query_one("#snap_spinner", LoadingIndicator)

            def apply_delete(result) -> None:
                ok, out = result
                status.update(f"[green]Deleted '{snapshot_name}'.[/green]" if ok else f"[red]Failed:[/red] {out}")
                if ok:
                    self.refresh_list()

            run_in_background(
                self, status, spinner, lambda: delete_snapshot(self.instance_name, snapshot_name),
                apply_delete, f"Deleting '{snapshot_name}'...",
            )

        self.app.push_screen(ConfirmScreen(f"Delete snapshot '{snapshot_name}'? This cannot be undone."), confirmed)


# ---------------------------------------------------------------------------
# Create environment
# ---------------------------------------------------------------------------


class CreateEnvironmentScreen(Screen):
    BINDINGS = [("escape", "app.pop_screen", "Back")]

    CSS = """
    .hidden {
        display: none;
    }
    RadioSet {
        height: auto;
        max-height: 10;
    }
    #template_choice, #version_choice, #os_choice {
        height: 8;
    }
    #creds_choice, #network_choice, #memory_choice {
        height: 5;
    }
    """

    def compose(self) -> ComposeResult:
        yield Header(icon="")
        with VerticalScroll():
            specs = list_existing_specs()
            if specs:
                yield Static("[bold]Base this on an existing environment's settings?[/bold]")
                with RadioSet(id="template_choice"):
                    yield RadioButton("No, start fresh", value=True)
                    for path in specs:
                        yield RadioButton(f"{path.stem} (reuse its version, OS + credentials)")

            yield Static("[bold]Environment name[/bold]")
            yield Input(placeholder="e.g. ticket-1234", id="name_input")

            versions = load_versions()
            yield Static("[bold]Wazuh version[/bold]", id="version_label")
            with RadioSet(id="version_choice"):
                for ver, note in versions:
                    yield RadioButton(f"{ver}" + (f"  ({note})" if note else ""), value=True)
                yield RadioButton(OTHER_VERSION_LABEL)
            yield Input(placeholder="custom version string", id="version_custom", classes="hidden")

            yield Static(
                "[bold]Operating system[/bold]  [dim](filtered to what's supported for the "
                "selected Wazuh version)[/dim]",
                id="os_label",
            )
            self._env_distros = supported_env_distros(versions[0][0] if versions else "4.0.0")
            with RadioSet(id="os_choice"):
                for i, (label, _image, _family) in enumerate(self._env_distros):
                    yield RadioButton(label, value=(i == 0))

            yield Static("[bold]Admin credentials[/bold]", id="creds_label")
            with RadioSet(id="creds_choice"):
                yield RadioButton("Default — keep the installer's own generated password", value=True)
                yield RadioButton("Generate a random secure password")
                yield RadioButton("Enter a custom password")
            yield Input(placeholder="custom password", password=True, id="creds_custom", classes="hidden")

            yield Static("[bold]Networking[/bold]", id="network_label")
            with RadioSet(id="network_choice"):
                yield RadioButton("Automatic (DHCP)", value=True)
                yield RadioButton("Static IP")
            yield Static(
                f"[dim]Static IP{usable_ip_range_hint(get_bridge_network())}.[/dim]",
                id="network_hint",
            )
            yield Input(placeholder="e.g. 10.154.221.50", id="network_custom", classes="hidden")

            yield Static(
                "[bold]RAM for this environment[/bold]  [dim](caps the indexer's auto-sized heap)[/dim]",
                id="memory_label",
            )
            with RadioSet(id="memory_choice"):
                for label, limit in SERVER_MEMORY_TIERS:
                    yield RadioButton(f"{label} ({limit})", value=True)
                yield RadioButton("Custom")
            yield Input(placeholder="custom RAM, in GiB (e.g. 6)", id="memory_custom", classes="hidden")

            yield Static(id="create_status")
            yield Button("Create", id="create_submit", variant="success")
        yield Footer()

    def on_mount(self) -> None:
        if not list_existing_specs():
            self._set_template_mode(False)

    async def _refresh_os_choices(self, version: str) -> None:
        """Re-populates #os_choice to whatever's actually supported for this
        Wazuh version. Swapping individual RadioButton children in place
        (remove old ones, mount new ones into the same RadioSet) left
        RadioSet's internal _pressed_button pointing at an orphaned, removed
        widget -- harmless until something read .pressed_index (e.g.
        _submit()), which then crashed with 'ValueError: x not in list'
        trying to find that stale widget in the current node list. Replacing
        the whole RadioSet widget instead lets Textual initialize its
        pressed-button tracking fresh, the same way it does on first compose."""
        self._env_distros = supported_env_distros(version)
        old_os_set = self.query_one("#os_choice", RadioSet)
        parent = old_os_set.parent
        index = parent.children.index(old_os_set)
        await old_os_set.remove()
        new_os_set = RadioSet(
            *(RadioButton(label, value=(i == 0)) for i, (label, _image, _family) in enumerate(self._env_distros)),
            id="os_choice",
        )
        await parent.mount(new_os_set, before=index)

    async def on_radio_set_changed(self, event: RadioSet.Changed) -> None:
        if event.radio_set.id == "template_choice":
            self._set_template_mode(event.index != 0)
        elif event.radio_set.id == "version_choice":
            versions = load_versions()
            is_custom = event.index == len(versions)
            self.query_one("#version_custom", Input).display = is_custom
            if not is_custom:
                await self._refresh_os_choices(versions[event.index][0])
        elif event.radio_set.id == "creds_choice":
            self.query_one("#creds_custom", Input).display = event.index == 2
        elif event.radio_set.id == "network_choice":
            self.query_one("#network_custom", Input).display = event.index == 1
        elif event.radio_set.id == "memory_choice":
            self.query_one("#memory_custom", Input).display = event.index == len(SERVER_MEMORY_TIERS)

    async def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "version_custom":
            await self._refresh_os_choices(event.value.strip() or "4.0.0")

    def _set_template_mode(self, using_template: bool) -> None:
        for widget_id in ("version_label", "version_choice", "os_label", "os_choice", "creds_label", "creds_choice"):
            self.query_one(f"#{widget_id}").display = not using_template
        self.query_one("#version_custom", Input).display = False
        self.query_one("#creds_custom", Input).display = False

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "create_submit":
            self._submit()

    def _submit(self) -> None:
        status = self.query_one("#create_status", Static)
        name = self.query_one("#name_input", Input).value.strip()
        if not name:
            status.update("[red]Environment name is required.[/red]")
            return
        taken = {p.stem for p in list_existing_specs()} | {p.stem for p in list_existing_agent_specs()}
        if name in taken or container_exists(name):
            status.update(f"[red]'{name}' is already in use by an existing environment or agent — pick a different name.[/red]")
            return

        specs = list_existing_specs()
        template_set = self.query_one("#template_choice", RadioSet) if specs else None
        using_template = bool(template_set and template_set.pressed_index not in (None, 0))

        if using_template:
            template_path = specs[template_set.pressed_index - 1]
            template = yaml.safe_load(template_path.read_text())
            version = template["version"]
            admin_username = template["credentials"]["admin_username"]
            admin_password = template["credentials"]["admin_password"]
            default_distro = supported_env_distros(version)[0]
            distro_label = template.get("distro_label", default_distro[0])
            image = template.get("image", default_distro[1])
            pkg_family = template.get("pkg_family", default_distro[2])
        else:
            version_set = self.query_one("#version_choice", RadioSet)
            versions = load_versions()
            if version_set.pressed_index is None:
                status.update("[red]Pick a Wazuh version.[/red]")
                return
            if version_set.pressed_index == len(versions):
                version = self.query_one("#version_custom", Input).value.strip()
                if not version:
                    status.update("[red]Enter a custom version string.[/red]")
                    return
            else:
                version = versions[version_set.pressed_index][0]

            os_set = self.query_one("#os_choice", RadioSet)
            if os_set.pressed_index is None:
                status.update("[red]Pick an operating system.[/red]")
                return
            distro_label, image, pkg_family = self._env_distros[os_set.pressed_index]

            creds_set = self.query_one("#creds_choice", RadioSet)
            admin_username = "admin"
            if creds_set.pressed_index == 1:
                admin_password = generate_valid_password()
            elif creds_set.pressed_index == 2:
                admin_password = self.query_one("#creds_custom", Input).value
                if not is_valid_wazuh_password(admin_password):
                    status.update(
                        f"[red]Password rejected by Wazuh's policy — needs 8-64 chars with "
                        f"upper+lower+digit+symbol ({WAZUH_PASSWORD_SYMBOLS}).[/red]"
                    )
                    return
            else:
                admin_password = None

        network_set = self.query_one("#network_choice", RadioSet)
        if network_set.pressed_index == 1:
            raw_ip = self.query_one("#network_custom", Input).value.strip()
            try:
                ip = ipaddress.ip_address(raw_ip)
            except ValueError:
                status.update(f"[red]'{raw_ip}' isn't a valid IP address.[/red]")
                return
            iface = get_bridge_network()
            if iface and ip not in iface.network:
                status.update(f"[red]{ip} isn't inside the Incus bridge subnet {iface.network}.[/red]")
                return
            if iface and ip == iface.ip:
                status.update(f"[red]{ip} is the bridge's own gateway address — pick another.[/red]")
                return
            network = {"mode": "static", "ip": str(ip)}
        else:
            network = {"mode": "dhcp"}

        memory_set = self.query_one("#memory_choice", RadioSet)
        if memory_set.pressed_index is None:
            status.update("[red]Pick a RAM tier.[/red]")
            return
        if memory_set.pressed_index == len(SERVER_MEMORY_TIERS):
            raw_mem = self.query_one("#memory_custom", Input).value
            memory_limit = parse_custom_memory(raw_mem, "GiB")
            if not memory_limit:
                status.update(f"[red]'{raw_mem}' isn't a positive number of GiB.[/red]")
                return
        else:
            memory_limit = SERVER_MEMORY_TIERS[memory_set.pressed_index][1]

        ENV_DIR.mkdir(parents=True, exist_ok=True)
        spec_path = ENV_DIR / f"{name}.yaml"
        spec = {
            "name": name,
            "version": version,
            "distro_label": distro_label,
            "image": image,
            "pkg_family": pkg_family,
            "memory_limit": memory_limit,
            "credentials": {"admin_username": admin_username, "admin_password": admin_password},
            "network": network,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        spec_path.write_text(yaml.safe_dump(spec, sort_keys=False))
        status.update(f"[green]Spec saved: {spec_path}[/green]  —  provision it from 'Manage existing environments'.")
        self.app.log_activity(f"Created spec for '{name}'")


# ---------------------------------------------------------------------------
# Environments / Agents top-level submenus -- each is one menu item that
# expands into Create/Manage, instead of those being separate top-level
# items. Deliberately tiny, near-identical screens rather than one
# parameterized class: the two menus will likely diverge (e.g. Environments
# may eventually get more entries like Snapshots or topology choices) and
# forcing them through a shared abstraction now would just make that harder.
# ---------------------------------------------------------------------------


class EnvironmentsMenuScreen(Screen):
    _ITEMS = ["Create environment", "Manage environments"]
    BINDINGS = [("escape", "app.pop_screen", "Back")] + [
        (str(i + 1), f"select({i})", label) for i, label in enumerate(_ITEMS)
    ]

    def compose(self) -> ComposeResult:
        yield Header(icon="")
        yield Static("[bold]Environments[/bold]")
        yield OptionList(*self._ITEMS, id="env_menu")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#env_menu", OptionList).highlighted = 0

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        if event.option_index is not None:
            self.run_menu_action(event.option_index)

    def action_select(self, index: int) -> None:
        self.run_menu_action(index)

    def run_menu_action(self, index: int) -> None:
        if index == 0:
            self.app.push_screen(CreateEnvironmentScreen())
        else:
            self.app.push_screen(EnvironmentsScreen(show_agents=False))


class AgentsMenuScreen(Screen):
    _ITEMS = ["Add agent", "Manage agents"]
    BINDINGS = [("escape", "app.pop_screen", "Back")] + [
        (str(i + 1), f"select({i})", label) for i, label in enumerate(_ITEMS)
    ]

    def compose(self) -> ComposeResult:
        yield Header(icon="")
        yield Static("[bold]Agents[/bold]")
        yield OptionList(*self._ITEMS, id="agents_menu")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#agents_menu", OptionList).highlighted = 0

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        if event.option_index is not None:
            self.run_menu_action(event.option_index)

    def action_select(self, index: int) -> None:
        self.run_menu_action(index)

    def run_menu_action(self, index: int) -> None:
        if index == 0:
            self.app.push_screen(AddAgentScreen())
        else:
            self.app.push_screen(EnvironmentsScreen(show_environments=False))


# ---------------------------------------------------------------------------
# Manage existing environments
# ---------------------------------------------------------------------------


class EnvironmentsScreen(Screen):
    """Lists environments and/or agents -- which ones is controlled by
    show_environments/show_agents, so the same screen backs 'Manage
    environments' (agents hidden), 'Manage agents' (environments hidden),
    and, if ever wanted, both at once (the default)."""

    BINDINGS = [("escape", "app.pop_screen", "Back")]

    CSS = """
    #env_list {
        height: 18;
    }
    #env_list > .option-list--option-highlighted {
        background: $primary-background-darken-1;
        color: $primary-lighten-3;
    }
    #env_list:focus > .option-list--option-highlighted {
        background: $primary-background-darken-1;
        color: $primary-lighten-3;
    }
    """

    def __init__(self, show_environments: bool = True, show_agents: bool = True) -> None:
        super().__init__()
        self.show_environments = show_environments
        self.show_agents = show_agents

    def compose(self) -> ComposeResult:
        if self.show_environments and self.show_agents:
            title = "[bold]Environments & agents[/bold] — select one"
        elif self.show_environments:
            title = "[bold]Manage environments[/bold] — select one"
        else:
            title = "[bold]Manage agents[/bold] — select one"
        yield Header(icon="")
        yield Static(title)
        yield OptionList(id="env_list")
        yield Footer()

    def on_mount(self) -> None:
        self.refresh_list()

    def on_screen_resume(self) -> None:
        # Fires every time this screen becomes active again, including when
        # popping back from a detail screen after a stop/destroy -- unlike a
        # push_screen(..., callback=...), which only fires on self.dismiss(),
        # never on the plain app.pop_screen() the "esc: Back" binding uses.
        self.refresh_list()

    def _label_for(self, path: Path) -> str:
        name = path.stem
        if container_exists(name):
            state = container_state(name)
            if state != "RUNNING":
                return f"{name}   [red]stopped[/red]"
            # Checks actual provisioning progress, not just the container's
            # power state, so a mid-install item shows installing/yellow
            # instead of looking indistinguishable from a finished one.
            # Fixed semantic colors (not theme-driven) -- #00ff41 also
            # contrasts against the selected-row highlight background,
            # unlike plain 'green' which nearly matched it and made
            # 'running' almost unreadable on the selected row.
            prov = provisioning_status(name)
            if prov == "installing":
                return f"{name}   [yellow]installing[/yellow]"
            if prov.startswith("failed"):
                return f"{name}   [red]failed[/red]"
            return f"{name}   [#00ff41]running[/#00ff41]"
        return f"{name}   [dim]spec only[/dim]"

    def refresh_list(self) -> None:
        opts = self.query_one("#env_list", OptionList)
        opts.clear_options()
        env_specs = list_existing_specs() if self.show_environments else []
        agent_specs = list_existing_agent_specs() if self.show_agents else []
        self._items: list[tuple[str, Path]] = [("env", p) for p in env_specs] + [
            ("agent", p) for p in agent_specs
        ]

        # Agents enrolled by hand against a running manager -- not wz's to
        # start/stop/destroy, so these are listed read-only (disabled
        # options, never added to self._items) rather than wired into the
        # normal env/agent selection dispatch below.
        external: list[dict] = []
        if self.show_agents:
            for path in list_existing_specs():
                name = path.stem
                if container_exists(name) and container_state(name) == "RUNNING":
                    external.extend(list_external_agents(name))

        if not self._items and not external:
            opts.add_option(Option("(nothing yet)", disabled=True))
            return

        chip = self.app.current_theme.primary
        idx = 0
        if env_specs:
            opts.add_option(Option(f"[black on {chip}] ENVIRONMENTS [/black on {chip}]", disabled=True))
            for path in env_specs:
                opts.add_option(Option(self._label_for(path), id=f"item-{idx}"))
                idx += 1
        if agent_specs:
            opts.add_option(Option(f"[black on {chip}] AGENTS [/black on {chip}]", disabled=True))
            for path in agent_specs:
                opts.add_option(Option(self._label_for(path), id=f"item-{idx}"))
                idx += 1
        if external:
            opts.add_option(Option(f"[black on {chip}] EXTERNAL AGENTS [/black on {chip}]", disabled=True))
            for ext in external:
                color = wazuh_status_color(ext["status"])
                status_label = ext["status"].replace("_", " ").lower()
                version_note = f"  [dim](v{ext['version']})[/dim]" if ext.get("version") else ""
                opts.add_option(Option(f"{ext['name']}   [{color}]{status_label}[/{color}]{version_note}", disabled=True))

        for i in range(opts.option_count):
            if not opts.get_option_at_index(i).disabled:
                opts.highlighted = i
                break

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        if event.option_id is None:
            return
        idx = int(event.option_id.removeprefix("item-"))
        kind, path = self._items[idx]
        if kind == "env":
            self.app.push_screen(EnvironmentDetailScreen(path))
        else:
            self.app.push_screen(AgentDetailScreen(path))


class EnvironmentDetailScreen(Screen):
    BINDINGS = [("escape", "app.pop_screen", "Back")]

    CSS = """
    #detail_actions {
        height: 11;
    }
    #detail_spinner {
        height: 1;
    }
    """

    def __init__(self, path: Path) -> None:
        super().__init__()
        self.path = path
        self.spec = yaml.safe_load(path.read_text())
        self.env_name = self.spec["name"]

    def compose(self) -> ComposeResult:
        yield Header(icon="")
        yield Static(id="detail_title")
        yield OptionList(id="detail_actions")
        yield LoadingIndicator(id="detail_spinner")
        yield Static(id="detail_status")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#detail_spinner", LoadingIndicator).display = False
        self.refresh_actions()

    def _resolve_password(self) -> str | None:
        password = self.spec["credentials"].get("admin_password")
        if not password:
            password = extract_installer_password(self.env_name)
            if password:
                self.spec["credentials"]["admin_password"] = password
                self.path.write_text(yaml.safe_dump(self.spec, sort_keys=False))
        return password

    def refresh_actions(self) -> None:
        exists = container_exists(self.env_name)
        state = container_state(self.env_name) if exists else "SPEC ONLY"
        is_primary = get_primary_environment() == self.env_name
        primary_note = "  [yellow]★ primary[/yellow]" if is_primary else ""
        self.query_one("#detail_title", Static).update(f"[bold]{self.env_name}[/bold]{primary_note}  ({state.lower()})")

        toggle_primary_action = ("Unset as primary" if is_primary else "Set as primary", "toggle_primary")

        self._actions: list[tuple[str, str]] = []
        if exists and state == "RUNNING":
            self._actions.append(("Check install status", "status"))
            self._actions.append(("Copy admin password", "copy_password"))
            self._actions.append(("Open in browser", "open_browser"))
            self._actions.append(("View install log (live)", "log"))
            if provisioning_status(self.env_name).startswith("failed"):
                self._actions.append(("Retry install", "retry"))
            self._actions.append(("Shell in", "shell"))
            self._actions.append(toggle_primary_action)
            self._actions.append(("Restart service(s)", "restart"))
            self._actions.append(("Stop", "stop"))
            self._actions.append(("Destroy", "destroy"))
        elif exists:
            self._actions.append(("Start", "start"))
            self._actions.append(toggle_primary_action)
            self._actions.append(("Destroy", "destroy"))
        else:
            self._actions.append(("Provision now (install Wazuh)", "provision"))
            self._actions.append(toggle_primary_action)
            self._actions.append(("Delete spec", "delete_spec"))

        opts = self.query_one("#detail_actions", OptionList)
        opts.clear_options()
        for label, _ in self._actions:
            opts.add_option(label)
        opts.highlighted = 0
        rebuild_numbered_bindings(self, self._actions)

    def action_select(self, index: int) -> None:
        self.run_action_for(self._actions[index][1])

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        _, action = self._actions[event.option_index]
        self.run_action_for(action)

    def run_action_for(self, action: str) -> None:
        status = self.query_one("#detail_status", Static)
        spinner = self.query_one("#detail_spinner", LoadingIndicator)
        opts = self.query_one("#detail_actions", OptionList)

        if action == "status":
            result = provisioning_status(self.env_name)
            ip = get_ip(self.env_name)
            ip_note = f"  (IP: {ip})" if ip else ""
            if result == "done" and ip:
                password = self._resolve_password()
                status.update(f"[green]Installed[/green] — https://{ip}/  (admin / {password or '?'})")
            elif result == "installing":
                status.update(f"[yellow]Still installing...[/yellow]{ip_note}")
            elif result.startswith("failed"):
                status.update(f"[red]Install failed ({result.split(':', 1)[1]} step)[/red]{ip_note}")
            else:
                status.update(f"[yellow]{result}[/yellow]{ip_note}")

        elif action == "toggle_primary":
            if get_primary_environment() == self.env_name:
                set_primary_environment(None)
                status.update(f"[green]'{self.env_name}' is no longer the primary environment.[/green]")
            else:
                set_primary_environment(self.env_name)
                status.update(f"[green]'{self.env_name}' set as the primary environment.[/green]")
            self.refresh_actions()

        elif action == "copy_password":
            password = self._resolve_password()
            if not password:
                status.update("[yellow]No password known yet — check install status first.[/yellow]")
            else:
                ok, message = show_password_in_new_terminal(self.env_name, "admin", password)
                status.update(f"[green]{message}[/green]" if ok else f"[red]{message}[/red]")

        elif action == "open_browser":
            # A remote page's login form can't be pre-filled from here --
            # there's no way around the browser's same-origin policy without
            # real browser automation (a heavy, fragile dependency for what
            # this buys). Opening the password alongside it, ready to paste,
            # is the honest version of "ready to log in" without that.
            ok_browser, msg_browser = open_in_browser(self.env_name)
            password = self._resolve_password()
            if password:
                ok_pw, msg_pw = show_password_in_new_terminal(self.env_name, "admin", password)
            else:
                ok_pw, msg_pw = False, "password not known yet — check install status first"
            browser_part = f"[green]{msg_browser}[/green]" if ok_browser else f"[red]{msg_browser}[/red]"
            pw_part = f"[green]{msg_pw}[/green]" if ok_pw else f"[yellow]{msg_pw}[/yellow]"
            status.update(f"{browser_part}  —  {pw_part}")

        elif action == "log":
            self.app.push_screen(LogScreen(self.env_name), callback=lambda _: self.refresh_actions())

        elif action == "shell":
            start_shell(self, self.env_name)

        elif action == "restart":
            def do_restart(service: str | None) -> None:
                if service is None:
                    return

                def apply_restart(result) -> None:
                    ok, out = result
                    status.update(f"[green]Restarted {service}.[/green]" if ok else f"[red]Failed:[/red] {out}")
                    self.app.log_activity(
                        f"Restarted {service} on '{self.env_name}'" if ok
                        else f"Failed to restart {service} on '{self.env_name}'"
                    )

                run_in_background(
                    self, status, spinner, lambda: restart_wazuh_service(self.env_name, service),
                    apply_restart, f"Restarting {service}...", disable=(opts,),
                )

            self.app.push_screen(RestartChoiceScreen(self.env_name), do_restart)

        elif action == "retry":
            self.app.log_activity(f"Retrying install on '{self.env_name}'")

            def apply_retry(_result) -> None:
                self.refresh_actions()

            run_in_background(
                self, status, spinner,
                lambda: retry_provisioning(_DummyConsole(status), self.spec),
                apply_retry, "Retrying install...", disable=(opts,),
            )

        elif action == "provision":
            self.app.log_activity(f"Provisioning '{self.env_name}'")

            def apply_provision(_result) -> None:
                self.refresh_actions()

            run_in_background(
                self, status, spinner,
                lambda: start_provisioning(_DummyConsole(status), self.spec),
                apply_provision, "Launching...", disable=(opts,),
            )

        elif action == "start":
            def apply_start(result) -> None:
                ok, out = result
                status.update("[green]Started.[/green]" if ok else f"[red]Failed:[/red] {out}")
                self.app.log_activity(f"Started '{self.env_name}'" if ok else f"Failed to start '{self.env_name}'")
                self.refresh_actions()

            run_in_background(
                self, status, spinner, lambda: start_container(self.env_name),
                apply_start, "Starting...", disable=(opts,),
            )

        elif action == "stop":
            def do_stop(confirmed: bool) -> None:
                if not confirmed:
                    return

                def apply_stop(result) -> None:
                    ok, out = result
                    status.update("[green]Stopped.[/green]" if ok else f"[red]Failed:[/red] {out}")
                    self.app.log_activity(f"Stopped '{self.env_name}'" if ok else f"Failed to stop '{self.env_name}'")
                    self.refresh_actions()

                run_in_background(
                    self, status, spinner, lambda: stop_container(self.env_name),
                    apply_stop, "Stopping...", disable=(opts,),
                )

            if provisioning_status(self.env_name) == "installing":
                self.app.push_screen(
                    ConfirmScreen(f"'{self.env_name}' may still be mid-install — stop anyway?"), do_stop
                )
            else:
                do_stop(True)

        elif action == "delete_spec":
            def do_delete(confirmed: bool) -> None:
                if confirmed:
                    self.path.unlink()
                    self.app.log_activity(f"Deleted spec for '{self.env_name}'")
                    self.app.pop_screen()

            self.app.push_screen(ConfirmScreen(f"Delete the spec for '{self.env_name}'?"), do_delete)

        elif action == "destroy":
            def do_destroy(confirmed: bool) -> None:
                if not confirmed:
                    return

                def apply_destroy(p) -> None:
                    if p.returncode == 0:
                        status.update(f"[green]Destroyed '{self.env_name}'.[/green]")
                        self.app.log_activity(f"Destroyed '{self.env_name}'")
                        self.refresh_actions()
                    else:
                        status.update(f"[red]Failed:[/red] {p.stdout + p.stderr}")

                run_in_background(
                    self, status, spinner,
                    lambda: subprocess.run(["incus", "delete", self.env_name, "--force"], capture_output=True, text=True),
                    apply_destroy, "Destroying...", disable=(opts,),
                )

            self.app.push_screen(
                ConfirmScreen(f"Destroy '{self.env_name}'? This deletes the container and all its data."), do_destroy
            )


# ---------------------------------------------------------------------------
# Add agents
# ---------------------------------------------------------------------------


def _running_environments() -> list[dict]:
    """Environments that are actually up — agents need a live manager to
    enroll against, so only these are offered."""
    result = []
    for path in list_existing_specs():
        name = path.stem
        if container_exists(name) and container_state(name) == "RUNNING":
            spec = yaml.safe_load(path.read_text())
            result.append(spec)
    return result


class AddAgentScreen(Screen):
    BINDINGS = [("escape", "app.pop_screen", "Back")]

    CSS = """
    .hidden {
        display: none;
    }
    RadioSet {
        height: auto;
        max-height: 12;
    }
    #agent_submit_spinner {
        height: 1;
    }
    """

    def compose(self) -> ComposeResult:
        yield Header(icon="")
        with VerticalScroll():
            self._environments = _running_environments()
            if not self._environments:
                yield Static(
                    "[yellow]No running environments to enroll against — start one from "
                    "'Manage existing environments' first.[/yellow]",
                    id="no_env_warning",
                )
                yield Footer()
                return

            yield Static("[bold]Agent name[/bold]")
            yield Input(placeholder="e.g. web-server-1", id="name_input")

            yield Static("[bold]Operating system[/bold]")
            with RadioSet(id="distro_choice"):
                for label, _image, _family in AGENT_DISTROS:
                    yield RadioButton(label, value=True)

            yield Static("[bold]Connect to which environment?[/bold]")
            with RadioSet(id="env_choice"):
                for spec in self._environments:
                    yield RadioButton(f"{spec['name']}  (Wazuh {spec['version']})", value=True)

            yield Static("[bold]Agent version[/bold]")
            with RadioSet(id="version_mode"):
                yield RadioButton("Match the environment's version", value=True)
                yield RadioButton("Choose a different version")
            yield Static(id="version_custom_label", classes="hidden")
            with RadioSet(id="version_custom_choice", classes="hidden"):
                for ver, note in load_versions():
                    yield RadioButton(f"{ver}" + (f"  ({note})" if note else ""), value=True)

            yield Static("[bold]Group(s) (optional)[/bold]")
            yield Input(
                placeholder="e.g. web-servers (created automatically if it doesn't exist)",
                id="agent_groups_input",
            )

            yield Static("[bold]RAM for this agent[/bold]", id="agent_memory_label")
            self._current_memory_tiers = agent_memory_tiers(AGENT_DISTROS[0][2])
            with RadioSet(id="agent_memory_choice"):
                for label, limit in self._current_memory_tiers:
                    yield RadioButton(f"{label} ({limit})", value=True)
                yield RadioButton("Custom")
            yield Input(placeholder="custom RAM, in MiB (e.g. 768)", id="agent_memory_custom", classes="hidden")

            yield Static(id="agent_status")
            yield Button("Create && Deploy", id="agent_submit", variant="success")
            yield LoadingIndicator(id="agent_submit_spinner")
        yield Footer()

    def on_mount(self) -> None:
        if self._environments:
            self.query_one("#agent_submit_spinner", LoadingIndicator).display = False
            # distro_choice's initial pressed button may not be index 0 (every
            # RadioButton is constructed with value=True -- the last one to
            # settle during mount wins, a pre-existing RadioSet quirk this
            # doesn't try to fix) -- re-sync the RAM tiers to whatever
            # actually ended up selected, rather than assuming AGENT_DISTROS[0].
            distro_set = self.query_one("#distro_choice", RadioSet)
            if distro_set.pressed_index is not None:
                self.call_after_refresh(self._refresh_agent_memory_choices, AGENT_DISTROS[distro_set.pressed_index][2])

    async def _refresh_agent_memory_choices(self, pkg_family: str) -> None:
        """Rebuilds #agent_memory_choice for this distro's package family --
        RPM-based (dnf/zypper) agent installs need meaningfully more RAM
        than apt-based ones (confirmed directly via real OOM kills: dnf's
        own dependency/metadata resolution alone got SIGKILLed by the kernel
        at both 256MiB and 512MiB on a real AlmaLinux 9 install). Replaces
        the whole RadioSet widget rather than swapping its children in
        place -- the established fix from CreateEnvironmentScreen's
        _refresh_os_choices for the same RadioSet internal-state bug
        (swapping children in place leaves _pressed_button pointing at an
        orphaned widget, which crashes the next time .pressed_index is read)."""
        self._current_memory_tiers = agent_memory_tiers(pkg_family)
        old_set = self.query_one("#agent_memory_choice", RadioSet)
        parent = old_set.parent
        index = parent.children.index(old_set)
        await old_set.remove()
        new_set = RadioSet(
            *(RadioButton(f"{label} ({limit})", value=(i == 0)) for i, (label, limit) in enumerate(self._current_memory_tiers)),
            RadioButton("Custom"),
            id="agent_memory_choice",
        )
        await parent.mount(new_set, before=index)
        self.query_one("#agent_memory_custom", Input).display = False

    async def on_radio_set_changed(self, event: RadioSet.Changed) -> None:
        if event.radio_set.id == "version_mode":
            show_custom = event.index == 1
            self.query_one("#version_custom_label", Static).display = show_custom
            self.query_one("#version_custom_choice", RadioSet).display = show_custom
            if show_custom:
                self.query_one("#version_custom_label", Static).update("[bold]Pick a version[/bold]")
        elif event.radio_set.id == "distro_choice":
            await self._refresh_agent_memory_choices(AGENT_DISTROS[event.index][2])
        elif event.radio_set.id == "agent_memory_choice":
            self.query_one("#agent_memory_custom", Input).display = event.index == len(self._current_memory_tiers)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "agent_submit":
            self._submit()

    def _submit(self) -> None:
        status = self.query_one("#agent_status", Static)
        name = self.query_one("#name_input", Input).value.strip()
        if not name:
            status.update("[red]Agent name is required.[/red]")
            return
        taken = {p.stem for p in list_existing_agent_specs()} | {p.stem for p in list_existing_specs()}
        if name in taken or container_exists(name):
            status.update(f"[red]'{name}' is already in use by an existing agent or environment — pick a different name.[/red]")
            return

        distro_set = self.query_one("#distro_choice", RadioSet)
        if distro_set.pressed_index is None:
            status.update("[red]Pick an operating system.[/red]")
            return
        distro_label, image, pkg_family = AGENT_DISTROS[distro_set.pressed_index]

        env_set = self.query_one("#env_choice", RadioSet)
        if env_set.pressed_index is None:
            status.update("[red]Pick an environment to connect to.[/red]")
            return
        environment_spec = self._environments[env_set.pressed_index]
        environment_name = environment_spec["name"]
        manager_version = environment_spec["version"]

        version_mode = self.query_one("#version_mode", RadioSet)
        if version_mode.pressed_index == 1:
            custom_set = self.query_one("#version_custom_choice", RadioSet)
            versions = load_versions()
            if custom_set.pressed_index is None:
                status.update("[red]Pick an agent version.[/red]")
                return
            version = versions[custom_set.pressed_index][0]
            if not agent_version_allowed(version, manager_version):
                status.update(
                    f"[red]Agent version {version} is newer than the manager's {manager_version} — "
                    f"Wazuh doesn't support that. Pick an equal or older version.[/red]"
                )
                return
        else:
            version = manager_version

        memory_set = self.query_one("#agent_memory_choice", RadioSet)
        if memory_set.pressed_index is None:
            status.update("[red]Pick a RAM tier.[/red]")
            return
        if memory_set.pressed_index == len(self._current_memory_tiers):
            raw_mem = self.query_one("#agent_memory_custom", Input).value
            memory_limit = parse_custom_memory(raw_mem, "MiB")
            if not memory_limit:
                status.update(f"[red]'{raw_mem}' isn't a positive number of MiB.[/red]")
                return
        else:
            memory_limit = self._current_memory_tiers[memory_set.pressed_index][1]

        raw_groups = self.query_one("#agent_groups_input", Input).value.strip()
        groups = None
        if raw_groups:
            parsed_groups = [g.strip() for g in raw_groups.split(",") if g.strip()]
            invalid = [g for g in parsed_groups if not GROUP_NAME_RE.match(g)]
            if invalid:
                status.update(
                    f"[red]Invalid group name(s): {', '.join(invalid)} — letters, digits, "
                    f"'-' and '_' only.[/red]"
                )
                return
            groups = ",".join(parsed_groups)

        spinner = self.query_one("#agent_submit_spinner", LoadingIndicator)
        submit_btn = self.query_one("#agent_submit", Button)

        def blocking_check_and_provision():
            # A Wazuh version having a GitHub release (what the manager's own
            # version picker checks) doesn't mean its agent package actually
            # exists -- confirmed directly: 5.0.0-rc2 has no published
            # wazuh-agent package in apt or yum at all, which otherwise fails
            # loudly but late, deep inside a background install script.
            try:
                available = fetch_available_agent_versions(pkg_family, major=version.split(".")[0])
            except Exception as e:
                return ("check_failed", str(e))
            if version not in available:
                return ("not_available", available)
            spec_path = write_agent_spec(
                name, distro_label, image, pkg_family, environment_name, version, memory_limit, groups
            )
            spec = yaml.safe_load(spec_path.read_text())
            ok = start_agent_provisioning(_DummyConsole(status), spec)
            return ("provisioned", (spec_path, ok))

        def apply_submit(result) -> None:
            kind, payload = result
            if kind == "check_failed":
                status.update(
                    f"[red]Couldn't check available agent package versions ({payload}) — "
                    f"check your connection and try again.[/red]"
                )
            elif kind == "not_available":
                status.update(agent_version_unavailable_message(pkg_family, version, payload))
            else:
                spec_path, ok = payload
                self.app.log_activity(f"Created agent '{name}' ({distro_label}) for '{environment_name}'")
                if ok:
                    self.app.log_activity(f"Provisioning agent '{name}'")

        run_in_background(
            self, status, spinner,
            blocking_check_and_provision,
            apply_submit, "Checking available agent package versions...", disable=(submit_btn,),
        )


class AgentDetailScreen(Screen):
    BINDINGS = [("escape", "app.pop_screen", "Back")]

    CSS = """
    #agent_actions {
        height: 9;
    }
    #agent_detail_spinner {
        height: 1;
    }
    """

    def __init__(self, path: Path) -> None:
        super().__init__()
        self.path = path
        self.spec = yaml.safe_load(path.read_text())
        self.agent_name = self.spec["name"]

    def compose(self) -> ComposeResult:
        yield Header(icon="")
        yield Static(id="agent_title")
        yield OptionList(id="agent_actions")
        yield LoadingIndicator(id="agent_detail_spinner")
        yield Static(id="agent_detail_status")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#agent_detail_spinner", LoadingIndicator).display = False
        self.refresh_actions()

    def refresh_actions(self) -> None:
        exists = container_exists(self.agent_name)
        state = container_state(self.agent_name) if exists else "SPEC ONLY"
        distro = self.spec.get("distro_label", "?")
        env = self.spec.get("environment", "?")
        groups = self.spec.get("groups")
        group_note = f"  [dim](group: {groups})[/dim]" if groups else ""
        self.query_one("#agent_title", Static).update(
            f"[bold]{self.agent_name}[/bold]  ({state.lower()})  —  {distro} → {env}{group_note}"
        )

        self._actions: list[tuple[str, str]] = []
        if exists and state == "RUNNING":
            self._actions.append(("Check install status", "status"))
            self._actions.append(("View install log (live)", "log"))
            if agent_provisioning_status(self.agent_name).startswith("failed"):
                self._actions.append(("Retry install", "retry"))
            self._actions.append(("Shell in", "shell"))
            self._actions.append(("Restart", "restart"))
            self._actions.append(("Stop", "stop"))
            self._actions.append(("Destroy", "destroy"))
        elif exists:
            self._actions.append(("Start", "start"))
            self._actions.append(("Destroy", "destroy"))
        else:
            self._actions.append(("Retry provisioning", "provision"))
            self._actions.append(("Delete spec", "delete_spec"))

        opts = self.query_one("#agent_actions", OptionList)
        opts.clear_options()
        for label, _ in self._actions:
            opts.add_option(label)
        opts.highlighted = 0
        rebuild_numbered_bindings(self, self._actions)

    def action_select(self, index: int) -> None:
        self.run_action_for(self._actions[index][1])

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        _, action = self._actions[event.option_index]
        self.run_action_for(action)

    def run_action_for(self, action: str) -> None:
        status = self.query_one("#agent_detail_status", Static)
        spinner = self.query_one("#agent_detail_spinner", LoadingIndicator)
        opts = self.query_one("#agent_actions", OptionList)

        if action == "status":
            result = agent_provisioning_status(self.agent_name)
            ip = get_ip(self.agent_name)
            ip_note = f"  (IP: {ip})" if ip else ""
            if result == "done":
                status.update(f"[green]Installed and enrolled.[/green]{ip_note}")
            elif result == "installing":
                status.update(f"[yellow]Still installing...[/yellow]{ip_note}")
            elif result.startswith("failed"):
                status.update(f"[red]Install failed ({result.split(':', 1)[1]} step)[/red]{ip_note}")
            else:
                status.update(f"[yellow]{result}[/yellow]{ip_note}")

        elif action == "log":
            self.app.push_screen(LogScreen(self.agent_name), callback=lambda _: self.refresh_actions())

        elif action == "shell":
            start_shell(self, self.agent_name)

        elif action == "restart":
            def apply_restart(result) -> None:
                ok, out = result
                status.update("[green]Restarted.[/green]" if ok else f"[red]Failed:[/red] {out}")
                self.app.log_activity(
                    f"Restarted agent '{self.agent_name}'" if ok else f"Failed to restart agent '{self.agent_name}'"
                )

            run_in_background(
                self, status, spinner, lambda: restart_agent_service(self.agent_name),
                apply_restart, "Restarting...", disable=(opts,),
            )

        elif action == "retry" or action == "provision":
            def blocking_check_and_retry():
                # Retrying/re-provisioning re-runs the install with whatever
                # version is already in the spec -- if that version was never
                # published as a real agent package (the exact failure that
                # prompted this check), retrying is guaranteed to fail the
                # same way again, so check before burning another install
                # attempt instead of just re-running it blind.
                try:
                    available = fetch_available_agent_versions(self.spec["pkg_family"], major=self.spec["version"].split(".")[0])
                except Exception as e:
                    return ("check_failed", str(e))
                if self.spec["version"] not in available:
                    return ("not_available", available)
                if action == "provision":
                    ok = start_agent_provisioning(_DummyConsole(status), self.spec)
                else:
                    ok = retry_agent_provisioning(_DummyConsole(status), self.spec)
                return ("retried", ok)

            def apply_retry(result) -> None:
                kind, payload = result
                if kind == "check_failed":
                    status.update(
                        f"[red]Couldn't check available agent package versions ({payload}) — "
                        f"check your connection and try again.[/red]"
                    )
                elif kind == "not_available":
                    status.update(
                        agent_version_unavailable_message(self.spec["pkg_family"], self.spec["version"], payload)
                    )
                else:
                    self.app.log_activity(f"Retrying agent install on '{self.agent_name}'")
                    self.refresh_actions()

            run_in_background(
                self, status, spinner, blocking_check_and_retry,
                apply_retry, "Checking available agent package versions...", disable=(opts,),
            )

        elif action == "start":
            def apply_start(result) -> None:
                ok, out = result
                status.update("[green]Started.[/green]" if ok else f"[red]Failed:[/red] {out}")
                self.app.log_activity(f"Started agent '{self.agent_name}'" if ok else f"Failed to start agent '{self.agent_name}'")
                self.refresh_actions()

            run_in_background(
                self, status, spinner, lambda: start_container(self.agent_name),
                apply_start, "Starting...", disable=(opts,),
            )

        elif action == "stop":
            def do_stop(confirmed: bool) -> None:
                if not confirmed:
                    return

                def apply_stop(result) -> None:
                    ok, out = result
                    status.update("[green]Stopped.[/green]" if ok else f"[red]Failed:[/red] {out}")
                    self.app.log_activity(f"Stopped agent '{self.agent_name}'" if ok else f"Failed to stop agent '{self.agent_name}'")
                    self.refresh_actions()

                run_in_background(
                    self, status, spinner, lambda: stop_container(self.agent_name),
                    apply_stop, "Stopping...", disable=(opts,),
                )

            if agent_provisioning_status(self.agent_name) == "installing":
                self.app.push_screen(
                    ConfirmScreen(f"'{self.agent_name}' may still be mid-install — stop anyway?"), do_stop
                )
            else:
                do_stop(True)

        elif action == "delete_spec":
            def do_delete(confirmed: bool) -> None:
                if confirmed:
                    self.path.unlink()
                    self.app.log_activity(f"Deleted spec for agent '{self.agent_name}'")
                    self.app.pop_screen()

            self.app.push_screen(ConfirmScreen(f"Delete the spec for '{self.agent_name}'?"), do_delete)

        elif action == "destroy":
            def do_destroy(confirmed: bool) -> None:
                if not confirmed:
                    return

                def apply_destroy(result) -> None:
                    deregister_ok, deregister_note, p = result
                    if p.returncode == 0:
                        self.app.log_activity(f"Destroyed agent '{self.agent_name}'")
                        self.refresh_actions()
                        if deregister_ok:
                            status.update(f"[green]Destroyed '{self.agent_name}'.[/green]")
                        else:
                            status.update(
                                f"[green]Destroyed '{self.agent_name}'.[/green] "
                                f"[yellow]Couldn't deregister it from the manager: {deregister_note}[/yellow]"
                            )
                    else:
                        status.update(f"[red]Failed:[/red] {p.stdout + p.stderr}")

                def blocking_destroy():
                    # Wazuh never forgets an agent registration on its own
                    # (it only notices missed heartbeats), so destroying the
                    # container without this leaves a stale
                    # Active/Disconnected entry on the manager forever.
                    deregister_ok, deregister_note = deregister_agent_from_manager(
                        self.spec["environment"], self.agent_name
                    )
                    p = subprocess.run(["incus", "delete", self.agent_name, "--force"], capture_output=True, text=True)
                    return deregister_ok, deregister_note, p

                run_in_background(
                    self, status, spinner,
                    blocking_destroy,
                    apply_destroy, "Destroying...", disable=(opts,),
                )

            self.app.push_screen(
                ConfirmScreen(f"Destroy '{self.agent_name}'? This deletes the container and all its data."), do_destroy
            )


class _DummyConsole:
    """Adapts Rich-console-style .print() calls from provision.py onto a
    Textual Static widget, so that logic can stay console-agnostic. Always
    called from inside a run_in_background() worker thread, so updates must
    be marshalled back onto the main thread via call_from_thread."""

    def __init__(self, widget: Static) -> None:
        self._widget = widget

    def print(self, *args, **kwargs) -> None:
        text = " ".join(str(a) for a in args)
        if text.strip():
            self._widget.app.call_from_thread(self._widget.update, text)
