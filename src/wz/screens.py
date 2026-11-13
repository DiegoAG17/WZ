from __future__ import annotations

import ipaddress
import secrets
import string
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

import yaml
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen, Screen
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Header,
    Input,
    LoadingIndicator,
    OptionList,
    RadioButton,
    RadioSet,
    Static,
)
from textual.widgets.option_list import Option
from textual_tty import Terminal

from wz.agents import (
    AGENT_DISTROS,
    agent_version_allowed,
    agent_provisioning_status,
    list_existing_agent_specs,
    retry_agent_provisioning,
    start_agent_provisioning,
    write_agent_spec,
)
from wz.environments import (
    ENV_DIR,
    WAZUH_PASSWORD_SYMBOLS,
    is_valid_wazuh_password,
    list_existing_specs,
    usable_ip_range_hint,
)
from wz.healthcheck import ALL_CHECKS
from wz.provision import (
    AGENT_MEMORY_TIERS,
    SERVER_MEMORY_TIERS,
    container_exists,
    container_state,
    extract_installer_password,
    follow_provision_log,
    get_bridge_network,
    get_ip,
    launch_shell_in_new_terminal,
    parse_custom_memory,
    provisioning_status,
    retry_provisioning,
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


class ShellModeScreen(ModalScreen[str | None]):
    """Asks how to connect: dismisses with 'inapp', 'external', or None
    (cancelled). Shared by ConnectScreen and the environment/agent detail
    screens' 'Shell in' action, so the choice is offered consistently
    everywhere a shell can be opened."""

    CSS = """
    ShellModeScreen {
        align: center middle;
    }
    #mode_box {
        width: 56;
        height: auto;
        border: round $warning;
        padding: 1 2;
        background: $surface;
    }
    #mode_buttons {
        height: auto;
        align: right middle;
        margin-top: 1;
    }
    """

    def __init__(self, name: str) -> None:
        super().__init__()
        self.shell_name = name

    def compose(self) -> ComposeResult:
        with Vertical(id="mode_box"):
            yield Static(f"[bold]Connect to '{self.shell_name}'[/bold] — how?")
            with Horizontal(id="mode_buttons"):
                yield Button("Cancel", id="cancel")
                yield Button("New terminal tab", id="external")
                yield Button("In-app terminal", id="inapp", variant="success")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(None if event.button.id == "cancel" else event.button.id)


def start_shell(screen: Screen, name: str, on_return: Callable[[], None] | None = None) -> None:
    """Shared entry point for 'connect to a shell' from anywhere in the app
    -- shows the mode choice, then either pushes ShellScreen (in-app, calling
    on_return once it's popped) or launches a detached external terminal
    (nothing to return to within wz, so on_return doesn't apply), notifying
    the result either way."""

    def handle_mode(mode: str | None) -> None:
        if mode == "inapp":
            if on_return is not None:
                screen.app.push_screen(ShellScreen(name), callback=lambda _: on_return())
            else:
                screen.app.push_screen(ShellScreen(name))
        elif mode == "external":
            ok, message = launch_shell_in_new_terminal(name)
            screen.notify(message, severity="information" if ok else "error")

    screen.app.push_screen(ShellModeScreen(name), handle_mode)


# ---------------------------------------------------------------------------
# Healthcheck
# ---------------------------------------------------------------------------


class HealthcheckScreen(Screen):
    BINDINGS = [("escape", "app.pop_screen", "Back")]

    def compose(self) -> ComposeResult:
        yield Header()
        yield DataTable(id="hc_table")
        yield Static(id="hc_fixes")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one(DataTable)
        table.add_columns("Check", "Status", "Detail")
        self.refresh_checks()

    def refresh_checks(self) -> None:
        table = self.query_one(DataTable)
        table.clear()
        results = [c() for c in ALL_CHECKS]
        for r in results:
            status = "[green]ok[/green]" if r.ok else "[red]fail[/red]"
            table.add_row(r.name, status, r.detail)

        fixes = [r for r in results if not r.ok and r.fix]
        fixes_widget = self.query_one("#hc_fixes", Static)
        if fixes:
            lines = ["[bold yellow]Suggested commands (run these yourself):[/bold yellow]"]
            for r in fixes:
                lines.append(f"[dim]# {r.name}[/dim]")
                lines.append(r.fix)
            fixes_widget.update("\n".join(lines))
            self.app.log_activity(f"Healthcheck: {len(fixes)} failed")
        else:
            fixes_widget.update("[bold green]All checks passed.[/bold green]")
            self.app.log_activity("Healthcheck: all ok")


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
        yield Header()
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
# Connect (shell) -- an in-UI terminal, no suspend-to-plain-terminal
# ---------------------------------------------------------------------------


class ShellScreen(Screen):
    """A real interactive shell inside the TUI itself, via textual-tty's
    Terminal widget wrapping 'incus exec <name> -- bash'. F10 is a priority
    binding so it reaches us even though the focused Terminal would otherwise
    consume every key (including plain Escape, which a shell or an editor
    running inside it legitimately needs) -- verified directly that a
    priority binding still fires while the Terminal has focus.

    Copy is the same story: Textual's normal drag-to-select + ctrl+c flow
    (Screen.action_copy_text, built on OSC 52) never fires here -- verified
    directly that the focused Terminal forwards ctrl+c to the shell as
    SIGINT even with an active selection, since it needs every key for the
    session. ctrl+shift+c (priority) sidesteps that, matching the same
    convention real terminal emulators use for exactly this reason. Still
    OSC 52 under the hood, which this project already found unreliable
    across terminals once before (the admin-password copy feature) -- this
    is the best available option for a shell that has to stay interactive,
    but it depends on the terminal emulator actually supporting OSC 52."""

    BINDINGS = [
        Binding("f10", "app.pop_screen", "Back", priority=True),
        Binding("ctrl+shift+c", "screen.copy_text", "Copy selection", priority=True),
    ]

    CSS = """
    ShellScreen {
        layout: vertical;
    }
    #shell_title {
        height: auto;
        padding: 0 1;
        background: $panel;
    }
    #shell_terminal {
        height: 1fr;
    }
    """

    def __init__(self, name: str) -> None:
        super().__init__()
        self.shell_name = name

    def compose(self) -> ComposeResult:
        yield Static(
            f"[bold]Shell: {self.shell_name}[/bold]  [dim](F10 to leave — drag to select text, "
            f"ctrl+shift+c to copy)[/dim]",
            id="shell_title",
        )
        yield Terminal(command=["incus", "exec", self.shell_name, "--", "bash"], id="shell_terminal")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one(Terminal).focus()

    def on_terminal_process_exited(self, event: Terminal.ProcessExited) -> None:
        self.app.pop_screen()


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
        background: #1a8033;
        color: #d9ffd9;
    }
    #connect_list:focus > .option-list--option-highlighted {
        background: #1a8033;
        color: #d9ffd9;
    }
    """

    def compose(self) -> ComposeResult:
        yield Header()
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

        if running_envs:
            opts.add_option(Option("[black on #00ff41] ENVIRONMENTS [/black on #00ff41]", disabled=True))
            for name in running_envs:
                opts.add_option(Option(name, id=f"shell-{name}"))
        if running_agents:
            opts.add_option(Option("[black on #00ff41] AGENTS [/black on #00ff41]", disabled=True))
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
        yield Header()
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
# Manage existing environments
# ---------------------------------------------------------------------------


class EnvironmentsScreen(Screen):
    """Lists both environments and agents — one place to manage everything
    that's actually a container, rather than splitting agent management into
    a separate top-level menu item that doesn't exist."""

    BINDINGS = [("escape", "app.pop_screen", "Back")]

    CSS = """
    #env_list {
        height: 18;
    }
    #env_list > .option-list--option-highlighted {
        background: #1a8033;
        color: #d9ffd9;
    }
    #env_list:focus > .option-list--option-highlighted {
        background: #1a8033;
        color: #d9ffd9;
    }
    """

    def compose(self) -> ComposeResult:
        yield Header()
        yield Static("[bold]Environments & agents[/bold] — select one")
        yield OptionList(id="env_list")
        yield Footer()

    def on_mount(self) -> None:
        self.refresh_list()

    def _label_for(self, path: Path) -> str:
        name = path.stem
        if container_exists(name):
            state = container_state(name)
            # Plain 'green' nearly matched the selected-row highlight
            # background (#1a8033), making 'running' almost unreadable on
            # the selected row -- #00ff41 contrasts against both that and
            # the normal background.
            color = "#00ff41" if state == "RUNNING" else "yellow"
            return f"{name}   [{color}]{state.lower()}[/{color}]"
        return f"{name}   [dim]spec only[/dim]"

    def refresh_list(self) -> None:
        opts = self.query_one("#env_list", OptionList)
        opts.clear_options()
        env_specs = list_existing_specs()
        agent_specs = list_existing_agent_specs()
        self._items: list[tuple[str, Path]] = [("env", p) for p in env_specs] + [
            ("agent", p) for p in agent_specs
        ]
        if not self._items:
            opts.add_option(Option("(nothing yet — use Create environment or Add agents)", disabled=True))
            return

        idx = 0
        if env_specs:
            opts.add_option(Option("[black on #00ff41] ENVIRONMENTS [/black on #00ff41]", disabled=True))
            for path in env_specs:
                opts.add_option(Option(self._label_for(path), id=f"item-{idx}"))
                idx += 1
        if agent_specs:
            opts.add_option(Option("[black on #00ff41] AGENTS [/black on #00ff41]", disabled=True))
            for path in agent_specs:
                opts.add_option(Option(self._label_for(path), id=f"item-{idx}"))
                idx += 1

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
        height: 8;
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
        yield Header()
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
        self.query_one("#detail_title", Static).update(f"[bold]{self.env_name}[/bold]  ({state.lower()})")

        self._actions: list[tuple[str, str]] = []
        if exists and state == "RUNNING":
            self._actions.append(("Check install status", "status"))
            self._actions.append(("Copy admin password", "copy_password"))
            self._actions.append(("View install log (live, Ctrl+C to stop)", "log"))
            if provisioning_status(self.env_name).startswith("failed"):
                self._actions.append(("Retry install", "retry"))
            self._actions.append(("Shell in", "shell"))
            self._actions.append(("Stop", "stop"))
            self._actions.append(("Destroy", "destroy"))
        elif exists:
            self._actions.append(("Start", "start"))
            self._actions.append(("Destroy", "destroy"))
        else:
            self._actions.append(("Provision now (install Wazuh)", "provision"))
            self._actions.append(("Delete spec", "delete_spec"))

        opts = self.query_one("#detail_actions", OptionList)
        opts.clear_options()
        for label, _ in self._actions:
            opts.add_option(label)
        opts.highlighted = 0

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

        elif action == "copy_password":
            password = self._resolve_password()
            if not password:
                status.update("[yellow]No password known yet — check install status first.[/yellow]")
            else:
                # Suspend to a plain terminal — mouse text-selection doesn't work
                # reliably inside the TUI (it captures mouse events), but works
                # normally here. Only username/password, no IP/URL clutter.
                with self.app.suspend():
                    print("\nUser:      admin")
                    print(f"Password:  {password}")
                    print("\nSelect the password above with your mouse to copy it normally.")
                    input("\nPress Enter to return to wz...")

        elif action == "log":
            with self.app.suspend():
                print(f"\nFollowing /root/provision.log on '{self.env_name}' — Ctrl+C to stop.\n")
                follow_provision_log(self.env_name)
            self.refresh_actions()

        elif action == "shell":
            start_shell(self, self.env_name, on_return=self.refresh_actions)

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
        yield Header()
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

            yield Static("[bold]RAM for this agent[/bold]", id="agent_memory_label")
            with RadioSet(id="agent_memory_choice"):
                for label, limit in AGENT_MEMORY_TIERS:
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

    def on_radio_set_changed(self, event: RadioSet.Changed) -> None:
        if event.radio_set.id == "version_mode":
            show_custom = event.index == 1
            self.query_one("#version_custom_label", Static).display = show_custom
            self.query_one("#version_custom_choice", RadioSet).display = show_custom
            if show_custom:
                self.query_one("#version_custom_label", Static).update("[bold]Pick a version[/bold]")
        elif event.radio_set.id == "agent_memory_choice":
            self.query_one("#agent_memory_custom", Input).display = event.index == len(AGENT_MEMORY_TIERS)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "agent_submit":
            self._submit()

    def _submit(self) -> None:
        status = self.query_one("#agent_status", Static)
        name = self.query_one("#name_input", Input).value.strip()
        if not name:
            status.update("[red]Agent name is required.[/red]")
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
        if memory_set.pressed_index == len(AGENT_MEMORY_TIERS):
            raw_mem = self.query_one("#agent_memory_custom", Input).value
            memory_limit = parse_custom_memory(raw_mem, "MiB")
            if not memory_limit:
                status.update(f"[red]'{raw_mem}' isn't a positive number of MiB.[/red]")
                return
        else:
            memory_limit = AGENT_MEMORY_TIERS[memory_set.pressed_index][1]

        spec_path = write_agent_spec(name, distro_label, image, pkg_family, environment_name, version, memory_limit)
        spec = yaml.safe_load(spec_path.read_text())
        self.app.log_activity(f"Created agent '{name}' ({distro_label}) for '{environment_name}'")

        spinner = self.query_one("#agent_submit_spinner", LoadingIndicator)
        submit_btn = self.query_one("#agent_submit", Button)

        def apply_submit(ok) -> None:
            if ok:
                self.app.log_activity(f"Provisioning agent '{name}'")

        run_in_background(
            self, status, spinner,
            lambda: start_agent_provisioning(_DummyConsole(status), spec),
            apply_submit, f"Spec saved: {spec_path}. Launching...", disable=(submit_btn,),
        )


class AgentDetailScreen(Screen):
    BINDINGS = [("escape", "app.pop_screen", "Back")]

    CSS = """
    #agent_actions {
        height: 8;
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
        yield Header()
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
        self.query_one("#agent_title", Static).update(
            f"[bold]{self.agent_name}[/bold]  ({state.lower()})  —  {distro} → {env}"
        )

        self._actions: list[tuple[str, str]] = []
        if exists and state == "RUNNING":
            self._actions.append(("Check install status", "status"))
            self._actions.append(("View install log (live, Ctrl+C to stop)", "log"))
            if agent_provisioning_status(self.agent_name).startswith("failed"):
                self._actions.append(("Retry install", "retry"))
            self._actions.append(("Shell in", "shell"))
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
            with self.app.suspend():
                print(f"\nFollowing /root/provision.log on '{self.agent_name}' — Ctrl+C to stop.\n")
                follow_provision_log(self.agent_name)
            self.refresh_actions()

        elif action == "shell":
            start_shell(self, self.agent_name, on_return=self.refresh_actions)

        elif action == "retry" or action == "provision":
            self.app.log_activity(f"Retrying agent install on '{self.agent_name}'")

            def apply_retry(_result) -> None:
                self.refresh_actions()

            blocking_fn = (
                (lambda: start_agent_provisioning(_DummyConsole(status), self.spec))
                if action == "provision"
                else (lambda: retry_agent_provisioning(_DummyConsole(status), self.spec))
            )
            run_in_background(self, status, spinner, blocking_fn, apply_retry, "Retrying...", disable=(opts,))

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

                def apply_destroy(p) -> None:
                    if p.returncode == 0:
                        status.update(f"[green]Destroyed '{self.agent_name}'.[/green]")
                        self.app.log_activity(f"Destroyed agent '{self.agent_name}'")
                        self.refresh_actions()
                    else:
                        status.update(f"[red]Failed:[/red] {p.stdout + p.stderr}")

                run_in_background(
                    self, status, spinner,
                    lambda: subprocess.run(["incus", "delete", self.agent_name, "--force"], capture_output=True, text=True),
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
