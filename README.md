<p align="center">
  <img src="assets/wz-logo.png" width="280" alt="wz logo">
</p>

<h3 align="center">wz</h3>
<p align="center">Wazuh lab environments on Incus — lightweight, fast, disposable.</p>

---

`wz` replaces Vagrant + VirtualBox for spinning up Wazuh lab environments. Instead of a full virtual disk per VM, it runs real package-based Wazuh installs (manager/indexer/dashboard, plus agents) inside [Incus](https://linuxcontainers.org/incus/) system containers on a btrfs-backed storage pool — snapshots and shared base images are nearly free, and everything behaves like a real customer install (systemd, `wazuh-control`), not a container approximation.

## Features

- Create and manage disposable Wazuh all-in-one environments across a growing list of OSes (Ubuntu, Debian, Rocky, AlmaLinux, CentOS Stream, Amazon Linux, openSUSE)
- Create and manage agents, auto-enrolled against any environment
- Tracks real external agents too (e.g. a Windows VM via Vagrant), shown read-only alongside the ones `wz` manages
- Instant btrfs snapshots, and golden images for fast offline installs
- Live daemon health and per-service resource usage for every environment
- An advisory panel that flags host resource pressure, stale environments, and available Wazuh upgrades
- A host healthcheck with suggested fix commands (never run automatically)
- A full in-app manual — UI guide, command reference, and external-agent setup — under **Manual** on the home menu

## Requirements

- Linux with [Incus](https://linuxcontainers.org/incus/) installed and running
- Python 3.10+

## Install

```bash
git clone https://github.com/DiegoAG17/WZ.git
cd WZ
pip install -e .
wz healthcheck   # confirms the host is ready
wz               # launches the dashboard
```

## Usage

`wz` with no arguments launches the TUI dashboard. `wz --help` lists the plain-terminal subcommands for scripting.

For everything else — every screen, every command, and how to connect external Windows agents — open **Manual** from the home menu.

## License

[MIT](LICENSE)
