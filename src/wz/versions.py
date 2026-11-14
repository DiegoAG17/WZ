from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from pathlib import Path

from rich.console import Console

from wz.agents import version_tuple

CACHE_PATH = Path.home() / "Escritorio" / "wz" / ".cache" / "wazuh_versions.json"
GITHUB_RELEASES_URL = "https://api.github.com/repos/wazuh/wazuh/releases?per_page=15"

# wz's own version, separate from the Wazuh-version cache above. Uses the
# tags API, not releases -- wz's tags are plain 'git tag' pushes with no
# GitHub Release object created, so /releases would just come back empty.
WZ_VERSION_CACHE_PATH = Path.home() / "Escritorio" / "wz" / ".cache" / "wz_self_version.json"
WZ_REPO_TAGS_URL = "https://api.github.com/repos/DiegoAG17/WZ/tags?per_page=10"

# Fallback list, used until the cache is populated or if the network fetch fails.
# Source: https://documentation.wazuh.com/current/release-notes/index.html (checked 2026-11-12)
FALLBACK_VERSIONS: list[tuple[str, str]] = [
    ("4.14.10", "latest stable"),
    ("4.14.9", ""),
    ("4.14.8", ""),
    ("4.13.1", ""),
    ("4.12.0", ""),
    ("5.0.0-rc1", "release candidate — not for production"),
]

OTHER_VERSION_LABEL = "Other / staging build (enter manually)"


def fetch_latest_versions(limit: int = 8) -> list[tuple[str, str]]:
    """Query the wazuh/wazuh GitHub releases API for current versions."""
    req = urllib.request.Request(
        GITHUB_RELEASES_URL,
        headers={"Accept": "application/vnd.github+json", "User-Agent": "wz-cli"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        releases = json.loads(resp.read().decode())

    versions: list[tuple[str, str]] = []
    seen_stable = False
    for rel in releases:
        if rel.get("draft"):
            continue
        tag = rel.get("tag_name", "").lstrip("v")
        if not tag:
            continue
        if rel.get("prerelease"):
            note = "pre-release — not for production"
        elif not seen_stable:
            note = "latest stable"
            seen_stable = True
        else:
            note = ""
        versions.append((tag, note))
        if len(versions) >= limit:
            break
    return versions


def load_versions() -> list[tuple[str, str]]:
    """Cached versions if we have them, otherwise the hardcoded fallback."""
    if CACHE_PATH.exists():
        try:
            data = json.loads(CACHE_PATH.read_text())
            return [(v["version"], v["note"]) for v in data]
        except Exception:
            pass
    return FALLBACK_VERSIONS


def save_versions(versions: list[tuple[str, str]]) -> None:
    CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
    CACHE_PATH.write_text(json.dumps([{"version": v, "note": n} for v, n in versions], indent=2))


def refresh_versions_if_stale(max_age_hours: float = 24) -> None:
    """Silent, best-effort refresh for the dashboard's own 'advise' panel --
    no Console, no user-facing output, and network/parse failures are
    swallowed rather than raised, since this runs unattended at app
    startup and a flaky connection shouldn't be able to disrupt it. The
    menu's own 'Check for new Wazuh versions' action (update_versions)
    stays the explicit, feedback-giving path; this just keeps the cache
    from silently going stale between those manual checks."""
    if CACHE_PATH.exists():
        age_hours = (time.time() - CACHE_PATH.stat().st_mtime) / 3600
        if age_hours < max_age_hours:
            return
    try:
        versions = fetch_latest_versions()
    except Exception:
        return
    if versions:
        save_versions(versions)


def fetch_latest_wz_tag() -> str | None:
    """Query DiegoAG17/WZ's tags for the highest version tag (e.g. 'v1.0.0'
    -> '1.0.0'). Sorted by parsed version, not API order -- the tags API
    doesn't guarantee newest-first, and won't once there's more than one
    release branch worth of tags."""
    req = urllib.request.Request(
        WZ_REPO_TAGS_URL,
        headers={"Accept": "application/vnd.github+json", "User-Agent": "wz-cli"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        tags = json.loads(resp.read().decode())
    versions = [t["name"].lstrip("v") for t in tags if t.get("name", "").lstrip("v")]
    if not versions:
        return None
    return max(versions, key=version_tuple)


def load_cached_wz_tag() -> str | None:
    if WZ_VERSION_CACHE_PATH.exists():
        try:
            return json.loads(WZ_VERSION_CACHE_PATH.read_text()).get("latest")
        except Exception:
            return None
    return None


def save_wz_tag(tag: str) -> None:
    WZ_VERSION_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
    WZ_VERSION_CACHE_PATH.write_text(json.dumps({"latest": tag}))


def refresh_wz_version_if_stale(max_age_hours: float = 24) -> None:
    """Same silent best-effort pattern as refresh_versions_if_stale(), for
    wz's own 'new version available' advisory instead of Wazuh's."""
    if WZ_VERSION_CACHE_PATH.exists():
        age_hours = (time.time() - WZ_VERSION_CACHE_PATH.stat().st_mtime) / 3600
        if age_hours < max_age_hours:
            return
    try:
        tag = fetch_latest_wz_tag()
    except Exception:
        return
    if tag:
        save_wz_tag(tag)


def update_versions(console: Console) -> list[tuple[str, str]] | None:
    """Fetch fresh versions from GitHub, cache them, and return the new list."""
    console.print("[dim]Checking github.com/wazuh/wazuh for new releases...[/dim]")
    try:
        versions = fetch_latest_versions()
    except (urllib.error.URLError, TimeoutError, Exception) as e:
        console.print(f"[red]Could not reach GitHub: {e}[/red]")
        return None
    if not versions:
        console.print("[yellow]No releases found.[/yellow]")
        return None
    save_versions(versions)
    console.print(f"[green]Updated — {len(versions)} versions cached.[/green]")
    for v, note in versions:
        suffix = f"  [dim]({note})[/dim]" if note else ""
        console.print(f"  {v}{suffix}")
    return versions
