from __future__ import annotations

# Wazuh release versions offered in the version picker, newest first.
# Source: https://documentation.wazuh.com/current/release-notes/index.html (checked 2026-11-12)
WAZUH_VERSIONS: list[tuple[str, str]] = [
    ("4.14.10", "latest stable"),
    ("4.14.9", ""),
    ("4.14.8", ""),
    ("4.13.1", ""),
    ("4.12.0", ""),
    ("5.0.0-rc1", "release candidate — not for production"),
]

OTHER_VERSION_LABEL = "Other / staging build (enter manually)"
