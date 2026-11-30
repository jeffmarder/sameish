"""Package providers."""

from __future__ import annotations

from typing import Any

BIN_DIRS = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/")
APP_DIR = "/usr/share/applications/"


def index_path(index: dict[str, dict[str, Any]], pkg: str, path: str) -> None:
    """Record executables and desktop app ids owned by pkg."""
    for d in BIN_DIRS:
        if path.startswith(d) and "/" not in path[len(d):] and len(path) > len(d):
            index.setdefault(pkg, {}).setdefault("bins", set()).add(path[len(d):])
            return
    if path.startswith(APP_DIR) and path.endswith(".desktop") and "/" not in path[len(APP_DIR):]:
        index.setdefault(pkg, {}).setdefault("apps", set()).add(path[len(APP_DIR):])


def finish_index(index: dict[str, dict[str, Any]], urls: dict[str, str]) -> dict[str, dict[str, Any]]:
    out = {}
    for name in set(index) | set(urls):
        entry = index.get(name, {})
        out[name] = {
            "url": urls.get(name, ""),
            "bins": sorted(entry.get("bins", ())),
            "apps": sorted(entry.get("apps", ())),
        }
    return out
