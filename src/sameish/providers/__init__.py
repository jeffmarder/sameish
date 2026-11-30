"""Package providers."""

from __future__ import annotations

from typing import Any

BIN_DIRS = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/")
APP_DIR = "/usr/share/applications/"


def index_path(index: dict[str, dict[str, Any]], pkg: str, path: str) -> None:
    """Record executables, desktop app ids and package-manager files owned by pkg."""
    from ..repo import PM_PATHS

    for prefixes in PM_PATHS.values():
        if path.startswith(prefixes) and not path.endswith("/"):
            paths = index.setdefault(pkg, {}).setdefault("pm_paths", set())
            if len(paths) < 3:
                paths.add(path)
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
        if entry.get("pm_paths"):
            out[name]["pm_paths"] = sorted(entry["pm_paths"])
    return out


def mark_distro_specific(resources, family: str, index: dict[str, dict[str, Any]],
                         depends: dict[str, list[str]]) -> None:
    """Attach distribution-specific evidence to chosen packages."""
    from ..repo import distro_signals

    for r in resources:
        if r.kind != "package":
            continue
        name = r.attrs.get("name") or r.id
        reasons = distro_signals(family, name, r.attrs.get("description", ""), depends.get(name, []),
                                 index.get(name, {}).get("pm_paths", []))
        if reasons:
            r.attrs["distro_specific"] = reasons
