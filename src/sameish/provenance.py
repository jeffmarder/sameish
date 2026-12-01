"""Refine classifications using install history (who asked for this, who wrote that)."""

from __future__ import annotations

import json
import os
import re
from datetime import datetime
from pathlib import Path

from .etcscan import mtime_iso
from .model import Classification, Coverage, Resource
from .providers.pacmanlog import History

C = Classification


def _when(c) -> str:
    return c.start.date().isoformat()


ARCHINSTALL_CONFIG = "var/log/archinstall/user_configuration.json"
MAX_CONFIG_BYTES = 1_000_000


def read_installer_selections(root: Path) -> tuple[set[str], str | None]:
    """Packages a user picked in the installer, if the installer saved them.

    archinstall can leave user_configuration.json with a top-level "packages" list
    (its "additional packages" menu). Format not validated against every release;
    anything unexpected is ignored rather than guessed at.
    """
    path = root / ARCHINSTALL_CONFIG
    try:
        if path.stat().st_size > MAX_CONFIG_BYTES:
            return set(), f"{'/' + ARCHINSTALL_CONFIG} ignored: larger than expected"
        data = json.loads(path.read_text(errors="replace"))
    except FileNotFoundError:
        return set(), None
    except (OSError, ValueError) as exc:
        return set(), f"{'/' + ARCHINSTALL_CONFIG} unreadable: {exc}"
    packages = data.get("packages") if isinstance(data, dict) else None
    if not isinstance(packages, list):
        return set(), f"{'/' + ARCHINSTALL_CONFIG} has no package list"
    return {p for p in packages if isinstance(p, str) and p}, None


def apply_package_provenance(
    resources: list[Resource], history: History, installer_selected: set[str] = frozenset()
) -> Coverage:
    requested = history.requested_on_live_system()
    first = history.first_installed_by()
    by_installer = history.named_by_installer()
    counts = {"requested_after_install": 0, "picked_in_installer": 0, "from_installer": 0, "installed_by_other_command": 0, "no_history": 0}

    for r in resources:
        if r.kind != "package" or r.status not in ("explicit", "unknown"):
            continue
        name = r.attrs.get("name") or r.id  # history records plain names (no ".i686")
        if r.status == "unknown":
            origin = first.get(name)
            if origin is not None and origin.installer:
                counts["from_installer"] += 1
                r.classification = C.BASELINE
                r.attrs["installer_step"] = origin.index
                r.attrs["installer_targets"] = " ".join(origin.targets) or origin.short(120)
                r.evidence.append(f"installed by the installer on {_when(origin)}; no install reason recorded")
            continue
        if name in requested:
            c = requested[name]
            counts["requested_after_install"] += 1
            r.attrs["requested"] = c.start.isoformat()
            r.evidence.append(f"you requested it on {_when(c)}: `{c.short()}`")
            continue
        origin = by_installer.get(name) or first.get(name)
        if origin is not None and origin.installer and name in installer_selected:
            counts["picked_in_installer"] += 1
            r.attrs["requested"] = origin.start.isoformat()
            r.evidence.append(
                f"you picked it as an additional package in the installer on {_when(origin)} "
                "(archinstall user_configuration.json)"
            )
        elif origin is not None and origin.installer:
            counts["from_installer"] += 1
            r.classification = C.BASELINE
            r.attrs["installer_step"] = origin.index
            r.attrs["installer_targets"] = " ".join(origin.targets)
            r.evidence.append(
                f"installed by the installer on {_when(origin)} (step requesting: {' '.join(origin.targets)})"
            )
        elif origin is not None and not origin.requests:
            counts["installed_automatically"] = counts.get("installed_automatically", 0) + 1
            r.classification = C.GENERATED
            r.evidence.append(
                f"installed automatically by `{origin.short()}` on {_when(origin)} (e.g. a new kernel), not requested"
            )
        elif origin is not None:
            counts["installed_by_other_command"] += 1
            r.attrs["requested"] = origin.start.isoformat()
            r.evidence.append(
                f"installed by `{origin.short()}` on {_when(origin)} without being named (group or provider?)"
            )
        else:
            counts["no_history"] += 1
            r.evidence.append("no install record in the package manager's history")

    notes = []
    if not history.starts_with_installation:
        notes.append("package history does not begin with an installer run; installation packages may be counted as yours")
    if history.first_entry:
        notes.append(f"package history begins {history.first_entry.date().isoformat()}")
    return Coverage("package-history", counts, notes)


def _resource_mtime(r: Resource, root: Path) -> datetime | None:
    value = r.attrs.get("modified")
    if value is None and r.provider in ("pacman", "rpm") and r.kind == "config-file":
        try:
            value = mtime_iso(os.lstat(root / r.id.lstrip("/")).st_mtime)
        except OSError:
            return None
        r.attrs["modified"] = value
    return datetime.fromisoformat(value) if value else None


def apply_file_provenance(resources: list[Resource], history: History, root: Path) -> Coverage:
    counts = {"written_by_installer": 0, "written_by_package_tooling": 0, "modified_independently": 0, "no_time": 0}
    for r in resources:
        if r.kind == "package":
            continue
        changeable = (r.classification == C.CANDIDATE) or (
            r.classification == C.SELECTED and r.provider in ("pacman", "rpm") and r.status == "modified"
        )
        if not changeable:
            continue
        mtime = _resource_mtime(r, root)
        if mtime is None:
            counts["no_time"] += 1
            continue
        origin, cmd = history.file_origin(mtime)
        what = "newest entry" if r.kind == "config-dir" else "last"
        if origin == "installer":
            counts["written_by_installer"] += 1
            r.classification = C.BASELINE
            r.evidence.append(f"{what} written during installation ({mtime.date().isoformat()})")
        elif origin == "package-tooling":
            counts["written_by_package_tooling"] += 1
            r.classification = C.GENERATED
            r.attrs["written_by"] = cmd.raw if cmd else None
            note = f"{what} written while `{cmd.short()}` ran (package scripts or hooks)"
            if r.provider in ("pacman", "rpm"):
                note += "; earlier edits of yours may also be present"
            r.evidence.append(note)
        else:
            counts["modified_independently"] += 1
            r.evidence.append(f"{what} modified {mtime.date().isoformat()}, outside any pacman activity")
    notes = [
        "file times are matched to package manager transactions; an edit you made during a transaction, "
        "or a daemon writing its own state, can be misattributed",
    ]
    return Coverage("file-history", counts, notes)


_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
MAX_EVENTS = 400  # most recent package events kept in an inventory
MAX_EVENT_NAMES = 40


def package_events(history: History) -> dict:
    """What the user did with packages on the live system, newest last: the raw material of the diary.

    An install event names the packages a command asked for and actually installed (not upgrades,
    reinstalls or dependencies); a removal names what was asked to be removed. Installer runs are left out:
    they are the starting point, not something the user did later."""
    from .machine import SAFE_NAME

    events = []
    for c in history.commands:
        # Old pacman logs (before 2019) have no time zone: such times can't be placed on a timeline.
        if c.installer or c.start.tzinfo is None:
            continue
        if c.operation == "remove":
            gone = set(c.removed)
            names = [n for n in c.targets if n in gone] or list(c.removed)
            action, total = "remove", len(c.removed)
        elif c.requests and c.operation in ("sync", "upgrade"):
            new = set(c.installed)
            names = [n for n in dict.fromkeys(c.targets) if n in new]
            action, total = "install", len(c.installed)
        else:
            continue
        # Only plain package names: an odd entry must never make the inventory fail validation.
        names = [n for n in names if len(n) <= 200 and SAFE_NAME.match(n)]
        if not names:
            continue
        command = c.short(120)
        events.append({"at": c.start.isoformat(), "action": action, "names": names[:MAX_EVENT_NAMES],
                       "others": max(0, total - len(names)), "command": "" if _CONTROL.search(command) else command})
    first = history.first_entry
    return {"begins": first.isoformat() if first is not None and first.tzinfo is not None else None,
            "events": events[-MAX_EVENTS:]}
