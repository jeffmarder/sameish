"""Refine classifications using install history (who asked for this, who wrote that)."""

from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path

from .etcscan import mtime_iso
from .model import Classification, Coverage, Resource
from .providers.pacmanlog import History

C = Classification


def _when(c) -> str:
    return c.start.date().isoformat()


def apply_package_provenance(resources: list[Resource], history: History) -> Coverage:
    requested = history.requested_on_live_system()
    first = history.first_installed_by()
    by_installer = history.named_by_installer()
    counts = {"requested_after_install": 0, "from_installer": 0, "installed_by_other_command": 0, "no_history": 0}

    for r in resources:
        if r.kind != "package" or r.status != "explicit":
            continue
        name = r.id
        if name in requested:
            c = requested[name]
            counts["requested_after_install"] += 1
            r.attrs["requested"] = c.start.isoformat()
            r.evidence.append(f"you requested it on {_when(c)}: `{c.short()}`")
            continue
        origin = by_installer.get(name) or first.get(name)
        if origin is not None and origin.installer:
            counts["from_installer"] += 1
            r.classification = C.BASELINE
            r.attrs["installer_step"] = origin.index
            r.attrs["installer_targets"] = " ".join(origin.targets)
            r.evidence.append(
                f"installed by the installer on {_when(origin)} (step requesting: {' '.join(origin.targets)})"
            )
        elif origin is not None:
            counts["installed_by_other_command"] += 1
            r.attrs["requested"] = origin.start.isoformat()
            r.evidence.append(
                f"installed by `{origin.short()}` on {_when(origin)} without being named (group or provider?)"
            )
        else:
            counts["no_history"] += 1
            r.evidence.append("no install record in pacman.log")

    notes = []
    if not history.starts_with_installation:
        notes.append("pacman.log does not begin with an installer run; installation packages may be counted as yours")
    if history.first_entry:
        notes.append(f"pacman.log history begins {history.first_entry.date().isoformat()}")
    return Coverage("package-history", counts, notes)


def _resource_mtime(r: Resource, root: Path) -> datetime | None:
    value = r.attrs.get("modified")
    if value is None and r.provider == "pacman" and r.kind == "config-file":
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
            r.classification == C.SELECTED and r.provider == "pacman" and r.status == "modified"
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
            if r.provider == "pacman":
                note += "; earlier edits of yours may also be present"
            r.evidence.append(note)
        else:
            counts["modified_independently"] += 1
            r.evidence.append(f"{what} modified {mtime.date().isoformat()}, outside any pacman activity")
    notes = [
        "file times are matched to pacman command windows; an edit you made during a pacman run, "
        "or a daemon writing its own state, can be misattributed",
    ]
    return Coverage("file-history", counts, notes)
