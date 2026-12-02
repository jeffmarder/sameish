"""Bounded, read-only scan of /etc for files no package owns.

Never follows symlinks, never crosses filesystem or btrfs subvolume
boundaries, skips snapshot/VCS directory names, and never reads file
contents.
"""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass, field
from datetime import datetime, UTC
from pathlib import Path

from .model import Classification, Coverage, Resource
from .rules import SKIP_DIR_NAMES, classify

C = Classification

REVIEW_SUFFIXES = (".pacnew", ".pacsave")
# Portage writes a protected config file's new version beside it as ._cfg0000_NAME (dispatch-conf).
CFG_PENDING = re.compile(r"^\._cfg\d{4}_(.+)$")
DIR_COUNT_LIMIT = 10_000


@dataclass
class EtcScan:
    resources: list[Resource] = field(default_factory=list)
    coverage: Coverage = field(default_factory=lambda: Coverage("etc-scan"))


def scan_etc(root: Path, owned_files: set[str], owned_dirs: set[str]) -> EtcScan:
    """Scan root/etc. Paths in results are logical ("/etc/...") regardless of root."""
    scan = EtcScan()
    counts = {
        "entries": 0,
        "owned": 0,
        "unowned": 0,
        "review": 0,
        "unreadable_dirs": 0,
        "skipped_other_filesystem": 0,
        "skipped_by_name": 0,
        "special_files": 0,
        "generated_dirs_not_walked": 0,
    }
    scan.coverage.counts = counts
    etc = root / "etc"
    try:
        root_dev = os.lstat(etc).st_dev
    except OSError as exc:
        scan.coverage.notes.append(f"/etc not accessible: {exc.strerror}")
        return scan

    def logical(p: Path) -> str:
        return "/" + p.relative_to(root).as_posix()

    stack = [etc]
    while stack:
        current = stack.pop()
        try:
            entries = sorted(os.scandir(current), key=lambda e: e.name)
        except OSError as exc:
            counts["unreadable_dirs"] += 1
            scan.resources.append(_unreadable_dir(logical(current), exc))
            continue
        for entry in entries:
            counts["entries"] += 1
            path = Path(entry.path)
            lpath = logical(path)
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError as exc:
                scan.resources.append(_unreadable_dir(lpath, exc, kind="unknown"))
                continue

            if stat.S_ISDIR(st.st_mode):
                if entry.name in SKIP_DIR_NAMES:
                    counts["skipped_by_name"] += 1
                    scan.coverage.notes.append(f"skipped {lpath}/ (snapshot/VCS directory)")
                    continue
                if st.st_dev != root_dev:
                    counts["skipped_other_filesystem"] += 1
                    scan.coverage.notes.append(f"skipped {lpath}/ (separate filesystem or subvolume)")
                    continue
                if lpath + "/" in owned_dirs:
                    counts["owned"] += 1
                    rule = classify(lpath, is_dir=True)
                    if rule is not None and rule.classification == C.GENERATED:
                        counts["generated_dirs_not_walked"] += 1
                        scan.resources.append(_generated_dir(lpath, rule.reason, st))
                    else:
                        stack.append(path)
                elif is_enablement_dir(lpath):
                    stack.append(path)  # list each enabled unit, not the directory
                else:
                    counts["unowned"] += 1
                    scan.resources.append(_unowned_dir(path, lpath, root_dev))
                continue

            if lpath in owned_files:
                counts["owned"] += 1
                continue

            if stat.S_ISLNK(st.st_mode):
                counts["unowned"] += 1
                scan.resources.append(_unowned_symlink(path, lpath, st))
            elif stat.S_ISREG(st.st_mode):
                if lpath.endswith(REVIEW_SUFFIXES) or CFG_PENDING.match(entry.name):
                    counts["review"] += 1
                    scan.resources.append(_review_file(lpath, st))
                else:
                    counts["unowned"] += 1
                    scan.resources.append(_unowned_file(lpath, st))
            else:
                counts["special_files"] += 1

    scan.coverage.notes.sort()
    scan.coverage.notes.append("contents of unowned files are not read")
    return scan


SYSTEMD_DIRS = ("/etc/systemd/system/", "/etc/systemd/user/")


def is_enablement_dir(lpath: str) -> bool:
    parent, _, name = lpath.rpartition("/")
    return parent + "/" in SYSTEMD_DIRS and name.endswith((".wants", ".requires", ".upholds"))


def _is_unit_link(lpath: str) -> bool:
    parent = lpath.rpartition("/")[0]
    return parent + "/" in SYSTEMD_DIRS or is_enablement_dir(parent)


def mtime_iso(ts: float) -> str:
    return datetime.fromtimestamp(int(ts), UTC).isoformat()


def _apply_rule(path: str, is_dir: bool, default: Classification, evidence: list[str]) -> Classification:
    rule = classify(path, is_dir)
    if rule is None:
        return default
    evidence.append(f"rule: {rule.reason}")
    return rule.classification


def _mode(st: os.stat_result) -> str:
    return f"{stat.S_IMODE(st.st_mode):04o}"


def _unowned_file(lpath: str, st: os.stat_result) -> Resource:
    evidence = ["not owned by any installed package"]
    classification = _apply_rule(lpath, False, C.CANDIDATE, evidence)
    return Resource(
        kind="config-file",
        id=lpath,
        provider="fs",
        scope="system",
        classification=classification,
        status="unowned",
        evidence=evidence,
        attrs={"size": st.st_size, "mode": _mode(st), "modified": mtime_iso(st.st_mtime)},
    )


def _unowned_symlink(path: Path, lpath: str, st: os.stat_result) -> Resource:
    try:
        target = os.readlink(path)
    except OSError:
        target = None
    attrs = {"target": target, "modified": mtime_iso(st.st_mtime)}
    if _is_unit_link(lpath):
        parent, _, unit = lpath.rpartition("/")
        dirname = parent.rpartition("/")[2]
        scope = "user" if "/systemd/user" in parent else "system"
        if is_enablement_dir(parent):
            attrs.update(unit=unit, wanted_by=dirname.rsplit(".", 1)[0], unit_scope=scope)
            evidence = [f"enables {unit} for {attrs['wanted_by']} ({scope} units)"]
        else:
            attrs.update(unit=unit, unit_scope=scope)
            evidence = [f"unit alias or override link for {unit} ({scope} units)"]
        kind = "service-link"
    else:
        kind = "symlink"
        evidence = ["symlink not owned by any installed package (target not followed)"]
    classification = _apply_rule(lpath, False, C.CANDIDATE, evidence)
    return Resource(
        kind=kind,
        id=lpath,
        provider="fs",
        scope="system",
        classification=classification,
        status="unowned",
        evidence=evidence,
        attrs=attrs,
    )


def _generated_dir(lpath: str, reason: str, st: os.stat_result) -> Resource:
    return Resource(
        kind="config-dir",
        id=lpath,
        provider="fs",
        scope="system",
        classification=C.GENERATED,
        status="not-walked",
        evidence=[f"rule: {reason}", "contents not inspected"],
        attrs={"modified": mtime_iso(st.st_mtime)},
    )


def _review_file(lpath: str, st: os.stat_result) -> Resource:
    parent, _, name = lpath.rpartition("/")
    m = CFG_PENDING.match(name)
    if m:
        base, suffix = f"{parent}/{m.group(1)}", "cfg-pending"
        note = f"new packaged version of {base} awaiting merge (etc-update or dispatch-conf)"
    else:
        base, _, suffix = lpath.rpartition(".")
        note = (
            f"new packaged version of {base} awaiting merge"
            if suffix == "pacnew"
            else f"saved copy of {base} left after package removal or upgrade"
        )
    return Resource(
        kind="config-file",
        id=lpath,
        provider="fs",
        scope="system",
        classification=C.REVIEW,
        status=suffix,
        evidence=[note],
        attrs={"size": st.st_size, "for": base},
    )


def _unowned_dir(path: Path, lpath: str, root_dev: int) -> Resource:
    files, partial, newest = _count_files(path, root_dev)
    evidence = ["directory not owned by any installed package"]
    if partial:
        evidence.append("contents partially counted (unreadable, skipped, or over limit)")
    classification = _apply_rule(lpath, True, C.CANDIDATE, evidence)
    return Resource(
        kind="config-dir",
        id=lpath,
        provider="fs",
        scope="system",
        classification=classification,
        status="unowned",
        evidence=evidence,
        attrs={"files": files, "partial": partial, "modified": mtime_iso(newest) if newest else None},
    )


def _unreadable_dir(lpath: str, exc: OSError, kind: str = "directory") -> Resource:
    evidence = [f"could not read: {exc.strerror or exc}"]
    classification = _apply_rule(lpath, kind == "directory", C.UNKNOWN, evidence)
    if classification not in (C.SENSITIVE, C.GENERATED):
        classification = C.UNKNOWN
    return Resource(
        kind=kind,
        id=lpath,
        provider="fs",
        scope="system",
        classification=classification,
        status="unreadable",
        evidence=evidence,
    )


def _count_files(top: Path, root_dev: int) -> tuple[int, bool, float | None]:
    """Count entries below top (no link following, no device crossing); also newest mtime."""
    count, partial = 0, False
    newest: float | None = None
    try:
        newest = os.lstat(top).st_mtime
    except OSError:
        partial = True
    stack = [top]
    while stack:
        current = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError:
            partial = True
            continue
        for entry in entries:
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                partial = True
                continue
            newest = st.st_mtime if newest is None else max(newest, st.st_mtime)
            if stat.S_ISDIR(st.st_mode):
                if entry.name in SKIP_DIR_NAMES or st.st_dev != root_dev:
                    partial = True
                else:
                    stack.append(Path(entry.path))
            else:
                count += 1
                if count >= DIR_COUNT_LIMIT:
                    return count, True, newest
    return count, partial, newest
