"""Snapshots: a machine saved to one file, so it can still be compared with and copied from after
it's gone (a reinstall, a new SSD, a dead laptop).

A snapshot is broad on purpose; restoring from it is where you're selective. It holds the machine's
inventory, the contents of every home setting Sameish found (including machine-specific ones such as
the monitor layout, and the Stow directory itself), the /etc files you changed or added, and all
GSettings values. Files are read the same way a peer's files are read for copying: secrets refused,
files containing a private key never copied, size limits. It is written 0600 and is a read-only
machine afterwards: you can review against it and copy from it, never change it. `sameish unpack`
lists everything in it and prints any single file, for what Sameish can't restore by itself yet.

Never in a snapshot: secrets (keys, credentials, password stores, browser and app profiles, command
history), generated files and caches, app data. `sameish snapshot` says so when it writes one.

A snapshot file is untrusted when it's read back (it may have been copied around or edited), so it
is validated like peer data, and its files are only ever recreated inside a private temporary
directory, at canonical paths.
"""

from __future__ import annotations

import atexit
import base64
import binascii
import gzip
import json
import os
import shutil
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import re
import stat

from .compare import InventoryError, validate
from .content import ContentError, canonical_home_id
from .machine import PRIVATE_KEY, RAW_FILE_LIMIT, LocalMachine, Machine, _safe_rel, fingerprint_bytes

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")

SCHEMA = "sameish.snapshot/1"
SUFFIX = ".sameish"
MAX_CONTENT = 512 * 1024 * 1024  # file contents captured, in total
MAX_FILE = 16 * 1024 * 1024 * 4 // 3  # base64 of one file (above machine.RAW_FILE_LIMIT, with margin)
MAX_COMPRESSED_READ = 2 * 1024 * 1024 * 1024  # decompressed bytes read back, at most
GZIP_MAGIC = b"\x1f\x8b"

NOT_INCLUDED = [
    "secrets: SSH and GPG keys, credentials, password stores, browser and app profiles, command history, "
    "and any file containing a private key",
    "caches, logs and other generated files",
    "app data under ~/.local/share (except ~/.local/bin and Flatpak overrides), and Flatpak app data in ~/.var",
    "programs you installed by hand in ~/.local/bin (their names are kept; scripts are kept in full)",
    "saved network connections (Wi-Fi, VPN, WireGuard): their files hold passwords and keys, so you'll "
    "add your networks again after restoring",
    "/etc changes outside the places people configure (listed by name: `sameish unpack FILE`)",
    "/etc files only root can read, unless you use --sudo",
]
SKIPPED_CLASSES = {"sensitive", "generated"}
SNAPSHOT_KINDS = ("config-file", "config-dir", "symlink")
MAX_ETC_FILES = 5000


def setting_ids(inventory: dict[str, Any]) -> list[str]:
    """Every home setting in the inventory except secrets and generated files: more than a comparison
    looks at (machine-specific files, the Stow directory), because a snapshot is the last copy."""
    return sorted(r["id"] for r in inventory.get("resources", [])
                  if r.get("scope") == "user" and r.get("kind") in SNAPSHOT_KINDS
                  and r.get("classification") not in SKIPPED_CLASSES and canonical_home_id(r.get("id")))


def etc_ids(inventory: dict[str, Any]) -> list[str]:
    """The /etc files and directories the inventory found you changed or added."""
    return sorted(r["id"] for r in inventory.get("resources", [])
                  if r.get("scope") == "system" and r.get("kind") in (*SNAPSHOT_KINDS, "service-link")
                  and r.get("classification") not in SKIPPED_CLASSES and canonical_etc_path(r.get("id")))


def canonical_etc_path(path: Any) -> bool:
    return (isinstance(path, str) and path.startswith("/etc/") and not _CONTROL.search(path)
            and all(part not in ("", ".", "..") for part in path[5:].split("/")))


ROOT_ONLY = "only root can read it"


def needs_root(etc: dict[str, Any]) -> list[str]:
    """/etc entries with something only root could read."""
    return sorted(p for p, e in etc.items() if any(f.get("skipped") == ROOT_ONLY for f in e["files"].values()))


def read_etc_as_root(paths: list[str]) -> dict[str, Any]:
    """Read /etc paths with sudo, through `sameish _read_etc` (read-only, same exclusions). sudo asks for
    the password on the terminal; if it's declined, nothing more is captured."""
    import subprocess
    import sys

    r = subprocess.run(["sudo", "--", sys.executable, "-m", "sameish", "_read_etc"],
                       input=json.dumps({"paths": paths}), capture_output=True, text=True, check=False)
    if r.returncode != 0:
        raise ContentError(f"sudo read of /etc failed: {r.stderr.strip()[-300:] or r.returncode}")
    data = json.loads(r.stdout)
    if not isinstance(data, dict):
        raise ContentError("unexpected answer from the /etc reader")
    return {p: e for p, e in data.items() if p in paths and isinstance(e, dict)}  # checked again on read-back


def capture(inventory: dict[str, Any], machine: Machine, root_reader=None) -> dict[str, Any]:
    """Read everything a later comparison could need to copy from this machine."""
    from .machine import read_raw

    settings: dict[str, Any] = {}
    notes: list[str] = []
    total = 0
    local = isinstance(machine, LocalMachine)
    for ident in setting_ids(inventory):
        # This machine's own snapshot keeps machine-specific files too; secrets are refused regardless.
        raw = (read_raw([ident], machine.home, machine_ok=True) if local else machine.read_raw([ident])).get(ident) \
            or {"kind": "error", "error": "no answer"}
        if raw.get("kind") in ("error", "missing"):
            notes.append(f"{ident}: not captured ({raw.get('error') or 'gone while reading'})")
            continue
        files: dict[str, Any] = {}
        for rel, f in sorted(raw.get("files", {}).items()):
            if "b64" not in f:
                files[rel] = {"skipped": str(f.get("skipped") or "not readable")}
                notes.append(f"{ident}{'/' + rel if rel else ''}: not captured ({files[rel]['skipped']})")
                continue
            total += len(f["b64"]) * 3 // 4
            if total > MAX_CONTENT:
                files[rel] = {"skipped": "the snapshot reached its size limit"}
                notes.append(f"{ident}{'/' + rel if rel else ''}: not captured (size limit reached)")
                continue
            files[rel] = {"b64": f["b64"], "mode": f.get("mode", 0o644), "fp": f["fp"]}
        settings[ident] = {"kind": raw["kind"], "files": files}
    dconf: dict[str, dict[str, str]] = {}
    paths = sorted(r["id"] for r in inventory.get("resources", []) if r.get("kind") == "dconf-dir")
    if paths:
        answers = machine.probe([{"kind": "dconf-read", "path": p} for p in paths])
        for path, a in zip(paths, answers, strict=False):
            if isinstance(a, dict) and a.get("ok") and isinstance(a.get("values"), dict):
                dconf[path] = a["values"]
            else:
                notes.append(f"GSettings {path}: not captured ({(a or {}).get('error', 'no answer')})")
    etc = read_etc(etc_ids(inventory), machine.root) if local else {}
    if root_reader is not None and needs_root(etc):
        try:
            etc.update(root_reader(needs_root(etc)))
        except (ContentError, OSError, ValueError) as exc:
            notes.append(f"/etc files only root can read: not captured ({exc})")
    for path, entry in etc.items():
        for rel, f in entry["files"].items():
            if "skipped" in f:
                where = f"{path}/{rel}" if rel and rel != UNREADABLE_DIR else path
                notes.append(f"{where}: not captured ({f['skipped']})")
    return {"schema": SCHEMA, "created": datetime.now(UTC).isoformat(timespec="seconds"),
            "inventory": inventory, "settings": settings, "dconf": dconf, "etc": etc, "notes": notes}


def _etc_excluded(path: str, is_dir: bool) -> str | None:
    """Why an /etc path must never be captured (a secret or generated), checked for every file."""
    from .model import Classification as C
    from .rules import classify

    rule = classify(path, is_dir)
    if rule is not None and rule.classification in (C.SENSITIVE, C.GENERATED):
        return f"excluded: {rule.reason}"
    return None


_URL_PASSWORD = re.compile(rb"[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@")


def _etc_file(p: Path, st: os.stat_result) -> dict[str, Any]:
    if stat.S_ISLNK(st.st_mode):
        return {"link": os.readlink(p)}
    if not stat.S_ISREG(st.st_mode):
        return {"skipped": "not a regular file"}
    if st.st_size > RAW_FILE_LIMIT:
        return {"skipped": "too large"}
    try:
        data = p.read_bytes()
    except PermissionError:
        return {"skipped": ROOT_ONLY}
    if PRIVATE_KEY.search(data):
        return {"skipped": "contains a private key; never copied"}
    if _URL_PASSWORD.search(data):  # e.g. a CUPS DeviceURI like smb://user:password@host/printer
        return {"skipped": "contains a password in a URL; never copied"}
    return {"b64": base64.b64encode(data).decode(), "mode": stat.S_IMODE(st.st_mode), "fp": fingerprint_bytes(data)}


def read_etc(paths: list[str], root: Path) -> dict[str, Any]:
    """Contents of /etc files in the places people configure (rules.ETC_CONFIGURED), as this user can
    read them, never following symlinks or leaving the filesystem. Other files aren't read at all.
    Kept in the snapshot for later: Sameish doesn't restore /etc by itself yet."""
    from .rules import etc_category, etc_may_hold_configured

    out: dict[str, Any] = {}
    count = 0
    for path in paths:
        p = root / path.lstrip("/")
        if not canonical_etc_path(path):
            continue
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if not stat.S_ISDIR(st.st_mode):
            if etc_category(path) is None:
                continue
            why = _etc_excluded(path, False)
            out[path] = {"kind": "file", "files": {"": {"skipped": why} if why else _etc_file(p, st)}}
            count += 1
            continue
        if not etc_may_hold_configured(path):
            continue
        if why := _etc_excluded(path, True):
            out[path] = {"kind": "dir", "files": {UNREADABLE_DIR: {"skipped": why}}}
            continue
        files: dict[str, Any] = {}
        stack = [(p, "")]
        while stack and count < MAX_ETC_FILES:
            cur, prefix = stack.pop()
            try:
                entries = sorted(os.scandir(cur), key=lambda e: e.name)
            except OSError:
                files[prefix.rstrip("/") or UNREADABLE_DIR] = {"skipped": ROOT_ONLY}
                continue
            for e in entries:
                est = e.stat(follow_symlinks=False)
                rel = f"{prefix}{e.name}"
                why = _etc_excluded(f"{path}/{rel}", stat.S_ISDIR(est.st_mode))
                if why:  # e.g. NetworkManager/system-connections inside an inventoried directory
                    if etc_may_hold_configured(f"{path}/{rel}") or etc_category(f"{path}/{rel}"):
                        files[rel] = {"skipped": why}
                    continue
                if stat.S_ISDIR(est.st_mode):
                    if est.st_dev == st.st_dev and etc_may_hold_configured(f"{path}/{rel}"):
                        stack.append((Path(e.path), f"{rel}/"))
                    continue
                if etc_category(f"{path}/{rel}") is None:
                    continue
                files[rel] = _etc_file(Path(e.path), est)
                count += 1
        if files:
            out[path] = {"kind": "dir", "files": files}
    return out


def write(path: Path, snap: dict[str, Any]) -> None:
    """Write a snapshot that is private (0600) from the moment it exists. Never overwrites."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as gz:
        gz.write(json.dumps(snap, separators=(",", ":")).encode())


def is_snapshot(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(2) == GZIP_MAGIC
    except OSError:
        return False


def read(path: Path) -> dict[str, Any]:
    try:
        with gzip.open(path, "rb") as f:
            data = f.read(MAX_COMPRESSED_READ + 1)
        if len(data) > MAX_COMPRESSED_READ:
            raise InventoryError(f"{path}: snapshot larger than expected")
        snap = json.loads(data)
    except (OSError, EOFError, ValueError, RecursionError) as exc:
        raise InventoryError(f"{path}: not a readable snapshot ({exc})") from None
    return validate_snapshot(snap, str(path))


UNREADABLE_DIR = "."  # files key meaning "the directory itself couldn't be read" (content-free)


def _valid_entry(entry: Any, links_ok: bool) -> bool:
    files = entry.get("files") if isinstance(entry, dict) else None
    if not isinstance(files, dict) or entry.get("kind") not in ("file", "dir"):
        return False
    if entry["kind"] == "file" and set(files) - {""}:
        return False
    for rel, f in files.items():
        if not isinstance(rel, str) or not isinstance(f, dict):
            return False
        if entry["kind"] == "dir" and rel == UNREADABLE_DIR and set(f) == {"skipped"}:
            continue  # nothing to read or write: only says why the directory is missing
        if not (rel == "" if entry["kind"] == "file" else rel != "" and _safe_rel(rel)):
            return False
        if not (_valid_file(f) or (links_ok and _valid_link(f))):
            return False
    return True


def validate_snapshot(snap: Any, label: str) -> dict[str, Any]:
    """Check a snapshot read back from disk. The structure and inventory must be sound or nothing is
    used; a malformed single entry is dropped (and listed in snap["dropped"]) rather than losing the
    whole snapshot, which may be the last copy of a machine. A dropped entry is never read or written."""
    from .providers import dconf as dc

    if not isinstance(snap, dict) or snap.get("schema") != SCHEMA:
        found = snap.get("schema") if isinstance(snap, dict) else None
        raise InventoryError(f"{label}: not a snapshot this version can read (schema {found!r}, expected {SCHEMA})")
    inventory = validate(snap.get("inventory"), label)
    settings, dconf, notes, etc = snap.get("settings"), snap.get("dconf"), snap.get("notes", []), snap.get("etc", {})
    if not isinstance(settings, dict) or not isinstance(dconf, dict) or not isinstance(etc, dict) \
            or not isinstance(notes, list) or not all(isinstance(n, str) for n in notes) \
            or not isinstance(snap.get("created"), str):
        raise InventoryError(f"{label}: malformed snapshot")
    dropped: list[str] = []
    expected, expected_etc = set(setting_ids(inventory)), set(etc_ids(inventory))
    for ident in list(settings):
        if not (canonical_home_id(ident) and ident in expected and _valid_entry(settings[ident], links_ok=False)):
            dropped.append(str(ident)[:200])
            del settings[ident]
    for path in list(etc):
        if not (canonical_etc_path(path) and path in expected_etc and _valid_entry(etc[path], links_ok=True)):
            dropped.append(str(path)[:200])
            del etc[path]
    for path in list(dconf):
        values = dconf[path]
        if not (dc.valid_dir(path) and isinstance(values, dict)
                and all(dc.valid_key(k) and isinstance(v, str) and len(v) <= 65536 for k, v in values.items())):
            dropped.append(f"GSettings {str(path)[:200]}")
            del dconf[path]
    snap["etc"] = etc
    snap["dropped"] = dropped
    return snap


def _valid_link(f: dict[str, Any]) -> bool:
    return set(f) == {"link"} and isinstance(f["link"], str) and len(f["link"]) <= 4096


def _valid_file(f: dict[str, Any]) -> bool:
    if set(f) == {"skipped"}:
        return isinstance(f["skipped"], str)
    if set(f) != {"b64", "mode", "fp"} or not isinstance(f["b64"], str) or len(f["b64"]) > MAX_FILE:
        return False
    if type(f["mode"]) is not int or not 0 <= f["mode"] <= 0o777 or not isinstance(f["fp"], str):
        return False
    try:
        data = base64.b64decode(f["b64"], validate=True)
    except (binascii.Error, ValueError):
        return False
    return fingerprint_bytes(data) == f["fp"]  # the content is what the snapshot says it is


class SnapshotMachine(Machine):
    """A machine that exists only as a snapshot: it can be read and copied from, never changed."""

    writable = False

    def __init__(self, snap: dict[str, Any], label: str) -> None:
        self.snap = snap
        self.label = label
        self._home: Path | None = None
        host = snap["inventory"].get("host", {})
        self.os = host.get("os") or {}

    def home(self) -> Path:
        """The snapshot's settings recreated in a private temporary directory, so the same code that
        reads a live home (redaction, key parsing, exclusions) reads the snapshot."""
        if self._home is None:
            runtime = os.environ.get("XDG_RUNTIME_DIR")
            home = Path(tempfile.mkdtemp(prefix="sameish-snapshot-",  # mkdtemp: 0700
                                         dir=runtime if runtime and os.path.isdir(runtime) else None))
            atexit.register(shutil.rmtree, home, True)
            for ident, entry in self.snap["settings"].items():
                for rel, f in entry["files"].items():
                    if "b64" not in f:
                        continue
                    target = home / ident[2:] / rel if rel else home / ident[2:]
                    # Validated ids and paths can't leave the directory; check anyway, before writing.
                    if not target.resolve().is_relative_to(home.resolve()):
                        raise ContentError(f"{ident}: path outside the snapshot")
                    try:
                        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                    except OSError:
                        continue  # overlapping entries: the file isn't offered, so copying it fails closed
                    with os.fdopen(fd, "wb") as out:
                        out.write(base64.b64decode(f["b64"]))
            self._home = home
        return self._home

    def probe(self, requests, refresh_metadata=False):
        from .osinfo import is_arch_like, is_fedora_like

        out = []
        for req in requests:
            kind = req.get("kind") if isinstance(req, dict) else None
            if kind == "os":
                fam = "arch" if is_arch_like(self.os) else "fedora" if is_fedora_like(self.os) else "other"
                out.append({"family": fam, "id": self.os.get("ID"), "tools": {}})
            elif kind == "dconf-read":
                values = self.snap["dconf"].get(req.get("path"))
                out.append({"ok": True, "values": values} if values is not None
                           else {"ok": False, "error": "not in the snapshot"})
            else:
                out.append({"ok": False, "exists": False, "error": "a snapshot can't answer that"})
        return out

    def read_raw(self, ids):
        from .machine import read_raw
        out = read_raw(ids, self.home())
        for ident, entry in out.items():  # the files' original modes, not the private copies'
            for rel, f in entry.get("files", {}).items():
                orig = self.snap["settings"].get(ident, {}).get("files", {}).get(rel, {})
                if "mode" in f and "mode" in orig:
                    f["mode"] = orig["mode"]
        return out

    def read_setting(self, ident):
        from .content import read_setting
        try:
            return read_setting(ident, self.home())
        except ContentError as exc:
            return {"id": ident, "error": str(exc)}

    def write_files(self, ops):
        return [{"ok": False, "error": "a snapshot can't be changed"} for _ in ops]

    def run_interactive(self, argv, privileged):
        raise ContentError("a snapshot can't be changed")

    def unstow(self, stow_dir, package, links):
        return {"ok": False, "error": "a snapshot can't be changed"}

    def dconf_apply(self, path, changes):
        return {"ok": False, "error": "a snapshot can't be changed"}

    def home_path(self, rel):
        return rel or "."


_loaded: dict[str, tuple[dict[str, Any], SnapshotMachine]] = {}


def load(path: str) -> tuple[dict[str, Any], SnapshotMachine]:
    """(inventory, machine) for a snapshot file, labelled "<hostname> snapshot" so it can't be
    mistaken for the live machine, even when the reinstalled machine has the same hostname."""
    key = str(Path(path).resolve())
    if key not in _loaded:
        snap = read(Path(path))
        if snap["dropped"]:
            import sys
            print(f"sameish: {path}: {len(snap['dropped'])} malformed entr{'y' if len(snap['dropped']) == 1 else 'ies'} "
                  f"left out: {', '.join(snap['dropped'][:10])}", file=sys.stderr)
        inv = snap["inventory"]
        label = f"{inv['host'].get('hostname') or 'machine'} snapshot"
        inv["host"]["hostname"] = label
        # Its own identity, so a machine can be compared with its own snapshot (before a reinstall) and
        # decisions about the snapshot never apply to the live machine, or the other way around.
        inv["host"]["machine_key"] = f"{inv['host'].get('machine_key') or 'unknown'}-snapshot"
        _loaded[key] = (inv, SnapshotMachine(snap, label))
    return _loaded[key]


def default_name(hostname: str) -> str:
    safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in hostname) or "machine"
    return f"{safe}-{datetime.now().date().isoformat()}{SUFFIX}"


def summary(snap: dict[str, Any]) -> list[str]:
    inv = snap["inventory"]
    count = {k: sum(1 for r in inv["resources"] if r["kind"] == k) for k in ("package", "flatpak-app")}
    chosen = sum(1 for r in inv["resources"] if r["kind"] == "package" and r.get("classification") == "selected")
    nfiles = sum(1 for e in snap["settings"].values() for f in e["files"].values() if "b64" in f)
    size = sum(len(f["b64"]) * 3 // 4 for e in snap["settings"].values() for f in e["files"].values() if "b64" in f)
    events = len((inv.get("history") or {}).get("events", []))
    return [
        f"{count['package']} packages ({chosen} chosen by you), {count['flatpak-app']} Flatpak apps",
        f"{len(snap['settings'])} settings: {nfiles} files, {size / 1024 / 1024:.1f} MB",
        f"{len(snap['dconf'])} GSettings directories",
        f"{sum(1 for e in snap.get('etc', {}).values() for f in e['files'].values() if 'skipped' not in f)} "
        f"/etc files you changed in the places people configure "
        f"({sum(1 for e in snap.get('etc', {}).values() for f in e['files'].values() if 'skipped' in f)} not captured)",
        f"{events} package history events",
    ]


def listing(snap: dict[str, Any]) -> list[str]:
    """Everything in a snapshot, one line per entry."""
    inv = snap["inventory"]
    lines = [f"Snapshot of {inv['host'].get('hostname')} ({(inv['host'].get('os') or {}).get('NAME', '?')}), "
             f"made {snap['created'][:16].replace('T', ' ')} UTC", *("  " + s for s in summary(snap)), ""]

    def entries(title: str, group: dict[str, Any]) -> None:
        if not group:
            return
        lines.append(title)
        for ident, entry in sorted(group.items()):
            kept = sum(1 for f in entry["files"].values() if "skipped" not in f)
            note = "" if entry["kind"] == "file" else f"/  ({kept} file{'s' if kept != 1 else ''})"
            skipped = sum(1 for f in entry["files"].values() if "skipped" in f)
            lines.append(f"  {ident}{note}" + (f"  [{skipped} not captured]" if skipped else ""))
        lines.append("")

    from .rules import etc_category

    entries("Home settings:", snap["settings"])
    etc = snap.get("etc", {})
    by_category: dict[str, dict[str, Any]] = {}
    for path, entry in etc.items():
        cat = etc_category(path) or etc_category(path + "/x") or "Other"
        by_category.setdefault(cat, {})[path] = entry
    for cat in sorted(by_category):
        entries(f"/etc, {cat}:", by_category[cat])
    others = [p for p in etc_ids(inv) if p not in etc
              and not any(p.startswith(c + "/") or c.startswith(p + "/") for c in etc)]
    if others:
        lines.append(f"Other /etc changes, listed only ({len(others)}):")
        lines.extend(f"  {p}" for p in others)
        lines.append("")
    if snap["dconf"]:
        lines.append("GSettings:")
        lines.extend(f"  {p}  ({len(v)} value{'s' if len(v) != 1 else ''})" for p, v in sorted(snap["dconf"].items()))
        lines.append("")
    if snap["notes"]:
        lines.append(f"Not captured: {len(snap['notes'])} (shown when the snapshot was made)")
    return lines


def find_file(snap: dict[str, Any], path: str) -> bytes | str | None:
    """A file's bytes; or a description for a directory, a link or something not captured."""
    from .providers import dconf as dc

    if path in snap["dconf"]:
        return dc.as_text(snap["dconf"][path]).encode()
    for group in (snap["settings"], snap.get("etc", {})):
        for ident in sorted(group, key=len, reverse=True):  # the most specific entry
            entry = group[ident]
            if path == ident or path.rstrip("/") == ident:
                if entry["kind"] == "dir":
                    if UNREADABLE_DIR in entry["files"]:
                        return f"{ident} was not captured: {entry['files'][UNREADABLE_DIR]['skipped']}"
                    return "\n".join(f"{ident}/{rel}" for rel in sorted(entry["files"]))
                rel = ""
            elif path.startswith(ident + "/"):
                rel = path[len(ident) + 1:]
            else:
                continue
            f = entry["files"].get(rel)
            if f is None:
                inside = [r for r in entry["files"] if r.startswith(rel.rstrip("/") + "/")]
                return "\n".join(f"{ident}/{r}" for r in sorted(inside)) if inside else None
            if "link" in f:
                return f"{path} is a symlink to {f['link']}"
            if "skipped" in f:
                return f"{path} was not captured: {f['skipped']}"
            return base64.b64decode(f["b64"])
    return None


def serve_read_etc(payload: str) -> dict[str, Any]:
    """`sameish _read_etc` (run with sudo): read the requested /etc paths and nothing else. Only canonical
    /etc paths are read, secrets are skipped file by file, symlinks are never followed, nothing is written."""
    try:
        req = json.loads(payload)
    except ValueError:
        return {}
    paths = req.get("paths") if isinstance(req, dict) else None
    if not isinstance(paths, list):
        return {}
    wanted = [p for p in paths[:MAX_ETC_FILES] if canonical_etc_path(p)]
    return read_etc(wanted, Path("/"))
