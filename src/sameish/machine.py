"""Operations that run *on* a machine: read-only probes, raw file reads, guarded file writes.

The same functions run locally or on a peer through the SSH helper
(`sameish _machine`, with its request carried inside the helper archive so
stdin stays free). Commands that need a terminal (sudo prompts) are run by
`Machine.run_interactive`, never through the helper.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
from datetime import datetime, UTC
from pathlib import Path
from typing import Any

from .content import ContentError, _allowed
from .transport import SSH_HARDENING
from .homescan import DIGEST_SIZE_LIMIT, HOME_RULES
from .model import Classification
from .osinfo import family as os_family
from .osinfo import read_os_release
from .rules import classify
from .runner import LocalRunner, Runner

C = Classification
RAW_FILE_LIMIT = 4 * 1024 * 1024
RAW_TOTAL_LIMIT = 32 * 1024 * 1024
# Package, unit and Stow package names; never starting with "-" so they can't be read as options.
SAFE_NAME = re.compile(r"^[A-Za-z0-9@_+][A-Za-z0-9@._+:-]*\Z")
# A Gentoo package, category/name (PMS 3.1.1-3.1.2): never starting with "-" either.
SAFE_ATOM = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9+_.-]*/[A-Za-z0-9_][A-Za-z0-9+_-]*\Z")
PRIVATE_KEY = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")


def fingerprint_bytes(data: bytes) -> str:
    if len(data) > DIGEST_SIZE_LIMIT:
        return f"size:{len(data)}"
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _fingerprint_path(path: Path) -> str | None:
    """Current fingerprint of a regular file, None if absent. Matches homescan's fingerprints."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode):
        return "link:" + os.readlink(path)
    if st.st_size > DIGEST_SIZE_LIMIT:
        return f"size:{st.st_size}"
    return fingerprint_bytes(path.read_bytes())


def _excluded(ident: str, is_dir: bool) -> bool:
    rule = classify(ident, is_dir, HOME_RULES)
    return rule is not None and rule.classification in (C.SENSITIVE, C.GENERATED, C.MACHINE)


def _safe_rel(rel: str) -> bool:
    return rel == "" or (all(p not in ("", ".", "..") for p in rel.split("/"))
                         and not re.search(r"[\x00-\x1f\x7f-\x9f]", rel))


def _file_mode(requested: Any, existing: os.stat_result | None) -> int:
    """Keep an existing file's mode. New files never get setuid/setgid/sticky or group/other
    write bits from a peer, and are always owner read/write."""
    if existing is not None:
        return stat.S_IMODE(existing.st_mode)
    try:
        mode = int(requested) if requested is not None else 0o644
    except (TypeError, ValueError):
        mode = 0o644
    return (mode & 0o755) | 0o600


def private_dir(path: Path, top: Path) -> None:
    """Create path (and its parents below top) with mode 0700."""
    for d in [*reversed(path.relative_to(top).parents), path.relative_to(top)]:
        full = top / d
        if not full.exists():
            full.mkdir(mode=0o700)
            os.chmod(full, 0o700)


def _no_symlink_parents(home: Path, path: Path) -> bool:
    """True if no existing component between home and path's parent is a symlink."""
    cur = home
    for part in path.relative_to(home).parts[:-1]:
        cur = cur / part
        try:
            if stat.S_ISLNK(os.lstat(cur).st_mode):
                return False
        except FileNotFoundError:
            return True
    return True


# --- raw reads ----------------------------------------------------------------------------


def read_raw(ids: list[str], home: Path, machine_ok: bool = False) -> dict[str, Any]:
    """Unredacted content for copying, following only verified Stow links. Each file records
    where it really lives ("path"), which is where a write to it must go. machine_ok also reads
    machine-specific files (for a snapshot of this machine, never for copying elsewhere)."""
    from .content import walk_setting

    out: dict[str, Any] = {}
    total = 0
    for ident in ids:
        try:
            files: dict[str, Any] = {}
            is_dir = False
            for rel, p, pst, source in walk_setting(ident, home, max_files=10_000, machine_ok=machine_ok):
                if p is None:
                    raise ContentError(f"{ident}: too many files")
                is_dir = is_dir or rel != ""
                if not stat.S_ISREG(pst.st_mode) or pst.st_size > RAW_FILE_LIMIT:
                    files[rel] = {"skipped": "not a regular file or too large"}
                    continue
                total += pst.st_size
                if total > RAW_TOTAL_LIMIT:
                    raise ContentError(f"{ident}: more than {RAW_TOTAL_LIMIT} bytes")
                data = p.read_bytes()
                if PRIVATE_KEY.search(data):
                    files[rel] = {"skipped": "contains a private key; never copied"}
                    continue
                files[rel] = {"b64": base64.b64encode(data).decode(), "mode": stat.S_IMODE(pst.st_mode),
                              "fp": fingerprint_bytes(data), "path": source or (f"{ident}/{rel}" if rel else ident)}
            out[ident] = {"kind": "dir" if is_dir else "file", "files": files}
        except FileNotFoundError:
            try:
                _allowed(ident, False, machine_ok)
                out[ident] = {"kind": "missing", "files": {}}
            except ContentError as exc:
                out[ident] = {"kind": "error", "error": str(exc), "files": {}}
        except (ContentError, OSError) as exc:
            out[ident] = {"kind": "error", "error": str(exc), "files": {}}
    return out


# --- guarded writes ---------------------------------------------------------------------


def write_files(ops: list[dict[str, Any]], home: Path, backup_root: Path) -> list[dict[str, Any]]:
    """Apply write/delete ops. Each op: id, rel, action ("write"|"delete"), expect (fingerprint or
    None for absent), and for writes data (b64) and mode. Stops at the first failure."""
    results = []
    for op in ops:
        ident, rel = op.get("id", ""), op.get("rel", "")
        res = {"id": ident, "rel": rel, "ok": False}
        results.append(res)
        try:
            if not ident.startswith("~/") or not _safe_rel(rel):
                raise ContentError("invalid path")
            _allowed(ident, rel != "")
            full = f"{ident}/{rel}" if rel else ident
            if rel and (_excluded(full, False) or _excluded(full, True)):
                raise ContentError(f"{full}: excluded path")
            path = home / full[2:]
            if os.path.normpath(path) != str(path) or not str(path).startswith(str(home) + "/"):
                raise ContentError(f"{full}: not a plain path inside home")
            if not _no_symlink_parents(home, path):
                raise ContentError(f"{full}: a parent directory is a symlink (Stow-managed?); not touched")
            current = _fingerprint_path(path)
            if current is not None and current.startswith("link:"):
                raise ContentError(f"{full} is a symlink (Stow-managed?); change it at its source")
            if current != op.get("expect"):
                raise ContentError(f"{full} changed since the plan was made; compare again")
            existing = os.lstat(path) if current is not None else None
            if current is not None:
                backup = backup_root / full[2:]
                backup_root.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                private_dir(backup.parent, backup_root.parent)
                shutil.copy2(path, backup)
                os.chmod(backup, 0o600)
                res["backup"] = str(backup)
            if op.get("action") == "delete":
                if current is not None:
                    path.unlink()
            elif op.get("action") == "write":
                data = base64.b64decode(op["data"])
                path.parent.mkdir(parents=True, exist_ok=True)
                tmp = path.with_name(f".{path.name}.sameish-tmp")
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
                try:
                    os.write(fd, data)
                    os.fsync(fd)
                finally:
                    os.close(fd)
                os.chmod(tmp, _file_mode(op.get("mode"), existing))
                os.replace(tmp, path)
            else:
                raise ContentError(f"unknown action {op.get('action')!r}")
            res["ok"] = True
        except (ContentError, OSError, ValueError, KeyError) as exc:
            res["error"] = str(exc)
            break
    return results


# --- probes -------------------------------------------------------------------------------


def _lines(r) -> list[str]:
    return [ln.strip() for ln in r.stdout.splitlines() if ln.strip()] if r.returncode == 0 else []


def probe(requests: list[dict[str, Any]], home: Path, root: Path = Path("/"),
          runner: Runner | None = None, refresh_metadata: bool = False) -> list[dict[str, Any]]:
    """Read-only questions about this machine, answered in order."""
    runner = runner or LocalRunner()
    osr = read_os_release(root) or {}
    family = os_family(osr)
    out = []
    for req in requests:
        kind = req.get("kind")
        if kind == "os":
            out.append({"family": family, "id": osr.get("ID"),
                        "tools": {t: runner.which(t) is not None for t in ("pacman", "dnf", "emerge", "sudo", "stow", "systemctl", "flatpak")}})
        elif kind == "query":
            from .repo import query
            out.append(query(family, runner, str(req.get("text", ""))[:200], refresh_metadata, root=root))
        elif kind == "search":
            from .repo import search
            pkgs = [p for p in req.get("packages", []) if isinstance(p, dict)][:2000]
            out.append(search(family, runner, pkgs, refresh_metadata, root=root))
        elif kind == "portage-state":
            from .providers.portage import world_state
            names = req.get("names")
            out.append(world_state(root, names if isinstance(names, list) else []))
        elif kind == "depclean-pretend":
            from .portagerepo import depclean_pretend
            out.append(depclean_pretend(runner, req.get("names")))
        elif kind == "emerge-pretend":
            from .portagerepo import emerge_pretend
            out.append(emerge_pretend(root, runner, req.get("names"), req.get("accept") or [], req.get("arch")))
        elif kind == "keywords-file":
            from .portagerepo import keywords_file_state
            out.append(keywords_file_state(root))
        elif kind == "unit":
            unit = str(req.get("unit", ""))
            if not SAFE_NAME.match(unit):
                out.append({"exists": False, "error": "invalid unit name"})
                continue
            argv = ["systemctl"] + (["--user"] if req.get("scope") == "user" else []) + \
                   ["list-unit-files", unit, "--no-legend", "--no-pager"]
            out.append({"exists": bool(_lines(runner.run(argv)))})
        elif kind == "stow":
            out.append(_probe_stow(req, home, runner))
        elif kind == "dconf-read":
            from .providers.dconf import read_dir
            out.append(read_dir(runner, req.get("path")))
        elif kind == "dconf-check":
            from .providers.dconf import write_check
            out.append(write_check(runner))
        elif kind == "stow-links":
            from .stowexit import links_probe
            out.append(links_probe(home, req))
        elif kind == "flatpak":
            from .providers.flatpak import find_source
            out.append(find_source(runner, req, refresh_metadata))
        else:
            out.append({"error": f"unknown probe {kind!r}"})
    return out


def _probe_stow(req: dict[str, Any], home: Path, runner: Runner) -> dict[str, Any]:
    stow_dir, pkg = str(req.get("dir", "")), str(req.get("package", ""))
    if not stow_dir.startswith("~/") or not _safe_rel(stow_dir[2:]) or not SAFE_NAME.match(pkg):
        return {"ok": False, "error": "invalid Stow directory or package"}
    if runner.which("stow") is None:
        return {"ok": False, "error": "stow is not installed"}
    d = home / stow_dir[2:]
    if not (d / pkg).is_dir():
        return {"ok": False, "error": f"{stow_dir}/{pkg} does not exist on this machine"}
    # GNU Stow has no "--" separator; -S names the package explicitly (pkg is validated above).
    r = runner.run(["stow", "--no", "--verbose=1", "--dir", str(d), "--target", str(home), "-S", pkg])
    if r.returncode != 0:
        return {"ok": False, "error": "stow would conflict: " + " ".join(r.stderr.split())[-300:]}
    return {"ok": True}


# --- machines -----------------------------------------------------------------------------


class Machine:
    """A place operations run: this machine, or a peer over SSH."""

    label: str

    def probe(self, requests: list[dict[str, Any]], refresh_metadata: bool = False) -> list[dict[str, Any]]:
        raise NotImplementedError

    def read_raw(self, ids: list[str]) -> dict[str, Any]:
        raise NotImplementedError

    def write_files(self, ops: list[dict[str, Any]]) -> list[dict[str, Any]]:
        raise NotImplementedError

    def run_interactive(self, argv: list[str], privileged: bool) -> int:
        raise NotImplementedError

    def unstow(self, stow_dir: str, package: str, links: list[dict[str, str]]) -> dict[str, Any]:
        """Replace a Stow package's (planned) links with copies of their targets."""
        raise NotImplementedError

    def dconf_apply(self, path: str, changes: dict[str, str | None]) -> dict[str, Any]:
        """Set or reset GSettings keys in one dconf directory."""
        raise NotImplementedError

    def home_path(self, rel: str) -> str:
        """How to name a path under this machine's home in a command line."""
        raise NotImplementedError

    def read_setting(self, ident: str) -> dict[str, Any]:
        """Redacted content of a home setting, for drill-down."""
        raise NotImplementedError


def backup_tag() -> str:
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")


def _state_backups(home: Path) -> Path:
    base = os.environ.get("XDG_STATE_HOME") or str(home / ".local" / "state")
    return Path(base) / "sameish" / "backups" / backup_tag()


class LocalMachine(Machine):
    def __init__(self, home: Path | None = None, root: Path = Path("/"), runner: Runner | None = None,
                 label: str = "local") -> None:
        self.home = home or Path.home()
        self.root = root
        self.runner = runner or LocalRunner()
        self.label = label

    def probe(self, requests, refresh_metadata=False):
        return probe(requests, self.home, self.root, self.runner, refresh_metadata)

    def read_raw(self, ids):
        return read_raw(ids, self.home)

    def write_files(self, ops):
        return write_files(ops, self.home, _state_backups(self.home))

    def unstow(self, stow_dir, package, links):
        from .stowexit import unstow
        return unstow(self.home, stow_dir, package, links)

    def dconf_apply(self, path, changes):
        from .providers.dconf import apply_changes
        return apply_changes(self.runner, path, changes)

    def run_interactive(self, argv, privileged):
        cmd = (["sudo", "--"] if privileged else []) + argv
        return subprocess.run(cmd, check=False).returncode

    def home_path(self, rel):
        return str(self.home / rel) if rel else str(self.home)

    def read_setting(self, ident):
        from .content import read_setting
        try:
            return read_setting(ident, self.home)
        except ContentError as exc:
            return {"id": ident, "error": str(exc)}


class RemoteMachine(Machine):
    def __init__(self, host: str) -> None:
        self.host = host
        self.label = host

    def _call(self, request: dict[str, Any]) -> Any:
        from .transport import TransportError, run_remote

        out = run_remote(self.host, ["_machine"], payload=json.dumps(request).encode(), timeout=900)
        try:
            data = json.loads(out)
        except (ValueError, RecursionError):
            raise TransportError(f"{self.host}: bad helper output") from None
        if not isinstance(data, dict) or ("result" not in data and not data.get("error")):
            raise TransportError(f"{self.host}: bad helper output")
        if isinstance(data, dict) and data.get("error"):
            raise TransportError(f"{self.host}: {data['error']}")
        return data["result"]

    def probe(self, requests, refresh_metadata=False):
        return self._call({"op": "probe", "requests": requests, "refresh_metadata": refresh_metadata})

    def read_raw(self, ids):
        return self._call({"op": "read_raw", "ids": ids})

    def write_files(self, ops):
        return self._call({"op": "write_files", "ops": ops})

    def unstow(self, stow_dir, package, links):
        return self._call({"op": "unstow", "dir": stow_dir, "package": package, "links": links})

    def dconf_apply(self, path, changes):
        return self._call({"op": "dconf_apply", "path": path, "changes": changes})

    def run_interactive(self, argv, privileged):
        cmd = (["sudo", "--"] if privileged else []) + argv
        # -t: a terminal for sudo's password prompt. The command string is built only from
        # validated names and quoted for the remote shell.
        return subprocess.run(["ssh", "-t", *SSH_HARDENING, "--", self.host,
                               " ".join(shlex.quote(a) for a in cmd)], check=False).returncode

    def home_path(self, rel):
        # ssh starts commands in the remote home directory.
        return rel or "."

    def read_setting(self, ident):
        from .compare import InventoryError
        from .transport import TransportError, run_remote
        try:
            data = json.loads(run_remote(self.host, ["content", ident], timeout=120))
            if not isinstance(data, dict):
                raise ValueError("unexpected content reply")
            return data
        except (TransportError, ValueError, RecursionError, InventoryError) as exc:
            return {"id": ident, "error": str(exc)}


def serve_helper_request(payload: bytes) -> dict[str, Any]:
    """Entry point for `sameish _machine` on a peer."""
    req = json.loads(payload)
    home = Path.home()
    m = LocalMachine(home)
    op = req.get("op")
    if op == "probe":
        return {"result": m.probe(req.get("requests", []), bool(req.get("refresh_metadata")))}
    if op == "read_raw":
        return {"result": m.read_raw([str(i) for i in req.get("ids", [])])}
    if op == "write_files":
        return {"result": m.write_files(req.get("ops", []))}
    if op == "dconf_apply":
        return {"result": m.dconf_apply(req.get("path"), req.get("changes"))}
    if op == "unstow":
        links = req.get("links")
        return {"result": m.unstow(str(req.get("dir", "")), str(req.get("package", "")),
                                   links if isinstance(links, list) else [])}
    return {"error": f"unknown helper op {op!r}"}
