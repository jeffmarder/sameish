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
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .content import ContentError, _allowed
from .homescan import DIGEST_SIZE_LIMIT, HOME_RULES, PROFILE_MARKERS
from .model import Classification
from .osinfo import is_arch_like, is_fedora_like, read_os_release
from .rules import SKIP_DIR_NAMES, classify
from .runner import LocalRunner, Runner

C = Classification
RAW_FILE_LIMIT = 4 * 1024 * 1024
RAW_TOTAL_LIMIT = 32 * 1024 * 1024
# Package, unit and Stow package names; never starting with "-" so they can't be read as options.
SAFE_NAME = re.compile(r"^[A-Za-z0-9@._+][A-Za-z0-9@._+:-]*$")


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
    return rel == "" or all(p not in ("", ".", "..") for p in rel.split("/"))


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


def read_raw(ids: list[str], home: Path) -> dict[str, Any]:
    out: dict[str, Any] = {}
    total = 0
    for ident in ids:
        try:
            path = home / ident[2:] if ident.startswith("~/") else None
            if path is None:
                raise ContentError(f"not a home setting id: {ident!r}")
            try:
                st = os.lstat(path)
            except FileNotFoundError:
                _allowed(ident, False)
                out[ident] = {"kind": "missing", "files": {}}
                continue
            is_dir = stat.S_ISDIR(st.st_mode)
            _allowed(ident, is_dir)
            if stat.S_ISLNK(st.st_mode):
                out[ident] = {"kind": "symlink", "target": os.readlink(path), "files": {}}
                continue
            files: dict[str, Any] = {}
            walk = [(path, "")] if not is_dir else []
            if is_dir:
                stack = [path]
                while stack:
                    cur = stack.pop()
                    entries = list(os.scandir(cur))
                    if any(e.name in PROFILE_MARKERS for e in entries):
                        raise ContentError(f"{ident}: contains an app profile; not read")
                    for e in entries:
                        p = Path(e.path)
                        rel = p.relative_to(path).as_posix()
                        est = e.stat(follow_symlinks=False)
                        if _excluded(f"{ident}/{rel}", stat.S_ISDIR(est.st_mode)):
                            continue
                        if stat.S_ISDIR(est.st_mode):
                            if e.name not in SKIP_DIR_NAMES and est.st_dev == st.st_dev:
                                stack.append(p)
                        elif stat.S_ISREG(est.st_mode):
                            walk.append((p, rel))
            for p, rel in sorted(walk, key=lambda x: x[1]):
                pst = os.lstat(p)
                if not stat.S_ISREG(pst.st_mode) or pst.st_size > RAW_FILE_LIMIT:
                    files[rel] = {"skipped": "not a regular file or too large"}
                    continue
                total += pst.st_size
                if total > RAW_TOTAL_LIMIT:
                    raise ContentError(f"{ident}: more than {RAW_TOTAL_LIMIT} bytes")
                data = p.read_bytes()
                files[rel] = {"b64": base64.b64encode(data).decode(), "mode": stat.S_IMODE(pst.st_mode),
                              "fp": fingerprint_bytes(data)}
            out[ident] = {"kind": "dir" if is_dir else "file", "files": files}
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
            if rel and _excluded(full, False):
                raise ContentError(f"{full}: excluded path")
            path = home / full[2:]
            if not _no_symlink_parents(home, path):
                raise ContentError(f"{full}: a parent directory is a symlink (Stow-managed?); not touched")
            current = _fingerprint_path(path)
            if current is not None and current.startswith("link:"):
                raise ContentError(f"{full} is a symlink (Stow-managed?); change it at its source")
            if current != op.get("expect"):
                raise ContentError(f"{full} changed since the plan was made; compare again")
            if current is not None:
                backup = backup_root / full[2:]
                backup.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                shutil.copy2(path, backup)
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
                os.chmod(tmp, int(op.get("mode") or 0o644) & 0o7777)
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
    family = "arch" if is_arch_like(osr) else "fedora" if is_fedora_like(osr) else "other"
    out = []
    for req in requests:
        kind = req.get("kind")
        if kind == "os":
            out.append({"family": family, "id": osr.get("ID"),
                        "tools": {t: runner.which(t) is not None for t in ("pacman", "dnf", "sudo", "stow", "systemctl")}})
        elif kind == "packages":
            out.append(_probe_packages(req, family, runner, refresh_metadata))
        elif kind == "search":
            from .repo import search
            pkgs = [p for p in req.get("packages", []) if isinstance(p, dict)][:2000]
            out.append(search(family, runner, pkgs, refresh_metadata))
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
        else:
            out.append({"error": f"unknown probe {kind!r}"})
    return out


def _probe_packages(req: dict[str, Any], family: str, runner: Runner, refresh: bool) -> dict[str, Any]:
    names = [n for n in req.get("names", []) if SAFE_NAME.match(n)]
    paths = [p for p in req.get("paths", []) if re.match(r"^/usr/s?bin/[A-Za-z0-9@._+-]+$", p)]
    result: dict[str, Any] = {"available": [], "providers": {}, "error": None}
    if family == "arch":
        for n in names:
            r = runner.run(["pacman", "-Si", "--", n])
            if r.returncode == 0:
                result["available"].append(n)
        for p in paths:
            r = runner.run(["pacman", "-Fq", "--", p.lstrip("/")])
            result["providers"][p] = sorted({ln.split("/")[-1] for ln in _lines(r)})
    elif family == "fedora":
        base = ["dnf", "repoquery", "--available", "--qf", "%{name}\n"]
        if not refresh:
            base.insert(1, "-C")
        if names:
            r = runner.run(base + ["--"] + names)
            if r.returncode != 0 or "no cache for repository" in r.stderr:
                result["error"] = ("repository metadata not cached; run with --refresh-metadata"
                                   if "cache" in r.stderr.lower() else (r.stderr.strip()[-200:] or "dnf failed"))
            result["available"] = sorted(set(_lines(r)) & set(names))
        for p in paths:
            r = runner.run(base + ["--whatprovides", p])
            result["providers"][p] = sorted(set(_lines(r)))
    else:
        result["error"] = "no package manager support on this machine"
    return result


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

    def home_path(self, rel: str) -> str:
        """How to name a path under this machine's home in a command line."""
        raise NotImplementedError


def backup_tag() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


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

    def run_interactive(self, argv, privileged):
        cmd = (["sudo", "--"] if privileged else []) + argv
        return subprocess.run(cmd, check=False).returncode

    def home_path(self, rel):
        return str(self.home / rel) if rel else str(self.home)


class RemoteMachine(Machine):
    def __init__(self, host: str) -> None:
        self.host = host
        self.label = host

    def _call(self, request: dict[str, Any]) -> Any:
        from .transport import TransportError, run_remote

        out = run_remote(self.host, ["_machine"], payload=json.dumps(request).encode(), timeout=900)
        try:
            data = json.loads(out)
        except ValueError:
            raise TransportError(f"{self.host}: bad helper output") from None
        if isinstance(data, dict) and data.get("error"):
            raise TransportError(f"{self.host}: {data['error']}")
        return data["result"]

    def probe(self, requests, refresh_metadata=False):
        return self._call({"op": "probe", "requests": requests, "refresh_metadata": refresh_metadata})

    def read_raw(self, ids):
        return self._call({"op": "read_raw", "ids": ids})

    def write_files(self, ops):
        return self._call({"op": "write_files", "ops": ops})

    def run_interactive(self, argv, privileged):
        cmd = (["sudo", "--"] if privileged else []) + argv
        # -t: a terminal for sudo's password prompt. The command string is built only from
        # validated names and quoted for the remote shell.
        return subprocess.run(["ssh", "-t", "-o", "ForwardAgent=no", "--", self.host,
                               " ".join(shlex.quote(a) for a in cmd)], check=False).returncode

    def home_path(self, rel):
        # ssh starts commands in the remote home directory.
        return rel or "."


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
    return {"error": f"unknown helper op {op!r}"}
