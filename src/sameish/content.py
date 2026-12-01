"""Drill-down: read a home setting's content and compare it key by key or line by line.

`read_setting` runs on each machine (locally, or via the remote helper as
`sameish content ID`). It refuses anything the home scan excludes (secrets,
state, machine-specific files), caps file count and size, skips binary
content, and redacts values that look like secrets before anything leaves
the machine.
"""

from __future__ import annotations

import difflib
import json
import os
import re
import stat
import tomllib
from pathlib import Path
from typing import Any

from .homescan import HOME_RULES, PROFILE_MARKERS
from .model import Classification
from .rules import SKIP_DIR_NAMES, classify

C = Classification
MAX_FILES = 200
MAX_BYTES = 256 * 1024
REDACTED = "«redacted»"

_SECRET_KEY = re.compile(
    r"(pass(word|wd|phrase)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth|cookie|"
    r"credential|session[_-]?id|bearer|signature|salt)", re.I)
_KV_LINE = re.compile(r"^(\s*)([^=:#;\[\s{\"'][^=:]*?)(\s*[=:]\s*)(.*)$")
_PEM = re.compile(r"-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----", re.S)
_URL_CREDS = re.compile(r"([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@", re.I)
_JSON_SECRET = re.compile(r'("[^"]*(?:pass|secret|token|key|auth|cookie|credential)[^"]*"\s*:\s*)"[^"]*"', re.I)

# Keys that usually hold app state rather than preferences (matched on the last key segment).
_STATE_KEY = re.compile(
    r"(geometry|height|width|position|^pos$|_?pos$|^size$|size$|recent|history|timestamp|time$|lastused|"
    r"last[_ ]?used|last[_ ]?open|state$|window|splitter|maximi[sz]ed|screen|toolbar|headerstate|"
    r"column|scroll|mru|count$|dialog|version$|firstrun|first[_ ]?run)", re.I)


class ContentError(ValueError):
    pass


def redact(text: str) -> str:
    text = _PEM.sub(REDACTED, text)
    text = _URL_CREDS.sub(lambda m: f"{m.group(1)}{m.group(2)}:{REDACTED}@", text)
    text = _JSON_SECRET.sub(lambda m: f'{m.group(1)}"{REDACTED}"', text)
    out = []
    for line in text.splitlines(keepends=True):
        m = _KV_LINE.match(line)
        if m and _SECRET_KEY.search(m.group(2)) and m.group(4).strip():
            end = "\n" if line.endswith("\n") else ""
            line = f"{m.group(1)}{m.group(2)}{m.group(3)}{REDACTED}{end}"
        out.append(line)
    return "".join(out)


_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def canonical_home_id(ident: str) -> bool:
    """True for "~/a/b" with no empty, "." or ".." parts and no control characters, so the
    string can't mean a different path than it looks like (e.g. "~/./.ssh")."""
    return (isinstance(ident, str) and ident.startswith("~/") and not _CONTROL.search(ident)
            and all(part not in ("", ".", "..") for part in ident[2:].split("/")))


def _refused(machine_ok: bool) -> tuple:
    # Machine-specific files (monitor layout) are never copied between machines, but a snapshot of
    # the machine itself keeps them. Secrets and generated files are refused either way.
    return (C.SENSITIVE, C.GENERATED) if machine_ok else (C.SENSITIVE, C.GENERATED, C.MACHINE)


def _allowed(ident: str, is_dir: bool, machine_ok: bool = False) -> None:
    if not canonical_home_id(ident):
        raise ContentError(f"not a home setting id: {ident!r}")
    # Check as both file and directory: a path that doesn't exist yet has no type.
    for as_dir in {is_dir, True, False}:
        rule = classify(ident, as_dir, HOME_RULES)
        if rule is not None and rule.classification in _refused(machine_ok):
            raise ContentError(f"{ident}: excluded ({rule.reason})")


def _read_file(path: Path, st: os.stat_result) -> dict[str, Any]:
    if stat.S_ISLNK(st.st_mode):
        return {"kind": "symlink", "target": os.readlink(path)}
    if not stat.S_ISREG(st.st_mode):
        return {"kind": "other"}
    with path.open("rb") as f:
        data = f.read(MAX_BYTES + 1)
    truncated = len(data) > MAX_BYTES
    data = data[:MAX_BYTES]
    if b"\0" in data:
        return {"kind": "binary", "size": st.st_size}
    return {"kind": "text", "text": redact(data.decode("utf-8", errors="replace")),
            "size": st.st_size, "truncated": truncated}


def _tilde(home: Path, p: Path) -> str:
    return "~/" + p.relative_to(home).as_posix()


def follow_stow(home: Path, p: Path, st: os.stat_result) -> tuple[Path, os.stat_result, str | None]:
    """Follow p if it is a verified Stow link (target is a real path inside home); else return p.
    The third value is the Stow source (~/...) when followed."""
    from .homescan import stow_target

    if not stat.S_ISLNK(st.st_mode):
        return p, st, None
    found = stow_target(home, p)
    if not found:
        return p, st, None
    target = found[0]
    if _excluded_any(_tilde(home, target)):
        return p, st, None
    return target, os.lstat(target), _tilde(home, target)


def _excluded_any(ident: str, machine_ok: bool = False) -> bool:
    for as_dir in (True, False):
        rule = classify(ident, as_dir, HOME_RULES)
        if rule is not None and rule.classification in _refused(machine_ok):
            return True
    return False


def walk_setting(ident: str, home: Path, max_files: int = MAX_FILES, machine_ok: bool = False):
    """Yield (rel, path, stat, stow_source) for a setting's files, following only verified Stow
    links and skipping excluded paths. Raises ContentError for refused settings."""
    path = home / ident[2:] if ident.startswith("~/") else Path("/nonexistent")
    st = os.lstat(path)
    real, rst, source = follow_stow(home, path, st)
    _allowed(ident, stat.S_ISDIR(rst.st_mode), machine_ok)
    if not stat.S_ISDIR(rst.st_mode):
        yield "", real, rst, source
        return
    stack = [(real, "", source)]
    count = 0
    while stack:
        cur, prefix, src = stack.pop()
        entries = sorted(os.scandir(cur), key=lambda e: e.name)
        if any(e.name in PROFILE_MARKERS for e in entries):
            raise ContentError(f"{ident}: contains an app profile (cookies/tokens); not read")
        for e in entries:
            p = Path(e.path)
            rel = f"{prefix}{e.name}"
            est = e.stat(follow_symlinks=False)
            p2, est2, src2 = follow_stow(home, p, est)
            src2 = src2 or (f"{src}/{e.name}" if src else None)
            if _excluded_any(f"{ident}/{rel}", machine_ok):
                continue
            if stat.S_ISDIR(est2.st_mode):
                if e.name not in SKIP_DIR_NAMES and est2.st_dev == rst.st_dev:
                    stack.append((p2, rel + "/", src2))
                continue
            count += 1
            if count > max_files:
                yield rel, None, None, None  # signals "partial"
                return
            yield rel, p2, est2, src2


def read_setting(ident: str, home: Path) -> dict[str, Any]:
    """Read a home setting (file, Stow link or directory) for drill-down, redacted."""
    try:
        files: dict[str, Any] = {}
        partial = False
        managed = None
        for rel, p, st, source in walk_setting(ident, home):
            if p is None:
                partial = True
                break
            try:
                files[rel] = _read_file(p, st)
            except OSError:
                partial = True
                continue
            if source:
                files[rel]["stow_source"] = source
                if rel == "":
                    managed = source
    except FileNotFoundError:
        _allowed(ident, False)
        return {"id": ident, "exists": False, "files": {}}
    except PermissionError:
        return {"id": ident, "exists": True, "files": {}, "partial": True}
    out = {"id": ident, "exists": True, "files": dict(sorted(files.items())), "partial": partial}
    if managed:
        out["stow_source"] = managed
    return out


# --- comparison ------------------------------------------------------------------------


def _flatten(value: Any, prefix: str = "") -> dict[str, str]:
    out: dict[str, str] = {}
    if isinstance(value, dict):
        for k, v in value.items():
            out.update(_flatten(v, f"{prefix}.{k}" if prefix else str(k)))
    elif isinstance(value, list) and value and all(isinstance(v, (dict, list)) for v in value):
        for i, v in enumerate(value):
            out.update(_flatten(v, f"{prefix}[{i}]"))
    else:
        out[prefix] = json.dumps(value, ensure_ascii=False) if not isinstance(value, str) else value
    return out


def parse_keys(name: str, text: str) -> dict[str, str] | None:
    """Parse key/value formats into {key: value}; None if the file isn't one."""
    lower = name.lower()
    try:
        if lower.endswith(".json"):
            return _flatten(json.loads(text))
        if lower.endswith(".toml"):
            return _flatten(tomllib.loads(text))
    except ValueError:
        return None
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith(("#", ";"))]
    if not lines:
        return {}
    kv = [ln for ln in lines if "=" in ln]
    sections = [ln for ln in lines if ln.strip().startswith("[") and ln.strip().endswith("]")]
    if len(kv) + len(sections) < 0.8 * len(lines) or not kv:
        return None
    out: dict[str, str] = {}
    section = ""
    for ln in lines:
        s = ln.strip()
        if s.startswith("[") and s.endswith("]"):
            section = s
            continue
        if "=" not in s:
            continue
        k, _, v = s.partition("=")
        out[f"{section} {k.strip()}".strip()] = v.strip()
    return out


def is_state_key(key: str) -> bool:
    last = re.split(r"[\]\s.]", key.strip())[-1] if key else key
    return bool(_STATE_KEY.search(last) or _STATE_KEY.search(key.split("] ")[-1]))


def compare_file(name: str, left: dict[str, Any] | None, right: dict[str, Any] | None) -> dict[str, Any]:
    """Diff one file between two machines: by key where possible, else by line."""
    if left is None or right is None:
        present = left or right
        return {"name": name, "status": "only-left" if right is None else "only-right",
                "kind": present.get("kind"), "text": present.get("text")}
    if left.get("kind") != "text" or right.get("kind") != "text":
        same = left == right
        return {"name": name, "status": "same" if same else "differs", "kind": left.get("kind"),
                "left": left, "right": right}
    lt, rt = left["text"], right["text"]
    if lt == rt:
        return {"name": name, "status": "same", "kind": "text"}
    lk, rk = parse_keys(name or "file", lt), parse_keys(name or "file", rt)
    if lk is not None and rk is not None:
        entries = []
        for key in sorted(set(lk) | set(rk)):
            a, b = lk.get(key), rk.get(key)
            if a == b:
                continue
            entries.append({"key": key, "left": a, "right": b, "state": is_state_key(key),
                            "status": "changed" if a is not None and b is not None
                            else "only-left" if b is None else "only-right"})
        if entries:
            return {"name": name, "status": "differs", "kind": "keys", "entries": entries,
                    "same_keys": len(set(lk) & set(rk)) - sum(1 for e in entries if e["status"] == "changed")}
        # Same keys and values, only formatting/order differs.
        return {"name": name, "status": "same-values", "kind": "keys"}
    return {"name": name, "status": "differs", "kind": "text", "rows": side_by_side(lt, rt)}


def side_by_side(a: str, b: str, context: int = 3) -> list[dict[str, Any]]:
    """Aligned rows for a two-column diff, with unchanged runs collapsed."""
    al, bl = a.splitlines(), b.splitlines()
    rows: list[dict[str, Any]] = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, al, bl, autojunk=False).get_opcodes():
        if tag == "equal":
            n = i2 - i1
            if n > 2 * context:
                rows += [{"op": "same", "l": al[i1 + k], "r": bl[j1 + k], "ln": i1 + k + 1, "rn": j1 + k + 1}
                         for k in range(context)]
                rows.append({"op": "skip", "count": n - 2 * context})
                rows += [{"op": "same", "l": al[i2 - context + k], "r": bl[j2 - context + k],
                          "ln": i2 - context + k + 1, "rn": j2 - context + k + 1} for k in range(context)]
            else:
                rows += [{"op": "same", "l": al[i1 + k], "r": bl[j1 + k], "ln": i1 + k + 1, "rn": j1 + k + 1}
                         for k in range(n)]
            continue
        for k in range(max(i2 - i1, j2 - j1)):
            li, rj = i1 + k, j1 + k
            rows.append({"op": tag,
                         "l": al[li] if li < i2 else None, "r": bl[rj] if rj < j2 else None,
                         "ln": li + 1 if li < i2 else None, "rn": rj + 1 if rj < j2 else None})
    return rows


def compare_setting(left: dict[str, Any] | None, right: dict[str, Any] | None) -> list[dict[str, Any]]:
    lf = (left or {}).get("files", {})
    rf = (right or {}).get("files", {})
    out = []
    for name in sorted(set(lf) | set(rf)):
        r = compare_file(name, lf.get(name), rf.get(name))
        if r["status"] != "same":
            out.append(r)
    return out
