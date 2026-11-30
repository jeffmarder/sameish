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


def _allowed(ident: str, is_dir: bool) -> None:
    if not ident.startswith("~/") or any(part in ("..", "") for part in ident[2:].split("/")):
        raise ContentError(f"not a home setting id: {ident!r}")
    # Check as both file and directory: a path that doesn't exist yet has no type.
    for as_dir in {is_dir, True, False}:
        rule = classify(ident, as_dir, HOME_RULES)
        if rule is not None and rule.classification in (C.SENSITIVE, C.GENERATED, C.MACHINE):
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


def read_setting(ident: str, home: Path) -> dict[str, Any]:
    """Read a home setting (file, symlink or directory) for drill-down. Never follows symlinks."""
    path = home / ident[2:] if ident.startswith("~/") else Path("/nonexistent")
    try:
        st = os.lstat(path)
    except OSError:
        _allowed(ident, False)
        return {"id": ident, "exists": False, "files": {}}
    is_dir = stat.S_ISDIR(st.st_mode)
    _allowed(ident, is_dir)
    if not is_dir:
        return {"id": ident, "exists": True, "files": {"": _read_file(path, st)}}

    files: dict[str, Any] = {}
    partial = False
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            entries = sorted(os.scandir(current), key=lambda e: e.name)
        except OSError:
            partial = True
            continue
        if any(e.name in PROFILE_MARKERS for e in entries):
            raise ContentError(f"{ident}: contains an app profile (cookies/tokens); not read")
        for e in entries:
            p = Path(e.path)
            rel = p.relative_to(path).as_posix()
            sub = f"{ident}/{rel}"
            try:
                est = e.stat(follow_symlinks=False)
            except OSError:
                partial = True
                continue
            rule = classify(sub, stat.S_ISDIR(est.st_mode), HOME_RULES)
            if rule is not None and rule.classification in (C.SENSITIVE, C.GENERATED, C.MACHINE):
                continue
            if stat.S_ISDIR(est.st_mode):
                if e.name not in SKIP_DIR_NAMES and est.st_dev == st.st_dev:
                    stack.append(p)
                continue
            if len(files) >= MAX_FILES:
                partial = True
                continue
            try:
                files[rel] = _read_file(p, est)
            except OSError:
                partial = True
    return {"id": ident, "exists": True, "files": dict(sorted(files.items())), "partial": partial}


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
