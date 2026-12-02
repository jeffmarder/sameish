"""GSettings values stored in dconf: read with `dconf dump`, changed with `dconf write`/`reset`.

The binary database (~/.config/dconf/user) is never read or written directly. Verified against
dconf's source (bin/dconf.c): `dconf dump DIR` prints a keyfile whose "[/]" section holds DIR's
own keys and whose other sections are relative subdirectories; values are GVariant text, the
same format `dconf write KEY VALUE` parses. `write` takes exactly two positional arguments and
does no option parsing (so a value like "-1" is safe and "--" must not be used); `reset` without
"-f" refuses directories.

The inventory carries a fingerprint per key, never the values. Values travel only when you look
closer or apply, like file contents.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..model import Classification, Coverage, Resource
from ..runner import Runner

C = Classification

# A dconf directory as Sameish names it: "/a/b/c/". Stricter than dconf's own rules.
DIR = re.compile(r"^/(?:(?!\.+/)[A-Za-z0-9_.:-]+/)+\Z")  # no "." or ".." components
KEY = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*\Z")
MAX_VALUE = 64 * 1024
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def valid_dir(path: Any) -> bool:
    return isinstance(path, str) and len(path) <= 512 and bool(DIR.match(path))


def valid_key(key: Any) -> bool:
    return isinstance(key, str) and len(key) <= 255 and bool(KEY.match(key))


def valid_value(value: Any) -> bool:
    return isinstance(value, str) and len(value) <= MAX_VALUE and "\n" not in value and not _CONTROL.search(value)


def value_fp(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:16]


def dir_fp(values: dict[str, str]) -> str:
    """Fingerprint of one directory's values (by key fingerprints), as compared and re-checked."""
    return hashlib.sha256(json.dumps({k: value_fp(v) for k, v in sorted(values.items())}).encode()).hexdigest()[:16]


def parse_dump(text: str, base: str = "/") -> tuple[dict[str, dict[str, str]], int]:
    """{dir: {key: value}} from `dconf dump BASE`, and how many entries were skipped."""
    out: dict[str, dict[str, str]] = {}
    skipped = 0
    current: str | None = None
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        if line.startswith("[") and line.rstrip().endswith("]"):
            name = line.strip()[1:-1]
            current = base if name == "/" else base + name.strip("/") + "/"
            if not valid_dir(current):
                current, skipped = None, skipped + 1
            continue
        key, sep, value = line.partition("=")
        if current is None or not sep or not valid_key(key) or not valid_value(value):
            skipped += 1
            continue
        out.setdefault(current, {})[key] = value
    return {d: v for d, v in out.items() if v}, skipped


@dataclass
class DconfResult:
    resources: list[Resource] = field(default_factory=list)
    coverage: Coverage | None = None
    warnings: list[str] = field(default_factory=list)


def collect(runner: Runner) -> DconfResult:
    result = DconfResult()
    if runner.which("dconf") is None:
        result.coverage = Coverage("dconf", {"directories": 0}, ["dconf is not installed"])
        return result
    r = runner.run(["dconf", "dump", "/"])
    if not r.ok:
        result.warnings.append(f"dconf dump failed ({r.error or r.stderr.strip()[:200] or r.returncode}); "
                               "GSettings values not inventoried")
        return result
    dirs, skipped = parse_dump(r.stdout)
    notes = [f"{skipped} dconf entr{'ies' if skipped != 1 else 'y'} not understood; not compared"] if skipped else []
    for path, values in sorted(dirs.items()):
        result.resources.append(Resource(
            kind="dconf-dir", id=path, provider="dconf", scope="user", classification=C.CANDIDATE,
            status="set", evidence=[f"{len(values)} GSettings value(s) set here (dconf)"],
            attrs={"keys": {k: value_fp(v) for k, v in sorted(values.items())}}))
    result.coverage = Coverage("dconf", {"directories": len(dirs), "keys": sum(len(v) for v in dirs.values())}, notes)
    return result


# --- on the machine: reads for drill-down and apply, and the pre-write check ------------------


def read_dir(runner: Runner, path: Any) -> dict[str, Any]:
    """The values set directly in one dconf directory (not its subdirectories)."""
    if not valid_dir(path):
        return {"ok": False, "error": "invalid dconf path"}
    if runner.which("dconf") is None:
        return {"ok": False, "error": "dconf is not installed"}
    r = runner.run(["dconf", "dump", path])
    if not r.ok:
        return {"ok": False, "error": f"dconf dump failed: {(r.error or r.stderr.strip())[:200]}"}
    dirs, _ = parse_dump(r.stdout, path)
    return {"ok": True, "values": dirs.get(path, {})}


def as_text(values: dict[str, str]) -> str:
    return "".join(f"{k}={v}\n" for k, v in sorted(values.items()))


def shown(values: dict[str, str]) -> dict[str, str]:
    """Values as the UI shows them: redacted like any key=value file."""
    from ..content import redact

    out = {}
    for line in redact(as_text(values)).splitlines():
        k, _, v = line.partition("=")
        out[k] = v
    return out


def apply_changes(runner: Runner, path: Any, changes: Any) -> dict[str, Any]:
    """Set (value) or reset (None) keys in one directory, one `dconf` call each, as argv lists:
    values never pass through a shell. Stops at the first failure."""
    done: list[str] = []
    if not valid_dir(path) or not isinstance(changes, dict):
        return {"ok": False, "error": "invalid dconf change", "done": done}
    for key, value in sorted(changes.items()):
        if not valid_key(key) or not (value is None or valid_value(value)):
            return {"ok": False, "error": f"invalid dconf key or value for {str(key)[:80]}", "done": done}
        argv = ["dconf", "write", path + key, value] if value is not None else ["dconf", "reset", path + key]
        r = runner.run(argv)
        if not r.ok:
            return {"ok": False, "done": done,
                    "error": f"dconf {argv[1]} {path + key} failed: {(r.error or r.stderr.strip())[:200]}"}
        done.append(key)
    return {"ok": True, "done": done}


def write_check(runner: Runner) -> dict[str, Any]:
    """`dconf write` talks to the dconf service on the session bus; without one it can't work."""
    if runner.which("dconf") is None:
        return {"ok": False, "error": "dconf is not installed there"}
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if not os.environ.get("DBUS_SESSION_BUS_ADDRESS") and not (runtime and Path(runtime, "bus").exists()):
        return {"ok": False, "error": "no session bus there (dconf write needs one); log in on that machine"}
    return {"ok": True}
