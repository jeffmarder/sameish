"""Read-only Flatpak provider: installed apps and the remotes they came from.

Commands used (all read-only, run with LC_ALL=C and stdout captured):
  flatpak list --app --columns=...           installed apps, every installation
  flatpak remotes --user|--system --columns  configured remotes, per installation
  flatpak remote-ls --user|--system --app    what a remote offers (destination checks)

Verified against flatpak 1.18.6's source (app/flatpak-tty-utils.c, app/flatpak-table-printer.c):
when stdout is not a terminal, tables have no header row, cells are separated by tabs and never
shortened. Runtimes are left out: like package dependencies, flatpak installs them itself.

Distribution-neutral, so it runs on any OS. An app is identified by its app ID, which is the
same on every distribution. The remote it came from is identified by URL, because remote names
are local labels.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from ..model import Classification, Coverage, Resource
from ..runner import Runner

C = Classification

INSTALLATIONS = ("user", "system")
# Same rules as flatpak's own (common/flatpak-ref-utils.c), or stricter: 3+ elements, "-" only in
# the last one, nothing starts with a digit; never a leading "-" anywhere.
APP_ID = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+\.[A-Za-z_][A-Za-z0-9_-]*\Z")
BRANCH = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*\Z")
REMOTE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*\Z")
ARCH = re.compile(r"^[A-Za-z0-9_]+\Z")
MAX_NAME = 255
MAX_URL = 2048

LIST_COLUMNS = "application,origin,installation,branch,arch,version,name"


def valid_app(s: Any) -> bool:
    return isinstance(s, str) and len(s) <= MAX_NAME and bool(APP_ID.match(s))


def valid_branch(s: Any) -> bool:
    return isinstance(s, str) and len(s) <= MAX_NAME and bool(BRANCH.match(s))


def valid_remote(s: Any) -> bool:
    return isinstance(s, str) and len(s) <= MAX_NAME and bool(REMOTE.match(s))


def same_url(a: Any, b: Any) -> bool:
    return isinstance(a, str) and isinstance(b, str) and bool(a) and a.strip().rstrip("/") == b.strip().rstrip("/")


@dataclass
class FlatpakResult:
    resources: list[Resource] = field(default_factory=list)
    coverage: Coverage | None = None
    warnings: list[str] = field(default_factory=list)


def parse_list(text: str) -> tuple[list[dict[str, str]], list[str]]:
    """Rows of `flatpak list --app --columns=LIST_COLUMNS`; also the lines that weren't understood."""
    apps, bad = [], []
    for line in text.splitlines():
        if not line.strip():
            continue
        # The display name comes last and is the only free-text column.
        parts = line.split("\t", 6)
        if len(parts) < 6:
            bad.append(line)
            continue
        app, origin, inst, branch, arch, version = parts[:6]
        name = parts[6] if len(parts) > 6 else ""
        if not (valid_app(app) and valid_remote(origin) and valid_branch(branch) and ARCH.match(arch)
                and REMOTE.match(inst)):
            bad.append(line)
            continue
        apps.append({"app": app, "origin": origin, "installation": inst, "branch": branch, "arch": arch,
                     "version": version.strip()[:100], "name": name.strip()[:200]})
    return apps, bad


def parse_remotes(text: str) -> dict[str, dict[str, Any]]:
    """{name: {"url": ..., "options": [...]}} from `flatpak remotes --INST --columns=name,url,options`."""
    out: dict[str, dict[str, Any]] = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 2 or not valid_remote(parts[0]) or len(parts[1]) > MAX_URL:
            continue
        opts = [o for o in (parts[2].split(",") if len(parts) > 2 else []) if o and o not in INSTALLATIONS]
        out[parts[0]] = {"url": parts[1].strip(), "options": opts}
    return out


def collect(runner: Runner) -> FlatpakResult:
    result = FlatpakResult()
    if runner.which("flatpak") is None:
        result.coverage = Coverage("flatpak", {"apps": 0, "remotes": 0}, ["flatpak is not installed"])
        return result
    listing = runner.run(["flatpak", "list", "--app", f"--columns={LIST_COLUMNS}"])
    if not listing.ok:
        why = listing.error or listing.stderr.strip()[:200] or f"exit {listing.returncode}"
        result.warnings.append(f"flatpak list failed ({why}); Flatpak apps not inventoried")
        return result
    apps, bad = parse_list(listing.stdout)
    notes: list[str] = []
    if bad:
        notes.append(f"{len(bad)} line{'s' if len(bad) != 1 else ''} of flatpak's app list not understood; "
                     "those apps are not compared")

    remotes: dict[str, dict[str, dict[str, Any]]] = {}
    for inst in INSTALLATIONS:
        r = runner.run(["flatpak", "remotes", f"--{inst}", "--columns=name,url,options"])
        if r.ok:
            remotes[inst] = parse_remotes(r.stdout)
        else:
            notes.append(f"{inst} remotes unreadable ({r.error or r.stderr.strip()[:120] or r.returncode}); "
                         f"apps from them can't be installed elsewhere")
    for inst, rs in remotes.items():
        for name, info in sorted(rs.items()):
            result.resources.append(Resource(
                kind="flatpak-remote", id=name, provider="flatpak", scope=inst, classification=C.CANDIDATE,
                status="configured", evidence=[f"Flatpak remote ({inst} installation)"],
                attrs={"installation": inst, "url": info["url"], "options": info["options"]}))

    other = sorted({a["installation"] for a in apps if a["installation"] not in INSTALLATIONS})
    if other:
        notes.append(f"apps in other Flatpak installations ({', '.join(other)}) are not compared")
    count = 0
    for a in apps:
        inst = a["installation"]
        if inst not in INSTALLATIONS:
            continue
        url = remotes.get(inst, {}).get(a["origin"], {}).get("url", "")
        count += 1
        result.resources.append(Resource(
            kind="flatpak-app", id=a["app"], provider="flatpak", scope=inst, classification=C.CANDIDATE,
            status="installed",
            evidence=[f"installed Flatpak app from {a['origin']} ({'for your user' if inst == 'user' else 'system-wide'})"],
            attrs={"installation": inst, "origin": a["origin"], "origin_url": url, "branch": a["branch"],
                   "arch": a["arch"], "version": a["version"], "name": a["name"]}))
    result.coverage = Coverage("flatpak", {"apps": count, "remotes": sum(len(r) for r in remotes.values())}, notes)
    return result


# --- destination checks (run on the machine that would install) ------------------------------


def find_source(runner: Runner, req: dict[str, Any], refresh: bool = False) -> dict[str, Any]:
    """Where this machine could install an app from: a remote with the same URL as the one the
    source machine used, that offers the app on this machine's architecture. Prefers the same
    installation (user or system) as the source machine."""
    app, branch, url, origin = req.get("app"), req.get("branch"), req.get("url"), req.get("origin")
    prefer = req.get("installation")
    if not (valid_app(app) and valid_branch(branch) and prefer in INSTALLATIONS):
        return {"ok": False, "error": "invalid Flatpak app request"}
    if runner.which("flatpak") is None:
        return {"ok": False, "error": "flatpak is not installed there (install it first, then plan again)"}
    if not isinstance(url, str) or not url or len(url) > MAX_URL:
        return {"ok": False, "error": f"the source machine's remote '{origin}' has no known URL"}
    same_name_elsewhere = None
    for inst in (prefer, *(i for i in INSTALLATIONS if i != prefer)):
        r = runner.run(["flatpak", "remotes", f"--{inst}", "--columns=name,url,options"])
        if not r.ok:
            continue
        remotes = parse_remotes(r.stdout)
        matches = sorted(n for n, info in remotes.items() if same_url(info["url"], url))
        if not matches and origin in remotes:
            same_name_elsewhere = (inst, remotes[origin]["url"])
        for name in matches:
            offered = _offers(runner, inst, name, refresh)
            if offered is None:
                return {"ok": False, "error": f"couldn't list what '{name}' offers ({inst} installation)"}
            if (app, branch) in offered:
                return {"ok": True, "installation": inst, "remote": name}
            return {"ok": False, "error": f"'{name}' doesn't offer {app}//{branch} for this machine's architecture"}
    if same_name_elsewhere:
        inst, other_url = same_name_elsewhere
        return {"ok": False, "error": f"its '{origin}' remote ({inst}) points to {other_url[:120]}, "
                                      f"not {url[:120]}; check by hand"}
    return {"ok": False, "error": f"no remote for {url[:120]} is set up on this machine "
                                  f"(it's '{origin}' on the other one); add it with flatpak remote-add, then plan again"}


def _offers(runner: Runner, inst: str, remote: str, refresh: bool) -> set[tuple[str, str]] | None:
    base = ["flatpak", "remote-ls", f"--{inst}", "--app", "--columns=application,branch"]
    attempts = [base] if refresh else [[*base[:3], "--cached", *base[3:]], base]
    for argv in attempts:
        r = runner.run([*argv, "--", remote])
        if r.ok:
            return {tuple(line.split("\t")[:2]) for line in r.stdout.splitlines() if "\t" in line}
    return None
