"""The same program installed through different package managers.

Steam is Steam whether it's a distribution package or a Flatpak. This finds, from what the
inventories already hold (nothing is run):
  - across two machines: a program one machine has as a distribution package and the other
    as a Flatpak or a program in ~/.local/bin ("installed differently": same-ish, nothing to fix);
  - on one machine: a program installed more than one way (worth knowing, not necessarily wrong).

Evidence, strongest first: the package ships the Flatpak's desktop app ID; the package provides
the ~/.local/bin program's command; the names are the same apart from case, spaces and
packaging suffixes ("same name"). A partly shared name is only a possible match, never paired.
"""

from __future__ import annotations

import re
from typing import Any

# Last parts of app IDs that say nothing about the program (io.github.someone.App).
_GENERIC = {"app", "desktop", "client", "gui", "application", "linux", "flatpak", "main"}


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def _package_key(name: str) -> str:
    from .repo import normalize_name

    return _norm(normalize_name(name.rsplit("/", 1)[-1]))


def flatpak_keys(app_id: str, name: str) -> set[str]:
    keys = {_norm(name)} if name and len(_norm(name)) >= 3 else set()
    last = app_id.rsplit(".", 1)[-1]
    if len(_norm(last)) >= 4 and last.lower() not in _GENERIC:
        keys.add(_norm(last))
    return keys


def _tokens(s: str) -> set[str]:
    return {t for t in re.split(r"[^a-z0-9]+", s.lower()) if len(t) >= 4}


def match_flatpak(app_id: str, name: str, pkg: str, entry: dict[str, Any]) -> tuple[str, str] | None:
    """(strength, evidence) if the package and the Flatpak look like the same program."""
    apps = entry.get("apps") if isinstance(entry.get("apps"), list) else []
    if f"{app_id}.desktop" in apps:
        return "same", f"{pkg} ships the same desktop app ID ({app_id})"
    if _package_key(pkg) in flatpak_keys(app_id, name):
        return "same", "same name"
    shared = _tokens(name or app_id.rsplit(".", 1)[-1]) & _tokens(pkg.rsplit("/", 1)[-1])
    if shared:
        return "possible", f"names share “{sorted(shared)[0]}”"
    return None


def match_program(prog: str, pkg: str, entry: dict[str, Any]) -> tuple[str, str] | None:
    bins = entry.get("bins") if isinstance(entry.get("bins"), list) else []
    if prog in bins:
        return "same", f"{pkg} provides the {prog} command too"
    return None


# --- one machine's installs -----------------------------------------------------------------


def _index(inv: dict[str, Any]) -> dict[str, dict[str, Any]]:
    ix = inv.get("package_index")
    return {k: v for k, v in ix.items() if isinstance(k, str) and isinstance(v, dict)} if isinstance(ix, dict) else {}


def _flatpaks(inv: dict[str, Any]) -> dict[str, str]:
    """app ID -> display name."""
    out: dict[str, str] = {}
    for r in inv.get("resources", []):
        if r.get("kind") == "flatpak-app" and isinstance(r.get("id"), str):
            name = r.get("attrs", {}).get("name")
            out.setdefault(r["id"], name if isinstance(name, str) else "")
    return out


def _programs(inv: dict[str, Any]) -> list[str]:
    from .compare import program_name

    return sorted({n for r in inv.get("resources", []) if r.get("kind") == "program"
                   for n in [program_name(r.get("id", ""))] if n})


def _chosen(inv: dict[str, Any]) -> set[str]:
    return {r["id"] for r in inv.get("resources", []) if r.get("kind") == "package" and isinstance(r.get("id"), str)}


def ref(kind: str, ident: str, label: str = "") -> dict[str, str]:
    return {"kind": kind, "id": ident, "label": label or ident}


def _by_key(index: dict[str, dict[str, Any]]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for pkg in index:
        out.setdefault(_package_key(pkg), []).append(pkg)
    return out


def _flatpak_matches(app_id: str, name: str, index, by_key) -> list[tuple[str, str, str]]:
    """(package, strength, evidence) for the packages that look like this Flatpak. Only name
    keys and desktop IDs are looked up, so this stays fast on a 2,000-package index."""
    cands = {p for k in flatpak_keys(app_id, name) for p in by_key.get(k, [])}
    cands |= {p for p, e in index.items() if f"{app_id}.desktop" in (e.get("apps") or [])}
    out = []
    for p in sorted(cands):
        m = match_flatpak(app_id, name, p, index[p])
        if m:
            out.append((p, *m))
    return out


def installed_twice(inv: dict[str, Any]) -> list[dict[str, Any]]:
    """Programs this machine has more than one way: [{label, installs: [ref, ref], evidence}]."""
    index = _index(inv)
    by_key = _by_key(index)
    bins: dict[str, list[str]] = {}
    for pkg, e in index.items():
        for b in e.get("bins") or []:
            if isinstance(b, str):
                bins.setdefault(b, []).append(pkg)
    out = []
    for app_id, name in sorted(_flatpaks(inv).items()):
        for pkg, strength, why in _flatpak_matches(app_id, name, index, by_key):
            if strength == "same":
                out.append({"label": name or app_id, "evidence": [why],
                            "installs": [ref("package", pkg), ref("flatpak", app_id, name)]})
    for prog in _programs(inv):
        for pkg in sorted(bins.get(prog, [])):
            out.append({"label": prog, "evidence": [f"{pkg} provides the {prog} command too"],
                        "installs": [ref("package", pkg), ref("bin", prog, f"~/.local/bin/{prog}")]})
    return out


# --- two machines ---------------------------------------------------------------------------


def cross_links(left: dict[str, Any], right: dict[str, Any], only: dict[str, dict[str, set[str]]]) -> list[dict[str, Any]]:
    """Programs one machine has from its distribution and the other another way.

    only[side] holds that side's unmatched items: {"package": names chosen there and missing on
    the other side, "flatpak": app IDs only there, "bin": program names only there}. A link is
    {left: ref, right: ref, strength, evidence}; "same" links replace those two items."""
    invs = {"left": left, "right": right}
    index = {s: _index(i) for s, i in invs.items()}
    by_key = {s: _by_key(index[s]) for s in invs}
    flat = {s: _flatpaks(i) for s, i in invs.items()}
    links: dict[tuple[str, str, str, str], dict[str, Any]] = {}

    def add(side: str, mine: dict[str, str], theirs: dict[str, str], strength: str, why: str) -> None:
        lref, rref = (mine, theirs) if side == "left" else (theirs, mine)
        k = (lref["kind"], lref["id"], rref["kind"], rref["id"])
        if k not in links or (strength == "same" and links[k]["strength"] != "same"):
            links[k] = {"left": lref, "right": rref, "strength": strength, "evidence": [why]}

    for side, oside in (("left", "right"), ("right", "left")):
        # A Flatpak only here, and the other machine's distribution package (chosen or not).
        for app_id in sorted(only[side].get("flatpak", set())):
            name = flat[side].get(app_id, "")
            for pkg, strength, why in _flatpak_matches(app_id, name, index[oside], by_key[oside]):
                add(side, ref("flatpak", app_id, name), ref("package", pkg), strength, why)
        # A package chosen only here, and the other machine's Flatpak or ~/.local/bin program.
        for pkg in sorted(only[side].get("package", set())):
            entry = index[side].get(pkg, {})
            for app_id, name in sorted(flat[oside].items()):
                m = match_flatpak(app_id, name, pkg, entry)
                if m:
                    add(side, ref("package", pkg), ref("flatpak", app_id, name), *m)
            for prog in sorted(only[oside].get("bin", set())):
                m = match_program(prog, pkg, entry)
                if m:
                    add(side, ref("package", pkg), ref("bin", prog, f"~/.local/bin/{prog}"), *m)
    return sorted(links.values(), key=lambda link: (link["left"]["label"].lower(), link["left"]["id"]))
