"""Attach to package items whether they can be reconciled at all.

For each package chosen on one machine and missing on the other, record:
  detail["distro_specific"]  evidence that it exists for its own distribution's tooling
  detail["availability"]     what the other machine's repositories offer:
                             same-name | other-name | possible | not-available | unknown
"""

from __future__ import annotations

import re
from typing import Any

from .machine import Machine
from .session import Item

FAMILY_LABEL = {"arch": "Arch Linux", "fedora": "Fedora"}


def other(side: str) -> str:
    return "right" if side == "left" else "left"


def source_package(inv: dict[str, Any], name: str) -> dict[str, Any]:
    res = next((r for r in inv["resources"] if r["kind"] == "package" and r["id"] == name), {})
    attrs = res.get("attrs", {})
    ix = inv.get("package_index", {}).get(attrs.get("name") or name, {})
    return {"name": attrs.get("name") or name, "url": attrs.get("url") or ix.get("url", ""),
            "description": attrs.get("description", ""),
            "bins": [f"/usr/bin/{b}" for b in ix.get("bins", [])[:3]],
            "distro_specific": attrs.get("distro_specific") or [],
            "foreign": bool(attrs.get("foreign")), "repository": attrs.get("repository")}


def _needs_lookup(item: Item) -> tuple[str, str] | None:
    """(source side, destination side) for package items the destination doesn't have."""
    if item.area != "package":
        return None
    m = re.match(r"(only|possible-on)-(left|right)$", item.state)
    if not m:
        return None
    kind, side = m.groups()
    return (side, other(side)) if kind == "only" else (other(side), side)


def enrich(items: list[Item], inv: dict[str, dict[str, Any]], machines: dict[str, Machine | None],
           refresh_metadata: bool = False, equivalences=None) -> list[str]:
    from .compare import CONFIRMED
    from .equivalence import family_of

    notes: list[str] = []
    wanted: dict[str, list[tuple[Item, dict[str, Any]]]] = {"left": [], "right": []}
    for item in items:
        sides = _needs_lookup(item)
        if not sides:
            continue
        src, dest = sides
        chosen = (item.left if src == "left" else item.right) or {}
        pkg = source_package(inv[src], chosen.get("chosen", item.title))
        if _family(inv[src]) == _family(inv[dest]) != "other":
            pkg["distro_specific"] = []  # tied to its distribution, but this is the same distribution
        item.detail["distro_specific"] = pkg["distro_specific"]
        item.detail["distro_specific_strong"] = any(
            not r.startswith("installs package-manager files") for r in pkg["distro_specific"])
        item.detail["source_family"] = _family(inv[src])
        eq = (equivalences.lookup(family_of(inv[src]), pkg["name"], family_of(inv[dest]))
              if equivalences is not None else None)
        if eq:
            item.detail["confirmed"] = True
            item.detail["availability"] = {"status": "other-name", "candidates": eq, "evidence": [CONFIRMED],
                                           "confirmed": True, "family": family_of(inv[dest]),
                                           "source_name": pkg["name"], "source_foreign": pkg["foreign"]}
            continue
        wanted[dest].append((item, pkg))
    for dest, entries in wanted.items():
        if not entries:
            continue
        machine = machines.get(dest)
        if machine is None:
            for item, _ in entries:
                item.detail["availability"] = {"status": "unknown", "reason": "no live machine to ask"}
            continue
        req = [{k: p[k] for k in ("name", "url", "description", "bins")} for _, p in entries]
        try:
            osinfo, found = machine.probe([{"kind": "os"}, {"kind": "search", "packages": req}],
                                          refresh_metadata=refresh_metadata)
        except Exception as exc:
            osinfo, found = {}, {"error": str(exc), "results": {}}
        if found.get("error"):
            notes.append(f"package availability unknown on {'the left' if dest == 'left' else 'the right'} "
                         f"machine: {found['error']}")
        for item, pkg in entries:
            av = found.get("results", {}).get(pkg["name"])
            if av is None:
                av = {"status": "unknown", "reason": found.get("error") or "not looked up"}
            av["family"] = osinfo.get("family")
            av["source_name"] = pkg["name"]
            av["source_foreign"] = pkg["foreign"]
            item.detail["availability"] = av
    return notes


def _family(inv: dict[str, Any]) -> str:
    os_info = (inv.get("host") or {}).get("os") or {}
    ids = {os_info.get("ID", "")} | set((os_info.get("ID_LIKE") or "").split())
    return "arch" if "arch" in ids else "fedora" if ids & {"fedora", "rhel", "centos"} else "other"


def strongly_specific(item: Item) -> bool:
    """Distribution-specific even if the other side has something by that name: it depends on
    the package manager or says so itself. Shipping a pacman/dnf hook alone isn't enough."""
    return any(not r.startswith("installs package-manager files") for r in item.detail.get("distro_specific") or [])


def reconcilability(item: Item) -> str:
    """One word for how a package item can be reconciled (for grouping in views)."""
    av = item.detail.get("availability") or {}
    if av.get("confirmed"):
        return "other-name"
    status = av.get("status", "unknown")
    if item.detail.get("distro_specific") and (strongly_specific(item) or status not in ("same-name", "other-name")):
        return "distro-specific"
    return status
