"""The overview: how same-ish two machines are (the meter), and what happened on each (the diary).

Both are built from data Sameish already has, with nothing installed or running in advance:

- the meter counts what the comparison found, area by area, from the same items the review shows;
- the diary reads the package manager's own history (timestamped installs and removals, back to the
  installation), the modification times the scans record for settings, /etc files and service links,
  and the syncs Sameish carried out itself.

Honesty rules: a file's time is only when it last changed (files keep no history), so file entries are
marked approximate; areas without any dates (Flatpak apps, GSettings) are named in the notes rather than
silently left out; and nothing is counted as the same unless the comparison found it the same.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from .availability import reconcilability
from .compare import HOME_COMPARABLE, Comparison, program_name
from .session import Item

AREA_ORDER = ("package", "flatpak", "bin", "home", "dconf", "service", "stow")
CATEGORIES = ("same", "equivalent", "kept", "planned", "differs", "unreconcilable", "ignored")
LOCAL_BIN = "~/.local/bin/"
OVERRIDES = "~/.local/share/flatpak/overrides/"
MAX_DIARY = 1000  # events returned, newest first


def area_of_key(key: str) -> str | None:
    """The review area an item key belongs to (as the UI lists it)."""
    prefix, _, rest = key.partition(":")
    if prefix == "same":
        return "package"  # the same program installed differently: counted with packages
    if prefix == "home":
        if rest.startswith(LOCAL_BIN):
            return "bin"
        if rest.startswith(OVERRIDES):
            return "flatpak"
        return "home"
    return prefix if prefix in AREA_ORDER else None


def equivalent(item: Item) -> bool:
    """The same software on both machines, just packaged or chosen differently."""
    s = item.state
    return item.area == "package" and (s in ("chosen-both-renamed", "other-manager")
                                       or s.startswith(("renamed-on-", "dependency-on-")))


def category(item: Item) -> str:
    if item.view == "ignored":
        return "ignored"
    if equivalent(item):
        return "equivalent"
    if item.view == "accepted":
        return "kept"
    if item.view == "planned":
        return "planned"
    if item.area == "package" and item.state.startswith("only-") and \
            reconcilability(item) in ("distro-specific", "not-available"):
        return "unreconcilable"
    return "differs"


def _percent(part: int, whole: int) -> int | None:
    # Rounded down, so 100% means nothing at all differs.
    return part * 100 // whole if whole else None


def meter(cmp: Comparison, items: list[Item]) -> dict[str, Any]:
    areas = {a: dict.fromkeys(CATEGORIES, 0) for a in AREA_ORDER}
    for key in cmp.same:
        area = area_of_key(key)
        if area:
            areas[area]["same"] += 1
    # Settings that matched as far as they could be compared (large folders are compared in part).
    areas["home"]["same"] += cmp.home_same_partial
    for item in items:
        area = area_of_key(item.key)
        if area:
            areas[area][category(item)] += 1

    def summary(c: dict[str, int]) -> dict[str, Any]:
        counted = sum(c.values()) - c["ignored"]
        return {**c, "counted": counted, "percent": _percent(c["same"] + c["equivalent"], counted),
                "projected": _percent(c["same"] + c["equivalent"] + c["planned"], counted) if c["planned"] else None}

    total = {k: sum(areas[a][k] for a in AREA_ORDER) for k in CATEGORIES}
    return {
        "areas": [{"area": a, **summary(areas[a])} for a in AREA_ORDER if sum(areas[a].values())],
        "total": summary(total),
        "partial": cmp.home_same_partial,
    }


# --- diary --------------------------------------------------------------------------------

STATUS_BY_VIEW = {"open": "differs", "changed": "differs", "planned": "planned", "accepted": "kept",
                  "ignored": "ignored"}


class _Lookup:
    """Where an entry stands now: an open difference (with its item), the same on both, and so on."""

    def __init__(self, cmp: Comparison, items: list[Item]) -> None:
        self.cmp = cmp
        self.items = {i.key: i for i in items}
        self.packages: dict[str, Item] = {}
        for i in items:
            if i.area == "package":
                for name in i.title.split(" / "):
                    self.packages.setdefault(name, i)

    def item(self, key: str | None) -> dict[str, Any]:
        i = self.items.get(key) if key else None
        if i is not None:
            return {"item": i.key, "status": "same-ish" if equivalent(i) else STATUS_BY_VIEW.get(i.view, "differs")}
        if key and key in self.cmp.same:
            return {"item": None, "status": "same"}
        return {"item": None, "status": None}

    def package(self, name: str, action: str, own: dict, theirs: dict) -> dict[str, Any]:
        i = self.packages.get(name)
        link = i.key if i is not None else None
        # What happened since this event, on this machine, comes first: removed again, or back.
        if action == "install" and name not in own:
            return {"item": link, "status": "gone"}
        if action == "remove" and name in own:
            return {"item": link, "status": "reinstalled"}
        if i is not None:
            return self.item(i.key)
        if action == "install":
            names = {name, self.cmp.package_pairs.get(name, name)}  # media-gfx/gimp on Gentoo is gimp
            return {"item": None, "status": "same" if any(f"package:{n}" in self.cmp.same for n in names) else None}
        return {"item": None, "status": "gone-both" if name not in theirs else None}


def _index(inv: dict[str, Any]) -> dict:
    ix = inv.get("package_index")
    return ix if isinstance(ix, dict) else {}


def _file_entry(r: dict[str, Any]) -> tuple[str, str, str | None] | None:
    """(kind, name, item key) for a resource whose modification time belongs in the diary, else None."""
    kind, scope, cls, ident = r.get("kind"), r.get("scope"), r.get("classification"), r.get("id")
    attrs = r.get("attrs", {})
    if kind == "program":
        name = program_name(ident)
        return ("program", name, f"bin:{name}") if name else None
    if kind == "service-link":
        if cls != "candidate" or not attrs.get("wanted_by") or not isinstance(attrs.get("unit"), str):
            return None
        unit = attrs["unit"] + (" (user)" if attrs.get("unit_scope") == "user" else "")
        return "service", unit, f"service:{unit}"
    if kind not in ("config-file", "config-dir", "symlink") or r.get("status") == "stow-dir":
        return None
    if scope == "user" and cls in HOME_COMPARABLE - {"baseline"}:
        return "setting", ident, f"home:{ident}"
    if scope == "system" and cls in ("selected", "candidate"):
        return "etc", ident, None  # /etc contents aren't compared between machines (yet)
    return None


def _when(value: Any) -> datetime | None:
    try:
        when = datetime.fromisoformat(value) if isinstance(value, str) else None
    except ValueError:
        return None
    return when if when is not None and when.tzinfo is not None else None


def diary(invs: dict[str, dict[str, Any]], cmp: Comparison, items: list[Item],
          store_data: dict[str, Any] | None = None) -> dict[str, Any]:
    look = _Lookup(cmp, items)
    events: list[dict[str, Any]] = []
    notes: list[str] = []
    begins: dict[str, str | None] = {}
    for side, other in (("left", "right"), ("right", "left")):
        inv, host = invs[side], (cmp.left if side == "left" else cmp.right)["hostname"]
        own, theirs = _index(inv), _index(invs[other])
        history = inv.get("history")
        begins[side] = history.get("begins") if isinstance(history, dict) else None
        if not isinstance(history, dict):
            notes.append(f"{host}: no package history (the package manager's log was not readable)")
        for e in (history or {}).get("events", []) if isinstance(history, dict) else []:
            if _when(e.get("at")) is None:
                continue
            events.append({"side": side, "at": e["at"], "kind": e["action"], "command": e.get("command"),
                           "others": e.get("others", 0),
                           "names": [{"name": n, **look.package(n, e["action"], own, theirs)} for n in e["names"]]})
        for r in inv.get("resources", []):
            entry = _file_entry(r)
            at = r.get("attrs", {}).get("modified")
            if entry is None or _when(at) is None:
                continue
            kind, name, key = entry
            events.append({"side": side, "at": at, "kind": kind, "approx": kind != "service",
                           "names": [{"name": name, **look.item(key)}]})
    keys = {cmp.left["machine_key"]: "left", cmp.right["machine_key"]: "right"}
    for sync in (store_data or {}).get("syncs", []):
        if not isinstance(sync, dict) or _when(sync.get("at")) is None:
            continue
        ops = [{"side": keys.get(o.get("machine")), "summary": o.get("summary"), "ok": bool(o.get("ok"))}
               for o in sync.get("ops", []) if isinstance(o, dict)]
        events.append({"side": None, "at": sync["at"], "kind": "sync", "ops": ops})
    events.sort(key=lambda e: _when(e["at"]), reverse=True)
    if len(events) > MAX_DIARY:
        notes.append(f"showing the latest {MAX_DIARY} of {len(events)} entries")
        events = events[:MAX_DIARY]
    notes.append("a settings file shows only its latest change: files keep no history of their own")
    notes.append("Flatpak apps and GSettings values carry no dates, so they aren't in the diary")
    return {"events": events, "begins": begins, "notes": notes}
