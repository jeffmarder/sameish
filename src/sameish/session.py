"""Review sessions: comparison results as decidable items, plus remembered decisions.

An Item is one thing that differs between two machines, with a stable key, a
state, what each side has, detail for drilling in, and a fingerprint of both
sides. This is the model a UI (TUI or local web page) works on; the CLI renders
the same items.

Decisions are remembered per pair of machines (by machine key, not hostname):
  use       make both the same, with the named machine's version wanted (a plan;
            nothing applies it yet)
  different the difference is intentional; stays quiet until either side changes
  ignore    never show this item again

Plus one decision that isn't about a difference: "unstow" (stop managing a Stow package on one
machine), stored under the key "unstow:<package>@<machine key>".
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, UTC
from pathlib import Path
from typing import Any

from .compare import Comparison

ACTIONS = ("use", "different", "ignore")
STATE_SCHEMA = "sameish.decisions/0"


@dataclass
class Item:
    key: str
    area: str  # "package", "home", "service", "stow", "flatpak", "bin", "dconf"
    title: str
    state: str
    left: dict[str, Any] | None
    right: dict[str, Any] | None
    detail: dict[str, Any] = field(default_factory=dict)
    fingerprint: str = ""
    decision: dict[str, Any] | None = None
    view: str = "open"  # "open", "planned", "accepted", "ignored", "changed"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _fp(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()[:16]


def build_items(cmp: Comparison) -> list[Item]:
    """Items from a comparison. Fingerprints are keyed by machine, not by left/right, so a
    decision made while comparing A with B still holds when comparing B with A."""
    items: list[Item] = []
    mk = {"left": cmp.left["machine_key"], "right": cmp.right["machine_key"]}

    def by_machine(left_value: Any, right_value: Any) -> str:
        return _fp({mk["left"]: left_value, mk["right"]: right_value})

    def stow(ident: str, side: int) -> dict[str, Any]:
        info = cmp.home_stow.get(ident, (None, None))[side]
        return {"stow": info} if info else {}

    for d in cmp.differing:
        lf, rf = cmp.home_fps.get(d.id, (None, None))
        items.append(Item(
            key=f"home:{d.id}", area="home", title=d.id, state="differs",
            left={"present": True, "fp": lf, **stow(d.id, 0)}, right={"present": True, "fp": rf, **stow(d.id, 1)},
            detail={"changed": d.changed, "only_left": d.only_left, "only_right": d.only_right,
                    "partial": d.partial},
            fingerprint=by_machine(lf, rf),
        ))
    for ident, side in [(i, "left") for i in cmp.home_only_left] + [(i, "right") for i in cmp.home_only_right]:
        lf, rf = cmp.home_fps.get(ident, (None, None))
        items.append(Item(
            key=f"home:{ident}", area="home", title=ident, state=f"only-{side}",
            left={"present": True, "fp": lf, **stow(ident, 0)} if side == "left" else None,
            right={"present": True, "fp": rf, **stow(ident, 1)} if side == "right" else None,
            fingerprint=by_machine(lf, rf),
        ))

    for side, units in (("left", cmp.services_only_left), ("right", cmp.services_only_right)):
        for unit in units:
            items.append(Item(
                key=f"service:{unit}", area="service", title=unit, state=f"only-{side}",
                left={"enabled": True} if side == "left" else None,
                right={"enabled": True} if side == "right" else None,
                fingerprint=_fp("service", mk[side], unit),
            ))

    for side, pkgs in (("left", cmp.stow_only_left), ("right", cmp.stow_only_right)):
        for pkg in pkgs:
            items.append(Item(
                key=f"stow:{pkg}", area="stow", title=pkg, state=f"linked-only-{side}",
                left={"linked": True} if side == "left" else None,
                right={"linked": True} if side == "right" else None,
                fingerprint=_fp("stow", mk[side], pkg),
            ))

    for d in cmp.dconf_differing:
        lf, rf = cmp.dconf_fps.get(d.id, (None, None))
        items.append(Item(
            key=f"dconf:{d.id}", area="dconf", title=d.id, state="differs",
            left={"present": True, "fp": lf}, right={"present": True, "fp": rf},
            detail={"changed": d.changed, "only_left": d.only_left, "only_right": d.only_right, "partial": False},
            fingerprint=by_machine(lf, rf),
        ))
    for path, side in [(p, "left") for p in cmp.dconf_only_left] + [(p, "right") for p in cmp.dconf_only_right]:
        lf, rf = cmp.dconf_fps.get(path, (None, None))
        items.append(Item(
            key=f"dconf:{path}", area="dconf", title=path, state=f"only-{side}",
            left={"present": True, "fp": lf} if side == "left" else None,
            right={"present": True, "fp": rf} if side == "right" else None,
            fingerprint=by_machine(lf, rf),
        ))

    for side, names in (("left", cmp.programs_only_left), ("right", cmp.programs_only_right)):
        for name in names:
            value = cmp.programs.get(name, (None, None))[0 if side == "left" else 1] or {}
            items.append(Item(
                key=f"bin:{name}", area="bin", title=name, state=f"only-{side}",
                left=value if side == "left" else None, right=value if side == "right" else None,
                fingerprint=_fp("bin", mk[side], name),
            ))

    for side, apps in (("left", cmp.flatpak_only_left), ("right", cmp.flatpak_only_right)):
        for app in apps:
            installs = cmp.flatpak_apps.get(app, (None, None))[0 if side == "left" else 1] or []
            value = {"installed": installs}
            items.append(Item(
                key=f"flatpak:{app}", area="flatpak", title=app, state=f"only-{side}",
                left=value if side == "left" else None, right=value if side == "right" else None,
                # Updates and version changes don't reopen a decision; only which machine has it.
                fingerprint=_fp("flatpak", mk[side], app),
            ))

    # Packages: one item per package (or matched pair across distributions).
    right_chosen = {m.name for m in cmp.package_matches_right}
    paired: set[tuple[str, str]] = set()
    for m in cmp.package_matches_left:
        if m.status == "other-name" and len(m.candidates) == 1 and m.candidates[0] in right_chosen:
            paired.add((m.name, m.candidates[0]))
    paired_right = {r for _, r in paired}
    for side, matches in (("left", cmp.package_matches_left), ("right", cmp.package_matches_right)):
        for m in matches:
            if side == "right" and m.name in paired_right:
                continue
            pair = next((p for p in paired if p[0] == m.name), None) if side == "left" else None
            if pair:
                key, title, state = f"package:{pair[0]}|{pair[1]}", f"{pair[0]} / {pair[1]}", "chosen-both-renamed"
                lv, rv = {"chosen": pair[0]}, {"chosen": pair[1]}
            else:
                key, title = f"package:{m.name}", m.name
                state = {"missing": f"only-{side}", "same-name": f"dependency-on-{'right' if side == 'left' else 'left'}",
                         "other-name": f"renamed-on-{'right' if side == 'left' else 'left'}",
                         "possible": f"possible-on-{'right' if side == 'left' else 'left'}"}[m.status]
                mine = {"chosen": m.name}
                theirs = {"installed": m.candidates} if m.candidates else None
                lv, rv = (mine, theirs) if side == "left" else (theirs, mine)
            items.append(Item(
                key=key, area="package", title=title, state=state, left=lv, right=rv,
                detail={"candidates": m.candidates, "evidence": m.evidence, "confirmed": m.confirmed},
                fingerprint=by_machine(lv, rv),
            ))
    _installed_differently(items, cmp, mk)
    return sorted(items, key=lambda i: (i.area, i.key))


ITEM_KEY_OF_REF = {"package": "package:{}", "flatpak": "flatpak:{}", "bin": "bin:{}"}


def _installed_differently(items: list[Item], cmp: Comparison, mk: dict[str, str]) -> None:
    """Fold "only on left" + "only on right" into one item when both are the same program through
    different package managers; add hints for possible ones; list programs installed twice."""
    by_key = {i.key: i for i in items}
    for link in cmp.program_links:
        lref, rref = link["left"], link["right"]
        lkey, rkey = (ITEM_KEY_OF_REF[r["kind"]].format(r["id"]) for r in (lref, rref))
        if link["strength"] == "same":
            for k in (lkey, rkey):
                if k in by_key:
                    items.remove(by_key.pop(k))
            label = lref["label"] if lref["kind"] == "flatpak" else rref["label"] if rref["kind"] == "flatpak" else lref["label"]
            items.append(Item(
                key=f"same:{lref['kind']}:{lref['id']}|{rref['kind']}:{rref['id']}", area="package", title=label,
                state="other-manager", left=dict(lref), right=dict(rref), detail={"evidence": link["evidence"]},
                fingerprint=_fp({mk["left"]: lref, mk["right"]: rref}),
            ))
        else:
            for k, theirs, oside in ((lkey, rref, "right"), (rkey, lref, "left")):
                if k in by_key and by_key[k].state.startswith("only-"):
                    by_key[k].detail.setdefault("maybe_also", []).append(
                        {"side": oside, **theirs, "evidence": link["evidence"]})
    for side, found in (("left", cmp.installed_twice_left), ("right", cmp.installed_twice_right)):
        for t in found:
            refs = t["installs"]
            items.append(Item(
                key=f"twice:{mk[side]}:" + "|".join(f"{r['kind']}:{r['id']}" for r in refs), area="package",
                title=t["label"], state=f"twice-on-{side}",
                left={"installs": refs} if side == "left" else None, right={"installs": refs} if side == "right" else None,
                detail={"evidence": t["evidence"]}, fingerprint=_fp("twice", mk[side], refs),
            ))


# --- state -----------------------------------------------------------------------------


def state_dir() -> Path:
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "sameish"


def _ensure_dir(path: Path) -> Path:
    """Create Sameish's state directories with mode 0700 (every level Sameish owns)."""
    for d in [*reversed(path.parents), path]:
        if not d.exists():
            d.mkdir(mode=0o700)
    os.chmod(path, 0o700)
    return path


def write_private(path: Path, text: str) -> None:
    """Atomically write a file that is 0600 from the moment it exists."""
    _ensure_dir(path.parent)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(tmp, path)


def pair_key(a: str, b: str) -> str:
    return hashlib.sha256("|".join(sorted((a, b))).encode()).hexdigest()[:16]


@dataclass
class DecisionStore:
    path: Path
    data: dict[str, Any]

    @classmethod
    def for_peers(cls, left: dict[str, Any], right: dict[str, Any], base: Path | None = None) -> DecisionStore:
        base = base or state_dir()
        path = base / "peers" / f"{pair_key(left['machine_key'], right['machine_key'])}.json"
        try:
            data = json.loads(path.read_text())
            if data.get("schema") != STATE_SCHEMA:
                raise ValueError("unknown schema")
        except (OSError, ValueError):
            data = {"schema": STATE_SCHEMA, "peers": {}, "decisions": {}}
        for side in (left, right):
            data["peers"][side["machine_key"]] = {"hostname": side["hostname"], "os": side["os_name"]}
        return cls(path, data)

    def save(self) -> None:
        _ensure_dir(self.path.parent.parent)
        write_private(self.path, json.dumps(self.data, indent=2, sort_keys=True))

    @property
    def decisions(self) -> dict[str, dict[str, Any]]:
        return self.data["decisions"]

    def decide(self, item: Item, action: str, source: str | None = None, file: str | None = None) -> None:
        """file: for a per-file choice inside a home folder, the file's path within it."""
        if action not in ACTIONS:
            raise ValueError(f"unknown action {action!r}")
        record = {"action": action, "fingerprint": item.fingerprint, "state": item.state,
                  "at": datetime.now(UTC).isoformat(timespec="seconds")}
        if file is not None:
            record["file"] = file
        if action == "use":
            if not source:
                raise ValueError("'use' needs the machine whose version is wanted")
            record["source"] = source
        self.decisions[item.key] = record

    def decide_unstow(self, machine_key: str, package: str) -> str:
        from .machine import SAFE_NAME

        if not SAFE_NAME.match(package):
            raise ValueError("invalid Stow package name")
        key = unstow_key(package, machine_key)
        self.decisions[key] = {"action": "unstow", "machine": machine_key, "package": package,
                               "at": datetime.now(UTC).isoformat(timespec="seconds")}
        return key

    def unstow_decisions(self) -> list[tuple[str, dict[str, Any]]]:
        return sorted((k, d) for k, d in self.decisions.items() if d.get("action") == "unstow")

    def forget_after_unstow(self, key: str) -> None:
        """After a package stopped being managed by Stow: its decision is done, and "linked" is no
        longer the agreed state (otherwise drift would suggest unlinking it on the other machine)."""
        d = self.decisions.pop(key, None)
        if d:
            self.data.get("agreed", {}).pop(f"stow:{d['package']}", None)

    def clear(self, key: str) -> bool:
        return self.decisions.pop(key, None) is not None


def file_key(item_key: str, rel: str) -> str:
    """Decision key for choosing one file inside a home folder (the record's "file" says which)."""
    return f"{item_key}#file:{rel}"


def unstow_key(package: str, machine_key: str) -> str:
    return f"unstow:{package}@{machine_key}"


def apply_decisions(items: list[Item], store: DecisionStore) -> None:
    for item in items:
        d = store.decisions.get(item.key)
        if d is None:
            continue
        item.decision = d
        if d["action"] == "ignore":
            item.view = "ignored"
        elif d.get("fingerprint") != item.fingerprint:
            item.view = "changed"  # something moved since the decision; review again
        elif d["action"] == "different":
            item.view = "accepted"
        else:
            item.view = "planned"


def save_last_session(cmp: Comparison, items: list[Item], base: Path | None = None) -> Path:
    path = _ensure_dir(base or state_dir()) / "last-session.json"
    write_private(path, json.dumps({"schema": "sameish.session/0", "left": cmp.left, "right": cmp.right,
                                    "items": [i.to_dict() for i in items], "stow": stow_summary(cmp)}, indent=1))
    return path


def stow_summary(cmp: Comparison) -> dict[str, Any]:
    """Stow packages linked on each machine, for offering "stop using Stow"."""
    return {side: {"packages": sorted(cmp.stow_linked[side]), "dirs": sorted(set(cmp.stow_linked[side].values()))}
            for side in ("left", "right")}


def load_last_session(base: Path | None = None) -> dict[str, Any]:
    path = (base or state_dir()) / "last-session.json"
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        raise LookupError("no comparison yet; run `sameish compare HOST` first") from None


def resolve(items: list[dict[str, Any]], query: str) -> list[dict[str, Any]]:
    """Find items by exact key, exact title, or unambiguous key suffix."""
    for test in (lambda i: i["key"] == query,
                 lambda i: i["title"] == query or query in i["title"].split(" / "),
                 lambda i: i["key"].endswith(query) or i["key"].endswith("/" + query)):
        found = [i for i in items if test(i)]
        if found:
            return found
    return []


# --- last agreed state --------------------------------------------------------------------


def _side_value(item: Item, side: str) -> str | None:
    """The value an item has on one side, in the same terms as Comparison.same."""
    v = item.left if side == "left" else item.right
    if not v:
        return None
    if item.area in ("home", "dconf"):
        return v.get("fp")
    if item.area == "package":
        return "chosen" if "chosen" in v else None
    if item.area == "service":
        return "enabled"
    if item.area == "stow":
        return "linked"
    if item.area == "flatpak":
        return "installed"
    if item.area == "bin":
        return "present"
    return None


def annotate_drift(items: list[Item], store: DecisionStore) -> None:
    """Explain each difference against the last state both machines agreed on:
    which side changed (or removed it), or both (a conflict)."""
    agreed = store.data.get("agreed", {})
    for item in items:
        a = agreed.get(item.key)
        if not a:
            continue
        value = a.get("value")
        changed = [s for s in ("left", "right") if _side_value(item, s) != value]
        if not changed:
            continue
        side = changed[0] if len(changed) == 1 else "both"
        item.detail["drift"] = {
            "changed": side,
            "removed": side != "both" and _side_value(item, side) is None,
            "agreed_at": a.get("at"),
        }


def record_agreement(cmp: Comparison, store: DecisionStore) -> int:
    """Remember everything that is the same on both machines now. Returns how many changed."""
    agreed = store.data.setdefault("agreed", {})
    now = datetime.now(UTC).isoformat(timespec="seconds")
    changed = 0
    for key, value in cmp.same.items():
        old = agreed.get(key)
        if not old or old.get("value") != value:
            agreed[key] = {"value": value, "at": now}
            changed += 1
    return changed
