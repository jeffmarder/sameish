"""Compare two inventories: what differs between two machines.

Defaults cancel out when the same app is configured on both machines, so a
difference between peers is meaningful even where no baseline exists. Works
on inventory dicts (as produced by `inspect --json`), which may come from
another machine and are treated as untrusted data.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .model import SCHEMA

# Home classifications worth comparing. Sensitive and generated items are never compared.
HOME_COMPARABLE = {"selected", "candidate", "unclassified", "review", "baseline"}


class InventoryError(ValueError):
    pass


def validate(inv: Any, label: str) -> dict[str, Any]:
    if not isinstance(inv, dict):
        raise InventoryError(f"{label}: not an inventory object")
    schema = inv.get("schema")
    if not isinstance(schema, str) or schema.split("/")[0] != SCHEMA.split("/")[0]:
        raise InventoryError(f"{label}: unknown schema {schema!r}")
    if schema != SCHEMA:
        raise InventoryError(f"{label}: schema {schema} not supported by this version ({SCHEMA})")
    resources = inv.get("resources")
    if not isinstance(resources, list) or not all(isinstance(r, dict) for r in resources):
        raise InventoryError(f"{label}: malformed resource list")
    for r in resources:
        if not isinstance(r.get("id"), str) or not isinstance(r.get("kind"), str):
            raise InventoryError(f"{label}: resource without id/kind")
        if not isinstance(r.get("attrs", {}), dict):
            raise InventoryError(f"{label}: malformed attrs for {r.get('id')}")
    if not isinstance(inv.get("host"), dict):
        raise InventoryError(f"{label}: missing host")
    return inv


@dataclass
class SettingDiff:
    id: str
    changed: list[str] = field(default_factory=list)
    only_left: list[str] = field(default_factory=list)
    only_right: list[str] = field(default_factory=list)
    partial: bool = False


@dataclass
class Comparison:
    left: dict[str, Any]
    right: dict[str, Any]
    differing: list[SettingDiff] = field(default_factory=list)
    home_only_left: list[str] = field(default_factory=list)
    home_only_right: list[str] = field(default_factory=list)
    home_same: int = 0
    home_same_partial: int = 0  # no differences in the part that could be compared
    stow_only_left: list[str] = field(default_factory=list)
    stow_only_right: list[str] = field(default_factory=list)
    services_only_left: list[str] = field(default_factory=list)
    services_only_right: list[str] = field(default_factory=list)
    packages_only_left: list[str] | None = None
    packages_only_right: list[str] | None = None
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "sameish.comparison/0",
            "left": self.left,
            "right": self.right,
            "home": {
                "differing": [d.__dict__ for d in self.differing],
                "only_left": self.home_only_left,
                "only_right": self.home_only_right,
                "same": self.home_same,
                "same_partially_compared": self.home_same_partial,
            },
            "stow_packages": {"only_left": self.stow_only_left, "only_right": self.stow_only_right},
            "services": {"only_left": self.services_only_left, "only_right": self.services_only_right},
            "packages": {"only_left": self.packages_only_left, "only_right": self.packages_only_right},
            "notes": self.notes,
        }


def _host_label(inv: dict[str, Any]) -> dict[str, Any]:
    host = inv.get("host", {})
    os_info = host.get("os") or {}
    return {
        "hostname": host.get("hostname") or "?",
        "os_id": os_info.get("ID") or "?",
        "os_name": os_info.get("NAME") or "unknown OS",
    }


def _home(inv: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        r["id"]: r
        for r in inv["resources"]
        if r.get("scope") == "user"
        and r.get("classification") in HOME_COMPARABLE
        and r["kind"] in ("config-file", "config-dir", "symlink")
        and r.get("status") != "stow-dir"
    }


def _contents(r: dict[str, Any]) -> dict[str, str] | None:
    attrs = r.get("attrs", {})
    if r["kind"] == "config-dir":
        c = attrs.get("contents")
        return c if isinstance(c, dict) else None
    fp = attrs.get("fingerprint") or (f"link:{attrs.get('target')}" if r["kind"] == "symlink" else None)
    return {"": fp} if isinstance(fp, str) else None


def _diff_setting(ident: str, a: dict[str, Any], b: dict[str, Any]) -> SettingDiff | None:
    ca, cb = _contents(a), _contents(b)
    d = SettingDiff(ident)
    if ca is None or cb is None:
        d.partial = True
        return d  # cannot tell; report rather than assume equal
    for path in sorted(set(ca) | set(cb)):
        if path not in cb:
            d.only_left.append(path)
        elif path not in ca:
            d.only_right.append(path)
        elif ca[path] != cb[path]:
            d.changed.append(path)
    d.partial = bool(a.get("attrs", {}).get("contents_partial") or b.get("attrs", {}).get("contents_partial"))
    if not (d.changed or d.only_left or d.only_right):
        return "partial" if d.partial else None
    return d


def _linked_stow_packages(inv: dict[str, Any]) -> set[str]:
    return {
        str(r["attrs"].get("package"))
        for r in inv["resources"]
        if r["kind"] == "managed-link" and r.get("attrs", {}).get("package")
    }


def _enabled_units(inv: dict[str, Any]) -> set[str]:
    out = set()
    for r in inv["resources"]:
        attrs = r.get("attrs", {})
        if r["kind"] == "service-link" and attrs.get("wanted_by") and r.get("classification") == "candidate":
            scope = " (user)" if attrs.get("unit_scope") == "user" else ""
            out.add(f"{attrs.get('unit')}{scope}")
    return out


def _chosen_packages(inv: dict[str, Any]) -> set[str]:
    return {
        r["id"]
        for r in inv["resources"]
        if r["kind"] == "package" and r.get("classification") == "selected"
    }


def _areas(inv: dict[str, Any]) -> set[str]:
    areas = set()
    for cov in inv.get("coverage", []):
        if isinstance(cov, dict) and isinstance(cov.get("area"), str):
            areas.add(cov["area"])
    return areas


def compare(left: dict[str, Any], right: dict[str, Any]) -> Comparison:
    cmp = Comparison(_host_label(left), _host_label(right))
    al, ar = _areas(left), _areas(right)
    both = al & ar
    for label, inv in ((cmp.left["hostname"], left), (cmp.right["hostname"], right)):
        for w in inv.get("warnings", []):
            if isinstance(w, str):
                cmp.notes.append(f"{label}: {w}")

    if "home-scan" in both:
        _compare_home(cmp, left, right)
    else:
        cmp.notes.append("home settings not compared: not inspected on both machines")
    if "etc-scan" in both:
        ul, ur = _enabled_units(left), _enabled_units(right)
        cmp.services_only_left, cmp.services_only_right = sorted(ul - ur), sorted(ur - ul)
    else:
        cmp.notes.append("services not compared: /etc not inspected on both machines")
    if "packages" not in both:
        cmp.notes.append("packages not compared: not inventoried on both machines")
    elif cmp.left["os_id"] == cmp.right["os_id"] and cmp.left["os_id"] != "?":
        pl, pr = _chosen_packages(left), _chosen_packages(right)
        cmp.packages_only_left, cmp.packages_only_right = sorted(pl - pr), sorted(pr - pl)
    else:
        cmp.notes.append(
            f"packages not compared: {cmp.left['os_name']} and {cmp.right['os_name']} need "
            "cross-distribution package matching (not implemented yet)"
        )
    cmp.notes.append("home settings are compared by content fingerprint; values are not shown")
    return cmp


def _compare_home(cmp: Comparison, left: dict[str, Any], right: dict[str, Any]) -> None:
    hl, hr = _home(left), _home(right)
    for ident in sorted(set(hl) | set(hr)):
        if ident not in hr:
            cmp.home_only_left.append(ident)
        elif ident not in hl:
            cmp.home_only_right.append(ident)
        else:
            d = _diff_setting(ident, hl[ident], hr[ident])
            if d is None:
                cmp.home_same += 1
            elif d == "partial":
                cmp.home_same += 1
                cmp.home_same_partial += 1
            else:
                cmp.differing.append(d)

    sl, sr = _linked_stow_packages(left), _linked_stow_packages(right)
    cmp.stow_only_left, cmp.stow_only_right = sorted(sl - sr), sorted(sr - sl)
