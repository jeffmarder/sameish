"""Compare two inventories: what differs between two machines.

Defaults cancel out when the same app is configured on both machines, so a
difference between peers is meaningful even where no baseline exists. Works
on inventory dicts (as produced by `inspect --json`), which may come from
another machine and are treated as untrusted data.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

from .model import SCHEMA

# Home classifications worth comparing. Sensitive and generated items are never compared.
HOME_COMPARABLE = {"selected", "candidate", "unclassified", "review", "baseline"}


class InventoryError(ValueError):
    pass


_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
MAX_DEPTH = 24


def _check_strings(value: Any, label: str, depth: int = 0) -> None:
    """Reject control characters (terminal escapes) and absurd nesting anywhere in peer data."""
    if depth > MAX_DEPTH:
        raise InventoryError(f"{label}: data nested too deeply")
    if isinstance(value, str):
        if _CONTROL.search(value):
            raise InventoryError(f"{label}: control characters in {value[:40]!r}")
    elif isinstance(value, dict):
        for k, v in value.items():
            _check_strings(k, label, depth + 1)
            _check_strings(v, label, depth + 1)
    elif isinstance(value, list):
        for v in value:
            _check_strings(v, label, depth + 1)


def _str_map(value: Any) -> bool:
    return isinstance(value, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in value.items())


def validate(inv: Any, label: str) -> dict[str, Any]:
    from .content import canonical_home_id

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
    _check_strings(inv, label)
    for r in resources:
        attrs = r.get("attrs", {})
        if r["kind"] in FLATPAK_KINDS:
            _validate_flatpak(r, label)
            continue
        if r["kind"] == "dconf-dir":
            _validate_dconf(r, label)
            continue
        if r.get("scope") == "user" and r["kind"] != "managed-link" and not canonical_home_id(r["id"]):
            raise InventoryError(f"{label}: unexpected home path {r['id']!r}")
        for key in ("contents", "managed_files"):
            if key in attrs and attrs[key] is not None and not _str_map(attrs[key]):
                raise InventoryError(f"{label}: malformed {key} for {r['id']}")
        if r["kind"] == "config-dir" and isinstance(attrs.get("contents"), dict):
            _apply_home_rules(r["id"], attrs["contents"])
        for key in ("fingerprint", "target"):
            if attrs.get(key) is not None and not isinstance(attrs[key], str):
                raise InventoryError(f"{label}: malformed {key} for {r['id']}")
        if r["kind"] == "program" and not program_name(r["id"]):
            raise InventoryError(f"{label}: unexpected program path {r['id']!r}")
        for name, ident in (attrs.get("managed_files") or {}).items():
            if not canonical_home_id(ident) or ("/" + name).find("/..") >= 0:
                raise InventoryError(f"{label}: unexpected Stow path {ident!r}")
        managed = attrs.get("managed")
        if managed is not None and (not isinstance(managed, dict) or not canonical_home_id(managed.get("source", ""))):
            raise InventoryError(f"{label}: malformed Stow info for {r['id']}")
    index = inv.get("package_index", {})
    if not isinstance(index, dict) or not all(
            isinstance(e, dict) and all(isinstance(e.get(k, []), list) for k in ("bins", "apps"))
            for e in index.values()):
        raise InventoryError(f"{label}: malformed package index")
    _validate_history(inv.get("history"), label)
    return inv


def _iso(value: Any) -> bool:
    from datetime import datetime

    if not isinstance(value, str) or len(value) > 40:
        return False
    try:
        return datetime.fromisoformat(value).tzinfo is not None
    except ValueError:
        return False


def _validate_history(history: Any, label: str) -> None:
    """Package events are only shown, never acted on, but they are still held to the shapes
    and limits Sameish itself produces."""
    from .machine import SAFE_NAME
    from .provenance import MAX_EVENT_NAMES, MAX_EVENTS

    if history is None:
        return
    ok = isinstance(history, dict) and (history.get("begins") is None or _iso(history.get("begins")))
    events = history.get("events") if ok else None
    ok = ok and isinstance(events, list) and len(events) <= MAX_EVENTS
    for e in events if ok else []:
        names = e.get("names") if isinstance(e, dict) else None
        ok = (isinstance(names, list) and 0 < len(names) <= MAX_EVENT_NAMES
              and all(isinstance(n, str) and len(n) <= 200 and SAFE_NAME.match(n) for n in names)
              and _iso(e.get("at")) and e.get("action") in ("install", "remove")
              and type(e.get("others", 0)) is int and e.get("others", 0) >= 0
              and isinstance(e.get("command", ""), str) and len(e.get("command", "")) <= 200)
        if not ok:
            break
    if not ok:
        raise InventoryError(f"{label}: malformed package history")


FLATPAK_KINDS = ("flatpak-app", "flatpak-remote")
LOCAL_BIN = "~/.local/bin/"


def program_name(ident: Any) -> str | None:
    """The name of a direct entry of ~/.local/bin, or None."""
    if not isinstance(ident, str) or not ident.startswith(LOCAL_BIN):
        return None
    name = ident[len(LOCAL_BIN):]
    return name if name and "/" not in name and name not in (".", "..") else None


def _validate_flatpak(r: dict[str, Any], label: str) -> None:
    """Flatpak records name things that end up in commands: hold them to flatpak's own rules."""
    from .providers import flatpak as fp

    attrs = r.get("attrs", {})
    inst = attrs.get("installation")
    ok = inst in fp.INSTALLATIONS and r.get("scope") == inst
    if r["kind"] == "flatpak-app":
        ok = ok and fp.valid_app(r["id"]) and fp.valid_remote(attrs.get("origin")) \
            and fp.valid_branch(attrs.get("branch"))
        for key in ("origin_url", "version", "name", "arch"):
            ok = ok and isinstance(attrs.get(key, ""), str) and len(attrs.get(key, "")) <= fp.MAX_URL
    else:
        ok = ok and fp.valid_remote(r["id"]) and isinstance(attrs.get("url"), str) \
            and len(attrs["url"]) <= fp.MAX_URL
    if not ok:
        raise InventoryError(f"{label}: malformed Flatpak record {str(r['id'])[:80]!r}")


def _validate_dconf(r: dict[str, Any], label: str) -> None:
    from .providers import dconf

    keys = r.get("attrs", {}).get("keys")
    if not (dconf.valid_dir(r["id"]) and isinstance(keys, dict) and keys
            and all(dconf.valid_key(k) and isinstance(v, str) and len(v) <= 64 for k, v in keys.items())):
        raise InventoryError(f"{label}: malformed dconf record {str(r['id'])[:80]!r}")


@dataclass
class SettingDiff:
    id: str
    changed: list[str] = field(default_factory=list)
    only_left: list[str] = field(default_factory=list)
    only_right: list[str] = field(default_factory=list)
    partial: bool = False


@dataclass
class PackageMatch:
    name: str  # chosen on this side
    status: str  # "same-name", "other-name", "possible", "missing"
    candidates: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    confirmed: bool = False  # you confirmed the counterpart yourself


CONFIRMED = "you confirmed these are the same"


def normalize_url(url: str) -> str:
    u = url.strip().lower()
    u = re.sub(r"^[a-z+]+://", "", u)
    u = re.sub(r"^www\.", "", u)
    u = re.sub(r"(\.git)?/*$", "", u)
    return u


def _meaningful_url(u: str) -> bool:
    # A bare project-family site (kde.org, gnome.org, archlinux.org) identifies nothing on its own.
    return "/" in u and len(u.split("/", 1)[1]) > 1


# Gentoo categories of language libraries: dev-python/black is Arch's python-black, not a program
# called black, so a match on the bare name there is only "possible".
LIBRARY_CATEGORIES = {"dev-python", "dev-perl", "perl-core", "dev-ruby", "dev-lua", "dev-haskell", "dev-ml",
                      "dev-php", "dev-R", "dev-java", "dev-go", "dev-nodejs", "dev-elixir", "dev-erlang",
                      "dev-tcltk", "dev-scheme", "dev-lisp", "dev-raku", "dev-octave"}
# Gentoo packages that are never the software itself: system users and groups (acct-user/dnsmasq),
# and virtual packages that stand for "any of several".
NOT_SOFTWARE_CATEGORIES = {"acct-user", "acct-group", "virtual"}


def bare_name(name: str) -> str:
    """A package's name without a Gentoo category: app-editors/helix -> helix."""
    return name.rsplit("/", 1)[-1]


def _same_bare_name(name: str, other: dict[str, dict[str, Any]]) -> PackageMatch | None:
    """Across a Gentoo machine and another: the same name once the category is set aside."""
    b = bare_name(name)
    found = sorted(c for c in other if c != name and bare_name(c) == b and ("/" in c) != ("/" in name)
                   and c.split("/", 1)[0] not in NOT_SOFTWARE_CATEGORIES)
    if not found:
        return None
    gentoo = [x for x in (name, *found) if "/" in x]
    if len(found) == 1 and not any(x.split("/", 1)[0] in LIBRARY_CATEGORIES for x in gentoo):
        return PackageMatch(name, "same-name", found, ["same package name, apart from the Gentoo category"])
    why = "same name, but a Gentoo library category" if len(found) == 1 else "same name in several Gentoo categories"
    return PackageMatch(name, "possible", found, [why])


def match_package(name: str, entry: dict[str, Any], other: dict[str, dict[str, Any]]) -> PackageMatch:
    """Find what provides `name` (indexed on its own machine as entry) among other's installed packages."""
    if name in other:
        return PackageMatch(name, "same-name", [name], ["same package name"])
    by_name = _same_bare_name(name, other)
    if by_name is not None and by_name.status == "same-name":
        return by_name
    bins, apps = set(entry.get("bins", [])), set(entry.get("apps", []))
    url = normalize_url(entry.get("url", ""))
    url_ok = _meaningful_url(url)
    scored: dict[str, tuple[int, list[str]]] = {}
    for cand, ce in other.items():
        score, why = 0, []
        shared_apps = apps & set(ce.get("apps", []))
        shared_bins = bins & set(ce.get("bins", []))
        same_url = url_ok and normalize_url(ce.get("url", "")) == url
        if shared_apps:
            score = max(score, 80)
            why.append("app " + ", ".join(sorted(shared_apps)[:2]))
        if shared_bins:
            primary = bare_name(name) in shared_bins or any(b in bare_name(cand) for b in shared_bins)
            score = max(score, 90 if same_url else 70 if primary else 40)
            why.append("runs " + ", ".join(sorted(shared_bins)[:3]))
        if same_url:
            from .repo import related_names
            score = max(score, 75 if related_names(bare_name(name), bare_name(cand)) else 60)
            why.append("same upstream")
        if score:
            scored[cand] = (score, why)
    if not scored:
        return by_name or PackageMatch(name, "missing")
    best = max(v[0] for v in scored.values())
    top = sorted(c for c, v in scored.items() if v[0] == best)
    evidence = sorted({w for c in top for w in scored[c][1]})
    status = "other-name" if best >= 70 else "possible"
    # A package's own program (named after it) must be present for a full match: Arch's `kate`
    # also ships kwrite, but kwrite alone on the other machine is not kate.
    short = bare_name(name)
    own = {b for b in bins if b == short} | {a for a in apps if a.removesuffix(".desktop").rsplit(".", 1)[-1] == short}
    if own and status == "other-name":
        found = set().union(*(set(other[c].get("bins", [])) | set(other[c].get("apps", [])) for c in top))
        if not own & found:
            status = "possible"
            evidence.append(f"{' / '.join(sorted(own))} itself not found")
    return PackageMatch(name, status, top, evidence)


@dataclass
class Comparison:
    left: dict[str, Any]
    right: dict[str, Any]
    differing: list[SettingDiff] = field(default_factory=list)
    home_only_left: list[str] = field(default_factory=list)
    home_only_right: list[str] = field(default_factory=list)
    home_same: int = 0
    home_same_partial: int = 0  # no differences in the part that could be compared
    home_fps: dict[str, tuple[str | None, str | None]] = field(default_factory=dict)  # id -> (left, right)
    home_stow: dict[str, tuple[dict | None, dict | None]] = field(default_factory=dict)  # Stow info per side
    stow_only_left: list[str] = field(default_factory=list)
    stow_only_right: list[str] = field(default_factory=list)
    stow_linked: dict[str, dict[str, str]] = field(default_factory=lambda: {"left": {}, "right": {}})
    # Programs in ~/.local/bin (not scripts), by name; programs holds each side's record.
    programs_only_left: list[str] = field(default_factory=list)
    programs_only_right: list[str] = field(default_factory=list)
    programs: dict[str, tuple[dict | None, dict | None]] = field(default_factory=dict)
    services_only_left: list[str] = field(default_factory=list)
    services_only_right: list[str] = field(default_factory=list)
    packages_only_left: list[str] | None = None
    packages_only_right: list[str] | None = None
    packages_both: int = 0
    package_pairs: dict[str, str] = field(default_factory=dict)  # Gentoo atom <-> bare name, both ways
    # What is the same on both machines right now, by item key -> agreed value. This is what
    # gets remembered as the last agreed state.
    same: dict[str, str] = field(default_factory=dict)
    package_matches_left: list[PackageMatch] = field(default_factory=list)  # chosen on left, not on right
    package_matches_right: list[PackageMatch] = field(default_factory=list)
    # Flatpak apps by app ID; flatpak_apps holds each side's installs: id -> (left, right).
    flatpak_only_left: list[str] = field(default_factory=list)
    flatpak_only_right: list[str] = field(default_factory=list)
    flatpak_both: int = 0
    flatpak_apps: dict[str, tuple[list | None, list | None]] = field(default_factory=dict)
    # GSettings (dconf) directories: compared by per-key fingerprints, like settings files.
    dconf_differing: list[SettingDiff] = field(default_factory=list)
    dconf_only_left: list[str] = field(default_factory=list)
    dconf_only_right: list[str] = field(default_factory=list)
    dconf_same: int = 0
    dconf_fps: dict[str, tuple[str | None, str | None]] = field(default_factory=dict)
    # The same program through different package managers (sameprogram.py): across the two
    # machines, and on each machine by itself.
    program_links: list[dict[str, Any]] = field(default_factory=list)
    installed_twice_left: list[dict[str, Any]] = field(default_factory=list)
    installed_twice_right: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "sameish.comparison/4",  # /1: Flatpak apps; /2: programs; /3: dconf; /4: installed differently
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
            "programs": {"only_left": self.programs_only_left, "only_right": self.programs_only_right},
            "services": {"only_left": self.services_only_left, "only_right": self.services_only_right},
            "packages": {
                "chosen_on_both": self.packages_both,
                "left_on_right": [m.__dict__ for m in self.package_matches_left],
                "right_on_left": [m.__dict__ for m in self.package_matches_right],
            },
            "flatpak": {"installed_on_both": self.flatpak_both, "only_left": self.flatpak_only_left,
                        "only_right": self.flatpak_only_right},
            "dconf": {"differing": [d.__dict__ for d in self.dconf_differing], "only_left": self.dconf_only_left,
                      "only_right": self.dconf_only_right, "same": self.dconf_same},
            "installed_differently": self.program_links,
            "installed_twice": {"left": self.installed_twice_left, "right": self.installed_twice_right},
            "notes": self.notes,
        }


def _host_label(inv: dict[str, Any]) -> dict[str, Any]:
    host = inv.get("host", {})
    os_info = host.get("os") or {}
    key = host.get("machine_key")
    return {
        "machine_key": key if isinstance(key, str) and key else f"host:{host.get('hostname') or '?'}",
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


def _apply_home_rules(ident: str, contents: dict[str, str]) -> None:
    """Drop files this machine's rules call secret or app state from a folder's file list, so a
    snapshot made before a rule existed, or a peer with other rules, never offers them."""
    from .homescan import HOME_RULES
    from .model import Classification
    from .rules import classify

    for rel in list(contents):
        rule = classify(f"{ident}/{rel}", False, HOME_RULES)
        if rule is not None and rule.classification in (Classification.SENSITIVE, Classification.GENERATED):
            del contents[rel]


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


def _programs(inv: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out = {}
    for r in inv["resources"]:
        name = program_name(r["id"]) if r["kind"] == "program" else None
        if name:
            a = r.get("attrs", {})
            out[name] = {"status": r.get("status"), "size": a.get("size"), "target": a.get("target")}
    return out


def linked_stow(inv: dict[str, Any]) -> dict[str, str]:
    """{package: Stow directory} for packages linked on a machine, from its inventory."""
    from .content import canonical_home_id

    out = {}
    for r in inv.get("resources", []):
        if r.get("status") == "stow-dir" and r.get("kind") == "config-dir" and canonical_home_id(r.get("id")):
            for pkg in r.get("attrs", {}).get("linked_packages", []):
                if isinstance(pkg, str):
                    out.setdefault(pkg, r["id"])
    return out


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


def compare(left: dict[str, Any], right: dict[str, Any], equivalences=None) -> Comparison:
    cmp = Comparison(_host_label(left), _host_label(right))
    if cmp.left["machine_key"] == cmp.right["machine_key"]:
        # Decisions follow machine identity; with one identity for two machines, "use this
        # machine's version" could silently run in the opposite direction.
        raise InventoryError("both machines report the same identity (/etc/machine-id); cloned machines "
                             "must get their own machine-id before Sameish can tell them apart")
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
        cmp.same.update({f"service:{u}": "enabled" for u in ul & ur})
    else:
        cmp.notes.append("services not compared: /etc not inspected on both machines")
    if "packages" not in both:
        cmp.notes.append("packages not compared: not inventoried on both machines")
    else:
        _compare_packages(cmp, left, right, equivalences)
    if "flatpak" in both:
        _compare_flatpak(cmp, left, right)
    else:
        cmp.notes.append("Flatpak apps not compared: not inventoried on both machines")
    if "dconf" in both:
        _compare_dconf(cmp, left, right)
    else:
        cmp.notes.append("GSettings (dconf) not compared: not inventoried on both machines")
    _compare_installs(cmp, left, right, both)
    cmp.notes.append("home settings are compared by content fingerprint; values are not shown")
    return cmp


def _compare_installs(cmp: Comparison, left: dict[str, Any], right: dict[str, Any], both: set[str]) -> None:
    """The same program through different package managers, across and within the machines."""
    from .sameprogram import cross_links, installed_twice

    if "packages" not in both:
        return
    only = {"left": {"package": {m.name for m in cmp.package_matches_left if m.status == "missing"},
                     "flatpak": set(cmp.flatpak_only_left), "bin": set(cmp.programs_only_left)},
            "right": {"package": {m.name for m in cmp.package_matches_right if m.status == "missing"},
                      "flatpak": set(cmp.flatpak_only_right), "bin": set(cmp.programs_only_right)}}
    cmp.program_links = cross_links(left, right, only)
    cmp.installed_twice_left, cmp.installed_twice_right = installed_twice(left), installed_twice(right)


def stow_info(r: dict[str, Any] | None, link_packages: dict[str, str] | None = None) -> dict[str, Any] | None:
    """How a home setting is managed by Stow on one machine, if at all. link_packages maps each
    Stow link (by id) to its package, to name the packages of links inside a directory."""
    if r is None:
        return None
    attrs = r.get("attrs", {})
    if isinstance(attrs.get("managed"), dict):
        m = attrs["managed"]
        return {"package": m.get("package"), "source": m.get("source"), "all": True}
    files = attrs.get("managed_files")
    if isinstance(files, dict) and files:
        pkgs = sorted({p for link, p in (link_packages or {}).items() if link.startswith(r["id"] + "/")})
        return {"files": sorted(files), "packages": pkgs, "all": r.get("status") == "stow-managed"}
    return None


def _link_packages(inv: dict[str, Any]) -> dict[str, str]:
    return {r["id"]: str(r["attrs"]["package"]) for r in inv["resources"]
            if r["kind"] == "managed-link" and isinstance(r.get("attrs", {}).get("package"), str)}


def content_fp(r: dict[str, Any] | None) -> str | None:
    """Stable fingerprint of one side's content for a home setting."""
    if r is None:
        return None
    c = _contents(r)
    return hashlib.sha256(json.dumps(c, sort_keys=True).encode()).hexdigest()[:16] if c is not None else "unknown"


def _compare_home(cmp: Comparison, left: dict[str, Any], right: dict[str, Any]) -> None:
    hl, hr = _home(left), _home(right)
    ll, lr = _link_packages(left), _link_packages(right)
    for ident in sorted(set(hl) | set(hr)):
        cmp.home_fps[ident] = (content_fp(hl.get(ident)), content_fp(hr.get(ident)))
        cmp.home_stow[ident] = (stow_info(hl.get(ident), ll), stow_info(hr.get(ident), lr))
        if ident not in hr:
            cmp.home_only_left.append(ident)
        elif ident not in hl:
            cmp.home_only_right.append(ident)
        else:
            d = _diff_setting(ident, hl[ident], hr[ident])
            if d is None:
                cmp.home_same += 1
                cmp.same[f"home:{ident}"] = cmp.home_fps[ident][0] or "?"
            elif d == "partial":
                cmp.home_same += 1
                cmp.home_same_partial += 1
            else:
                cmp.differing.append(d)

    # Programs: by name only. Versions and install locations differ naturally; never copied.
    pl, pr = _programs(left), _programs(right)
    cmp.programs_only_left, cmp.programs_only_right = sorted(set(pl) - set(pr)), sorted(set(pr) - set(pl))
    cmp.same.update({f"bin:{n}": "present" for n in set(pl) & set(pr)})
    for n in set(pl) ^ set(pr):
        cmp.programs[n] = (pl.get(n), pr.get(n))

    cmp.stow_linked = {"left": linked_stow(left), "right": linked_stow(right)}
    sl, sr = _linked_stow_packages(left), _linked_stow_packages(right)
    cmp.stow_only_left, cmp.stow_only_right = sorted(sl - sr), sorted(sr - sl)
    cmp.same.update({f"stow:{p}": "linked" for p in sl & sr})


def dconf_dirs(inv: dict[str, Any]) -> dict[str, dict[str, str]]:
    """{dconf directory: {key: value fingerprint}}."""
    return {r["id"]: r["attrs"]["keys"] for r in inv["resources"]
            if r["kind"] == "dconf-dir" and isinstance(r.get("attrs", {}).get("keys"), dict)}


def dconf_fp(keys: dict[str, str] | None) -> str | None:
    """Same as providers.dconf.dir_fp, from key fingerprints."""
    if keys is None:
        return None
    return hashlib.sha256(json.dumps(dict(sorted(keys.items()))).encode()).hexdigest()[:16]


def _compare_dconf(cmp: Comparison, left: dict[str, Any], right: dict[str, Any]) -> None:
    dl, dr = dconf_dirs(left), dconf_dirs(right)
    for path in sorted(set(dl) | set(dr)):
        a, b = dl.get(path), dr.get(path)
        cmp.dconf_fps[path] = (dconf_fp(a), dconf_fp(b))
        if b is None:
            cmp.dconf_only_left.append(path)
        elif a is None:
            cmp.dconf_only_right.append(path)
        elif a == b:
            cmp.dconf_same += 1
            cmp.same[f"dconf:{path}"] = cmp.dconf_fps[path][0] or "?"
        else:
            cmp.dconf_differing.append(SettingDiff(
                path, changed=sorted(k for k in set(a) & set(b) if a[k] != b[k]),
                only_left=sorted(set(a) - set(b)), only_right=sorted(set(b) - set(a))))


def flatpak_apps(inv: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Installed Flatpak apps by app ID: one entry per installation that has it."""
    out: dict[str, list[dict[str, Any]]] = {}
    for r in inv["resources"]:
        if r["kind"] == "flatpak-app":
            a = r.get("attrs", {})
            out.setdefault(r["id"], []).append({k: a.get(k, "") for k in (
                "installation", "origin", "origin_url", "branch", "arch", "version", "name")})
    for entries in out.values():
        entries.sort(key=lambda e: e["installation"])
    return out


def _compare_flatpak(cmp: Comparison, left: dict[str, Any], right: dict[str, Any]) -> None:
    # Same-ish: the same app ID counts as the same app, whichever remote, branch or installation.
    fl, fr = flatpak_apps(left), flatpak_apps(right)
    cmp.flatpak_only_left, cmp.flatpak_only_right = sorted(set(fl) - set(fr)), sorted(set(fr) - set(fl))
    cmp.flatpak_both = len(set(fl) & set(fr))
    cmp.same.update({f"flatpak:{a}": "installed" for a in set(fl) & set(fr)})
    for a in set(fl) ^ set(fr):
        cmp.flatpak_apps[a] = (fl.get(a), fr.get(a))


def _index(inv: dict[str, Any]) -> dict[str, dict[str, Any]]:
    ix = inv.get("package_index")
    if isinstance(ix, dict):
        return {k: v for k, v in ix.items() if isinstance(k, str) and isinstance(v, dict)}
    return {}


def _gentoo_pairs(left: set[str], right: set[str], fl: str, fr: str) -> list[tuple[str, str]]:
    """Packages chosen on both machines when one is Gentoo: `media-gfx/gimp` there is `gimp`
    elsewhere. Only one-to-one matches of the name without its category are paired; anything
    else (two categories with the same name, other spellings) stays a difference to look at."""
    if (fl == "gentoo") == (fr == "gentoo"):
        return []

    def by_bare(names: set[str], gentoo: bool) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for n in names:
            out.setdefault(n.rsplit("/", 1)[-1] if gentoo else n, []).append(n)
        return out

    bl, br = by_bare(left, fl == "gentoo"), by_bare(right, fr == "gentoo")
    return sorted((bl[k][0], br[k][0]) for k in bl.keys() & br.keys() if len(bl[k]) == 1 and len(br[k]) == 1)


def _compare_packages(cmp: Comparison, left: dict[str, Any], right: dict[str, Any], equivalences=None) -> None:
    from .equivalence import family_of

    pl, pr = _chosen_packages(left), _chosen_packages(right)
    il, ir = _index(left), _index(right)
    fl, fr = family_of(left), family_of(right)
    pairs = _gentoo_pairs(pl - pr, pr - pl, fl, fr)
    cmp.packages_both = len(pl & pr) + len(pairs)
    cmp.same.update({f"package:{n}": "chosen" for n in pl & pr})
    cmp.same.update({f"package:{a}": "chosen" for a, _ in pairs})  # counted once, by the left name
    cmp.package_pairs = {**{a: b for a, b in pairs}, **{b: a for a, b in pairs}}
    only_l, only_r = pl - pr - {a for a, _ in pairs}, pr - pl - {b for _, b in pairs}
    for chosen, own, other, out, fam, ofam in ((only_l, il, ir, cmp.package_matches_left, fl, fr),
                                               (only_r, ir, il, cmp.package_matches_right, fr, fl)):
        for name in sorted(chosen):
            eq = equivalences.lookup(fam, name, ofam) if equivalences is not None and fam != ofam else None
            if eq:
                if all(n in other for n in eq):
                    out.append(PackageMatch(name, "other-name", eq, [CONFIRMED], confirmed=True))
                else:
                    out.append(PackageMatch(name, "missing", [], [CONFIRMED + ": " + ", ".join(eq)], confirmed=True))
                continue
            if not other:
                out.append(PackageMatch(name, "missing", evidence=["other machine has no package index"]))
                continue
            out.append(match_package(name, own.get(name, {}), other))
    if cmp.left["os_id"] != cmp.right["os_id"]:
        cmp.notes.append(
            "packages matched across distributions by executables, desktop app ids and upstream URLs "
            "against everything installed on the other machine; 'possible' matches are weak evidence"
        )
