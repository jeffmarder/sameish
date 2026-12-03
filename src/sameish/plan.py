"""From decisions to concrete operations: what would run where, and whether it can.

Only "use" decisions that still match the machines (view "planned") and
key-level decisions become operations. Destination facts come from read-only
probes on that machine. Nothing here changes anything.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any

from .machine import SAFE_NAME, Machine
from .session import Item

# Units whose change could cut the connection to a machine; never changed automatically.
PROTECTED_UNITS = re.compile(
    r"^(sshd?|ssh\.socket|sshd\.socket|NetworkManager.*|systemd-networkd.*|systemd-resolved.*|"
    r"wpa_supplicant.*|iwd|firewalld|ufw|nftables|iptables|tailscaled?|netbird.*|mullvad.*|"
    r"wg-quick@.*|openvpn.*|dhcpcd.*|connman.*)\.?(service|socket)?$")
# Units that grant access or a shell; never enabled or disabled automatically.
DANGEROUS_UNITS = re.compile(
    r"^(debug-shell|rescue|emergency|getty@.*|serial-getty@.*|container-getty@.*|console-getty|"
    r"cockpit.*|telnet.*|rsh.*|rlogin.*|vnc.*|x11vnc.*|xrdp.*)\.?(service|socket|target)?$")

# A Stow exit comes after file writes and key patches: those were planned against the Stow source.
KIND_ORDER = ["keywords-accept", "package-install", "package-mark", "flatpak-install", "file-write", "file-delete", "keys-patch",
              "dconf-write", "stow-link", "stow-exit", "service-enable", "stow-unlink", "dconf-reset",
              "service-disable", "flatpak-remove", "package-remove"]

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def peer_text(value: Any, limit: int = 300) -> str:
    """Text a machine sent back (an error, a reason), safe to show in a terminal or page."""
    return _CONTROL.sub(" ", str(value))[:limit]


@dataclass
class Op:
    item: str
    target: str  # "left" or "right": the machine where it runs
    kind: str
    summary: str
    status: str = "ready"  # ready, blocked, needs-review, unsupported
    reason: str = ""
    privileged: bool = False
    destructive: bool = False
    params: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Plan:
    left: dict[str, Any]
    right: dict[str, Any]
    ops: list[Op] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"schema": "sameish.plan/0", "left": self.left, "right": self.right,
                "ops": [o.to_dict() for o in self.ops], "notes": self.notes}


def _family(inv: dict[str, Any]) -> str:
    from .equivalence import family_of

    return family_of(inv)


def other(side: str) -> str:
    return "right" if side == "left" else "left"


def _user_resources(inv: dict[str, Any]) -> dict[str, dict[str, Any]]:
    # Settings only: a Stow link also has a "managed-link" record under the same id.
    return {r["id"]: r for r in inv["resources"]
            if r.get("scope") == "user" and r["kind"] in ("config-file", "config-dir", "symlink")}


def _files_of(res: dict[str, Any] | None) -> dict[str, str] | None:
    """{rel: fingerprint} for a home resource ("" for a single file)."""
    if res is None:
        return {}
    attrs = res.get("attrs", {})
    if res["kind"] == "config-dir":
        c = attrs.get("contents")
        return dict(c) if isinstance(c, dict) and not attrs.get("contents_partial") else None
    if res["kind"] == "config-file" and isinstance(attrs.get("fingerprint"), str):
        return {"": attrs["fingerprint"]}
    return None


def _contents_of(res: dict[str, Any] | None) -> tuple[dict[str, str], bool] | None:
    """({rel: fingerprint}, partial) for a home resource, even when not every file could be
    fingerprinted; None for a setting whose files aren't listed at all."""
    if res is None:
        return {}, False
    attrs = res.get("attrs", {})
    if res["kind"] == "config-dir" and isinstance(attrs.get("contents"), dict):
        return dict(attrs["contents"]), bool(attrs.get("contents_partial"))
    if res["kind"] == "config-file" and isinstance(attrs.get("fingerprint"), str):
        return {"": attrs["fingerprint"]}, False
    return None


def build_plan(cmp, items: list[Item], decisions: dict[str, dict[str, Any]], inv: dict[str, dict[str, Any]],
               machines: dict[str, Machine], refresh_metadata: bool = False, equivalences=None) -> Plan:
    plan = Plan(cmp.left, cmp.right)
    side_of_key = {cmp.left["machine_key"]: "left", cmp.right["machine_key"]: "right"}
    by_key = {i.key: i for i in items}

    pkg_requests: dict[str, list[tuple[Item, str]]] = {"left": [], "right": []}  # (item, source side)
    for item in items:
        if item.view != "planned" or not item.decision or item.decision.get("action") != "use":
            continue
        src = side_of_key.get(item.decision.get("source"))
        if src is None:
            continue
        if item.area == "package":
            _plan_package(plan, item, src, inv, pkg_requests)
        elif item.area == "home":
            _plan_home(plan, item, src, inv)
        elif item.area == "service":
            _plan_service(plan, item, src)
        elif item.area == "stow":
            _plan_stow(plan, item, src, inv)
        elif item.area == "flatpak":
            _plan_flatpak(plan, item, src)
        elif item.area == "bin":
            _plan_program(plan, item, src)
        elif item.area == "dconf":
            _plan_dconf(plan, item, src, inv)

    _plan_key_decisions(plan, by_key, decisions, side_of_key, inv)
    _plan_file_decisions(plan, by_key, decisions, side_of_key, inv)
    _plan_unstow(plan, decisions, side_of_key, inv)
    _plan_dconf_keys(plan, by_key, decisions, side_of_key)
    _resolve_packages(plan, pkg_requests, inv, machines, refresh_metadata, equivalences)
    _block_read_only(plan, machines)
    _unsupported_package_managers(plan, inv)
    _gentoo_package_changes(plan, inv)
    _probe_keywords(plan, machines)
    _gentoo_pretend(plan, machines)
    _gentoo_depclean_check(plan, machines)
    _probe_units_and_stow(plan, machines)
    _probe_flatpak(plan, machines, refresh_metadata)
    _probe_unstow(plan, machines)
    _probe_dconf(plan, machines)
    plan.ops.sort(key=lambda o: (o.target, KIND_ORDER.index(o.kind) if o.kind in KIND_ORDER else 99, o.item))
    return plan


def _block_read_only(plan: Plan, machines: dict[str, Machine]) -> None:
    """Nothing runs on a snapshot or a saved inventory: block before any check is sent there."""
    for side in ("left", "right"):
        m = machines.get(side)
        if m is not None and getattr(m, "writable", True):
            continue
        reason = "a snapshot can't be changed" if m is not None else "a saved inventory can't be changed"
        for o in plan.ops:
            if o.target == side:
                o.status, o.reason = "blocked", reason


# --- packages -----------------------------------------------------------------------------


def _plan_package(plan: Plan, item: Item, src: str, inv, pkg_requests) -> None:
    state = item.state
    if state == "other-manager" or state.startswith("twice-on-"):
        plan.notes.append(f"{item.title}: the same program installed differently; Sameish doesn't change that")
        return
    m = re.match(r"(only|renamed-on|dependency-on|possible-on)-(left|right)$", state)
    if state == "chosen-both-renamed" or not m:
        plan.notes.append(f"{item.title}: chosen on both machines already; nothing to do")
        return
    kind, side = m.groups()
    if kind == "possible-on" and src == other(side):
        # The match is uncertain, so "use the chooser's version" means installing the package itself.
        pkg_requests[side].append((item, src))
        return
    if kind == "only":
        has = side
        if src == has:
            pkg_requests[other(has)].append((item, has))
        else:
            name = (item.left if has == "left" else item.right or {}).get("chosen", item.title)
            plan.ops.append(Op(item.key, has, "package-remove", f"remove {name}", privileged=True,
                               destructive=True, params={"names": [name], "family": _family(inv[has])}))
        return
    # Software present on both; only the install reason differs.
    chosen_side = other(side)
    if src == chosen_side:
        cands = item.detail.get("candidates", [])
        op = Op(item.key, side, "package-mark", f"mark {', '.join(cands)} as chosen", privileged=True,
                params={"names": cands, "reason": "explicit", "family": _family(inv[side])})
        plan.ops.append(op)
    else:
        name = (item.left if chosen_side == "left" else item.right or {}).get("chosen", item.title)
        plan.ops.append(Op(item.key, chosen_side, "package-mark", f"mark {name} as a dependency",
                           privileged=True, params={"names": [name], "reason": "dependency",
                                                    "family": _family(inv[chosen_side])}))


# apply._command has commands for these only.
PACKAGE_COMMAND_FAMILIES = {"package-install": {"arch", "fedora", "gentoo"},
                            "package-remove": {"arch", "fedora", "gentoo"},
                            "package-mark": {"arch", "fedora", "gentoo"}}


def _gentoo_package_changes(plan: Plan, inv) -> None:
    """Removing or deselecting on Gentoo only touches the world file: a package you chose through
    one of your sets (@desktop) would stay, so that's left to you. Says what removal leaves."""
    for op in plan.ops:
        if op.status != "ready" or op.kind not in ("package-remove", "package-mark"):
            continue
        if (op.params.get("family") or _family(inv[op.target])) != "gentoo":
            continue
        if op.kind == "package-mark" and op.params.get("reason") == "explicit":
            continue  # adding to the world file: nothing to check
        res = next((r for r in inv[op.target].get("resources", []) if r.get("kind") == "package"
                    and r.get("id") in op.params.get("names", [])), None)
        via = (res or {}).get("attrs", {}).get("selected_via")
        if not isinstance(via, list) or not via:
            op.status, op.reason = "needs-review", "couldn't tell whether it's in your world file or one of your sets"
            continue
        sets = [v for v in via if v != "world"]
        if sets:
            files = ", ".join(f"/etc/portage/sets/{str(v)[1:]}" for v in sets)
            op.status = "needs-review"
            op.reason = f"chosen through your {', '.join(map(str, sets))} set: remove it from {files} yourself"
        elif op.kind == "package-remove":
            op.summary += " (only if nothing else needs it; its dependencies stay installed)"
_VERB = {"package-install": "install", "package-remove": "remove", "package-mark": "mark"}


def _unsupported_package_managers(plan: Plan, inv) -> None:
    """Package ops on a machine whose package manager Sameish can't drive are never ready."""
    from .availability import FAMILY_LABEL

    gentoo_installs = False
    for op in plan.ops:
        if op.kind in PACKAGE_COMMAND_FAMILIES and op.status != "unsupported":
            fam = op.params.get("family") or _family(inv[op.target])  # the live probe's answer first
            if fam not in PACKAGE_COMMAND_FAMILIES[op.kind]:
                op.status = "unsupported"
                op.reason = f"Sameish can't {_VERB[op.kind]} packages on {FAMILY_LABEL.get(fam, 'this distribution')} yet"
            elif fam == "gentoo" and op.kind == "package-install" and op.status == "ready":
                gentoo_installs = True
    if gentoo_installs:
        plan.notes.append("Gentoo: emerge shows what it will build and asks before starting. Packages "
                          "without a binary package on your binhost are compiled, which can take a long time.")


def _probe_keywords(plan: Plan, machines) -> None:
    """Read Sameish's package.accept_keywords file on each machine that needs an entry, so the
    write can refuse if it changes before apply. An install that needs an entry is only as ready
    as the entry."""
    from .portagerepo import SAFE_ARCH, SAFE_EXPECT, KEYWORDS_LIMIT
    from .machine import SAFE_ATOM

    for side in ("left", "right"):
        ops = [o for o in plan.ops if o.target == side and o.kind == "keywords-accept" and o.status == "ready"]
        if not ops:
            continue
        try:
            (state,) = machines[side].probe([{"kind": "keywords-file"}])
        except Exception as exc:  # the machine couldn't answer: never ready
            state = {"form": "other", "error": f"couldn't check: {exc}"}
        state = state if isinstance(state, dict) else {"form": "other", "error": "unexpected answer"}
        form, expect, content = state.get("form"), state.get("expect"), state.get("content", "")
        for o in ops:
            if form == "file":
                o.status = "needs-review"
                o.reason = ("/etc/portage/package.accept_keywords is a single file: add "
                            f"'{o.params['names'][0]} ~{o.params.get('arch')}' to it yourself")
            elif form not in ("dir", "missing-dir") or not isinstance(expect, str) or not SAFE_EXPECT.match(expect) \
                    or not isinstance(content, str) or len(content) > KEYWORDS_LIMIT:
                o.status, o.reason = "blocked", peer_text(state.get("error") or "unexpected answer about package.accept_keywords")
            elif not SAFE_ARCH.match(str(o.params.get("arch") or "")) or not all(
                    isinstance(n, str) and SAFE_ATOM.match(n) for n in o.params.get("names", [])):
                o.status, o.reason = "blocked", "invalid package name or architecture"
            else:
                o.params["expect"], o.params["previous"] = expect, content
    _link_keywords(plan)


def _link_keywords(plan: Plan) -> None:
    keyword_ops = {o.item: o for o in plan.ops if o.kind == "keywords-accept"}
    for o in plan.ops:
        k = keyword_ops.get(o.item)
        if o.kind == "package-install" and o.params.get("needs_keywords") and o.status == "ready" and k \
                and k.status != "ready":
            o.status, o.reason = k.status, f"needs the testing-branch entry first: {k.reason}"
    for o in plan.ops:  # and an entry is only worth writing for an install that will run
        k = keyword_ops.get(o.item)
        if o.kind == "package-install" and k is not None and k.status == "ready" and o.status != "ready":
            k.status, k.reason = o.status, f"only written for the install, which isn't ready: {o.reason}"


def _gentoo_pretend(plan: Plan, machines) -> None:
    """Ask emerge on each Gentoo machine whether it would install the ready packages (as if
    their testing-branch entries were written), so a mask, a blocker or a USE conflict shows up
    in the plan instead of halfway through apply. An install emerge refuses is blocked with its
    reason; one that couldn't be checked is never ready."""
    for side in ("left", "right"):
        installs = [o for o in plan.ops if o.target == side and o.kind == "package-install" and o.status == "ready"
                    and o.params.get("family") == "gentoo"]
        if not installs:
            continue
        accepts = [o for o in plan.ops if o.target == side and o.kind == "keywords-accept" and o.status == "ready"]
        names = sorted({n for o in installs for n in o.params.get("names", [])})
        req = {"kind": "emerge-pretend", "names": names,
               "accept": sorted({n for o in accepts for n in o.params.get("names", [])}),
               "arch": accepts[0].params.get("arch") if accepts else None}
        try:
            (res,) = machines[side].probe([req])
        except Exception as exc:  # the machine couldn't answer
            res = {"error": f"couldn't ask emerge: {exc}"}
        res = res if isinstance(res, dict) else {"error": "unexpected answer from emerge's check"}
        problems = res.get("problems") if isinstance(res.get("problems"), dict) else {}
        for o in installs:
            why = [peer_text(problems[n], 700) for n in o.params.get("names", []) if n in problems]
            if res.get("error") or not isinstance(res.get("problems"), dict):
                o.status, o.reason = "blocked", peer_text(res.get("error") or "unexpected answer")
            elif why:
                o.status, o.reason = "blocked", "; ".join(why)
    _link_keywords(plan)


def _gentoo_depclean_check(plan: Plan, machines) -> None:
    """Ask emerge on each Gentoo machine whether it would remove the ready packages: depclean
    keeps one that something installed still needs (and exits successfully). Such a removal is
    blocked with what needs it; one that couldn't be checked is never ready."""
    for side in ("left", "right"):
        removals = [o for o in plan.ops if o.target == side and o.kind == "package-remove" and o.status == "ready"
                    and o.params.get("family") == "gentoo"]
        if not removals:
            continue
        names = sorted({n for o in removals for n in o.params.get("names", [])})
        try:
            (res,) = machines[side].probe([{"kind": "depclean-pretend", "names": names}])
        except Exception as exc:  # the machine couldn't answer
            res = {"error": f"couldn't ask emerge: {exc}"}
        res = res if isinstance(res, dict) else {"error": "unexpected answer from emerge's check"}
        problems = res.get("problems")
        for o in removals:
            if res.get("error") or not isinstance(problems, dict):
                o.status, o.reason = "blocked", peer_text(res.get("error") or "unexpected answer")
            elif why := [peer_text(problems[n], 700) for n in o.params.get("names", []) if n in problems]:
                o.status, o.reason = "blocked", "; ".join(why)


def _resolve_packages(plan: Plan, pkg_requests, inv, machines, refresh: bool, equivalences=None) -> None:
    from .availability import FAMILY_LABEL, enrich

    for dest, reqs in pkg_requests.items():
        if not reqs:
            continue
        missing = [item for item, _ in reqs if "availability" not in item.detail]
        if missing:
            plan.notes.extend(enrich(missing, inv, machines, refresh, equivalences))
        for item, _src in reqs:
            av = item.detail.get("availability") or {"status": "unknown", "reason": "not looked up"}
            name = av.get("source_name") or item.title
            op = Op(item.key, dest, "package-install", f"install {name}", privileged=True,
                    params={"family": av.get("family"), "source_name": name, "names": []})
            status, cands = av.get("status"), av.get("candidates", [])
            from .availability import reconcilability
            specific = item.detail.get("distro_specific")
            if specific and reconcilability(item) == "distro-specific":
                fam = FAMILY_LABEL.get(item.detail.get("source_family"), "its distribution")
                op.status, op.reason = "unsupported", f"specific to {fam}: " + "; ".join(specific)
            elif status in ("same-name", "other-name") and (len(cands) == 1 or av.get("confirmed")):
                op.params["names"] = cands
                if cands != [name]:
                    op.summary = f"install {', '.join(cands)} (as {name}: {'; '.join(av.get('evidence', []))})"
                if av.get("keywords") == "testing" and len(cands) == 1:
                    # Accept this one package from the testing branch first, as its own visible step.
                    op.params["needs_keywords"] = True
                    plan.ops.append(Op(item.key, dest, "keywords-accept",
                                       f"accept {cands[0]} from Gentoo's testing branch (~{av.get('arch')})",
                                       privileged=True, params={"names": list(cands), "arch": av.get("arch"),
                                                                "family": "gentoo"}))
                elif av.get("keywords") in ("testing", "none", "unknown"):
                    from .portagerepo import keyword_note
                    op.status, op.reason = "needs-review", keyword_note(av) or "not keyworded for this machine"
            elif status in ("other-name", "possible"):
                op.status = "needs-review"
                op.reason = f"maybe {' or '.join(cands[:4])} ({'; '.join(av.get('evidence', []))})"
            elif status == "not-available":
                op.status, op.reason = "unsupported", "not in the destination's repositories"
                if av.get("source_foreign"):
                    op.reason += " (it came from AUR or a third-party repository on the source)"
            else:
                op.status, op.reason = "blocked", av.get("reason") or "availability unknown"
            plan.ops.append(op)


# --- home settings ------------------------------------------------------------------------


def _plan_home(plan: Plan, item: Item, src: str, inv) -> None:
    ident = item.title
    dest = other(src)
    s_res, d_res = _user_resources(inv[src]).get(ident), _user_resources(inv[dest]).get(ident)
    s_files, d_files = _files_of(s_res), _files_of(d_res)
    if s_files is None or d_files is None:
        plan.ops.append(Op(item.key, dest, "file-write", f"copy {ident}", status="unsupported",
                           reason="content could not be fingerprinted completely (too many files or a symlink)"))
        return
    if s_res is None:
        # The wanted state is "absent": remove it on the other machine.
        rels = sorted(rel for rel, fp in d_files.items() if not fp.startswith("link:"))
    else:
        rels = sorted(set(s_files) | {rel for rel, fp in d_files.items() if not fp.startswith("link:")})
    for rel in rels:
        _plan_home_file(plan, item.key, ident, rel, src, s_files, d_files, d_res)


def _plan_home_file(plan: Plan, key: str, ident: str, rel: str, src: str,
                    s_files: dict[str, str], d_files: dict[str, str], d_res: dict[str, Any] | None) -> None:
    """Make one file of a home setting on dest match src: write it, or delete it if src has none."""
    dest = other(src)
    d_attrs = (d_res or {}).get("attrs", {})
    d_managed = d_attrs.get("managed") if isinstance(d_attrs.get("managed"), dict) else None
    d_managed_files = d_attrs.get("managed_files") or {}
    fp, d_fp = s_files.get(rel), d_files.get(rel)
    if fp is None:
        if d_fp is None or d_fp.startswith("link:"):
            return
        op = Op(key, dest, "file-delete", f"delete {_join(ident, rel)}", destructive=True,
                params={"id": ident, "rel": rel, "expect": d_fp})
        if rel in d_managed_files or d_managed:
            op.status, op.reason = "unsupported", "managed by Stow there; remove it from your dotfiles repo by hand"
        plan.ops.append(op)
        return
    if fp.startswith("link:"):
        plan.ops.append(Op(key, dest, "file-write", f"copy {_join(ident, rel)}", status="unsupported",
                           reason="symlinks are not copied"))
        return
    if d_fp == fp:
        return
    # Where the write must go on dest: the Stow source if Stow manages it there.
    if rel in d_managed_files:
        tid, trel, note = d_managed_files[rel], "", f" (Stow source of {_join(ident, rel)})"
    elif d_managed:
        tid, trel, note = d_managed["source"], rel, f" (Stow source of {_join(ident, rel)})"
    else:
        tid, trel, note = ident, rel, ""
    plan.ops.append(Op(key, dest, "file-write",
                       f"{'update' if d_fp is not None else 'create'} {_join(tid, trel)}{note}",
                       params={"id": tid, "rel": trel, "expect": d_fp, "source": src,
                               "source_id": ident, "source_rel": rel, "source_fp": fp,
                               "stow": bool(note)}))


def home_file_fingerprint(inv: dict[str, dict[str, Any]], machine_keys: dict[str, str], ident: str,
                          rel: str) -> str | None:
    """What a per-file choice is made about: the file's fingerprint on each side ("?" where a
    folder wasn't read completely and the file isn't among those that were). None if the file
    can't be chosen: neither side lists it, or a side's files aren't listed at all."""
    values = {}
    for side in ("left", "right"):
        c = _contents_of(_user_resources(inv[side]).get(ident))
        if c is None:
            return None
        contents, partial = c
        values[machine_keys[side]] = contents.get(rel, "?" if partial else None)
    if not any(v not in (None, "?") for v in values.values()):
        return None
    return _decision_fp(values)


def _decision_fp(values: dict[str, Any]) -> str:
    import hashlib
    import json

    return hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()[:16]


def _plan_file_decisions(plan: Plan, by_key, decisions, side_of_key, inv) -> None:
    """Per-file choices inside a home folder ("use this machine's config.toml"). Unlike a whole
    folder, one file can be copied even if the folder wasn't read completely (say a snapshot that
    met a socket): the write is re-checked against the destination and the source when applied.
    Deleting because the source lacks the file needs the source's complete list."""
    mk = {side: key for key, side in side_of_key.items()}
    for key, d in sorted(decisions.items()):
        rel = d.get("file")
        if "#" not in key or d.get("action") != "use" or not isinstance(rel, str):
            continue
        item = by_key.get(key.split("#", 1)[0])
        if item is None or item.area != "home" or (item.decision and item.decision.get("action") in ("use", "ignore")):
            continue  # whole-item decisions win
        src = side_of_key.get(d.get("source"))
        if src is None:
            continue
        dest, ident = other(src), item.title
        s_res, d_res = _user_resources(inv[src]).get(ident), _user_resources(inv[dest]).get(ident)
        s_c, d_c = _contents_of(s_res), _contents_of(d_res)
        if s_c is None or d_c is None:
            plan.ops.append(Op(item.key, dest, "file-write", f"copy {_join(ident, rel)}", status="unsupported",
                               reason="its files could not be listed"))
            continue
        (s_files, s_partial), (d_files, _) = s_c, d_c
        if _file_same(s_c, d_c, rel):
            continue  # already the same (e.g. applied earlier)
        if home_file_fingerprint(inv, mk, ident, rel) != d.get("fingerprint"):
            plan.ops.append(Op(item.key, dest, "file-write", f"copy {_join(ident, rel)}", status="needs-review",
                               reason="the file changed since you chose it; choose again"))
            continue
        if rel not in s_files and s_partial:
            plan.ops.append(Op(item.key, dest, "file-delete", f"delete {_join(ident, rel)}", status="unsupported",
                               reason="not every file there could be read, so it isn't known to be missing"))
            continue
        _plan_home_file(plan, item.key, ident, rel, src, s_files, d_files, d_res)


def _file_same(a, b, rel: str) -> bool:
    """One file of a folder is known to be the same on both machines (or known absent from both)."""
    (a_files, a_partial), (b_files, b_partial) = a, b
    return a_files.get(rel) == b_files.get(rel) and (rel in a_files or not a_partial) \
        and (rel in b_files or not b_partial)


def file_choice_done(inv, ident: str, rel: str) -> bool:
    """A per-file choice has nothing left to do: the file is the same on both machines now."""
    a, b = (_contents_of(_user_resources(inv[s]).get(ident)) for s in ("left", "right"))
    return a is not None and b is not None and _file_same(a, b, rel)


def _join(ident: str, rel: str) -> str:
    return f"{ident}/{rel}" if rel else ident


def _plan_key_decisions(plan: Plan, by_key, decisions, side_of_key, inv) -> None:
    from .content import parse_keys

    groups: dict[tuple[str, str, str], dict[str, str]] = {}
    for key, d in decisions.items():
        if "#" not in key or d.get("action") != "use" or "file" in d:
            continue
        base, rest = key.split("#", 1)
        item = by_key.get(base)
        if item is None or (item.decision and item.decision.get("action") in ("use", "ignore")):
            continue  # whole-item decisions win
        if item.area == "dconf":
            continue  # planned by _plan_dconf_keys
        src = side_of_key.get(d.get("source"))
        rel, _, k = rest.partition("::")
        if src is None or not k:
            continue
        groups.setdefault((base, other(src), rel), {})[k] = d.get("fingerprint", "")
    for (base, dest, rel), keys in sorted(groups.items()):
        item = by_key[base]
        name = rel or item.title.rsplit("/", 1)[-1]
        op = Op(base, dest, "keys-patch", f"set {len(keys)} key{'s' if len(keys) != 1 else ''} in {_join(item.title, rel)}",
                params={"id": item.title, "rel": rel, "keys": keys, "source": other(dest)})
        if parse_keys(name, "") is None or name.lower().endswith((".json", ".toml")):
            op.status, op.reason = "unsupported", "key-level edits only for INI and key=value files; copy the whole file instead"
        plan.ops.append(op)


# --- services and Stow --------------------------------------------------------------------


def _parse_unit(title: str) -> tuple[str, str]:
    if title.endswith(" (user)"):
        return title[:-7], "user"
    return title, "system"


def _plan_service(plan: Plan, item: Item, src: str) -> None:
    unit, scope = _parse_unit(item.title)
    side = "left" if item.state.endswith("left") else "right"
    if src == side:
        op = Op(item.key, other(side), "service-enable", f"enable {unit}" + (" (user)" if scope == "user" else ""),
                privileged=scope == "system", params={"unit": unit, "scope": scope})
    else:
        op = Op(item.key, side, "service-disable", f"disable {unit}" + (" (user)" if scope == "user" else ""),
                privileged=scope == "system", destructive=True, params={"unit": unit, "scope": scope})
    if PROTECTED_UNITS.match(unit):
        op.status, op.reason = "blocked", "affects network or remote access; change it by hand"
    elif DANGEROUS_UNITS.match(unit):
        op.status, op.reason = "blocked", "grants a login or shell; change it by hand"
    elif not SAFE_NAME.match(unit):
        op.status, op.reason = "blocked", "unexpected unit name"
    plan.ops.append(op)


def _plan_stow(plan: Plan, item: Item, src: str, inv) -> None:
    pkg = item.title
    side = "left" if item.state.endswith("left") else "right"
    stow_dir = next((r["id"] for r in inv[side]["resources"]
                     if r.get("status") == "stow-dir" and pkg in r.get("attrs", {}).get("linked_packages", [])),
                    "~/.dotfiles")
    if src == side:
        # Link from the destination's own Stow directory, never one named by the other machine.
        dest = other(side)
        own = next((r["id"] for r in inv[dest]["resources"]
                    if r.get("status") == "stow-dir" and pkg in r.get("attrs", {}).get("unlinked_packages", [])), None)
        op = Op(item.key, dest, "stow-link", f"link Stow package {pkg} from {own or stow_dir}",
                params={"dir": own or stow_dir, "package": pkg})
        if own is None:
            op.status = "blocked"
            op.reason = f"no Stow directory with a '{pkg}' package was found there"
        plan.ops.append(op)
    else:
        plan.ops.append(Op(item.key, side, "stow-unlink", f"unlink Stow package {pkg}", destructive=True,
                           params={"dir": stow_dir, "package": pkg}))


def _probe_units_and_stow(plan: Plan, machines: dict[str, Machine]) -> None:
    for side in ("left", "right"):
        ops = [o for o in plan.ops if o.target == side and o.status == "ready"
               and o.kind in ("service-enable", "stow-link")]
        if not ops:
            continue
        reqs = [{"kind": "unit", "unit": o.params["unit"], "scope": o.params["scope"]} if o.kind == "service-enable"
                else {"kind": "stow", "dir": o.params["dir"], "package": o.params["package"]} for o in ops]
        try:
            answers = machines[side].probe(reqs)
        except Exception as exc:
            answers = [{"error": str(exc)}] * len(ops)
        if len(answers) != len(ops):  # never leave an unchecked operation "ready"
            answers = [{"error": "the machine didn't answer every check; plan again"}] * len(ops)
        for o, a in zip(ops, answers, strict=True):
            a = a if isinstance(a, dict) else {"error": "unexpected answer"}
            if o.kind == "service-enable" and a.get("exists") is not True:
                o.status = "blocked"
                o.reason = peer_text(a.get("error") or "unit not installed there (install its package first, then plan again)")
            elif o.kind == "stow-link" and a.get("ok") is not True:
                o.status, o.reason = "blocked", peer_text(a.get("error", "stow check failed"))


# --- GSettings (dconf) ---------------------------------------------------------------------


def _plan_dconf(plan: Plan, item: Item, src: str, inv) -> None:
    """Whole-directory "use X's": set the values that differ; resetting keys only the other
    machine has is a removal (opt-in)."""
    from .compare import dconf_dirs

    path = item.title
    keys = {s: dconf_dirs(inv[s]).get(path) for s in ("left", "right")}
    expect = {"left": (item.left or {}).get("fp"), "right": (item.right or {}).get("fp")}
    if item.state.startswith("only-") and keys[src] is None:
        side = item.state.removeprefix("only-")
        plan.ops.append(Op(item.key, side, "dconf-reset", f"reset {len(keys[side] or {})} GSettings value(s) in {path}",
                           destructive=True, params={"path": path, "source": src, "expect": expect}))
        return
    dest = other(src)
    s_keys, d_keys = keys[src] or {}, keys[dest] or {}
    to_set = sorted(k for k in s_keys if d_keys.get(k) != s_keys[k])
    to_reset = sorted(set(d_keys) - set(s_keys))
    if to_set:
        plan.ops.append(Op(item.key, dest, "dconf-write", f"set {_n(to_set)} in {path} ({', '.join(to_set[:4])}"
                           f"{' …' if len(to_set) > 4 else ''})", params={"path": path, "source": src, "expect": expect}))
    if to_reset:
        plan.ops.append(Op(item.key, dest, "dconf-reset", f"reset {_n(to_reset)} in {path} ({', '.join(to_reset[:4])}"
                           f"{' …' if len(to_reset) > 4 else ''})", destructive=True,
                           params={"path": path, "source": src, "expect": expect}))


def _n(keys: list[str]) -> str:
    return f"{len(keys)} GSettings value{'s' if len(keys) != 1 else ''}"


def _plan_dconf_keys(plan: Plan, by_key, decisions, side_of_key) -> None:
    groups: dict[tuple[str, str], dict[str, str]] = {}
    for key, d in decisions.items():
        if "#" not in key or d.get("action") != "use" or "file" in d:
            continue
        base, rest = key.split("#", 1)
        item = by_key.get(base)
        if item is None or item.area != "dconf" or (item.decision and item.decision.get("action") in ("use", "ignore")):
            continue
        src, k = side_of_key.get(d.get("source")), rest.partition("::")[2]
        if src is None or not k:
            continue
        groups.setdefault((base, other(src)), {})[k] = d.get("fingerprint", "")
    for (base, dest), keys in sorted(groups.items()):
        item = by_key[base]
        plan.ops.append(Op(base, dest, "dconf-write", f"set {_n(sorted(keys))} in {item.title} ({', '.join(sorted(keys)[:4])})",
                           params={"path": item.title, "source": other(dest), "keys": keys}))


def _probe_dconf(plan: Plan, machines: dict[str, Machine]) -> None:
    for side in ("left", "right"):
        ops = [o for o in plan.ops if o.target == side and o.status == "ready" and o.kind.startswith("dconf-")]
        if not ops:
            continue
        try:
            (a,) = machines[side].probe([{"kind": "dconf-check"}])
        except Exception as exc:
            a = {"error": str(exc)}
        if not isinstance(a, dict) or a.get("ok") is not True:
            why = a.get("error") if isinstance(a, dict) else None
            for o in ops:
                o.status, o.reason = "blocked", peer_text(why or "couldn't check dconf there")


# --- stopping Stow ------------------------------------------------------------------------


def _plan_unstow(plan: Plan, decisions, side_of_key, inv) -> None:
    from .compare import linked_stow

    for key, d in sorted(decisions.items()):
        if d.get("action") != "unstow":
            continue
        side, pkg = side_of_key.get(d.get("machine")), d.get("package")
        if side is None or not isinstance(pkg, str):
            continue
        stow_dir = linked_stow(inv[side]).get(pkg)
        op = Op(key, side, "stow-exit", f"stop using Stow for {pkg}: replace its links with copies",
                params={"dir": stow_dir, "package": pkg, "links": None})
        if stow_dir is None:
            op.status, op.reason = "blocked", f"{pkg} isn't linked with Stow there (anymore)"
        elif not SAFE_NAME.match(pkg):
            op.status, op.reason = "blocked", "unexpected Stow package name"
        plan.ops.append(op)


def _probe_unstow(plan: Plan, machines: dict[str, Machine]) -> None:
    """Each machine lists the package's links itself; the list is what apply will expect."""
    from .content import canonical_home_id

    for side in ("left", "right"):
        ops = [o for o in plan.ops if o.target == side and o.status == "ready" and o.kind == "stow-exit"]
        if not ops:
            continue
        try:
            answers = machines[side].probe([{"kind": "stow-links", "dir": o.params["dir"],
                                             "package": o.params["package"]} for o in ops])
        except Exception as exc:
            answers = [{"error": str(exc)}] * len(ops)
        if not isinstance(answers, list) or len(answers) != len(ops):
            answers = [{"error": "the machine didn't answer every check; plan again"}] * len(ops)
        for o, a in zip(ops, answers, strict=True):
            a = a if isinstance(a, dict) else {}
            links = a.get("links")
            if a.get("ok") is not True:
                o.status, o.reason = "blocked", peer_text(a.get("error") or "couldn't list the package's links")
            elif not isinstance(links, list) or not all(
                    isinstance(x, dict) and canonical_home_id(x.get("path")) and isinstance(x.get("target"), str)
                    for x in links):
                o.status, o.reason = "blocked", "the machine gave an unexpected answer"
            elif not links:
                o.status, o.reason = "blocked", "none of its links were found there"
            else:
                o.params["links"] = [{"path": x["path"], "target": x["target"], "kind": str(x.get("kind"))}
                                     for x in links]
                names = ", ".join(peer_text(x["path"], 80) for x in links[:3]) + (" …" if len(links) > 3 else "")
                o.summary = (f"stop using Stow for {o.params['package']}: replace {len(links)} "
                             f"link{'s' if len(links) != 1 else ''} with copies ({names})")


# --- programs in ~/.local/bin ------------------------------------------------------------


def _plan_program(plan: Plan, item: Item, src: str) -> None:
    """Programs installed by hand can't be reproduced from what Sameish sees, so it says so."""
    side = "left" if item.state.endswith("left") else "right"
    if src == side:
        plan.ops.append(Op(item.key, other(side), "program-install", f"install {item.title} in ~/.local/bin",
                           status="unsupported",
                           reason="installed by hand; Sameish doesn't copy programs, install it the same way there"))
    else:
        plan.ops.append(Op(item.key, side, "program-remove", f"remove ~/.local/bin/{item.title}",
                           destructive=True, status="unsupported", reason="installed by hand; remove it by hand"))


# --- Flatpak ------------------------------------------------------------------------------


def _plan_flatpak(plan: Plan, item: Item, src: str) -> None:
    from .providers import flatpak as fp

    app = item.title
    side = "left" if item.state.endswith("left") else "right"
    installs = ((item.left if side == "left" else item.right) or {}).get("installed") or []
    if not installs or not fp.valid_app(app):
        verb, dest = ("install", other(side)) if src == side else ("remove", side)
        plan.ops.append(Op(item.key, dest, f"flatpak-{verb}", f"{verb} {app}", status="blocked",
                           reason="unexpected Flatpak app record"))
        return
    if src == side:
        e = installs[0]
        name = f" ({e['name']})" if e.get("name") and e["name"] != app else ""
        op = Op(item.key, other(side), "flatpak-install", f"install {app}{name}",
                privileged=e["installation"] == "system",
                params={"app": app, "name": e.get("name", ""), "branch": e["branch"], "origin": e["origin"],
                        "url": e.get("origin_url", ""), "installation": e["installation"], "remote": None})
        if not fp.valid_branch(e.get("branch")) or not fp.valid_remote(e.get("origin")):
            op.status, op.reason = "blocked", "unexpected Flatpak branch or remote name"
        plan.ops.append(op)
        return
    for e in installs:
        inst = e["installation"]
        op = Op(item.key, side, "flatpak-remove", f"remove {app} ({_where(inst)})", privileged=inst == "system",
                destructive=True, params={"app": app, "branch": e["branch"], "installation": inst})
        if inst not in fp.INSTALLATIONS or not fp.valid_branch(e.get("branch")):
            op.status, op.reason = "blocked", "unexpected Flatpak installation or branch"
        plan.ops.append(op)


def _where(inst: str) -> str:
    return "for your user" if inst == "user" else "system-wide"


def _probe_flatpak(plan: Plan, machines: dict[str, Machine], refresh: bool) -> None:
    """Ask each destination where it would install from. Nothing is ready until it answered."""
    from .providers import flatpak as fp

    for side in ("left", "right"):
        ops = [o for o in plan.ops if o.target == side and o.status == "ready" and o.kind == "flatpak-install"]
        if not ops:
            continue
        reqs = [{"kind": "flatpak", **{k: o.params[k] for k in ("app", "branch", "origin", "url", "installation")}}
                for o in ops]
        try:
            answers = machines[side].probe(reqs, refresh_metadata=refresh)
        except Exception as exc:
            answers = [{"error": str(exc)}] * len(ops)
        if not isinstance(answers, list) or len(answers) != len(ops):
            answers = [{"error": "the machine didn't answer every check; plan again"}] * len(ops)
        for o, a in zip(ops, answers, strict=True):
            a = a if isinstance(a, dict) else {}
            if a.get("ok") is not True:
                o.status, o.reason = "blocked", peer_text(a.get("error") or "couldn't check where to install it from")
            elif a.get("installation") not in fp.INSTALLATIONS or not fp.valid_remote(a.get("remote")):
                o.status, o.reason = "blocked", "the machine gave an unexpected answer"
            else:
                o.params.update(remote=a["remote"], installation=a["installation"])
                o.privileged = a["installation"] == "system"
                o.summary += f" from {a['remote']}, {_where(a['installation'])}"
