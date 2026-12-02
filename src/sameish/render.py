"""Human-readable rendering of an inventory."""

from __future__ import annotations

import shutil
import textwrap

from .model import Classification, Inventory, Resource

C = Classification

HIDDEN = (C.BASELINE, C.MACHINE, C.GENERATED, C.SENSITIVE)
HIDDEN_LABELS = {
    C.BASELINE: "from installation",
    C.MACHINE: "machine-specific",
    C.GENERATED: "generated",
    C.SENSITIVE: "sensitive",
}


def _size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{int(n)} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def _date(r: Resource) -> str:
    value = r.attrs.get("modified")
    return f", modified {value[:10]}" if value else ""


def _describe(r: Resource) -> str:
    if r.status == "stow-dir":
        text = "Stow directory, linked here: " + ", ".join(r.attrs.get("linked_packages", []))
        if r.attrs.get("unlinked_packages"):
            text += "; not linked: " + ", ".join(r.attrs["unlinked_packages"])
        return text
    if r.status in ("stow-copy-same", "stow-copy-differs"):
        how = "same as" if r.status == "stow-copy-same" else "differs from"
        return f"not linked; {how} {r.attrs.get('stow_copy')}"
    if r.status == "app-profile":
        return "browser/app profile, not inspected"
    if r.status == "excluded":
        return r.evidence[0].removeprefix("rule: ") if r.evidence else "excluded"
    if r.status in ("skel", "changed"):
        what = "identical to /etc/skel" if r.status == "skel" else "changed from /etc/skel"
        return what + _date(r)
    if r.kind == "config-dir":
        if r.status == "not-walked":
            return "directory, contents not inspected"
        files = r.attrs.get("files", 0)
        more = "+" if r.attrs.get("partial") else ""
        return f"directory, {files}{more} file{'s' if files != 1 else ''}{_date(r)}"
    if r.kind == "service-link":
        where = r.attrs.get("wanted_by")
        scope = " (user)" if r.attrs.get("unit_scope") == "user" else ""
        what = f"enabled for {where}" if where else f"alias -> {r.attrs.get('target') or '?'}"
        return f"{what}{scope}{_date(r)}"
    if r.kind == "symlink":
        return f"-> {r.attrs.get('target') or '?'}{_date(r)}"
    if r.provider in ("pacman", "rpm", "portage") and r.kind == "config-file":
        pkg = r.attrs.get("package", "?")
        base = f"from {pkg}" if r.status == "modified" else f"{r.status}, from {pkg}"
        return base + _date(r)
    if r.status in ("pacnew", "pacsave", "cfg-pending"):
        return r.evidence[0] if r.evidence else r.status
    if r.status == "unreadable":
        return "unreadable"
    if "size" in r.attrs:
        return _size(r.attrs["size"]) + _date(r)
    return r.status


def _label(r: Resource) -> str:
    if r.kind == "service-link" and r.attrs.get("wanted_by"):
        return r.attrs.get("unit", r.id)
    return r.id + ("/" if r.kind in ("config-dir", "directory") else "")


def _path_table(resources: list[Resource], indent: str = "  ") -> list[str]:
    if not resources:
        return []
    resources = sorted(resources, key=lambda r: (_label(r), r.id))
    labels = [_label(r) for r in resources]
    width = min(max(len(i) for i in labels), 48)
    return [f"{indent}{lab:<{width}}  {_describe(r)}".rstrip() for lab, r in zip(labels, resources, strict=True)]


def _wrapped(names: list[str], width: int, indent: str = "  ") -> list[str]:
    return textwrap.wrap(
        "  ".join(names), width=width, initial_indent=indent, subsequent_indent=indent,
        break_on_hyphens=False,
    )


def render(inv: Inventory, show_all: bool = False, width: int | None = None) -> str:
    width = width or min(shutil.get_terminal_size((100, 24)).columns, 120)
    rs = sorted(inv.resources, key=Resource.sort_key)
    out: list[str] = []

    os_info = inv.host.get("os") or {}
    out.append(f"Sameish inspect: {os_info.get('NAME') or 'unknown OS'} ({inv.host.get('architecture')})")

    def section(title: str, body: list[str]) -> None:
        if body:
            out.append("")
            out.append(title)
            out.extend(body)

    # Packages
    pkgs = [r for r in rs if r.kind == "package"]
    chosen = [r for r in pkgs if r.classification == C.SELECTED]
    repo = [r for r in chosen if not r.attrs.get("foreign")]
    foreign = [r for r in pkgs if r.attrs.get("foreign") and r.classification in (C.SELECTED, C.CANDIDATE)]
    unknown_pkgs = [r for r in pkgs if r.classification == C.UNKNOWN]
    installer_pkgs = [r for r in pkgs if r.classification == C.BASELINE]
    body = []
    if repo:
        body.append(f"  From repositories ({len(repo)}):")
        body.extend(_wrapped([r.id for r in repo], width, "    "))
    if foreign:
        what = ("third-party repositories or local files" if any(r.provider == "rpm" for r in foreign)
                else "AUR, local builds, or dropped from repos")
        body.append(f"  Not from the distribution ({what}) ({len(foreign)}):")
        body.extend(_wrapped(
            [f"{r.id}{' (' + r.attrs['repository'] + ')' if r.attrs.get('repository') else ''}"
             f"{'' if r.status == 'explicit' else ' (dep)'}" for r in foreign], width, "    "))
    if unknown_pkgs:
        body.append(f"  Install reason unknown ({len(unknown_pkgs)}):")
        body.extend(_wrapped([r.id for r in unknown_pkgs], width, "    "))
    if installer_pkgs and not show_all:
        steps = {r.attrs.get("installer_step") for r in installer_pkgs}
        body.append(
            f"  Plus {len(installer_pkgs)} chosen by the installer in {len(steps)} "
            f"step{'s' if len(steps) != 1 else ''} (show with --all)"
        )
    section("Packages you chose", body)

    apps = [r for r in rs if r.kind == "flatpak-app"]
    body = []
    w = min(max((len(r.id) for r in apps), default=0), 40)
    for inst, label in (("system", "System-wide"), ("user", "For your user")):
        group = [r for r in apps if r.scope == inst]
        if group:
            body.append(f"  {label} ({len(group)}):")
            body.extend(f"    {r.id:<{w}}  {r.attrs.get('name') or ''} · {r.attrs.get('origin')}".rstrip()
                        for r in group)
    remotes: dict[str, list[str]] = {}
    for r in rs:
        if r.kind == "flatpak-remote":
            remotes.setdefault(r.id, []).append(r.scope)
    if body and remotes:
        body.append("  Remotes: " + ", ".join(f"{n} ({', '.join(sorted(i))})" for n, i in sorted(remotes.items())))
    section(f"Flatpak apps ({len(apps)})", body)

    dirs = [r for r in rs if r.kind == "dconf-dir"]
    if dirs:
        w2 = min(max(len(r.id) for r in dirs), 56)
        section(f"GSettings values you set (dconf, {len(dirs)} director{'ies' if len(dirs) != 1 else 'y'})",
                [f"  {r.id:<{w2}}  {len(r.attrs.get('keys', {}))} value(s)" for r in dirs])

    if show_all and installer_pkgs:
        steps: dict[int, list[Resource]] = {}
        for r in installer_pkgs:
            steps.setdefault(r.attrs.get("installer_step", -1), []).append(r)
        body = []
        for _, members in sorted(steps.items()):
            requested = members[0].attrs.get("installer_targets") or "?"
            body.append(f"  Step requesting: {textwrap.shorten(requested, width - 20, placeholder=' …')}")
            body.extend(_wrapped([r.id for r in members], width, "    "))
        section(f"Packages from installation ({len(installer_pkgs)})", body)

    # System configuration
    configs = [r for r in rs if r.kind not in ("package", "service-link") and r.scope == "system"
               and r.provider != "flatpak"]
    services = [r for r in rs if r.kind == "service-link"]

    changed = [r for r in configs if r.classification == C.SELECTED]
    section(f"Config changed from package defaults ({len(changed)})", _path_table(changed))

    added = [r for r in configs if r.classification == C.CANDIDATE]
    section(f"Config added outside packages, probably yours ({len(added)})", _path_table(added))

    svc = [r for r in services if r.classification == C.CANDIDATE]
    section(f"Services enabled, probably by you ({len(svc)})", _path_table(svc))

    # Home configuration
    local_bin = [r for r in rs if r.scope == "user" and (r.kind == "program" or r.status == "script")]
    body = []
    scripts = [r for r in local_bin if r.status == "script"]
    programs = [r for r in local_bin if r.kind == "program"]
    if scripts:
        body.append(f"  Scripts ({len(scripts)}), compared and copied like settings:")
        body.extend(_wrapped([r.id.removeprefix("~/.local/bin/") for r in scripts], width, "    "))
    if programs:
        body.append(f"  Programs ({len(programs)}), compared by name only:")
        body.extend(_wrapped([r.id.removeprefix("~/.local/bin/") for r in programs], width, "    "))
    section(f"Your programs in ~/.local/bin ({len(local_bin)})", body)

    home = [r for r in rs if r.scope == "user" and r.provider != "flatpak" and r not in local_bin]
    managed = [r for r in home if r.kind == "managed-link"]
    if managed:
        by_pkg: dict[tuple[str, str], list[Resource]] = {}
        for r in managed:
            by_pkg.setdefault((r.attrs["stow_dir"], r.attrs["package"]), []).append(r)
        body = []
        for (stow_dir, pkg), links in sorted(by_pkg.items()):
            names = ", ".join(sorted(r.id for r in links))
            body.extend(textwrap.wrap(f"{stow_dir} {pkg}: {names}", width=width,
                                      initial_indent="  ", subsequent_indent="      "))
        section(f"Home config you manage with Stow ({len(managed)} links)", body)

    mine = [r for r in home if r.classification in (C.SELECTED, C.CANDIDATE) and r.kind != "managed-link"
            and r.status != "stow-managed"]
    section(f"Home config you changed or added ({len(mine)})", _path_table(mine))

    unclassified = [r for r in home if r.classification == C.UNCLASSIFIED]
    if show_all:
        section(f"Home app settings, not yet classified ({len(unclassified)})", _path_table(unclassified))
    elif unclassified:
        names = [r.id.removeprefix("~/.config/") + ("/" if r.kind == "config-dir" else "") for r in unclassified]
        body = ["  Present, but there is no baseline yet to tell your changes from app defaults:"]
        body.extend(_wrapped(names, width, "    "))
        section(f"Home app settings, not yet classified ({len(unclassified)})", body)

    review = [r for r in rs if r.classification == C.REVIEW]
    section(f"Needs review ({len(review)})", _path_table(review))

    unknown = [r for r in rs if r.kind != "package" and r.classification == C.UNKNOWN]
    if show_all:
        section(f"Couldn't check without privileges ({len(unknown)})", _path_table(unknown))
    elif unknown:
        groups: dict[str, int] = {}
        for r in unknown:
            key = r.attrs.get("package") or "unowned " + r.kind.replace("config-", "")
            groups[key] = groups.get(key, 0) + 1
        summary = ", ".join(f"{k} {v}" for k, v in sorted(groups.items(), key=lambda kv: (-kv[1], kv[0])))
        section(
            f"Couldn't check without privileges ({len(unknown)}, show with --all)",
            textwrap.wrap(summary, width=width, initial_indent="  ", subsequent_indent="  "),
        )

    hidden = {c: [r for r in rs if r.classification == c and r.kind != "package"] for c in HIDDEN}
    if show_all:
        for c in HIDDEN:
            section(f"{HIDDEN_LABELS[c].capitalize()} ({len(hidden[c])})", _path_table(hidden[c]))
    else:
        parts = [f"{len(v)} {HIDDEN_LABELS[c]}" for c, v in hidden.items() if v]
        if parts:
            out.append("")
            out.append(f"Hidden: {', '.join(parts)} (show with --all)")

    out.append("")
    out.append("Coverage")
    for cov in inv.coverage:
        counts = ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in cov.counts.items() if v)
        label = cov.area.replace("-", " ")
        out.append(f"  {label}: {counts}" if counts else f"  {label}:")
        for note in cov.notes:
            out.extend(textwrap.wrap(note, width=width, initial_indent="    - ", subsequent_indent="      "))

    if inv.warnings:
        out.append("")
        out.append("Warnings")
        for w in inv.warnings:
            out.extend(textwrap.wrap(w, width=width, initial_indent="  ! ", subsequent_indent="    "))
    return "\n".join(out) + "\n"


def render_session(cmp, items, show_all: bool = False, width: int | None = None) -> str:
    """CLI view of a review session. A TUI or web UI renders the same items."""
    width = width or min(shutil.get_terminal_size((100, 24)).columns, 120)
    L, R = cmp.left["hostname"], cmp.right["hostname"]
    side_name = {"left": L, "right": R}
    out = [f"Sameish compare: {L} ({cmp.left['os_name']}) <-> {R} ({cmp.right['os_name']})"]

    views: dict[str, list] = {}
    for i in items:
        views.setdefault(i.view, []).append(i)
    summary = [f"{len(views.get('open', []))} to review"]
    for view, label in (("changed", "changed since decided"), ("planned", "planned"),
                        ("accepted", "accepted differences"), ("ignored", "ignored")):
        if views.get(view):
            hidden = "" if show_all or view in ("changed", "planned") else " (hidden)"
            summary.append(f"{len(views[view])} {label}{hidden}")
    out.append(" · ".join(summary))

    visible = [i for i in items if i.view in ("open", "changed") or show_all]

    def section(title: str, body: list[str]) -> None:
        if body:
            out.append("")
            out.append(title)
            out.extend(body)

    def short(t: str) -> str:
        return t.removeprefix("~/.config/")

    drifted = [i for i in visible if i.detail.get("drift")]
    if drifted:
        body = []
        for i in drifted:
            d = i.detail["drift"]
            if d["changed"] == "both":
                what = "changed on both machines (conflict)"
            else:
                what = f"{'removed' if d['removed'] else 'changed'} on {side_name[d['changed']]}"
            body.append(f"  {short(i.title)}  — {what} (agreed {str(d.get('agreed_at') or '?')[:10]})")
        section(f"Drifted since you last agreed ({len(drifted)})", body)

    def mark(i) -> str:
        if i.view == "changed":
            return " [changed since you decided]"
        if i.view == "planned":
            return f" [planned: use {_source_name(cmp, i.decision)}]"
        if i.view == "accepted":
            return " [accepted difference]"
        if i.view == "ignored":
            return " [ignored]"
        return ""

    def names(group: list) -> list[str]:
        plain = [i for i in group if not mark(i)]
        lines = _wrapped([short(i.title) for i in plain], width, "    ")
        lines += [f"    {short(i.title)}{mark(i)}" for i in group if mark(i)]
        return lines

    # Packages
    pk = [i for i in visible if i.area == "package"]
    body = []
    from .availability import FAMILY_LABEL, reconcilability
    for side in ("left", "right"):
        g = [i for i in pk if i.state == f"only-{side}"]
        if not g:
            continue
        dest = side_name["right" if side == "left" else "left"]
        body.append(f"  Only on {side_name[side]} ({len(g)}):")
        fam = FAMILY_LABEL.get(next((i.detail.get("source_family") for i in g), ""), side_name[side])
        for kind, label in (("same-name", f"installable on {dest}"),
                            ("other-name", f"installable on {dest} under another name"),
                            ("possible", f"maybe available on {dest}"),
                            ("not-available", f"not in {dest}'s repositories"),
                            ("distro-specific", f"specific to {fam}"),
                            ("unknown", "availability unknown")):
            sub = [i for i in g if reconcilability(i) == kind]
            if not sub:
                continue
            body.append(f"    {label[0].upper() + label[1:]} ({len(sub)}):")
            if kind in ("other-name", "possible"):
                for i in sub:
                    av = i.detail.get("availability", {})
                    sep = "->" if kind == "other-name" else "~"
                    body.append(f"      {i.title} {sep} {' / '.join(av.get('candidates', [])[:3])}"
                                f"  ({textwrap.shorten('; '.join(av.get('evidence', [])), 60, placeholder=' …')}){mark(i)}")
            else:
                body.extend(["  " + ln for ln in names(sub)])
    renamed = [i for i in pk if i.state.startswith(("renamed-on-", "chosen-both-renamed"))]
    if renamed:
        body.append(f"  Same software, different package names ({len(renamed)}):")
        for i in renamed:
            if i.state == "chosen-both-renamed":
                body.append(f"    {i.title}  (chosen on both){mark(i)}")
            else:
                why = textwrap.shorten("; ".join(i.detail.get("evidence", [])), 60, placeholder=" …")
                body.append(f"    {i.title} -> {' / '.join(i.detail['candidates'][:3])}  ({why}){mark(i)}")
    via = {"package": "package", "flatpak": "Flatpak", "bin": "~/.local/bin"}
    differently = [i for i in pk if i.state == "other-manager"]
    if differently:
        body.append(f"  Same program, installed differently ({len(differently)}):")
        for i in differently:
            lv, rv = i.left or {}, i.right or {}
            body.append(f"    {i.title}: {via.get(lv.get('kind'), '?')} on the left, "
                        f"{via.get(rv.get('kind'), '?')} on the right{mark(i)}")
    twice = [i for i in pk if i.state.startswith("twice-on-")]
    if twice:
        body.append(f"  Installed more than one way on one machine ({len(twice)}):")
        for i in twice:
            side = "left" if i.state.endswith("left") else "right"
            refs = ((i.left if side == "left" else i.right) or {}).get("installs", [])
            body.append(f"    {i.title} on the {side}: " + " + ".join(
                f"{via.get(r.get('kind'), '?')} {r.get('label')}" for r in refs) + mark(i))
    possible = [i for i in pk if i.state.startswith("possible-on-")]
    if possible:
        body.append(f"  Possibly the same software, weak evidence ({len(possible)}):")
        for i in possible:
            why = textwrap.shorten("; ".join(i.detail.get("evidence", [])), 60, placeholder=" …")
            body.append(f"    {i.title} ~ {' / '.join(i.detail['candidates'][:3])}  ({why}){mark(i)}")
    dep = [i for i in pk if i.state.startswith("dependency-on-")]
    if dep:
        body.append(f"  Installed on both, but chosen on one only ({len(dep)}):")
        body.extend(names(dep))
    section("Packages", body)

    # Home settings
    hm = [i for i in visible if i.area == "home"]
    body = []
    diff = [i for i in hm if i.state == "differs"]
    if diff:
        body.append(f"  Differ ({len(diff)}):")
        w = min(max(len(short(i.title)) for i in diff), 40)
        for i in diff:
            d = i.detail
            parts = []
            if d["changed"]:
                parts.append("content differs" if d["changed"] == [""] else
                             f"{len(d['changed'])} file{'s differ' if len(d['changed']) != 1 else ' differs'}")
            if d["only_left"]:
                parts.append(f"{len(d['only_left'])} only on {L}")
            if d["only_right"]:
                parts.append(f"{len(d['only_right'])} only on {R}")
            if d["partial"]:
                parts.append("partly compared")
            body.append(f"    {short(i.title):<{w}}  {'; '.join(parts)}{mark(i)}")
    for side in ("left", "right"):
        g = [i for i in hm if i.state == f"only-{side}"]
        if g:
            body.append(f"  Only on {side_name[side]} ({len(g)}):")
            body.extend(names(g))
    section("Home settings", body)
    if cmp.home_same:
        out.append(f"  Same on both: {cmp.home_same}")

    dc = [i for i in visible if i.area == "dconf"]
    body = []
    diff = [i for i in dc if i.state == "differs"]
    if diff:
        body.append(f"  Differ ({len(diff)}):")
        for i in diff:
            d = i.detail
            parts = [f"{len(d['changed'])} value{'s differ' if len(d['changed']) != 1 else ' differs'}"] if d["changed"] else []
            parts += [f"{len(d[k])} only on {side_name[k[5:]]}" for k in ("only_left", "only_right") if d[k]]
            body.append(f"    {i.title}  {'; '.join(parts)}{mark(i)}")
    for side in ("left", "right"):
        g = [i for i in dc if i.state == f"only-{side}"]
        if g:
            body.append(f"  Set only on {side_name[side]} ({len(g)}):")
            body.extend(f"    {i.title}{mark(i)}" for i in g)
    section("GSettings (dconf)", body)

    for area, title, prefix in (("flatpak", "Flatpak apps installed", "only-"),
                                ("bin", "Programs in ~/.local/bin (compared by name)", "only-"),
                                ("service", "Services enabled", "only-"),
                                ("stow", "Stow packages linked", "linked-only-")):
        g = [i for i in visible if i.area == area]
        body = []
        for side in ("left", "right"):
            gs = [i for i in g if i.state == f"{prefix}{side}"]
            if gs:
                body.append(f"  Only on {side_name[side]} ({len(gs)}):")
                body.extend(names(gs))
        section(title, body)

    if cmp.packages_both:
        out.append("")
        out.append(f"Packages chosen on both: {cmp.packages_both}")
    if cmp.flatpak_both:
        out.append(f"Flatpak apps installed on both: {cmp.flatpak_both}")

    planned = [i for i in items if i.view == "planned"]
    if planned and not show_all:
        section(f"Planned ({len(planned)})", [f"  {short(i.title)}: use {_source_name(cmp, i.decision)}'s version"
                                              for i in planned])

    out.append("")
    out.append("Decide with: sameish decide use HOST ITEM... | different ITEM... | ignore ITEM... | clear ITEM...")
    if cmp.notes:
        out.append("")
        out.append("Notes")
        for n in cmp.notes:
            out.extend(textwrap.wrap(n, width=width, initial_indent="  - ", subsequent_indent="    "))
    return "\n".join(out) + "\n"


def _source_name(cmp, decision) -> str:
    key = (decision or {}).get("source")
    for side in (cmp.left, cmp.right):
        if side.get("machine_key") == key:
            return side["hostname"]
    return "?"


def render_plan(plan, allow_removals: bool = False, width: int | None = None) -> str:
    from .apply import command_preview

    width = width or min(shutil.get_terminal_size((100, 24)).columns, 120)
    L, R = plan.left["hostname"], plan.right["hostname"]
    name = {"left": L, "right": R}
    out = [f"Plan: {L} ({plan.left['os_name']}) <-> {R} ({plan.right['os_name']})"]
    if not plan.ops:
        out.append("")
        out.append("Nothing to do: no planned decisions. Decide with `sameish ui` or `sameish decide use ...`.")
    icon = {"ready": "✓", "blocked": "✗", "needs-review": "?", "unsupported": "–"}
    for side in ("left", "right"):
        ops = [o for o in plan.ops if o.target == side]
        if not ops:
            continue
        ready = [o for o in ops if o.status == "ready" and (allow_removals or not o.destructive)]
        sudo = sum(1 for o in ready if o.privileged)
        out.append("")
        out.append(f"On {name[side]}: {len(ready)} ready" + (f", {sudo} need sudo" if sudo else ""))
        installs = [o for o in ready if o.kind == "package-install"]
        last_install = max((i for i, o in enumerate(ops) if o.kind == "package-install"), default=-1)
        for idx, o in enumerate(ops):
            mark = icon.get(o.status, "?")
            if o.status == "ready" and o.destructive and not allow_removals:
                mark, reason = "!", "removal; only with --allow-removals"
            else:
                reason = o.reason
            line = f"  {mark} {o.summary}"
            if o.kind.startswith("file-") or o.kind == "keys-patch":
                src = o.params.get("source")
                if src:
                    line += f"  (from {name[src]}; backup kept)"
            out.append(line)
            if reason:
                out.extend(textwrap.wrap(reason, width=width, initial_indent="      ", subsequent_indent="      "))
            elif o.status == "ready" and o.kind not in ("file-write", "file-delete", "keys-patch", "package-install"):
                out.append(f"      $ {command_preview(o)}")
            if idx == last_install and installs:
                names = sorted({n for i in installs for n in i.params.get("names", [])})
                merged = type(installs[0])("", side, "package-install", "", privileged=True,
                                           params={"family": installs[0].params.get("family"), "names": names})
                out.append(f"      $ {command_preview(merged)}   (the package manager asks before installing)")
    if plan.notes:
        out.append("")
        out.extend(f"  - {n}" for n in plan.notes)
    out.append("")
    out.append("Legend: ✓ ready  ! removal (needs --allow-removals)  ✗ blocked  ? needs review  – not possible")
    return "\n".join(out) + "\n"
