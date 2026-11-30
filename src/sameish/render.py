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
    if r.provider == "pacman" and r.kind == "config-file":
        pkg = r.attrs.get("package", "?")
        base = f"from {pkg}" if r.status == "modified" else f"{r.status}, from {pkg}"
        return base + _date(r)
    if r.status in ("pacnew", "pacsave"):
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
    return [f"{indent}{lab:<{width}}  {_describe(r)}".rstrip() for lab, r in zip(labels, resources)]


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
    configs = [r for r in rs if r.kind not in ("package", "service-link") and r.scope == "system"]
    services = [r for r in rs if r.kind == "service-link"]

    changed = [r for r in configs if r.classification == C.SELECTED]
    section(f"Config changed from package defaults ({len(changed)})", _path_table(changed))

    added = [r for r in configs if r.classification == C.CANDIDATE]
    section(f"Config added outside packages, probably yours ({len(added)})", _path_table(added))

    svc = [r for r in services if r.classification == C.CANDIDATE]
    section(f"Services enabled, probably by you ({len(svc)})", _path_table(svc))

    # Home configuration
    home = [r for r in rs if r.scope == "user"]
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

    mine = [r for r in home if r.classification in (C.SELECTED, C.CANDIDATE) and r.kind != "managed-link"]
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


def render_comparison(cmp, width: int | None = None) -> str:
    width = width or min(shutil.get_terminal_size((100, 24)).columns, 120)
    L, R = cmp.left["hostname"], cmp.right["hostname"]
    out = [f"Sameish compare: {L} ({cmp.left['os_name']}) <-> {R} ({cmp.right['os_name']})"]

    def section(title: str, body: list[str]) -> None:
        if body:
            out.append("")
            out.append(title)
            out.extend(body)

    def short(ident: str) -> str:
        return ident.removeprefix("~/.config/")

    body = []
    labels = [short(d.id) for d in cmp.differing]
    w = min(max((len(x) for x in labels), default=0), 40)
    for d, label in zip(cmp.differing, labels):
        parts = []
        if d.changed:
            parts.append("differs" if d.changed == [""] else
                         f"{len(d.changed)} file{'s' if len(d.changed) != 1 else ''} differ: "
                         + textwrap.shorten(", ".join(d.changed), 60, placeholder=" …"))
        if d.only_left:
            parts.append(f"{len(d.only_left)} only on {L}")
        if d.only_right:
            parts.append(f"{len(d.only_right)} only on {R}")
        if d.partial:
            parts.append("partly compared")
        body.append(f"  {label:<{w}}  {'; '.join(parts)}")
    section(f"Settings on both machines that differ ({len(cmp.differing)})", body)

    section(f"Settings only on {L} ({len(cmp.home_only_left)})",
            _wrapped([short(i) for i in cmp.home_only_left], width, "  "))
    section(f"Settings only on {R} ({len(cmp.home_only_right)})",
            _wrapped([short(i) for i in cmp.home_only_right], width, "  "))
    if cmp.home_same:
        out.append("")
        extra = f"; {cmp.home_same_partial} only partly compared" if cmp.home_same_partial else ""
        out.append(f"Same on both: {cmp.home_same} settings (not listed{extra})")

    body = []
    if cmp.stow_only_left:
        body.append(f"  linked only on {L}: {', '.join(cmp.stow_only_left)}")
    if cmp.stow_only_right:
        body.append(f"  linked only on {R}: {', '.join(cmp.stow_only_right)}")
    section("Stow packages", body)

    body = []
    if cmp.services_only_left:
        body.append(f"  only on {L}:")
        body.extend(_wrapped(cmp.services_only_left, width, "    "))
    if cmp.services_only_right:
        body.append(f"  only on {R}:")
        body.extend(_wrapped(cmp.services_only_right, width, "    "))
    section("Services enabled", body)

    for src, dst, matches in ((L, R, cmp.package_matches_left), (R, L, cmp.package_matches_right)):
        if not matches:
            continue
        body = []
        missing = [m.name for m in matches if m.status == "missing"]
        same = [m.name for m in matches if m.status == "same-name"]
        other = [m for m in matches if m.status == "other-name"]
        possible = [m for m in matches if m.status == "possible"]
        if missing:
            body.append(f"  Not installed on {dst} ({len(missing)}):")
            body.extend(_wrapped(missing, width, "    "))
        if other:
            body.append(f"  Installed on {dst} under another name ({len(other)}):")
            for m in other:
                more = f" +{len(m.candidates) - 3}" if len(m.candidates) > 3 else ""
                why = textwrap.shorten("; ".join(m.evidence), 70, placeholder=" …")
                body.append(f"    {m.name} -> {' / '.join(m.candidates[:3])}{more}  ({why})")
        if possible:
            body.append(f"  Possible matches on {dst}, weak evidence ({len(possible)}):")
            for m in possible:
                why = textwrap.shorten("; ".join(m.evidence), 70, placeholder=" …")
                body.append(f"    {m.name} ~ {' / '.join(m.candidates[:3])}  ({why})")
        if same:
            body.append(f"  Installed on {dst} too, but not chosen there (pulled in as a dependency) ({len(same)}):")
            body.extend(_wrapped(same, width, "    "))
        section(f"Packages chosen on {src} ({len(matches)} not chosen on {dst})", body)
    if cmp.packages_both:
        out.append("")
        out.append(f"Packages chosen on both: {cmp.packages_both} (not listed)")

    if cmp.notes:
        out.append("")
        out.append("Notes")
        for n in cmp.notes:
            out.extend(textwrap.wrap(n, width=width, initial_indent="  - ", subsequent_indent="    "))
    return "\n".join(out) + "\n"
