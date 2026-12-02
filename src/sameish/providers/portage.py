"""Read-only Portage provider (Gentoo): package selection and package-owned /etc state.

No commands are run; everything comes from files:
  /var/db/pkg/CATEGORY/PF/     the installed-package database ("vdb"): one directory per
                               installed package, with CONTENTS, SLOT, repository, ...
  /var/lib/portage/world       the packages you asked for (emerge adds to it unless --oneshot)
  /var/lib/portage/world_sets  the package sets you asked for (@name)
  /etc/portage/sets/NAME       user-defined sets

CONTENTS lines (verified in Portage's dbapi/vartree.py, dblink.mergeme): "obj PATH MD5 MTIME",
"sym PATH -> TARGET MTIME", "dir PATH", "fif PATH", "dev PATH". For a config-protected file the
line records the real destination path and the checksum of the file the package shipped, even
when the new version was written as ._cfg0000_NAME; so a live file whose MD5 differs is one you
changed (or one with an update waiting).
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path

from ..model import Classification, Coverage, Resource
from ..rules import classify
from . import finish_index, index_path, mark_distro_specific
from .pacman import PacmanResult as ProviderResult

C = Classification

VDB = "var/db/pkg"
WORLD = "var/lib/portage/world"
WORLD_SETS = "var/lib/portage/world_sets"
USER_SETS = "etc/portage/sets"
DISTRO_REPOS = {"gentoo"}

# PMS 3.1.2 (category) and 3.1.2/3.2 (package name and version).
_CATEGORY = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9+_.-]*\Z")
_VERSION = r"\d+(?:\.\d+)*[a-z]?(?:_(?:alpha|beta|pre|rc|p)\d*)*(?:-r\d+)?"
_PF = re.compile(rf"^(?P<pn>[A-Za-z0-9_][A-Za-z0-9+_-]*?)-(?P<ver>{_VERSION})\Z")
_PN = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9+_-]*\Z")
_SET = re.compile(r"^@[A-Za-z0-9_][A-Za-z0-9+_.-]*\Z")


def split_pf(pf: str) -> tuple[str, str] | None:
    """'helix-25.07.1' -> ('helix', '25.07.1'); None if it isn't NAME-VERSION."""
    m = _PF.match(pf)
    return (m.group("pn"), m.group("ver")) if m else None


def atom_name(atom: str) -> str | None:
    """'>=sys-apps/portage-3.0[foo]:0::gentoo' -> 'sys-apps/portage'; None if not an atom.
    Handles the forms found in world files and dependency strings, not full PMS syntax."""
    a = atom.strip().lstrip("!").lstrip("<>=~")
    a = re.split(r"[\[:]", a, maxsplit=1)[0].rstrip("*")
    cat, sep, rest = a.partition("/")
    if not sep or not _CATEGORY.match(cat):
        return None
    if atom.lstrip("!").startswith(("<", ">", "=", "~")):
        parts = split_pf(rest)
        if parts is None:
            return None
        rest = parts[0]
    return f"{cat}/{rest}" if _PN.match(rest) else None


def parse_contents(text: str) -> list[tuple[str, str, str]]:
    """CONTENTS -> [(type, path, md5 or symlink target or "")]. Paths may contain spaces."""
    out = []
    for line in text.splitlines():
        kind, _, rest = line.partition(" ")
        if kind == "obj":
            parts = rest.rsplit(" ", 2)
            if len(parts) == 3:
                out.append(("obj", parts[0], parts[1]))
        elif kind == "sym":
            body = rest.rsplit(" ", 1)[0]
            path, sep, target = body.partition(" -> ")
            if sep:
                out.append(("sym", path, target))
        elif kind == "dir":
            out.append(("dir", rest, ""))
        elif kind in ("fif", "dev"):
            out.append((kind, rest, ""))
    return out


def parse_world(text: str) -> tuple[set[str], list[str]]:
    """world -> (package names, entries that couldn't be read as atoms)."""
    names, bad = set(), []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        name = atom_name(line)
        if name:
            names.add(name)
        else:
            bad.append(line)
    return names, bad


def depend_names(text: str) -> list[str]:
    """Package names in an *DEPEND string (USE conditionals and || groups flattened)."""
    return sorted({n for tok in text.split() if (n := atom_name(tok))})


@dataclass
class InstalledPackage:
    category: str
    name: str  # PN
    version: str
    slot: str = ""
    repository: str = ""
    description: str = ""
    homepage: str = ""
    contents: list[tuple[str, str, str]] = field(default_factory=list)
    depends: list[str] = field(default_factory=list)

    @property
    def atom(self) -> str:
        return f"{self.category}/{self.name}"


def _read(path: Path) -> str:
    try:
        return path.read_text(errors="replace").strip()
    except OSError:
        return ""


def read_vdb(root: Path) -> tuple[list[InstalledPackage], list[str]]:
    """Installed packages and problems met (unreadable or unexpected entries)."""
    vdb = root / VDB
    packages, problems = [], []
    for cat in sorted(os.listdir(vdb)):
        if not _CATEGORY.match(cat) or not (vdb / cat).is_dir():
            continue
        try:
            pfs = sorted(os.listdir(vdb / cat))
        except OSError as exc:
            problems.append(f"{VDB}/{cat}: {exc.strerror}")
            continue
        for pf in pfs:
            if pf.startswith("-MERGING-") or pf.startswith("."):
                continue  # Portage's own work in progress
            parts = split_pf(pf)
            d = vdb / cat / pf
            if parts is None or not d.is_dir():
                problems.append(f"{VDB}/{cat}/{pf}: not a NAME-VERSION package entry")
                continue
            try:
                contents = (d / "CONTENTS").read_text(errors="replace")
            except OSError as exc:
                problems.append(f"{VDB}/{cat}/{pf}/CONTENTS: {exc.strerror}")
                contents = ""
            homepage = _read(d / "HOMEPAGE").split()
            packages.append(InstalledPackage(
                category=cat, name=parts[0], version=parts[1], slot=_read(d / "SLOT"),
                repository=_read(d / "repository"), description=_read(d / "DESCRIPTION"),
                homepage=homepage[0] if homepage else "", contents=parse_contents(contents),
                depends=depend_names(_read(d / "RDEPEND")),
            ))
    return packages, problems


def read_selected(root: Path) -> tuple[dict[str, list[str]] | None, list[str]]:
    """The packages you asked for, each with where: "world" (the world file) and/or the user
    sets in world_sets ("@desktop"). None if world is unreadable. Also returns notes on what
    couldn't be read."""
    notes: list[str] = []
    try:
        names, bad = parse_world((root / WORLD).read_text(errors="replace"))
    except FileNotFoundError:
        names, bad = set(), []  # nothing selected yet
    except OSError as exc:
        return None, [f"/{WORLD} unreadable ({exc.strerror}); can't tell your choices from dependencies"]
    if bad:
        notes.append(f"/{WORLD}: {len(bad)} entr{'y' if len(bad) == 1 else 'ies'} not understood: "
                     + ", ".join(bad[:3]))
    selected: dict[str, list[str]] = {n: ["world"] for n in names}
    try:
        sets = [s for s in (root / WORLD_SETS).read_text(errors="replace").split() if _SET.match(s)]
    except OSError:
        sets = []
    for s in sets:
        try:
            members, bad = parse_world((root / USER_SETS / s[1:]).read_text(errors="replace"))
        except OSError:
            notes.append(f"set {s} is selected but not defined in /{USER_SETS}; its packages count as dependencies")
            continue
        for n in members:
            selected.setdefault(n, []).append(s)
        if bad:
            notes.append(f"set {s}: {len(bad)} entr{'y' if len(bad) == 1 else 'ies'} not understood")
    return selected, notes


def world_state(root: Path, names: list[str]) -> dict[str, dict[str, bool]]:
    """For each category/name: is it installed, and is it in the world file itself? (For
    checking what an emerge command actually did.)"""
    from ..machine import SAFE_ATOM

    try:
        world, _ = parse_world((root / WORLD).read_text(errors="replace"))
    except OSError:
        world = None
    out: dict[str, dict[str, bool]] = {}
    for name in names[:200]:
        if not isinstance(name, str) or not SAFE_ATOM.match(name):
            continue
        cat, pn = name.split("/", 1)
        try:
            entries = os.listdir(root / VDB / cat)
        except OSError:
            entries = []
        installed = any((split_pf(e) or ("",))[0] == pn for e in entries if not e.startswith("-MERGING-"))
        out[name] = {"installed": installed, "in_world": None if world is None else name in world}
    return out


def _md5(path: Path) -> str:
    h = hashlib.md5(usedforsecurity=False)
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _check(path: Path, md5: str) -> str:
    """unmodified, modified, replaced, missing or unreadable. Only regular files are opened."""
    try:
        st = path.lstat()
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "unreadable"
    if not stat.S_ISREG(st.st_mode):
        return "replaced"
    try:
        return "unmodified" if _md5(path) == md5 else "modified"
    except OSError:
        return "unreadable"


def collect(root: Path) -> ProviderResult:
    out = ProviderResult()
    try:
        packages, problems = read_vdb(root)
    except OSError as exc:
        out.warnings.append(f"/{VDB} unreadable ({exc.strerror}); packages and /etc not inventoried")
        return out
    for p in problems[:5]:
        out.warnings.append(p)
    if len(problems) > 5:
        out.warnings.append(f"... and {len(problems) - 5} more unreadable package entries")
    selected, notes = read_selected(root)
    out.warnings.extend(n for n in notes if "unreadable" in n)
    _package_resources(out, packages, selected, [n for n in notes if "unreadable" not in n])

    index: dict = {}
    for p in packages:
        for kind, path, _ in p.contents:
            if kind in ("obj", "sym"):
                index_path(index, p.atom, path)
            if path.startswith("/etc/") or path == "/etc":
                if kind == "dir":
                    out.owned_dirs.add(path.rstrip("/") + "/")
                elif kind in ("obj", "sym"):
                    out.owned_files.add(path)
    out.owned_dirs.add("/etc/")
    out.ownership_known = not any(p.endswith("/CONTENTS") or "/CONTENTS:" in p for p in problems)
    if not out.ownership_known:
        out.warnings.append("/etc scan skipped: some packages' file lists couldn't be read, "
                            "so their files would look like yours")
    out.package_index = finish_index(index, {p.atom: p.homepage for p in packages})
    mark_distro_specific(out.resources, "gentoo", out.package_index, {p.atom: p.depends for p in packages})
    _config_resources(out, packages, root)
    return out


def _package_resources(out: ProviderResult, packages: list[InstalledPackage], selected: dict[str, list[str]] | None,
                       notes: list[str]) -> None:
    counts = {"installed": len(packages), "explicit": 0, "dependency": 0, "unknown_reason": 0, "foreign": 0}
    by_atom: dict[str, list[InstalledPackage]] = {}
    for p in packages:
        by_atom.setdefault(p.atom, []).append(p)
    for atom, slots in sorted(by_atom.items()):
        repos = sorted({p.repository for p in slots if p.repository})
        foreign = bool(repos) and not set(repos) <= DISTRO_REPOS
        counts["foreign"] += foreign
        attrs = {"pn": slots[0].name, "category": slots[0].category,
                 "version": ", ".join(p.version for p in slots), "url": slots[0].homepage,
                 "description": slots[0].description, "repository": ", ".join(repos) or None,
                 "slots": [p.slot for p in slots if p.slot], "foreign": foreign}
        evidence = []
        if selected is None:
            classification, status = C.UNKNOWN, "unknown"
            evidence.append("world file unreadable; whether you asked for it is unknown")
            counts["unknown_reason"] += 1
        elif atom in selected:
            classification, status = C.SELECTED, "explicit"
            attrs["selected_via"] = selected[atom]
            for via in selected[atom]:
                evidence.append("in your world set (/var/lib/portage/world)" if via == "world"
                                else f"in your {via} set (/etc/portage/sets/{via[1:]})")
            counts["explicit"] += 1
        elif foreign:
            classification, status = C.CANDIDATE, "dependency"
            evidence.append("not in your world set, but installed from outside the Gentoo repository")
            counts["dependency"] += 1
        else:
            counts["dependency"] += 1
            continue  # dependencies and the profile's @system set: counted, not listed
        if foreign:
            evidence.append(f"from the {', '.join(repos)} repository (an overlay, not Gentoo's own)")
        out.resources.append(Resource(kind="package", id=atom, provider="portage", scope="system",
                                      classification=classification, status=status, evidence=evidence,
                                      attrs=attrs))
    notes = [*notes, "packages not in your world set (including the profile's @system set) count as dependencies"]
    if selected is None:
        notes.append("world unreadable; every package listed as unknown")
    out.coverage.append(Coverage("packages", counts, notes))


def _config_resources(out: ProviderResult, packages: list[InstalledPackage], root: Path) -> None:
    """Package files under /etc whose content differs from what the package installed."""
    counts = {"modified": 0, "unmodified": 0, "unreadable": 0, "missing": 0, "checked": 0}
    for p in packages:
        for kind, path, md5 in p.contents:
            if kind != "obj" or not path.startswith("/etc/"):
                continue
            counts["checked"] += 1
            live = root / path.lstrip("/")
            evidence = [f"owned by {p.atom}"]
            status = _check(live, md5)
            if status == "unmodified":
                counts["unmodified"] += 1
                continue
            if status == "missing":
                classification = C.REVIEW
                evidence.append("package file is absent (deleted?)")
            elif status == "unreadable":
                classification = C.UNKNOWN
                evidence.append("not readable without elevated privileges; modification unknown")
            elif status == "replaced":
                status, classification = "modified", C.SELECTED
                evidence.append("no longer a regular file (replaced by a link or something else)")
            else:
                classification = C.SELECTED
                evidence.append("checksum differs from the one Portage recorded when installing it")
            counts[status] += 1
            rule = classify(path)
            overridable = {"modified": (C.SENSITIVE, C.MACHINE, C.GENERATED),
                           "missing": (C.SENSITIVE, C.MACHINE, C.GENERATED),
                           "unreadable": (C.SENSITIVE,)}.get(status, ())
            if rule is not None and rule.classification in overridable:
                classification = rule.classification
                evidence.append(f"rule: {rule.reason}")
            out.resources.append(Resource(kind="config-file", id=path, provider="portage", scope="system",
                                          classification=classification, status=status, evidence=evidence,
                                          attrs={"package": p.atom, "package_version": p.version}))
    out.coverage.append(Coverage("package-config", counts, [
        "baseline: checksums Portage recorded at install time (detects change, does not recover original content)",
        "every package file under /etc is checked, not only config-protected ones",
    ]))
