"""Bounded, read-only discovery of home configuration.

Scans only the top level of $HOME and the entries of $XDG_CONFIG_HOME (default
~/.config). Directories are summarised (file count, newest change) without
being listed. Never follows symlinks, never crosses filesystems, stops early
inside browser/Electron profiles, and reads file contents only to compare a
dotfile with its /etc/skel original (by digest, nothing stored).

Resource ids use "~/" so they are comparable across machines and users.
"""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from .etcscan import mtime_iso
from .model import Classification, Coverage, Resource
from .rules import SKIP_DIR_NAMES, Rule, classify

C = Classification

DIR_COUNT_LIMIT = 10_000

# Presence of any of these inside a directory marks a browser/Electron profile:
# cookies, tokens and caches, not settings worth comparing.
PROFILE_MARKERS = frozenset(
    {"Cookies", "Local Storage", "Session Storage", "IndexedDB", "GPUCache", "Code Cache", "cookies.sqlite"}
)

HOME_RULES: tuple[Rule, ...] = (
    # Credentials and secrets.
    Rule("~/.ssh/", C.SENSITIVE, "SSH keys and known hosts"),
    Rule("~/.gnupg/", C.SENSITIVE, "GnuPG keys"),
    Rule("~/.pki/", C.SENSITIVE, "certificate and key store"),
    Rule("~/.password-store/", C.SENSITIVE, "password store"),
    Rule("~/.netrc", C.SENSITIVE, "network credentials"),
    Rule("~/.git-credentials", C.SENSITIVE, "git credentials"),
    Rule("~/.npmrc", C.SENSITIVE, "may hold registry tokens"),
    Rule("~/.pypirc", C.SENSITIVE, "may hold registry tokens"),
    Rule("~/.aws/", C.SENSITIVE, "cloud credentials"),
    Rule("~/.kube/", C.SENSITIVE, "cluster credentials"),
    Rule("~/.docker/", C.SENSITIVE, "may hold registry credentials"),
    Rule("~/.claude.json*", C.SENSITIVE, "AI tool state and tokens"),
    Rule("~/.claude/", C.SENSITIVE, "AI tool state and tokens"),
    Rule("~/.codex/", C.SENSITIVE, "AI tool state and tokens"),
    Rule("~/.copilot/", C.SENSITIVE, "AI tool state and tokens"),
    # History: user data that often contains secrets.
    Rule("~/.*_history", C.SENSITIVE, "command history"),
    Rule("~/.histfile", C.SENSITIVE, "command history"),
    Rule("~/.lesshst", C.SENSITIVE, "command history"),
    Rule("~/.viminfo", C.SENSITIVE, "editor history"),
    Rule("~/.wget-hsts", C.GENERATED, "wget state"),
    # Backups left by tools or by hand.
    Rule("~/*.bak", C.GENERATED, "backup copy"),
    Rule("~/*.orig", C.GENERATED, "backup copy"),
    Rule("~/*.old", C.GENERATED, "backup copy"),
    Rule("~/*~", C.GENERATED, "backup copy"),
    Rule("~/*.pre-oh-my-zsh", C.GENERATED, "backup made by the oh-my-zsh installer"),
    Rule("~/*.tmp.*", C.GENERATED, "temporary file"),
    # Generated state.
    Rule("~/.zcompdump*", C.GENERATED, "zsh completion cache"),
    Rule("~/.Xauthority", C.GENERATED, "X session cookie"),
    Rule("~/.ICEauthority", C.GENERATED, "session cookie"),
    Rule("~/.steampid", C.GENERATED, "Steam runtime state"),
    Rule("~/.steampath", C.GENERATED, "Steam runtime state"),
    Rule("~/.lmstudio-home-pointer", C.GENERATED, "LM Studio app state"),
    Rule("~/.gtkrc-2.0", C.GENERATED, "usually written by desktop GTK settings sync"),
    Rule("~/.config/user-dirs.*", C.GENERATED, "written by xdg-user-dirs-update"),
    Rule("~/.config/kconf_updaterc", C.GENERATED, "KDE config migration state"),
    Rule("~/.config/*-statsrc", C.GENERATED, "usage statistics"),
    Rule("~/.config/pulse/", C.GENERATED, "PulseAudio runtime state"),
    # Caches, toolchains and application data: not configuration.
    Rule("~/.cache/", C.GENERATED, "cache"),
    Rule("~/.local/", C.GENERATED, "application data (not scanned yet)"),
    Rule("~/.var/", C.GENERATED, "Flatpak application data"),
    Rule("~/.steam/", C.GENERATED, "Steam installation"),
    Rule("~/.cargo/", C.GENERATED, "Rust toolchain and package cache"),
    Rule("~/.rustup/", C.GENERATED, "Rust toolchains"),
    Rule("~/.m2/", C.GENERATED, "Maven cache"),
    Rule("~/.gradle/", C.GENERATED, "Gradle cache"),
    Rule("~/.npm/", C.GENERATED, "npm cache"),
    Rule("~/.nuget/", C.GENERATED, ".NET package cache"),
    Rule("~/.dotnet/", C.GENERATED, ".NET tooling state"),
    Rule("~/.gitlibs/", C.GENERATED, "Clojure git dependency cache"),
    Rule("~/.java/", C.GENERATED, "Java user preferences cache"),
    Rule("~/.lmstudio/", C.GENERATED, "model files and app data"),
    Rule("~/.mozilla/", C.SENSITIVE, "browser profile"),
)


@dataclass
class HomeScan:
    resources: list[Resource] = field(default_factory=list)
    coverage: Coverage = field(default_factory=lambda: Coverage("home-scan"))
    stow_dirs: set[str] = field(default_factory=set)


@dataclass
class _DirSummary:
    files: int = 0
    newest: float | None = None
    partial: bool = False
    profile: bool = False
    managed: list[tuple[Path, str]] = field(default_factory=list)  # (link path, target)


class _Ctx:
    def __init__(self, home: Path, skel: Path, dev: int) -> None:
        self.home = home
        self.skel = skel
        self.dev = dev

    def tilde(self, p: Path) -> str:
        rel = p.relative_to(self.home).as_posix()
        return "~" if rel == "." else "~/" + rel


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def stow_package(home: Path, link: Path, target: str) -> tuple[str, str] | None:
    """If link -> target looks like a Stow link, return (stow dir, package).

    Stow mirrors paths: ~/.config/kitty/kitty.conf -> ~/.dotfiles/kitty/.config/kitty/kitty.conf.
    Resolution is lexical; the target is never followed.
    """
    resolved = Path(os.path.normpath(link.parent / target))
    rel = link.relative_to(home).as_posix()
    tail = "/" + rel
    rpath = resolved.as_posix()
    if not rpath.endswith(tail):
        return None
    pkg_dir = Path(rpath[: -len(tail)])
    try:
        pkg_dir.relative_to(home)
    except ValueError:
        return None
    if pkg_dir == home or pkg_dir.parent == home:
        return None  # need <stow dir>/<package>/...
    return pkg_dir.parent.as_posix(), pkg_dir.name


def _summarise(ctx: _Ctx, top: Path) -> _DirSummary:
    s = _DirSummary()
    try:
        s.newest = os.lstat(top).st_mtime
    except OSError:
        s.partial = True
    stack = [top]
    while stack:
        current = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError:
            s.partial = True
            continue
        if any(e.name in PROFILE_MARKERS for e in entries):
            s.profile = True
            return s
        for entry in entries:
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                s.partial = True
                continue
            if stat.S_ISLNK(st.st_mode):
                try:
                    target = os.readlink(entry.path)
                except OSError:
                    target = ""
                if stow_package(ctx.home, Path(entry.path), target):
                    s.managed.append((Path(entry.path), target))
                    continue
            s.newest = st.st_mtime if s.newest is None else max(s.newest, st.st_mtime)
            if stat.S_ISDIR(st.st_mode):
                if entry.name in SKIP_DIR_NAMES or st.st_dev != ctx.dev:
                    s.partial = True
                else:
                    stack.append(Path(entry.path))
            else:
                s.files += 1
                if s.files >= DIR_COUNT_LIMIT:
                    s.partial = True
                    return s
    return s


def scan_home(home: Path, root: Path = Path("/"), config_home: Path | None = None) -> HomeScan:
    scan = HomeScan()
    counts = {
        "entries": 0, "managed_links": 0, "compared_with_skel": 0, "unclassified": 0,
        "app_profiles_excluded": 0, "unreadable": 0,
    }
    scan.coverage.counts = counts
    try:
        dev = os.lstat(home).st_dev
    except OSError as exc:
        scan.coverage.notes.append(f"home directory not accessible: {exc.strerror}")
        return scan
    ctx = _Ctx(home, root / "etc" / "skel", dev)
    config_home = config_home or home / ".config"

    def visit(path: Path, in_config: bool) -> None:
        counts["entries"] += 1
        ident = ctx.tilde(path)
        try:
            st = os.lstat(path)
        except OSError as exc:
            counts["unreadable"] += 1
            scan.resources.append(_res("unknown", ident, C.UNKNOWN, "unreadable", [f"could not read: {exc.strerror}"]))
            return
        is_dir = stat.S_ISDIR(st.st_mode)
        rule = classify(ident, is_dir, HOME_RULES)

        if stat.S_ISLNK(st.st_mode):
            _visit_link(scan, ctx, path, ident, st, rule, counts)
            return
        if rule is not None and rule.classification in (C.SENSITIVE, C.GENERATED):
            # Not walked: excluded by rule. Recorded so coverage stays honest.
            scan.resources.append(
                _res("config-dir" if is_dir else "config-file", ident, rule.classification,
                     "excluded", [f"rule: {rule.reason}", "contents not inspected"])
            )
            return
        if is_dir:
            if path == config_home and not in_config:
                return  # walked separately
            _visit_dir(scan, ctx, path, ident, in_config, counts)
        elif stat.S_ISREG(st.st_mode):
            _visit_file(scan, ctx, path, ident, st, in_config, counts)

    try:
        top = sorted(os.scandir(home), key=lambda e: e.name)
    except OSError as exc:
        scan.coverage.notes.append(f"home directory not readable: {exc.strerror}")
        return scan
    for entry in top:
        if entry.name.startswith("."):
            visit(Path(entry.path), in_config=False)

    try:
        cfg_entries = sorted(os.scandir(config_home), key=lambda e: e.name)
    except OSError:
        cfg_entries = []
        scan.coverage.notes.append(f"{ctx.tilde(config_home)} not readable")
    for entry in cfg_entries:
        visit(Path(entry.path), in_config=True)

    for r in scan.resources:
        if r.attrs.get("stow_dir"):
            scan.stow_dirs.add(r.attrs["stow_dir"])
    _check_stow_copies(scan, ctx)
    for r in scan.resources:
        if r.id in scan.stow_dirs and r.kind == "config-dir":
            if r.classification == C.UNCLASSIFIED:
                counts["unclassified"] -= 1
            packages = sorted({x.attrs["package"] for x in scan.resources if x.attrs.get("stow_dir") == r.id})
            r.classification = C.SELECTED
            r.status = "stow-dir"
            r.evidence = [f"Stow directory; packages linked here: {', '.join(packages)}"]
            r.attrs["linked_packages"] = packages
            unlinked = sorted(set(_stow_packages(ctx, r.id)) - set(packages))
            r.attrs["unlinked_packages"] = unlinked
            if unlinked:
                r.evidence.append(f"packages not linked here: {', '.join(unlinked)}")
    scan.coverage.notes.append(
        "home: top-level dot entries and the first level of the config directory only; "
        "other files are not listed"
    )
    return scan


def _untilde(ctx: _Ctx, ident: str) -> Path:
    return ctx.home / ident.removeprefix("~/")


def _stow_packages(ctx: _Ctx, stow_ident: str) -> list[str]:
    try:
        return sorted(e.name for e in os.scandir(_untilde(ctx, stow_ident))
                      if e.is_dir(follow_symlinks=False) and not e.name.startswith("."))
    except OSError:
        return []


def _check_stow_copies(scan: HomeScan, ctx: _Ctx) -> None:
    """Flag live files that also exist in a Stow package but are not linked to it."""
    for stow_ident in sorted(scan.stow_dirs):
        for pkg in _stow_packages(ctx, stow_ident):
            pkg_dir = _untilde(ctx, stow_ident) / pkg
            for r in scan.resources:
                if r.kind != "config-file" or r.classification not in (C.SELECTED, C.CANDIDATE, C.UNCLASSIFIED):
                    continue
                copy = pkg_dir / r.id.removeprefix("~/")
                if not copy.is_file() or copy.is_symlink():
                    continue
                try:
                    same = _sha256(_untilde(ctx, r.id)) == _sha256(copy)
                except OSError:
                    continue
                r.classification = C.REVIEW
                r.status = "stow-copy-same" if same else "stow-copy-differs"
                r.attrs["stow_copy"] = f"{stow_ident}/{pkg}/{r.id.removeprefix('~/')}"
                r.evidence.append(
                    f"Stow package '{pkg}' has {'an identical' if same else 'a different'} copy, "
                    "but this file is not linked to it"
                )


def _res(kind, ident, classification, status, evidence, **attrs) -> Resource:
    return Resource(kind=kind, id=ident, provider="home", scope="user", classification=classification,
                    status=status, evidence=evidence, attrs=attrs)


def _managed(ctx: _Ctx, link: Path, target: str) -> Resource | None:
    found = stow_package(ctx.home, link, target)
    if not found:
        return None
    stow_dir, pkg = found
    stow_tilde = ctx.tilde(Path(stow_dir))
    return _res("managed-link", ctx.tilde(link), C.SELECTED, "stow",
                [f"symlink into Stow package '{pkg}' in {stow_tilde}"],
                target=target, stow_dir=stow_tilde, package=pkg)


def _visit_link(scan, ctx, path, ident, st, rule, counts) -> None:
    try:
        target = os.readlink(path)
    except OSError:
        target = ""
    managed = _managed(ctx, path, target)
    if managed:
        counts["managed_links"] += 1
        scan.resources.append(managed)
        return
    classification = rule.classification if rule else C.UNCLASSIFIED
    evidence = [f"rule: {rule.reason}"] if rule else ["symlink (target not followed)"]
    if classification == C.UNCLASSIFIED:
        counts["unclassified"] += 1
    scan.resources.append(_res("symlink", ident, classification, "symlink", evidence,
                               target=target, modified=mtime_iso(st.st_mtime)))


def _visit_dir(scan, ctx, path, ident, in_config, counts) -> None:
    s = _summarise(ctx, path)
    for link, target in s.managed:
        counts["managed_links"] += 1
        scan.resources.append(_managed(ctx, link, target))
    if s.profile:
        counts["app_profiles_excluded"] += 1
        scan.resources.append(_res("config-dir", ident, C.SENSITIVE, "app-profile",
                                   ["browser/Electron profile (cookies, tokens, caches); not inspected"]))
        return
    if s.files == 0 and s.managed and not s.partial:
        return  # everything here is managed; nothing left to classify
    counts["unclassified"] += 1
    evidence = ["settings present; no baseline yet to separate your changes from app defaults"]
    if s.managed:
        evidence.append(f"{len(s.managed)} managed link(s) listed separately")
    scan.resources.append(_res("config-dir", ident, C.UNCLASSIFIED, "present", evidence,
                               files=s.files, partial=s.partial,
                               modified=mtime_iso(s.newest) if s.newest else None))


def _visit_file(scan, ctx, path, ident, st, in_config, counts) -> None:
    attrs = {"size": st.st_size, "modified": mtime_iso(st.st_mtime)}
    skel_file = ctx.skel / path.name
    if not in_config and skel_file.is_file():
        counts["compared_with_skel"] += 1
        try:
            same = st.st_size == skel_file.stat().st_size and _sha256(path) == _sha256(skel_file)
        except OSError as exc:
            counts["unreadable"] += 1
            scan.resources.append(_res("config-file", ident, C.UNKNOWN, "unreadable",
                                       [f"could not compare with /etc/skel: {exc.strerror}"], **attrs))
            return
        if same:
            scan.resources.append(_res("config-file", ident, C.BASELINE, "skel",
                                       ["identical to the /etc/skel original"], **attrs))
        else:
            scan.resources.append(_res("config-file", ident, C.SELECTED, "changed",
                                       ["differs from the /etc/skel original"], **attrs))
        return
    if in_config:
        counts["unclassified"] += 1
        scan.resources.append(_res("config-file", ident, C.UNCLASSIFIED, "present",
                                   ["settings file; no baseline yet to separate your changes from app defaults"],
                                   **attrs))
    else:
        scan.resources.append(_res("config-file", ident, C.CANDIDATE, "present",
                                   ["top-level dotfile with no packaged original; usually written by you or a tool you ran"],
                                   **attrs))
