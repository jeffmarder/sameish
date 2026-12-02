"""Bounded, read-only discovery of home configuration.

Scans only the top level of $HOME, the entries of $XDG_CONFIG_HOME (default
~/.config) and the entries of ~/.local/bin. Directories are summarised (file count, newest change) without
being listed. Never follows symlinks, never crosses filesystems, stops early
inside browser/Electron profiles, and reads file contents only to compare a
dotfile with its /etc/skel original (by digest, nothing stored) and to tell a
script in ~/.local/bin from a program (its first bytes).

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
import contextlib

C = Classification

DIR_COUNT_LIMIT = 10_000
DIGEST_FILE_LIMIT = 500  # per directory
DIGEST_SIZE_LIMIT = 1_000_000  # bytes; larger files are compared by size only
LOCAL_BIN = ".local/bin"
FLATPAK_OVERRIDES = ".local/share/flatpak/overrides"
SCRIPT_PEEK = 8192  # bytes read to tell a script ("#!", text) from a program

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
    Rule("~/.config/signond/", C.SENSITIVE, "single sign-on credentials"),
    Rule("~/.config/kdeconnect/", C.SENSITIVE, "device pairing keys"),
    Rule("~/.config/borg/", C.SENSITIVE, "backup repository keys"),
    Rule("~/.config/netbird/", C.SENSITIVE, "VPN keys"),
    Rule("~/.config/rclone/", C.SENSITIVE, "cloud storage credentials"),
    Rule("~/.config/gh/hosts.yml", C.SENSITIVE, "GitHub CLI token"),
    Rule("~/.config/git/credentials", C.SENSITIVE, "git credentials"),
    Rule("~/.config/containers/auth.json", C.SENSITIVE, "container registry credentials"),
    Rule("~/.config/gcloud/", C.SENSITIVE, "cloud credentials"),
    Rule("~/.azure/", C.SENSITIVE, "cloud credentials"),
    Rule("~/.config/sops/", C.SENSITIVE, "encryption keys"),
    Rule("~/.config/age/", C.SENSITIVE, "encryption keys"),
    Rule("~/.terraform.d/", C.SENSITIVE, "may hold API tokens"),
    Rule("~/.vault-token", C.SENSITIVE, "Vault token"),
    Rule("~/.pgpass", C.SENSITIVE, "database passwords"),
    Rule("~/.my.cnf", C.SENSITIVE, "may hold database passwords"),
    Rule("~/.config/keepassxc/", C.SENSITIVE, "password manager settings and keys"),
    Rule("~/.config/Bitwarden*", C.SENSITIVE, "password manager state"),
    Rule("~/.local/share/keyrings/", C.SENSITIVE, "keyrings"),
    Rule("~/.zhistory", C.SENSITIVE, "command history"),
    # Machine-specific: hardware layout, not portable preference.
    Rule("~/.config/kwinoutputconfig.json", C.MACHINE, "monitor layout"),
    Rule("~/.config/monitors.xml", C.MACHINE, "monitor layout"),
    Rule("~/.config/kscreen/", C.MACHINE, "monitor layout"),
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
    # State inside settings directories (patterns match at any depth).
    Rule("~/*.log", C.GENERATED, "log file"),
    Rule("~/*.lock", C.GENERATED, "lock file"),
    Rule("~/*/.lock", C.GENERATED, "lock file"),
    Rule("~/*/[Cc]ache/*", C.GENERATED, "cache"),
    Rule("~/*/[Cc]aches/*", C.GENERATED, "cache"),
    Rule("~/*/backup/*", C.GENERATED, "automatic backup"),
    Rule("~/*.db", C.GENERATED, "app database (state, not settings)"),
    Rule("~/*.db-shm", C.GENERATED, "app database (state, not settings)"),
    Rule("~/*.db-wal", C.GENERATED, "app database (state, not settings)"),
    Rule("~/*.sqlite*", C.GENERATED, "app database (state, not settings)"),
    Rule("~/.config/session/", C.GENERATED, "KDE session state"),
    Rule("~/.config/herdr/session.json", C.GENERATED, "herdr session state"),
    Rule("~/.config/gtk-[34].0/assets/", C.GENERATED, "theme files generated by desktop GTK sync"),
    Rule("~/.config/gtk-[34].0/*.css", C.GENERATED, "theme files generated by desktop GTK sync"),
    Rule("~/.config/dconf/", C.GENERATED, "binary GSettings database (compared through dconf instead)"),
    Rule("~/.config/libaccounts-glib/", C.GENERATED, "online accounts database"),
    Rule("~/.config/akonadi*", C.GENERATED, "KDE PIM (Akonadi) state"),
    Rule("~/.config/QtProject.conf", C.GENERATED, "Qt file dialog history"),
    Rule("~/.config/Trolltech.conf", C.GENERATED, "legacy Qt state"),
    Rule("~/.config/KDE/UserFeedback.conf", C.GENERATED, "KDE telemetry state"),
    Rule("~/.config/kactivitymanagerd*", C.GENERATED, "KDE activity state"),
    Rule("~/.config/ktimezonedrc", C.GENERATED, "timezone daemon state"),
    Rule("~/.config/plasmanotifyrc", C.GENERATED, "notification history state"),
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
    # Your own programs and scripts: direct entries only (first match wins, so nesting is refused first).
    Rule("~/.local/bin/*/*", C.GENERATED, "below the first level of ~/.local/bin (not scanned)"),
    Rule("~/.local/bin/*", C.CANDIDATE, "your programs and scripts"),
    # Flatpak permission overrides (`flatpak override --user`): one keyfile per app, plus "global".
    Rule("~/.local/share/flatpak/overrides/*/*", C.GENERATED, "below the Flatpak overrides directory"),
    Rule("~/.local/share/flatpak/overrides/*", C.SELECTED, "Flatpak permission override"),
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
    digests: dict[str, str] = field(default_factory=dict)  # relative path -> fingerprint
    digests_partial: bool = False
    managed_files: dict[str, str] = field(default_factory=dict)  # relative path -> Stow source (~/...)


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


def stow_target(home: Path, link: Path) -> tuple[Path, str, str] | None:
    """(real target, stow dir, package) for a Stow link whose target is a real file or directory
    inside home, reached without any further symlinks. Anything else is not followed."""
    try:
        target = os.readlink(link)
    except OSError:
        return None
    found = stow_package(home, link, target)
    if not found:
        return None
    resolved = Path(os.path.normpath(link.parent / target))
    cur = home
    try:
        for part in resolved.relative_to(home).parts:
            cur = cur / part
            if stat.S_ISLNK(os.lstat(cur).st_mode):
                return None
    except (OSError, ValueError):
        return None
    return resolved, found[0], found[1]


def fingerprint_file(path: Path, st: os.stat_result) -> str:
    """Content fingerprint for comparison: sha256, a link target, or size for large files."""
    if stat.S_ISLNK(st.st_mode):
        try:
            return "link:" + os.readlink(path)
        except OSError:
            return "link:?"
    if not stat.S_ISREG(st.st_mode):
        # Opening a FIFO blocks and a socket can't be opened at all: never read either.
        raise OSError(f"not a regular file: {path}")
    if st.st_size > DIGEST_SIZE_LIMIT:
        return f"size:{st.st_size}"
    return "sha256:" + _sha256(path)


def _fingerprint(ctx: _Ctx, top: Path, path: Path, st: os.stat_result, s: _DirSummary) -> None:
    rule = classify(ctx.tilde(path), False, HOME_RULES)
    if rule is not None and rule.classification in (C.SENSITIVE, C.GENERATED):
        return
    if len(s.digests) >= DIGEST_FILE_LIMIT:
        s.digests_partial = True
        return
    try:
        s.digests[path.relative_to(top).as_posix()] = fingerprint_file(path, st)
    except OSError:
        s.digests_partial = True


def _fingerprint_managed(ctx: _Ctx, top: Path, link: Path, s: _DirSummary) -> None:
    """Fingerprint a Stow-managed file (or folded directory) by its source content."""
    found = stow_target(ctx.home, link)
    if not found:
        return
    target = found[0]
    rel = link.relative_to(top).as_posix()
    try:
        tst = os.lstat(target)
    except OSError:
        s.digests_partial = True
        return
    if stat.S_ISREG(tst.st_mode):
        s.files += 1
        s.digests[rel] = fingerprint_file(target, tst)
        s.managed_files[rel] = ctx.tilde(target)
    elif stat.S_ISDIR(tst.st_mode):
        sub = _summarise(ctx, target)
        s.files += sub.files
        s.digests_partial = s.digests_partial or sub.digests_partial
        for r, fp in sub.digests.items():
            s.digests[f"{rel}/{r}"] = fp
            s.managed_files[f"{rel}/{r}"] = ctx.tilde(target / r)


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
                    _fingerprint_managed(ctx, top, Path(entry.path), s)
                    continue
            if not (stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode) or stat.S_ISDIR(st.st_mode)):
                continue  # sockets, FIFOs, device nodes: runtime plumbing, not settings
            s.newest = st.st_mtime if s.newest is None else max(s.newest, st.st_mtime)
            if stat.S_ISDIR(st.st_mode):
                if entry.name in SKIP_DIR_NAMES or st.st_dev != ctx.dev:
                    s.partial = True
                else:
                    stack.append(Path(entry.path))
            else:
                s.files += 1
                _fingerprint(ctx, top, Path(entry.path), st, s)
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
        if rule is not None and rule.classification in (C.SENSITIVE, C.GENERATED, C.MACHINE):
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
    _scan_local_bin(scan, ctx, counts)
    _scan_flatpak_overrides(scan, ctx, counts)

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
        "home: top-level dot entries, the first level of the config directory, the entries of "
        "~/.local/bin and Flatpak permission overrides only; other files are not listed"
    )
    return scan


def is_script(path: Path, st: os.stat_result) -> bool:
    """A text file starting with "#!", small enough to review and copy."""
    if not stat.S_ISREG(st.st_mode) or st.st_size > DIGEST_SIZE_LIMIT:
        return False
    try:
        with path.open("rb") as f:
            head = f.read(SCRIPT_PEEK)
    except OSError:
        return False
    return head.startswith(b"#!") and b"\0" not in head


def _scan_local_bin(scan: HomeScan, ctx: _Ctx, counts: dict[str, int]) -> None:
    """~/.local/bin: scripts are compared and copied like settings; programs (binaries, links to
    self-updating installs) are compared by name only and never copied."""
    bin_dir = ctx.home / LOCAL_BIN
    try:
        if not stat.S_ISDIR(os.lstat(bin_dir).st_mode):
            return  # absent, or a symlink (Stow-folded): not walked
        entries = sorted(os.scandir(bin_dir), key=lambda e: e.name)
    except OSError:
        return
    counts.setdefault("local_bin_scripts", 0)
    counts.setdefault("local_bin_programs", 0)
    for entry in entries:
        path = Path(entry.path)
        ident = ctx.tilde(path)
        try:
            st = os.lstat(path)
        except OSError:
            continue
        rule = classify(ident, stat.S_ISDIR(st.st_mode), HOME_RULES)
        if rule is None or rule.classification != C.CANDIDATE:
            continue  # backups, logs, nested paths: excluded by rule
        if stat.S_ISLNK(st.st_mode):
            if _stow_entry(scan, ctx, path, ident, counts):
                continue
            counts["local_bin_programs"] += 1
            scan.resources.append(_res("program", ident, C.CANDIDATE, "link",
                                       ["link in ~/.local/bin (often a self-updating install); compared by name"],
                                       target=os.readlink(path)))
        elif is_script(path, st):
            counts["local_bin_scripts"] += 1
            attrs = {"size": st.st_size, "modified": mtime_iso(st.st_mtime)}
            with contextlib.suppress(OSError):
                attrs["fingerprint"] = fingerprint_file(path, st)
            scan.resources.append(_res("config-file", ident, C.CANDIDATE, "script",
                                       ["script in ~/.local/bin; usually written by you"], **attrs))
        elif stat.S_ISREG(st.st_mode):
            counts["local_bin_programs"] += 1
            scan.resources.append(_res("program", ident, C.CANDIDATE, "binary",
                                       ["program in ~/.local/bin, installed by hand; compared by name"],
                                       size=st.st_size, modified=mtime_iso(st.st_mtime)))


def _stow_entry(scan: HomeScan, ctx: _Ctx, path: Path, ident: str, counts: dict[str, int]) -> bool:
    """A Stow link: recorded, and compared by its source like any Stow-managed setting."""
    managed = _managed(ctx, path, os.readlink(path))
    if not managed:
        return False
    counts["managed_links"] += 1
    scan.resources.append(managed)
    found = stow_target(ctx.home, path)
    if found:
        _comparable_managed(scan, ctx, ident, found)
    return True


def _scan_flatpak_overrides(scan: HomeScan, ctx: _Ctx, counts: dict[str, int]) -> None:
    """Per-app permission overrides you set with `flatpak override --user`: each one is a choice
    (no override means the app's defaults), compared key by key like any INI file."""
    d = ctx.home / FLATPAK_OVERRIDES
    try:
        if not stat.S_ISDIR(os.lstat(d).st_mode):
            return
        entries = sorted(os.scandir(d), key=lambda e: e.name)
    except OSError:
        return
    counts.setdefault("flatpak_overrides", 0)
    for entry in entries:
        path = Path(entry.path)
        ident = ctx.tilde(path)
        try:
            st = os.lstat(path)
        except OSError:
            continue
        rule = classify(ident, stat.S_ISDIR(st.st_mode), HOME_RULES)
        if rule is None or rule.classification != C.SELECTED:
            continue
        if stat.S_ISLNK(st.st_mode):
            _stow_entry(scan, ctx, path, ident, counts)
            continue
        if not stat.S_ISREG(st.st_mode) or st.st_size > DIGEST_SIZE_LIMIT:
            continue
        counts["flatpak_overrides"] += 1
        attrs = {"size": st.st_size, "modified": mtime_iso(st.st_mtime)}
        with contextlib.suppress(OSError):
            attrs["fingerprint"] = fingerprint_file(path, st)
        what = "all apps" if entry.name == "global" else entry.name
        scan.resources.append(_res("config-file", ident, C.SELECTED, "flatpak-override",
                                   [f"Flatpak permission override for {what} (flatpak override --user)"], **attrs))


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
                if (r.kind != "config-file" or r.status == "stow-managed"
                        or r.classification not in (C.SELECTED, C.CANDIDATE, C.UNCLASSIFIED)):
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
        found = stow_target(ctx.home, path)
        if found:
            _comparable_managed(scan, ctx, ident, found)
        return
    classification = rule.classification if rule else C.UNCLASSIFIED
    evidence = [f"rule: {rule.reason}"] if rule else ["symlink (target not followed)"]
    if classification == C.UNCLASSIFIED:
        counts["unclassified"] += 1
    scan.resources.append(_res("symlink", ident, classification, "symlink", evidence,
                               target=target, modified=mtime_iso(st.st_mtime)))


def _comparable_managed(scan, ctx, ident: str, found: tuple[Path, str, str]) -> None:
    """A Stow-managed setting, fingerprinted by its source so it compares with plain copies."""
    target, stow_dir, pkg = found
    info = {"stow_dir": ctx.tilde(Path(stow_dir)), "package": pkg, "source": ctx.tilde(target)}
    evidence = [f"managed by Stow (package '{pkg}'); compared by its source {info['source']}"]
    try:
        tst = os.lstat(target)
    except OSError:
        return
    if stat.S_ISREG(tst.st_mode):
        scan.resources.append(_res("config-file", ident, C.SELECTED, "stow-managed", evidence,
                                   managed=info, size=tst.st_size, fingerprint=fingerprint_file(target, tst)))
    elif stat.S_ISDIR(tst.st_mode):
        sub = _summarise(ctx, target)
        scan.resources.append(_res("config-dir", ident, C.SELECTED, "stow-managed", evidence, managed=info,
                                   files=sub.files, partial=sub.partial, contents=dict(sorted(sub.digests.items())),
                                   contents_partial=sub.digests_partial,
                                   managed_files={r: f"{info['source']}/{r}" for r in sub.digests}))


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
    all_managed = bool(s.managed_files) and set(s.digests) == set(s.managed_files) and not s.partial
    evidence = ["settings present; no baseline yet to separate your changes from app defaults"]
    if all_managed:
        evidence = ["every file here is managed by Stow"]
    elif s.managed:
        evidence.append(f"{len(s.managed)} file(s) managed by Stow, compared by their source")
    else:
        counts["unclassified"] += 1
    if s.managed and not all_managed:
        counts["unclassified"] += 1
    attrs = {}
    if s.managed_files:
        attrs["managed_files"] = dict(sorted(s.managed_files.items()))
    scan.resources.append(_res("config-dir", ident, C.SELECTED if all_managed else C.UNCLASSIFIED,
                               "stow-managed" if all_managed else "present", evidence,
                               files=s.files, partial=s.partial,
                               modified=mtime_iso(s.newest) if s.newest else None,
                               contents=dict(sorted(s.digests.items())),
                               contents_partial=s.digests_partial, **attrs))


def _visit_file(scan, ctx, path, ident, st, in_config, counts) -> None:
    attrs = {"size": st.st_size, "modified": mtime_iso(st.st_mtime)}
    with contextlib.suppress(OSError):
        attrs["fingerprint"] = fingerprint_file(path, st)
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
