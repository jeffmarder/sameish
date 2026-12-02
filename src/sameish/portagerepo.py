"""What a Gentoo machine could install: its ebuild repositories, read offline.

Runs on the Gentoo machine itself and runs nothing: it reads the repositories listed in
repos.conf, each one's metadata cache (metadata/md5-cache/CAT/PF, the KEY=VALUE files Portage
writes on sync), or for a repository without a cache (a hand-made local overlay) the ebuild file
names and their literal DESCRIPTION, HOMEPAGE and KEYWORDS lines.

Keywords matter: an ebuild is installable by default only if it is keyworded stable for this
architecture ("amd64"); "~amd64" is Gentoo's testing branch, which needs ACCEPT_KEYWORDS or a
package.accept_keywords entry. Package masks are not checked (emerge reports them itself).
"""

from __future__ import annotations

import configparser
import os
import platform
import re
from pathlib import Path
from typing import Any

from .providers.portage import atom_name, split_pf

REPOS_CONF_DEFAULT = "usr/share/portage/config/repos.conf"
REPOS_CONF = "etc/portage/repos.conf"
MAKE_CONF = "etc/portage/make.conf"
ACCEPT_KEYWORDS = "etc/portage/package.accept_keywords"
MAIN_REPO = "gentoo"
# Machine names to Gentoo's architecture keywords.
ARCH_KEYWORD = {"x86_64": "amd64", "aarch64": "arm64", "i686": "x86", "i586": "x86", "riscv64": "riscv",
                "ppc64le": "ppc64", "ppc64": "ppc64", "loongarch64": "loong", "armv7l": "arm"}
_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9+_.-]*\Z")
_LITERAL = re.compile(r'^(DESCRIPTION|HOMEPAGE|KEYWORDS)="([^"$`\\]*)"\s*$', re.M)
# How installable each keyword state is, best first.
KEYWORD_RANK = {"stable": 0, "accepted": 1, "testing": 2, "unknown": 3, "none": 4}


def _conf_files(path: Path) -> list[Path]:
    """A Portage config path that may be a file or a directory of files (read in name order)."""
    if path.is_dir():
        out: list[Path] = []
        for p in sorted(path.iterdir()):
            if not p.name.startswith(".") and not p.name.endswith("~"):
                out.extend(_conf_files(p))
        return out
    return [path] if path.is_file() else []


def _read(path: Path) -> str:
    try:
        return path.read_text(errors="replace")
    except OSError:
        return ""


def repositories(root: Path) -> tuple[dict[str, Path], list[str]]:
    """Repository name -> location, from the default repos.conf then the machine's own."""
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    notes = []
    for f in [root / REPOS_CONF_DEFAULT, *_conf_files(root / REPOS_CONF)]:
        try:
            cp.read_string(_read(f), source=str(f))
        except configparser.Error as exc:
            notes.append(f"{f.relative_to(root)} couldn't be read ({type(exc).__name__})")
    repos = {}
    for name in cp.sections():
        loc = cp.get(name, "location", fallback="").strip()
        if _NAME.match(name) and loc.startswith("/"):
            repos[name] = root / loc.lstrip("/")
    return repos, notes


def accept_settings(root: Path, arch: str) -> tuple[bool, dict[str, bool]]:
    """(testing accepted everywhere, {category/name: accepts unkeyworded too}) from make.conf and
    package.accept_keywords. Only literal ACCEPT_KEYWORDS assignments are understood."""
    testing_everywhere = False
    for f in _conf_files(root / MAKE_CONF):
        for m in re.finditer(r'^\s*ACCEPT_KEYWORDS\s*=\s*["\']?([^"\'\n]*)', _read(f), re.M):
            words = m.group(1).split()
            testing_everywhere = f"~{arch}" in words or "~*" in words or "**" in words
    per_package: dict[str, bool] = {}
    for f in _conf_files(root / ACCEPT_KEYWORDS):
        for line in _read(f).splitlines():
            parts = line.split("#", 1)[0].split()
            if not parts:
                continue
            name = atom_name(parts[0])
            if not name:
                continue
            words = parts[1:] or [f"~{arch}"]  # no keywords listed means this architecture's testing
            if not ({f"~{arch}", "~*", "**", "*"} & set(words)):
                continue
            per_package[name] = per_package.get(name, False) or "**" in words
    return testing_everywhere, per_package


def _keyword_state(keywords: str | None, arch: str) -> str:
    if keywords is None:
        return "unknown"
    words = set(keywords.split())
    return "stable" if arch in words else "testing" if f"~{arch}" in words else "none"


def _cache_entries(repo: Path) -> list[tuple[str, str, dict[str, str]]]:
    cache = repo / "metadata" / "md5-cache"
    out = []
    for cat in os.scandir(cache):
        if not cat.is_dir(follow_symlinks=False) or not _NAME.match(cat.name):
            continue
        for f in os.scandir(cat.path):
            if f.name.startswith("Manifest") or not f.is_file(follow_symlinks=False):
                continue
            parts = split_pf(f.name)
            if parts is None:
                continue
            meta = {}
            try:
                with open(f.path, encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        key, sep, value = line.rstrip("\n").partition("=")
                        if sep and key in ("DESCRIPTION", "HOMEPAGE", "KEYWORDS"):
                            meta[key] = value
            except OSError:
                continue
            out.append((cat.name, parts[0], meta))
    return out


def _ebuild_entries(repo: Path) -> list[tuple[str, str, dict[str, str]]]:
    out = []
    for cat in os.scandir(repo):
        if (not cat.is_dir(follow_symlinks=False) or cat.name.startswith(".") or "-" not in cat.name
                or not _NAME.match(cat.name)):
            continue  # categories have a dash (app-misc); metadata, profiles, eclass don't
        for pkg in os.scandir(cat.path):
            if not pkg.is_dir(follow_symlinks=False) or not _NAME.match(pkg.name):
                continue
            for f in os.scandir(pkg.path):
                if not f.name.endswith(".ebuild") or not f.is_file(follow_symlinks=False):
                    continue
                parts = split_pf(f.name[: -len(".ebuild")])
                if parts is None or parts[0] != pkg.name:
                    continue
                try:
                    with open(f.path, encoding="utf-8", errors="replace") as fh:
                        text = fh.read(65536)
                except OSError:
                    continue
                out.append((cat.name, pkg.name, {k: v for k, v in _LITERAL.findall(text)}))
    return out


def this_arch() -> str:
    return ARCH_KEYWORD.get(platform.machine(), platform.machine())


def gentoo_index(root: Path = Path("/"), arch: str | None = None) -> tuple[dict[str, dict[str, Any]], str | None, list[str]]:
    """{category/name: {name, description, url, repos, keywords}}, an error, and notes.
    keywords is the most installable state over all versions: stable | accepted (testing, but
    accepted here) | testing | unknown | none."""
    arch = arch or this_arch()
    repos, notes = repositories(root)
    if not repos:
        return {}, "no ebuild repositories configured (repos.conf)", notes
    testing_ok, accepted = accept_settings(root, arch)
    index: dict[str, dict[str, Any]] = {}
    order = sorted(repos, key=lambda r: (r != MAIN_REPO, r))
    for repo in order:
        loc = repos[repo]
        try:
            if (loc / "metadata" / "md5-cache").is_dir():
                entries = _cache_entries(loc)
            elif loc.is_dir():
                entries = _ebuild_entries(loc)
            else:
                notes.append(f"repository {repo} is configured but missing ({loc}); never synced?")
                continue
        except OSError as exc:
            notes.append(f"repository {repo} couldn't be read ({exc.strerror or exc})")
            continue
        if not entries:
            notes.append(f"repository {repo} lists no packages")
        for cat, pn, meta in entries:
            atom = f"{cat}/{pn}"
            state = _keyword_state(meta.get("KEYWORDS"), arch)
            if state in ("testing", "unknown", "none") and atom in accepted:
                if state == "testing" or accepted[atom]:
                    state = "accepted"
            elif state == "testing" and testing_ok:
                state = "accepted"
            cur = index.setdefault(atom, {"name": atom, "description": meta.get("DESCRIPTION", ""),
                                          "url": (meta.get("HOMEPAGE") or "").split(" ")[0],
                                          "repos": [], "keywords": state})
            if repo not in cur["repos"]:
                cur["repos"].append(repo)
            if KEYWORD_RANK[state] < KEYWORD_RANK[cur["keywords"]]:
                cur["keywords"] = state
            if not cur["description"]:  # versions are read in no order: take the first that says
                cur["description"] = meta.get("DESCRIPTION", "")
            if not cur["url"]:
                cur["url"] = (meta.get("HOMEPAGE") or "").split(" ")[0]
    if not index:
        return {}, "the ebuild repositories list no packages; never synced?", notes
    return index, None, notes


def keyword_note(entry: dict[str, Any], arch: str | None = None) -> str | None:
    """Why a found package wouldn't install as things stand, in plain words."""
    arch = arch or entry.get("arch") or this_arch()
    state = entry.get("keywords")
    if state == "testing":
        return f"only in Gentoo's testing branch (~{arch}): needs a package.accept_keywords entry"
    if state == "none":
        return f"no version is keyworded for {arch} (only live or untested ebuilds)"
    if state == "unknown":
        return "its keywords couldn't be read"
    return None


def repo_note(entry: dict[str, Any]) -> str | None:
    repos = entry.get("repos") or []
    if repos and MAIN_REPO not in repos:
        return f"from the {repos[0]} overlay (third-party)"
    return None
