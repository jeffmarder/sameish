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
import stat
from pathlib import Path
from typing import Any

from .providers.portage import atom_name, split_pf

REPOS_CONF_DEFAULT = "usr/share/portage/config/repos.conf"
REPOS_CONF = "etc/portage/repos.conf"
MAKE_CONF = "etc/portage/make.conf"
ACCEPT_KEYWORDS = "etc/portage/package.accept_keywords"
OLD_KEYWORDS = "etc/portage/package.keywords"  # deprecated, still read by Portage
KEYWORDS_FILE = "sameish"  # Sameish's own file inside package.accept_keywords/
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
    for f in [*_conf_files(root / ACCEPT_KEYWORDS), *_conf_files(root / OLD_KEYWORDS)]:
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
        return f"only in Gentoo's testing branch (~{arch}), not accepted on this machine yet"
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


# --- accepting testing-branch packages ------------------------------------------------------

KEYWORDS_HEADER = "# Written by Sameish: testing-branch packages you chose to install. Safe to edit."
KEYWORDS_LIMIT = 256 * 1024
SAFE_ARCH = re.compile(r"^[a-z0-9][a-z0-9-]*\Z")
SAFE_EXPECT = re.compile(r"^(absent|[0-9a-f]{64})\Z")


def keywords_file_state(root: Path = Path("/")) -> dict[str, Any]:
    """What Sameish's own package.accept_keywords file looks like now, read without following
    links: {"form": dir | missing-dir | file | other, "expect": absent | sha256, "content": text}.
    "file" means package.accept_keywords is a single file of yours: Sameish doesn't edit it."""
    import hashlib
    import stat as st_

    base = root / ACCEPT_KEYWORDS
    try:
        st = os.lstat(base)
    except FileNotFoundError:
        return {"form": "missing-dir", "expect": "absent", "content": ""}
    except OSError as exc:
        return {"form": "other", "error": exc.strerror or str(exc)}
    if st_.S_ISREG(st.st_mode):
        return {"form": "file"}
    if not st_.S_ISDIR(st.st_mode):
        return {"form": "other", "error": "package.accept_keywords is neither a directory nor a file"}
    try:
        fd = os.open(base / KEYWORDS_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {"form": "dir", "expect": "absent", "content": ""}
    except OSError as exc:
        return {"form": "other", "error": f"{KEYWORDS_FILE}: {exc.strerror or exc}"}
    try:
        if not st_.S_ISREG(os.fstat(fd).st_mode):
            return {"form": "other", "error": f"{KEYWORDS_FILE} is not a regular file"}
        data = os.read(fd, KEYWORDS_LIMIT + 1)
    finally:
        os.close(fd)
    if len(data) > KEYWORDS_LIMIT:
        return {"form": "other", "error": f"{KEYWORDS_FILE} is unexpectedly large"}
    return {"form": "dir", "expect": hashlib.sha256(data).hexdigest(), "content": data.decode("utf-8", "replace")}


# Runs as root (sudo -- python3 -I -c KEYWORDS_SCRIPT EXPECT ARCH ATOM...). A fixed program: its
# arguments are checked again here, it writes only /etc/portage/package.accept_keywords/sameish,
# refuses if that file changed since the plan read it, never follows a link, and replaces the file
# atomically (Portage ignores the dot-named temporary file). Kept to plain Python 3 for any peer.
KEYWORDS_SCRIPT = r"""
import hashlib, os, re, stat, sys
args = sys.argv[1:]
ATOM = re.compile(r"[A-Za-z0-9_][A-Za-z0-9+_.-]*/[A-Za-z0-9_][A-Za-z0-9+_-]*")
if (len(args) < 3 or not re.fullmatch(r"absent|[0-9a-f]{64}", args[0])
        or not re.fullmatch(r"[a-z0-9][a-z0-9-]*", args[1]) or not all(ATOM.fullmatch(a) for a in args[2:])):
    sys.exit("sameish: invalid arguments; nothing written")
expect, arch, atoms = args[0], args[1], args[2:]
base = "/etc/portage"
d = base + "/package.accept_keywords"
if not stat.S_ISDIR(os.lstat(base).st_mode):
    sys.exit("sameish: /etc/portage is not a directory; nothing written")
try:
    st = os.lstat(d)
except FileNotFoundError:
    os.mkdir(d, 0o755)
    st = os.lstat(d)
if not stat.S_ISDIR(st.st_mode):
    sys.exit("sameish: " + d + " is not a directory; nothing written")
path = d + "/sameish"
try:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
except FileNotFoundError:
    data = None
else:
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            sys.exit("sameish: " + path + " is not a regular file; nothing written")
        data = b""
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data += chunk
    finally:
        os.close(fd)
got = "absent" if data is None else hashlib.sha256(data).hexdigest()
if got != expect:
    sys.exit("sameish: " + path + " changed since the plan was made; nothing written")
lines = data.decode("utf-8", "replace").splitlines() if data else [HEADER]
have = {ln.split()[0] for ln in lines if ln.strip() and not ln.lstrip().startswith("#")}
added = [a for a in atoms if a not in have]
lines += [a + " ~" + arch for a in added]
tmp = d + "/.sameish.tmp"
try:
    os.unlink(tmp)
except FileNotFoundError:
    pass
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
try:
    os.write(fd, ("\n".join(lines) + "\n").encode())
    os.fsync(fd)
finally:
    os.close(fd)
os.replace(tmp, path)
print("sameish: accepted " + (", ".join(added) or "nothing new") + " (~" + arch + ") in " + path)
""".replace("HEADER", repr(KEYWORDS_HEADER))


def keywords_command(expect: str, arch: str, atoms: list[str]) -> list[str]:
    """The argv for KEYWORDS_SCRIPT, after checking every argument."""
    from .machine import SAFE_ATOM

    if not SAFE_EXPECT.match(expect or "") or not SAFE_ARCH.match(arch or "") or not atoms \
            or not all(isinstance(a, str) and SAFE_ATOM.match(a) for a in atoms):
        raise ValueError("invalid keyword change")
    return ["python3", "-I", "-c", KEYWORDS_SCRIPT, expect, arch, *atoms]


# --- asking emerge before applying -----------------------------------------------------------

PRETEND_MAX = 100  # packages in one check
PRETEND_EACH_MAX = 10  # packages tried one by one when emerge's refusal names none of them
_UNSATISFIED = re.compile(r'(?:All ebuilds that could satisfy|there are no ebuilds to satisfy|'
                          r'there are no ebuilds built with USE flags to satisfy) "([^"]+)"')
_MASKED_BY = re.compile(r"\(masked by: ([^)]+)\)")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _summary(text: str) -> str:
    """The lines of emerge's refusal worth showing."""
    lines = [ln.strip() for ln in _CONTROL.sub("", text).splitlines() if ln.strip()]
    keep = [ln for ln in lines if ln.startswith(("!!!", "- ", "*"))] or lines[-5:]
    return " ".join(keep[:8])[:600] or "emerge refused without saying why"


def _why(text: str, name: str) -> str:
    masks = sorted({m for m in _MASKED_BY.findall(text)})
    if masks:
        return f"emerge won't install {name}: masked by {', '.join(masks)}"
    return f"emerge won't install {name}: no package matches it"


def _config_root(root: Path, tmp: Path, accept: list[str], arch: str) -> None:
    """A private copy of /etc/portage with the testing-branch entries the plan would write, so
    emerge can be asked as if they were already written. Relative links (make.profile) are
    pointed back at what they name; gnupg (keys) isn't copied."""
    import shutil

    src = root / "etc/portage"
    dst = tmp / "etc/portage"
    shutil.copytree(src, dst, symlinks=True, ignore=shutil.ignore_patterns("gnupg"))
    for dirpath, dirnames, filenames in os.walk(dst):  # doesn't follow links
        for name in dirnames + filenames:
            path = Path(dirpath) / name
            if path.is_symlink() and not os.path.isabs(target := os.readlink(path)):
                orig = src / path.relative_to(dst)
                path.unlink()
                path.symlink_to(os.path.normpath(os.path.join(orig.parent, target)))
    if not accept:
        return
    data = "".join(f"{a} ~{arch}\n" for a in accept).encode()
    kw = tmp / ACCEPT_KEYWORDS
    # Never through a link: a copied link would lead out of the private copy.
    try:
        st = os.lstat(kw)
    except FileNotFoundError:
        kw.mkdir()
        st = os.lstat(kw)
    if stat.S_ISDIR(st.st_mode):
        fd = os.open(kw / "zzzz-sameish-check", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    elif stat.S_ISREG(st.st_mode):
        fd = os.open(kw, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
        data = b"\n" + data
    else:
        raise OSError("package.accept_keywords is a link or something other than a file or folder")
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


def emerge_pretend(root: Path, runner, names: list[Any], accept: list[Any], arch: Any) -> dict[str, Any]:
    """Ask emerge, without changing anything, whether it would install `names`: as if the
    testing-branch entries for `accept` (~arch) were already written. Masks, missing packages,
    blockers and USE conflicts all come out here, from Portage itself, before anything runs.

    {"problems": {name: why}, "error": str|None}; a name not in problems would install."""
    import tempfile

    from .machine import SAFE_ATOM

    if not isinstance(names, list) or not isinstance(accept, list) or len(names) > PRETEND_MAX \
            or len(accept) > PRETEND_MAX \
            or not all(isinstance(n, str) and SAFE_ATOM.match(n) for n in [*names, *accept]) \
            or (accept and not (isinstance(arch, str) and SAFE_ARCH.match(arch))):
        return {"problems": {}, "error": "invalid package names or architecture"}
    names = sorted(set(names))
    if not names:
        return {"problems": {}, "error": None}
    if runner.which("emerge") is None:
        return {"problems": {}, "error": "emerge isn't installed"}
    with tempfile.TemporaryDirectory(prefix="sameish-pretend-") as tmp:
        extra: list[str] = []
        if accept:
            try:
                _config_root(root, Path(tmp), sorted(set(accept)), arch)
            except OSError as exc:
                return {"problems": {}, "error": f"couldn't prepare the check: {exc}"}
            extra = ["--config-root", tmp]

        def ask(atoms: list[str]):
            r = runner.run(["emerge", "--pretend", "--quiet", "--noreplace", "--color=n", "--nospinner",
                            *extra, "--", *atoms])
            return r.returncode, (r.stdout or "") + "\n" + (r.stderr or ""), r.error

        problems: dict[str, str] = {}
        todo = list(names)
        while todo:
            rc, text, err = ask(todo)
            if rc == 0:
                break
            if rc is None:
                return {"problems": problems, "error": f"couldn't run emerge: {err or 'unknown error'}"}
            named = [n for n in todo if n in set(_UNSATISFIED.findall(text))]
            if named:
                problems.update({n: _why(text, n) for n in named})
                todo = [n for n in todo if n not in named]
                continue
            if len(todo) == 1:
                problems[todo[0]] = f"emerge won't install {todo[0]}: {_summary(text)}"
                break
            if len(todo) > PRETEND_EACH_MAX:
                problems.update({n: f"emerge won't install these together: {_summary(text)}" for n in todo})
                break
            for n in todo:  # find which ones it refuses
                rc1, text1, err1 = ask([n])
                if rc1 is None:
                    return {"problems": problems, "error": f"couldn't run emerge: {err1 or 'unknown error'}"}
                if rc1 != 0:
                    problems[n] = f"emerge won't install {n}: {_summary(text1)}"
            if not any(n in problems for n in todo):  # each alone is fine; together they aren't
                problems.update({n: f"emerge won't install these together: {_summary(text)}" for n in todo})
            break
    return {"problems": problems, "error": None}


# Formats from Portage's _emerge/actions.py (depclean's verbose "pulled in by" list) and
# _emerge/unmerge.py ("All selected packages: =CPV ..."); checked in its source.
_PULLED_IN = re.compile(r"^  (\S+) pulled in by:\s*$")
_REQUIRED_BY = re.compile(r"^    (\S+) requires ")
_SELECTED = re.compile(r"^All selected packages: (.*)$")


def depclean_pretend(runner, names: list[Any]) -> dict[str, Any]:
    """Ask emerge, without changing anything, whether `emerge --depclean -- names` would remove
    them: depclean keeps a package that something installed still needs, and says nothing about
    it unless asked (--verbose). {"problems": {name: why}, "error": str|None}."""
    from .machine import SAFE_ATOM
    from .providers.portage import atom_name

    if not isinstance(names, list) or len(names) > PRETEND_MAX \
            or not all(isinstance(n, str) and SAFE_ATOM.match(n) for n in names):
        return {"problems": {}, "error": "invalid package names"}
    names = sorted(set(names))
    if not names:
        return {"problems": {}, "error": None}
    if runner.which("emerge") is None:
        return {"problems": {}, "error": "emerge isn't installed"}
    r = runner.run(["emerge", "--pretend", "--depclean", "--verbose", "--color=n", "--nospinner", "--", *names])
    if r.returncode is None:
        return {"problems": {}, "error": f"couldn't run emerge: {r.error or 'unknown error'}"}
    text = _CONTROL.sub("", (r.stdout or "") + "\n" + (r.stderr or ""))
    if r.returncode != 0:
        return {"problems": {}, "error": f"emerge --depclean refused: {_summary(text)}"}
    kept: dict[str, list[str]] = {}
    selected: set[str] = set()
    current = None
    for line in text.splitlines():
        if m := _PULLED_IN.match(line):
            current = atom_name("=" + m.group(1))
            if current:
                kept.setdefault(current, [])
        elif current and (m := _REQUIRED_BY.match(line)):
            parent = atom_name("=" + m.group(1)) or m.group(1)
            if parent not in kept[current]:
                kept[current].append(parent)
        elif m := _SELECTED.match(line.strip()):
            selected |= {n for x in m.group(1).split() if (n := atom_name(x))}
            current = None
        elif not line.strip():
            current = None
    problems: dict[str, str] = {}
    for n in names:
        if n in kept:
            who = kept[n]
            more = f" and {len(who) - 5} more" if len(who) > 5 else ""
            problems[n] = (f"emerge would keep {n}: " + (f"needed by {', '.join(who[:5])}{more}" if who
                           else "something installed still needs it"))
        elif n not in selected:
            problems[n] = f"emerge wouldn't remove {n}: {_summary(text)}"
    return {"problems": problems, "error": None}
