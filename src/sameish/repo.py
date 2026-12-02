"""Find a package's counterpart in a machine's own repositories, and spot packages that only
make sense on their own distribution. Runs on the machine being searched; uses only native
metadata (no mapping database), cache-only by default."""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .runner import Runner

# --- distribution-specific packages -------------------------------------------------------

PM_DEPENDS = {
    "arch": {"pacman", "libalpm.so", "pacman-mirrorlist", "archlinux-keyring", "pacman-contrib", "devtools"},
    "fedora": {"rpm", "rpm-libs", "librpm.so", "dnf", "dnf5", "libdnf5", "python3-dnf", "python3-rpm",
               "python3-libdnf5", "dnf-plugins-core", "dnf5-plugins", "rpm-build", "yum"},
    "gentoo": {"sys-apps/portage", "app-portage/gentoolkit", "app-portage/portage-utils", "app-admin/eselect",
               "sys-apps/pkgcore", "app-portage/eix", "app-portage/elogv"},
}
PM_PATHS = {
    "arch": ("/usr/share/libalpm/", "/etc/pacman.d/", "/usr/share/pacman/", "/etc/makepkg.conf.d/"),
    "fedora": ("/etc/yum.repos.d/", "/etc/pki/rpm-gpg/", "/usr/lib/dnf5/", "/usr/share/dnf5/", "/etc/dnf/",
               "/usr/lib/rpm/", "/usr/libexec/dnf5/"),
    "gentoo": ("/etc/portage/", "/usr/lib/portage/", "/usr/share/portage/", "/usr/share/eselect/modules/",
               "/etc/eixrc", "/var/db/repos/"),
}
PM_WORDS = {
    "arch": re.compile(r"\b(pacman|AUR|Arch ?Linux|makepkg|libalpm|ALPM|PKGBUILDs?)\b", re.I),
    "fedora": re.compile(r"\b(dnf5?|yum|RPMs?|rpmnew|rpmsave|Fedora|COPR|RPM ?Fusion)\b"),
    "gentoo": re.compile(r"\b(Portage|emerge|ebuilds?|Gentoo|eselect|overlays? for Portage|vdb)\b"),
}
FAMILY_NAMES = {"arch": "Arch Linux", "fedora": "Fedora", "gentoo": "Gentoo"}


def distro_signals(family: str, name: str, description: str, depends: list[str], paths: list[str]) -> list[str]:
    """Evidence that a package exists for its distribution's own tooling."""
    if family not in PM_DEPENDS:
        return []
    out = []
    if _NOT_CANDIDATES.search(name):
        out.append("debug symbols from this distribution's package build; never has a counterpart")
    pm = sorted({d.split("(")[0] for d in depends} & PM_DEPENDS[family] - {name})
    if pm:
        out.append("depends on the package manager (" + ", ".join(pm[:3]) + ")")
    owned = [p for p in paths if p.startswith(PM_PATHS[family])]
    if owned:
        out.append("installs package-manager files (" + ", ".join(sorted(owned)[:2]) + ")")
    m = PM_WORDS[family].search(description or "")
    if m:
        out.append(f"its description mentions {m.group(0)}")
    return out


# --- repository indexes -------------------------------------------------------------------

DNF_ROOT_CACHE = ["--setopt=cachedir=/var/cache/libdnf5", "--setopt=system_cachedir=/var/cache/libdnf5"]


def arch_index(runner: Runner) -> tuple[dict[str, dict[str, str]], str | None]:
    r = runner.run(["pacman", "-Si"])
    if r.returncode != 0:
        return {}, (r.stderr.strip() or "pacman -Si failed")[-200:]
    index: dict[str, dict[str, str]] = {}
    cur: dict[str, str] = {}
    for line in r.stdout.splitlines():
        if not line.strip():
            if cur.get("name"):
                index.setdefault(cur["name"], cur)
            cur = {}
            continue
        key, sep, value = line.partition(" : ")
        if not sep:
            continue
        key = key.strip()
        if key == "Name":
            cur["name"] = value.strip()
        elif key == "Description":
            cur["description"] = value.strip()
        elif key == "URL":
            cur["url"] = "" if value.strip() == "None" else value.strip()
    if cur.get("name"):
        index.setdefault(cur["name"], cur)
    return index, None


def fedora_index(runner: Runner, refresh: bool = False) -> tuple[dict[str, dict[str, str]], str | None]:
    qf = ["--available", "--qf", "%{name}\t%{url}\t%{summary}\n"]
    attempts = [["dnf", "repoquery", *qf]] if refresh else [
        ["dnf", "repoquery", "-C", *DNF_ROOT_CACHE, *qf],  # the system's cache, read-only
        ["dnf", "repoquery", "-C", *qf],  # the user's own cache
    ]
    last = ""
    for argv in attempts:
        r = runner.run(argv)
        index = {}
        for line in r.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) >= 3 and parts[0]:
                index.setdefault(parts[0], {"name": parts[0], "url": "" if parts[1] == "(none)" else parts[1],
                                            "description": "\t".join(parts[2:])})
        if r.returncode == 0 and index:
            return index, None
        last = r.stderr.strip()[-200:] or "dnf repoquery failed"
    hint = "repository metadata not cached; run with --refresh-metadata" if "cache" in last.lower() else last
    return {}, hint


def arch_bin_providers(runner: Runner, paths: list[str]) -> dict[str, list[str]]:
    paths = [p for p in paths if re.match(r"^/usr/s?bin/[A-Za-z0-9@._+-]+$", p)]
    if not paths:
        return {}
    r = runner.run(["pacman", "-F", "--", *[p.lstrip("/") for p in paths]])
    out: dict[str, list[str]] = {}
    for line in r.stdout.splitlines():
        m = re.match(r"^(\S+) is owned by \S+/(\S+) ", line)
        if m:
            out.setdefault("/" + m.group(1), []).append(m.group(2))
    return out


# --- matching -----------------------------------------------------------------------------

_STOP = {"a", "an", "the", "and", "or", "for", "of", "to", "in", "with", "is", "it", "its", "on", "your", "that",
         "this", "by", "from", "as", "at", "be", "x"}
_SUFFIXES = ("-bin", "-git", "-stable", "-fresh", "-nightly", "-appimage", "-devel", "-dev")
# Never offered as counterparts unless asked for by name.
_NOT_CANDIDATES = re.compile(r"-(debuginfo|debugsource|debug|dbgsym)$")


def normalize_name(name: str) -> str:
    n = name.lower().replace("_", "-")
    for s in _SUFFIXES:
        if n.endswith(s):
            n = n[: -len(s)]
    n = re.sub(r"^python3?-", "python-", n)
    return n


def _stem(t: str) -> str:
    return t[:-1] if len(t) > 3 and t.endswith("s") and not t.endswith("ss") else t


def _tokens(text: str) -> set[str]:
    return {_stem(t) for t in re.findall(r"[a-z0-9]+", (text or "").lower()) if t not in _STOP and len(t) > 1}


def _name_tokens(name: str) -> list[str]:
    return [t for t in re.split(r"[-_.+]", name.lower()) if t]


def related_names(a: str, b: str) -> bool:
    """One name's parts all appear in the other's (fd / fd-find, sof-firmware / alsa-sof-firmware)."""
    ta, tb = set(_name_tokens(normalize_name(a))), set(_name_tokens(normalize_name(b)))
    short, long_ = (ta, tb) if len(ta) <= len(tb) else (tb, ta)
    return bool(short) and short <= long_


def _url(u: str) -> str:
    u = re.sub(r"^[a-z+]+://", "", (u or "").strip().lower())
    return re.sub(r"(\.git)?/*$", "", re.sub(r"^www\.", "", u))


def _project_url(u: str) -> bool:
    return "/" in u and len(u.split("/", 1)[1]) > 1


def _same(c: str) -> str:
    return c


def find_candidates(pkg: dict[str, Any], index: dict[str, dict[str, str]],
                    providers: dict[str, list[str]], by_token: dict[str, set[str]],
                    by_url: dict[str, set[str]], bare: Callable[[str], str] = _same) -> dict[str, Any]:
    """bare turns an index key into the name to compare (Gentoo keys carry a category)."""
    name = pkg.get("name", "")
    if name in index:
        return {"status": "same-name", "candidates": [name], "evidence": ["same package name"]}
    scored: dict[str, tuple[int, list[str]]] = {}

    def add(cand: str, score: int, why: str) -> None:
        if _NOT_CANDIDATES.search(cand) and not _NOT_CANDIDATES.search(name):
            return
        old = scored.get(cand, (0, []))
        scored[cand] = (max(old[0], score), old[1] + [why])

    norm = normalize_name(name)
    for t in set(_name_tokens(norm)):
        for cand in by_token.get(t, ()):
            if normalize_name(bare(cand)) == norm:
                # The unsuffixed one first: libreoffice-fresh is libreoffice before libreoffice-bin.
                exact = bare(cand).lower().replace("_", "-") == norm
                add(cand, 86 if exact else 85, f"same name apart from packaging suffix/prefix ({cand})")
    for path in pkg.get("bins", []):
        for cand in providers.get(path, []):
            add(cand, 80, f"provides {path}")
    url = _url(pkg.get("url", ""))
    if _project_url(url):
        for cand in by_url.get(url, ()):
            add(cand, 80, "same upstream project")
    desc = _tokens(pkg.get("description", ""))
    toks = set(_name_tokens(norm))
    if len(desc) >= 3 and toks:
        # Candidates sharing a name part, kept only if one name's parts all appear in the other's.
        pool = set().union(*(by_token.get(t, set()) for t in toks))
        for cand in pool:
            if cand == name or not related_names(name, bare(cand)):
                continue
            other = _tokens(index[cand].get("description", ""))
            if len(other) < 2:
                continue
            shared = len(desc & other)
            jaccard = shared / max(1, len(desc | other))
            contained = shared / max(1, min(len(desc), len(other)))  # short descriptions inside longer ones
            if jaccard >= 0.6 or contained >= 0.8:
                add(cand, 75, f"related name and similar description ({cand})")
            elif contained >= 0.6:
                add(cand, 60, f"related name and partly similar description ({cand})")
    if not scored:
        return {"status": "not-available", "candidates": [], "evidence": []}
    best = max(s for s, _ in scored.values())
    top = sorted(c for c, (s, _) in scored.items() if s == best)
    evidence = sorted({w for c in top for w in scored[c][1]})
    if best >= 75 and len(top) > 3:
        return {"status": "possible", "candidates": top[:6], "evidence": [*evidence, f"{len(top)} candidates"]}
    return {"status": "other-name" if best >= 75 else "possible", "candidates": top, "evidence": evidence}


# Language libraries: Gentoo's category <-> the name prefix other distributions use.
LANGUAGE_PREFIXES = {
    "dev-python": {"arch": "python-", "fedora": "python3-"},
    "dev-perl": {"arch": "perl-", "fedora": "perl-"},
    "dev-ruby": {"arch": "ruby-", "fedora": "rubygem-"},
}
LANGUAGE_LABEL = {"dev-python": "Python", "dev-perl": "Perl", "dev-ruby": "Ruby"}


def _bare(name: str) -> str:
    return name.rsplit("/", 1)[-1]


def _token_maps(index: dict[str, dict[str, Any]], bare: Callable[[str], str] = _same):
    by_token: dict[str, set[str]] = {}
    by_url: dict[str, set[str]] = {}
    for n, meta in index.items():
        for t in set(_name_tokens(normalize_name(bare(n)))):
            by_token.setdefault(t, set()).add(n)
        u = _url(meta.get("url", ""))
        if _project_url(u):
            by_url.setdefault(u, set()).add(n)
    return by_token, by_url


def _from_gentoo(pkg: dict[str, Any], family: str, index, providers, by_token, by_url) -> dict[str, Any]:
    """A Gentoo package (category/name) looked up on Arch or Fedora."""
    name = pkg["name"]
    cat, pn = name.split("/", 1) if "/" in name else ("", name)
    prefix = LANGUAGE_PREFIXES.get(cat, {}).get(family)
    if prefix:
        lower = {n.lower(): n for n in index}
        hit = lower.get((prefix + pn).lower())
        if hit:
            return {"status": "other-name", "candidates": [hit],
                    "evidence": [f"the same {LANGUAGE_LABEL[cat]} library, packaged as {hit}"]}
    return find_candidates({**pkg, "name": pn}, index, providers, by_token, by_url)


def gentoo_find(pkg: dict[str, Any], index: dict[str, dict[str, Any]], by_bare: dict[str, list[str]],
                by_token, by_url) -> dict[str, Any]:
    """A package from any distribution looked up in a Gentoo machine's ebuild repositories."""
    from .compare import LIBRARY_CATEGORIES, NOT_SOFTWARE_CATEGORIES

    name = pkg.get("name", "")
    if "/" in name and name in index:
        return {"status": "same-name", "candidates": [name], "evidence": ["same package name"]}
    low = name.lower()
    lower_index = None
    for cat, prefixes in LANGUAGE_PREFIXES.items():
        for prefix in sorted(set(prefixes.values()), key=len, reverse=True):
            if "/" not in low and low.startswith(prefix) and len(low) > len(prefix):
                lower_index = lower_index or {a.lower(): a for a in index}
                hit = lower_index.get(f"{cat}/{low[len(prefix):]}")
                if hit:
                    return {"status": "other-name", "candidates": [hit],
                            "evidence": [f"the same {LANGUAGE_LABEL[cat]} library, in Gentoo's {cat} category"]}
    same = [a for a in by_bare.get(_bare(low), []) if a.split("/")[0] not in NOT_SOFTWARE_CATEGORIES and a != name]
    if same:
        software = [a for a in same if a.split("/")[0] not in LIBRARY_CATEGORIES]
        if len(software) == 1 and "/" not in name:
            return {"status": "same-name", "candidates": software, "evidence": ["same package name"]}
        why = "same name in another category" if "/" in name else "same name in more than one category" \
            if len(same) > 1 else "same name, but a library category"
        return {"status": "possible", "candidates": sorted(same)[:6], "evidence": [why]}
    found = find_candidates({**pkg, "name": _bare(name)}, index, {}, by_token, by_url, bare=_bare)
    cands = found.get("candidates") or []
    if found["status"] == "other-name" and all(c.split("/")[0] in LIBRARY_CATEGORIES for c in cands):
        found = {**found, "status": "possible", "evidence": [*found["evidence"], "a library category"]}
    return found


def _gentoo_annotate(result: dict[str, Any], index: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Add what stands between a found ebuild and installing it: keywords and overlays."""
    from .portagerepo import keyword_note, repo_note, this_arch

    cands = result.get("candidates") or []
    for c in cands:
        entry = index.get(c, {})
        for note in (keyword_note(entry), repo_note(entry)):
            if note:
                result.setdefault("evidence", []).append(f"{c}: {note}" if len(cands) > 1 else note)
    if len(cands) == 1:
        entry = index.get(cands[0], {})
        result["keywords"] = entry.get("keywords")
        result["arch"] = this_arch()
        result["third_party"] = repo_note(entry) is not None
    return result


def search(family: str, runner: Runner, packages: list[dict[str, Any]], refresh: bool = False,
           root: Path = Path("/")) -> dict[str, Any]:
    """Look up each package (name, url, description, bins) in this machine's repositories."""
    if family == "gentoo":
        from .portagerepo import gentoo_index

        gindex, error, notes = gentoo_index(root)
        if error:
            return {"error": error, "results": {}}
        by_bare: dict[str, list[str]] = {}
        for atom in gindex:
            by_bare.setdefault(_bare(atom).lower(), []).append(atom)
        from .compare import NOT_SOFTWARE_CATEGORIES

        software = {a: m for a, m in gindex.items() if a.split("/")[0] not in NOT_SOFTWARE_CATEGORIES}
        by_token, by_url = _token_maps(software, _bare)
        return {"error": None, "notes": notes, "results": {
            p["name"]: _gentoo_annotate(gentoo_find(p, gindex, by_bare, by_token, by_url), gindex)
            for p in packages if p.get("name")}}
    if family == "arch":
        index, error = arch_index(runner)
        providers = arch_bin_providers(runner, sorted({b for p in packages for b in p.get("bins", [])[:3]}))
    elif family == "fedora":
        index, error = fedora_index(runner, refresh)
        providers = {}  # file lists aren't in dnf's default metadata
    else:
        return {"error": "no package manager support on this machine", "results": {}}
    if error:
        return {"error": error, "results": {}}
    by_token, by_url = _token_maps(index)
    return {"error": None, "results": {
        p["name"]: (_from_gentoo(p, family, index, providers, by_token, by_url) if "/" in p["name"]
                    else find_candidates(p, index, providers, by_token, by_url))
        for p in packages if p.get("name")}}


def query(family: str, runner: Runner, text: str, refresh: bool = False, limit: int = 40,
          root: Path = Path("/")) -> dict[str, Any]:
    """Free-text search of this machine's repositories by name and description (for picking a
    counterpart by hand). Name matches rank first."""
    if family == "gentoo":
        from .portagerepo import gentoo_index

        index, error, _notes = gentoo_index(root)
    else:
        index, error = arch_index(runner) if family == "arch" else fedora_index(runner, refresh) \
            if family == "fedora" else ({}, "no package manager support on this machine")
    if error:
        return {"error": error, "results": []}
    words = [w for w in re.findall(r"[a-z0-9+.-]+", text.lower()) if w][:6]
    if not words:
        return {"error": None, "results": []}
    scored = []
    for name, meta in index.items():
        n, d = name.lower(), (meta.get("description") or "").lower()
        if not all(w in n or w in d for w in words):
            continue
        exact = n == " ".join(words) or _bare(n) == " ".join(words)
        rank = (0 if exact else 1 if all(w in n for w in words) else 2, len(n), n)
        scored.append((rank, {"name": name, "description": meta.get("description", ""), "url": meta.get("url", "")}))
    scored.sort(key=lambda x: x[0])
    return {"error": None, "results": [r for _, r in scored[:limit]]}
