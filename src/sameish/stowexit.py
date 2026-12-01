"""Stop managing a Stow package: replace each of its links with a real copy of what it points to.

Runs on the machine being changed (locally, or on a peer through the `_machine` helper). The
dotfiles repo is never touched, so nothing is lost: the sources stay where they are.

Links are found the way Stow owns them: for every path in the package, the highest symlink
between home and that path which resolves (via `homescan.stow_target`: a real path inside
home, no further symlinks) to the same path in the package. That covers folded directory links
and links deeper than the home scan looks.
"""

from __future__ import annotations

import os
import shutil
import stat
from pathlib import Path
from typing import Any

from .content import canonical_home_id
from .homescan import HOME_RULES, stow_target
from .model import Classification
from .rules import classify

MAX_PACKAGE_FILES = 20_000


class StowExitError(ValueError):
    pass


def _tilde(home: Path, p: Path) -> str:
    return "~/" + p.relative_to(home).as_posix()


def _sensitive(ident: str) -> bool:
    return any((r := classify(ident, d, HOME_RULES)) is not None and r.classification == Classification.SENSITIVE
               for d in (True, False))


def _package_dir(home: Path, stow_dir: str, package: str) -> Path:
    from .machine import SAFE_NAME, _safe_rel

    if not (isinstance(stow_dir, str) and stow_dir.startswith("~/") and canonical_home_id(stow_dir)
            and _safe_rel(stow_dir[2:]) and isinstance(package, str) and SAFE_NAME.match(package)):
        raise StowExitError("invalid Stow directory or package")
    d = home / stow_dir[2:] / package
    # The package must be a real directory, reached without symlinks (as stow_target requires).
    cur = home
    for part in d.relative_to(home).parts:
        cur = cur / part
        try:
            if stat.S_ISLNK(os.lstat(cur).st_mode):
                raise StowExitError(f"{_tilde(home, cur)} is a symlink; not followed")
        except FileNotFoundError:
            raise StowExitError(f"{stow_dir}/{package} does not exist on this machine") from None
    if not d.is_dir():
        raise StowExitError(f"{stow_dir}/{package} is not a directory")
    return d


def find_links(home: Path, stow_dir: str, package: str) -> list[dict[str, str]]:
    """The links on this machine that belong to the package: [{"path", "target", "kind"}]."""
    pkg_dir = _package_dir(home, stow_dir, package)
    stow_abs = (home / stow_dir[2:]).as_posix()
    found: dict[str, dict[str, str]] = {}
    count = 0
    for top, dirs, files in os.walk(pkg_dir):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in dirs + files:
            count += 1
            if count > MAX_PACKAGE_FILES:
                raise StowExitError(f"{stow_dir}/{package} has more than {MAX_PACKAGE_FILES} entries")
            rel = Path(top, name).relative_to(pkg_dir)
            cur = home
            for part in rel.parts:
                cur = cur / part
                try:
                    st = os.lstat(cur)
                except OSError:
                    break  # not linked here
                if not stat.S_ISLNK(st.st_mode):
                    continue
                owner = stow_target(home, cur)
                if owner and owner[1] == stow_abs and owner[2] == package:
                    ident = _tilde(home, cur)
                    found.setdefault(ident, {"path": ident, "target": os.readlink(cur),
                                             "kind": "dir" if owner[0].is_dir() else "file"})
                break  # a link (ours or not) ends the walk down this path
    links = [found[k] for k in sorted(found)]
    for link in links:
        _refuse_secrets(home, link)
    return links


def _refuse_secrets(home: Path, link: dict[str, str]) -> None:
    """Secrets are never copied, not even within one machine: unstow those by hand."""
    paths = [link["path"]]
    if link["kind"] == "dir":
        real = stow_target(home, home / link["path"][2:])
        if real:
            for top, dirs, files in os.walk(real[0]):
                for name in dirs + files:
                    paths.append(link["path"] + "/" + Path(top, name).relative_to(real[0]).as_posix())
    for p in paths:
        if _sensitive(p):
            raise StowExitError(f"{p} is where secrets live; stop using Stow for this package by hand")


def links_probe(home: Path, req: dict[str, Any]) -> dict[str, Any]:
    try:
        return {"ok": True, "links": find_links(home, req.get("dir", ""), req.get("package", ""))}
    except (StowExitError, OSError) as exc:
        return {"ok": False, "error": str(exc)}


def unstow(home: Path, stow_dir: str, package: str, expect: list[dict[str, str]]) -> dict[str, Any]:
    """Replace the package's links with copies, if they are exactly the ones planned."""
    done: list[str] = []
    try:
        links = find_links(home, stow_dir, package)
        if not links or [(x["path"], x["target"]) for x in links] != \
                [(x.get("path"), x.get("target")) for x in expect if isinstance(x, dict)]:
            raise StowExitError("the package's links changed since the plan was made; plan again")
        for link in links:
            _materialize(home, link)
            done.append(link["path"])
    except (StowExitError, OSError, shutil.Error) as exc:
        return {"ok": False, "error": str(exc), "replaced": done}
    return {"ok": True, "replaced": done}


def _materialize(home: Path, link: dict[str, str]) -> None:
    path = home / link["path"][2:]
    found = stow_target(home, path)  # re-checked right before changing anything
    if not found or os.readlink(path) != link["target"]:
        raise StowExitError(f"{link['path']} changed; nothing more was done")
    real = found[0]
    tmp = path.with_name(f".{path.name}.sameish-tmp")
    if os.path.lexists(tmp):
        raise StowExitError(f"{_tilde(home, tmp)} is in the way")
    if real.is_dir():
        shutil.copytree(real, tmp, symlinks=True)
        os.unlink(path)
        try:
            os.rename(tmp, path)
        except OSError:
            os.symlink(link["target"], path)  # put the link back
            shutil.rmtree(tmp, ignore_errors=True)
            raise
    else:
        shutil.copy2(real, tmp, follow_symlinks=False)
        os.replace(tmp, path)  # replaces the link itself, never its target
