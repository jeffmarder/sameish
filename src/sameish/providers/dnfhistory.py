"""Package and file provenance from dnf5 transaction history.

`dnf history info --json` gives, per transaction, the command line, start and
end times, and each package with its action, reason and repository. That maps
onto the same History/Command model as pacman.log:

- installer transactions: the leading transactions that built the image or
  installed the system (`--installroot`, `--config <build config>`, Anaconda,
  or no command line), before the first ordinary dnf command;
- packages a user asked for: reason "User" / "External User" on an install,
  reinstall or reason change in a later transaction;
- transaction time windows, for matching file modification times.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, UTC
from pathlib import Path
from typing import Any

from .pacmanlog import SESSION_TAIL, Command, History

USER_REASONS = {"User", "External User"}
# dnf5's name for a removal is "Remove"; "Removed" is accepted too (not verified against every release).
REMOVE_ACTIONS = {"Remove", "Removed"}
REMOVE_VERBS = {"remove", "erase", "rm", "autoremove"}
REQUEST_ACTIONS = {"Install", "Reinstall", "Reason Change", "Upgrade", "Downgrade"}
_INSTALLER_HINTS = re.compile(r"(--installroot|--config[ =]|^anaconda|kiwi|livemedia|lorax|osbuild)")


def nevra_name(nevra: str) -> str:
    """'python3-foo-0:1.0-1.fc43.noarch' -> 'python3-foo'."""
    parts = nevra.rsplit("-", 2)
    return parts[0] if len(parts) == 3 else nevra


def _ts(value: Any) -> datetime | None:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, UTC)
    return None


REQUEST_VERBS = {"install", "in", "reinstall", "mark", "swap", "group", "groupinstall", "localinstall", "shell"}
_OPTS_WITH_VALUE = {"--config", "-c", "--installroot", "--releasever", "--setopt", "--repo", "--repofrompath",
                    "--enablerepo", "--disablerepo", "--exclude", "-x", "--use-host-config", "--forcearch"}


def command_verb(desc: str) -> str:
    """First non-option word after dnf/dnf5/yum, e.g. 'install' or 'upgrade'."""
    words = desc.split()
    if words and words[0].rsplit("/", 1)[-1] in ("dnf", "dnf5", "yum", "dnf-3"):
        words = words[1:]
    skip = False
    for w in words:
        if skip:
            skip = False
            continue
        if w.startswith("-"):
            skip = w in _OPTS_WITH_VALUE
            continue
        return w
    return ""


def _looks_like_installer(tx: dict[str, Any]) -> bool:
    desc = tx.get("description") or tx.get("command_line") or ""
    return not desc.strip() or bool(_INSTALLER_HINTS.search(desc))


def parse_history(text: str) -> tuple[History, dict[str, str]]:
    """Return (history, latest repository per package name)."""
    data = json.loads(text)
    if not isinstance(data, list):
        raise ValueError("dnf history JSON is not a list")
    txs = sorted((t for t in data if isinstance(t, dict) and isinstance(t.get("id"), int)), key=lambda t: t["id"])

    commands: list[Command] = []
    repos: dict[str, str] = {}
    leading = True
    for tx in txs:
        start, end = _ts(tx.get("start_time")), _ts(tx.get("end_time"))
        if start is None:
            continue
        installer = leading and _looks_like_installer(tx)
        leading = leading and installer
        targets: list[str] = []
        installed: list[str] = []
        removed: list[str] = []
        removed_by_user: list[str] = []
        desc = (tx.get("description") or "").strip()
        # Upgrades also install with reason "User" (e.g. kernels); only commands that ask for
        # packages count as requests. Installer transactions keep their targets for grouping.
        requests = installer or command_verb(desc) in REQUEST_VERBS
        for pkg in tx.get("packages") or []:
            if not isinstance(pkg, dict) or not isinstance(pkg.get("nevra"), str):
                continue
            name = nevra_name(pkg["nevra"])
            action, reason = pkg.get("action"), pkg.get("reason")
            if action == "Install":
                installed.append(name)
            if action in REMOVE_ACTIONS:
                removed.append(name)
                if reason in USER_REASONS:
                    removed_by_user.append(name)
            if requests and action in REQUEST_ACTIONS and reason in USER_REASONS and action != "Upgrade":
                targets.append(name)
            if action in ("Install", "Upgrade", "Reinstall", "Downgrade") and isinstance(pkg.get("repository"), str):
                repos[name] = pkg["repository"]
        removal = not installer and command_verb(desc) in REMOVE_VERBS
        if removal:
            # What the user asked to remove: packages they had chosen, not the dependencies that went with them.
            targets = removed_by_user or removed
        commands.append(
            Command(
                index=len(commands),
                start=start,
                end=end or start,
                raw=desc or f"transaction {tx['id']}",
                installer=installer,
                operation="remove" if removal else "sync",
                asexplicit=False,
                targets=targets,
                installed=installed,
                removed=removed,
                requests=requests,
            )
        )
    first = commands[0].start if commands else None
    return History(commands, first), repos


def anaconda_install_end(root: Path, history: History) -> datetime | None:
    """End of an Anaconda installation, from its log times (stat only; logs are root-only)."""
    logdir = root / "var/log/anaconda"
    try:
        mtimes = [e.stat(follow_symlinks=False).st_mtime for e in os.scandir(logdir)]
        mtimes.append(os.lstat(logdir).st_mtime)
    except OSError:
        return None
    last = datetime.fromtimestamp(max(mtimes), UTC)
    end = last + SESSION_TAIL
    later = [c.start for c in history.commands if not c.installer and c.start > last]
    return min([end, *later[:1]])
