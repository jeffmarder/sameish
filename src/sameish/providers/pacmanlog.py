"""Package and file provenance from /var/log/pacman.log.

pacman logs every command line ("[PACMAN] Running '...'") followed by what it
did, including hooks and install scriptlets. From that we derive:

- which commands were installer runs (they target another root, e.g. `-r /mnt`,
  as archinstall and pacstrap do), and which were run on the live system;
- which packages were *named* on a command line run on the live system
  (the user's requests, as opposed to installer choices or dependencies);
- the time window of each command, used to recognise files that package
  tooling wrote (hooks, scriptlets) rather than the user.

Each installer command is kept separately, so packages a user picked inside
an installer (e.g. archinstall "additional packages") remain identifiable as
their own group instead of being folded into "the first transaction".
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from datetime import datetime, timedelta

_LINE = re.compile(r"^\[([^\]]+)\] \[([A-Z]+(?:-[A-Z]+)?)\] (.*)$")
_INSTALLED = re.compile(r"^(installed|reinstalled|upgraded|downgraded|removed) (\S+) \(")
_PKGFILE = re.compile(r"^(.+)-[^-]+-[^-]+-[^-]+\.pkg\.tar(?:\.\w+)?$")

# pacman options that consume the following argument.
_VALUE_OPTS = {
    "-b", "--dbpath", "-r", "--root", "--config", "--cachedir", "--gpgdir", "--hookdir",
    "--logfile", "--arch", "--assume-installed", "--ignore", "--ignoregroup",
    "--overwrite", "--print-format", "--color", "--sysroot",
}

# Slack around a command's logged time span when matching file mtimes.
BEFORE = timedelta(seconds=2)
AFTER = timedelta(seconds=30)
# The installation session ends at the first live-system command, or this long
# after the last installer command, whichever comes first.
SESSION_TAIL = timedelta(minutes=30)


@dataclass
class Command:
    index: int
    start: datetime
    end: datetime
    raw: str
    installer: bool
    operation: str  # "sync", "upgrade", "database", "remove", "query", "other"
    asexplicit: bool
    targets: list[str] = field(default_factory=list)
    installed: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)  # every package the command removed
    requests: bool = True  # False for commands that never ask for packages (e.g. `dnf upgrade`)

    def short(self, limit: int = 80) -> str:
        return self.raw if len(self.raw) <= limit else self.raw[: limit - 1] + "…"


def _operation(args: list[str]) -> str:
    for a in args:
        if a in ("-S", "--sync") or re.fullmatch(r"-S[a-zA-Z]*", a):
            return "sync"
        if a in ("-U", "--upgrade") or re.fullmatch(r"-U[a-zA-Z]*", a):
            return "upgrade"
        if a in ("-D", "--database") or re.fullmatch(r"-D[a-zA-Z]*", a):
            return "database"
        if a in ("-R", "--remove") or re.fullmatch(r"-R[a-zA-Z]*", a):
            return "remove"
        if a in ("-Q", "--query") or re.fullmatch(r"-Q[a-zA-Z]*", a):
            return "query"
    return "other"


def parse_command(raw: str) -> tuple[bool, str, bool, list[str]]:
    """Return (installer, operation, asexplicit, package targets) for a logged command line."""
    try:
        args = shlex.split(raw)
    except ValueError:
        args = raw.split()
    if args and args[0].rsplit("/", 1)[-1] == "pacman":
        args = args[1:]
    installer = False
    targets: list[str] = []
    asexplicit = False
    i = 0
    end_of_opts = False
    while i < len(args):
        a = args[i]
        if not end_of_opts and a == "--":
            end_of_opts = True
        elif not end_of_opts and a.startswith("-"):
            name, eq, value = a.partition("=")
            if name in _VALUE_OPTS:
                if not eq:
                    i += 1
                    value = args[i] if i < len(args) else ""
                if name in ("-r", "--root", "--sysroot") and value.rstrip("/") != "":
                    installer = True
            elif name == "--asexplicit":
                asexplicit = True
        else:
            targets.append(a)
        i += 1
    op = _operation(args)
    names: list[str] = []
    for t in targets:
        if op == "upgrade":
            base = t.rsplit("/", 1)[-1]
            m = _PKGFILE.match(base)
            if m:
                names.append(m.group(1))
        elif op in ("sync", "database", "remove"):
            names.append(t.rsplit("/", 1)[-1])  # strip "repo/" prefix
    return installer, op, asexplicit, names


def _ts(text: str) -> datetime | None:
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


@dataclass
class History:
    commands: list[Command]
    first_entry: datetime | None
    # Set when installation is known to have ended at a specific time (e.g. Anaconda logs).
    install_end: datetime | None = None

    @property
    def installer_commands(self) -> list[Command]:
        return [c for c in self.commands if c.installer]

    @property
    def install_session(self) -> tuple[datetime, datetime] | None:
        inst = self.installer_commands
        if self.install_end is not None:
            start = inst[0].start if inst else datetime.min.replace(tzinfo=self.install_end.tzinfo)
            return start, self.install_end
        if not inst:
            return None
        start = inst[0].start
        end = max(c.end for c in inst) + SESSION_TAIL
        later = [c.start for c in self.commands if not c.installer and c.start > inst[-1].end]
        if later:
            end = min(end, later[0])
        return start, end

    @property
    def starts_with_installation(self) -> bool:
        return bool(self.commands) and self.commands[0].installer

    def requested_on_live_system(self) -> dict[str, Command]:
        """First live-system command that named each package (sync, upgrade, or -D --asexplicit)."""
        named: dict[str, Command] = {}
        for c in self.commands:
            if c.installer:
                continue
            if c.operation in ("sync", "upgrade") or (c.operation == "database" and c.asexplicit):
                for n in c.targets:
                    named.setdefault(n, c)
        return named

    def first_installed_by(self) -> dict[str, Command]:
        first: dict[str, Command] = {}
        for c in self.commands:
            for n in c.installed:
                first.setdefault(n, c)
        return first

    def named_by_installer(self) -> dict[str, Command]:
        named: dict[str, Command] = {}
        for c in self.installer_commands:
            for n in c.targets:
                named.setdefault(n, c)
        return named

    def file_origin(self, mtime: datetime) -> tuple[str, Command | None]:
        """Classify a modification time: 'installer', 'package-tooling', or 'other'."""
        for c in self.commands:
            if c.start - BEFORE <= mtime <= c.end + AFTER:
                return ("installer" if c.installer else "package-tooling"), c
        session = self.install_session
        if session and mtime < session[1]:
            # Anything last written before installation finished predates the user's own changes.
            return "installer", None
        return "other", None


def parse_log(text: str) -> History:
    commands: list[Command] = []
    current: Command | None = None
    first_entry: datetime | None = None
    for line in text.splitlines():
        m = _LINE.match(line)
        if not m:
            continue
        ts = _ts(m.group(1))
        if ts is None:
            continue
        if first_entry is None:
            first_entry = ts
        source, message = m.group(2), m.group(3)
        if source == "PACMAN" and message.startswith("Running '") and message.endswith("'"):
            raw = message[len("Running '") : -1]
            installer, op, asexplicit, targets = parse_command(raw)
            current = Command(len(commands), ts, ts, raw, installer, op, asexplicit, targets)
            commands.append(current)
            continue
        if current is None:
            continue
        current.end = max(current.end, ts)
        if source == "ALPM":
            im = _INSTALLED.match(message)
            if im and im.group(1) == "installed":
                current.installed.append(im.group(2))
            elif im and im.group(1) == "removed":
                current.removed.append(im.group(2))
    return History(commands, first_entry)
