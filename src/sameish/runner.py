"""Command execution abstraction: argv only, bounded, captured, no shell."""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from typing import Protocol
from collections.abc import Sequence


@dataclass(frozen=True)
class CommandResult:
    argv: tuple[str, ...]
    returncode: int | None  # None: could not run (missing tool, timeout, OS error)
    stdout: str = ""
    stderr: str = ""
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.returncode == 0


class Runner(Protocol):
    def run(self, argv: Sequence[str]) -> CommandResult: ...

    def which(self, name: str) -> str | None: ...


class LocalRunner:
    """Runs read-only commands on this machine with a stable C locale."""

    def __init__(self, timeout: float = 120.0) -> None:
        self.timeout = timeout
        self.env = {**os.environ, "LC_ALL": "C", "LANG": "C"}

    def which(self, name: str) -> str | None:
        return shutil.which(name)

    def run(self, argv: Sequence[str]) -> CommandResult:
        argv = tuple(argv)
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=self.timeout,
                env=self.env,
                stdin=subprocess.DEVNULL,
                check=False,
            )
        except FileNotFoundError:
            return CommandResult(argv, None, error=f"{argv[0]}: not found")
        except subprocess.TimeoutExpired:
            return CommandResult(argv, None, error=f"timed out after {self.timeout:g}s")
        except OSError as exc:
            return CommandResult(argv, None, error=str(exc))
        return CommandResult(argv, proc.returncode, proc.stdout, proc.stderr)


class FixtureRunner:
    """Replays recorded command output. Unrecorded commands fail loudly."""

    def __init__(self, results: dict[tuple[str, ...], CommandResult], tools: set[str]) -> None:
        self.results = results
        self.tools = tools
        self.calls: list[tuple[str, ...]] = []

    def which(self, name: str) -> str | None:
        return f"/usr/bin/{name}" if name in self.tools else None

    def run(self, argv: Sequence[str]) -> CommandResult:
        argv = tuple(argv)
        self.calls.append(argv)
        if argv in self.results:
            return self.results[argv]
        return CommandResult(argv, None, error="no fixture recorded for this command")
