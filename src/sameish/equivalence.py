"""Package equivalences you have confirmed, e.g. Arch `vulkan-radeon` = Fedora `mesa-vulkan-drivers`.

Kept per distribution family (not per machine pair) so one confirmation serves every Arch/Fedora
pair. A record of your decisions, not a maintained mapping database: nothing is shipped or guessed.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .machine import SAFE_NAME

SCHEMA = "sameish.equivalences/0"
FAMILIES = {"arch", "fedora"}


def _default_path() -> Path:
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "sameish" / "equivalences.json"


@dataclass
class Equivalences:
    path: Path
    records: list[dict[str, Any]]

    @classmethod
    def load(cls, path: Path | None = None) -> "Equivalences":
        path = path or _default_path()
        try:
            data = json.loads(path.read_text())
            records = data["records"] if data.get("schema") == SCHEMA else []
        except (OSError, ValueError, KeyError):
            records = []
        return cls(path, [r for r in records if _valid(r)])

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"schema": SCHEMA, "records": self.records}, indent=2, sort_keys=True))
        os.chmod(tmp, 0o600)
        tmp.replace(self.path)

    def lookup(self, family: str, name: str, other_family: str) -> list[str] | None:
        """Confirmed counterparts of family:name in other_family, or None if none confirmed."""
        for r in self.records:
            for a, b in (("a", "b"), ("b", "a")):
                if r[a]["family"] == family and name in r[a]["names"] and r[b]["family"] == other_family:
                    return list(r[b]["names"])
        return None

    def confirm(self, family: str, names: list[str], other_family: str, other_names: list[str]) -> None:
        rec = {"a": {"family": family, "names": sorted(set(names))},
               "b": {"family": other_family, "names": sorted(set(other_names))},
               "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        if not _valid(rec) or family == other_family:
            raise ValueError("an equivalence needs valid package names on two different distributions")
        self.forget(family, names, other_family)
        self.records.append(rec)

    def forget(self, family: str, names: list[str], other_family: str) -> bool:
        before = len(self.records)
        self.records = [r for r in self.records if not any(
            r[a]["family"] == family and set(names) & set(r[a]["names"]) and r[b]["family"] == other_family
            for a, b in (("a", "b"), ("b", "a")))]
        return len(self.records) != before


def _valid(r: Any) -> bool:
    try:
        return all(r[k]["family"] in FAMILIES and r[k]["names"] and
                   all(isinstance(n, str) and SAFE_NAME.match(n) for n in r[k]["names"]) for k in ("a", "b"))
    except (KeyError, TypeError):
        return False


def family_of(inv: dict[str, Any]) -> str:
    os_info = (inv.get("host") or {}).get("os") or {}
    ids = {os_info.get("ID", "")} | set((os_info.get("ID_LIKE") or "").split())
    return "arch" if "arch" in ids else "fedora" if ids & {"fedora", "rhel", "centos"} else "other"
