"""Inventory data model.

Observations only: no decisions or plans live here yet. Records are plain
dataclasses serialized to versioned JSON. Keep this module stdlib-only so it
can ship inside a remote helper later.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

SCHEMA = "sameish.inventory/4"  # /1: Flatpak apps and remotes; /2: programs in ~/.local/bin; /3: dconf;
#                                /4: package history (the diary)


class Classification(StrEnum):
    """How confident we are that a resource reflects the user's own choices."""

    SELECTED = "selected"  # direct evidence of a choice or change
    BASELINE = "baseline"  # came with the initial installation (installer choices)
    CANDIDATE = "candidate"  # probably yours; inferred, not proven
    UNCLASSIFIED = "unclassified"  # present, but no baseline to tell your changes from defaults
    MACHINE = "machine"  # identity/hardware; expected to differ between machines
    GENERATED = "generated"  # produced by tools; not a preference
    SENSITIVE = "sensitive"  # secrets/keys; metadata only, never contents
    REVIEW = "review"  # needs attention (e.g. .pacnew, missing config)
    UNKNOWN = "unknown"  # could not be determined (unreadable, missing metadata)


@dataclass
class Resource:
    kind: str  # "package", "config-file", "config-dir", "symlink", "directory", "flatpak-app", …
    id: str  # native identifier: package name, Flatpak app ID or remote name, or a path
    provider: str  # "pacman", "fs", "flatpak"
    scope: str  # "system" or "user" (for Flatpak: the installation)
    classification: Classification
    status: str  # provider-specific state, e.g. "explicit", "modified", "unowned"
    evidence: list[str] = field(default_factory=list)
    attrs: dict[str, Any] = field(default_factory=dict)

    def sort_key(self) -> tuple[str, str, str]:
        return (self.kind, self.id, self.provider)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "id": self.id,
            "provider": self.provider,
            "scope": self.scope,
            "classification": str(self.classification),
            "status": self.status,
            "evidence": list(self.evidence),
            "attrs": dict(sorted(self.attrs.items())),
        }


@dataclass
class Coverage:
    """What an area of discovery examined, and what it could not."""

    area: str
    counts: dict[str, int] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"area": self.area, "counts": dict(self.counts), "notes": list(self.notes)}


@dataclass
class Inventory:
    host: dict[str, Any]
    resources: list[Resource] = field(default_factory=list)
    coverage: list[Coverage] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    generator: str = ""
    # Every installed package: {name: {"url": str, "bins": [...], "apps": [...]}}, for matching
    # packages across machines and distributions.
    package_index: dict[str, dict[str, Any]] = field(default_factory=dict)
    # Package events from the package manager's own history (provenance.package_events), or None.
    history: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA,
            "generator": self.generator,
            "host": self.host,
            "resources": [r.to_dict() for r in sorted(self.resources, key=Resource.sort_key)],
            "coverage": [c.to_dict() for c in self.coverage],
            "warnings": list(self.warnings),
            "package_index": {k: self.package_index[k] for k in sorted(self.package_index)},
            "history": self.history,
        }
