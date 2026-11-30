"""Read-only pacman provider: package selection and package-owned /etc state.

Commands used (all read-only, run with LC_ALL=C):
  pacman -Qii   package metadata, install reason, backup-file checksum status
  pacman -Qqm   foreign packages (not in any configured sync database)
  pacman -Ql    paths owned by installed packages
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..model import Classification, Coverage, Resource
from ..rules import classify
from ..runner import CommandResult, Runner
from . import finish_index, index_path, mark_distro_specific

C = Classification

_FIELD = re.compile(r"^([A-Z][A-Za-z ]*?)\s*: ?(.*)$")
_BACKUP = re.compile(r"^(/.*) \[(\w+)\]$")


@dataclass
class PackageInfo:
    name: str
    version: str = ""
    reason: str = "unknown"  # "explicit", "dependency", or "unknown"
    url: str = ""
    description: str = ""
    backups: list[tuple[str, str]] = field(default_factory=list)  # (path, status)
    depends: list[str] = field(default_factory=list)


def _blocks(text: str) -> list[dict[str, list[str]]]:
    """Split `pacman -Qi`-style output into per-package {field: [lines]}."""
    blocks: list[dict[str, list[str]]] = []
    current: dict[str, list[str]] = {}
    key: str | None = None
    for line in text.splitlines():
        if not line.strip():
            if current:
                blocks.append(current)
            current, key = {}, None
            continue
        if line[0].isspace():
            if key is not None:
                current[key].append(line.strip())
            continue
        m = _FIELD.match(line)
        if m:
            key = m.group(1).strip()
            current[key] = [m.group(2).strip()]
    if current:
        blocks.append(current)
    return blocks


def parse_qii(text: str) -> list[PackageInfo]:
    packages = []
    for block in _blocks(text):
        name = " ".join(block.get("Name", [""])).strip()
        if not name:
            continue
        reason_text = " ".join(block.get("Install Reason", [""]))
        if reason_text.startswith("Explicitly installed"):
            reason = "explicit"
        elif reason_text.startswith("Installed as a dependency"):
            reason = "dependency"
        else:
            reason = "unknown"
        url = " ".join(block.get("URL", [""])).strip()
        backups = []
        for entry in block.get("Backup Files", []):
            m = _BACKUP.match(entry)
            if m:
                backups.append((m.group(1), m.group(2)))
        packages.append(
            PackageInfo(
                name=name,
                version=" ".join(block.get("Version", [""])).strip(),
                reason=reason,
                url="" if url == "None" else url,
                description=" ".join(block.get("Description", [""])).strip(),
                backups=backups,
                depends=[re.split(r"[<>=:]", d)[0] for d in " ".join(block.get("Depends On", [])).split()
                         if d != "None"],
            )
        )
    return packages


def parse_owned(text: str, prefix: str = "/etc/", index: dict | None = None) -> tuple[set[str], set[str]]:
    """Parse `pacman -Ql` ("pkg /path") or `-Qlq` ("/path") output.

    Return (files, directories) owned under prefix; directories keep a trailing '/'.
    With index, also record each package's executables and desktop app ids.
    """
    files: set[str] = set()
    dirs: set[str] = set()
    for line in text.splitlines():
        pkg, sep, path = line.partition(" ")
        if not sep:
            pkg, path = "", line
        if index is not None and pkg:
            index_path(index, pkg, path)
        if not path.startswith(prefix):
            continue
        (dirs if path.endswith("/") else files).add(path)
    return files, dirs


def _query_ok(result: CommandResult) -> bool:
    # pacman -Q exits 1 with no output when a query matches nothing.
    return result.ok or (result.returncode == 1 and not result.stdout and not result.stderr.strip())


def _failure(result: CommandResult) -> str:
    detail = result.error or result.stderr.strip() or f"exit status {result.returncode}"
    return f"`{' '.join(result.argv)}` failed: {detail}"


@dataclass
class PacmanResult:
    resources: list[Resource] = field(default_factory=list)
    coverage: list[Coverage] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    owned_files: set[str] = field(default_factory=set)
    owned_dirs: set[str] = field(default_factory=set)
    ownership_known: bool = False
    package_index: dict = field(default_factory=dict)


BACKUP_STATUSES = ("modified", "unmodified", "unreadable", "missing")


def collect(runner: Runner) -> PacmanResult:
    out = PacmanResult()

    qii = runner.run(["pacman", "-Qii"])
    if not qii.ok:
        out.warnings.append(_failure(qii) + "; packages and package configs not inventoried")
        packages: list[PackageInfo] = []
    else:
        packages = parse_qii(qii.stdout)

    qm = runner.run(["pacman", "-Qqm"])
    foreign: set[str] = set()
    foreign_known = _query_ok(qm)
    if foreign_known:
        foreign = {line.strip() for line in qm.stdout.splitlines() if line.strip()}
    else:
        out.warnings.append(_failure(qm) + "; foreign packages not identified")

    _package_resources(out, packages, foreign, foreign_known)
    _backup_resources(out, packages, bool(qii.ok))

    ql = runner.run(["pacman", "-Ql"])
    index: dict = {}
    if ql.ok:
        out.owned_files, out.owned_dirs = parse_owned(ql.stdout, index=index)
        out.ownership_known = True
    else:
        out.warnings.append(_failure(ql) + "; /etc file ownership unknown")
    out.package_index = finish_index(index, {p.name: p.url for p in packages})
    mark_distro_specific(out.resources, "arch", out.package_index, {p.name: p.depends for p in packages})
    return out


def _package_resources(
    out: PacmanResult, packages: list[PackageInfo], foreign: set[str], foreign_known: bool
) -> None:
    counts = {"installed": len(packages), "explicit": 0, "dependency": 0, "unknown_reason": 0}
    counts["foreign"] = sum(1 for p in packages if p.name in foreign)
    for pkg in packages:
        counts["unknown_reason" if pkg.reason == "unknown" else pkg.reason] += 1
        is_foreign = pkg.name in foreign
        attrs = {"version": pkg.version, "url": pkg.url, "description": pkg.description}
        if foreign_known:
            attrs["foreign"] = is_foreign
        evidence = []
        if pkg.reason == "explicit":
            classification = C.SELECTED
            evidence.append("pacman install reason: explicitly installed")
        elif is_foreign:
            classification = C.CANDIDATE
            evidence.append("installed as a dependency, but from outside the sync repositories")
        elif pkg.reason == "unknown":
            classification = C.UNKNOWN
            evidence.append("pacman install reason not reported")
        else:
            continue  # ordinary repository dependencies: counted, not listed
        if is_foreign:
            evidence.append(
                "foreign: not in any configured sync repository "
                "(AUR, local build, or removed from repositories)"
            )
        out.resources.append(
            Resource(
                kind="package",
                id=pkg.name,
                provider="pacman",
                scope="system",
                classification=classification,
                status=pkg.reason,
                evidence=evidence,
                attrs=attrs,
            )
        )
    notes = ["explicit installs include base-system packages chosen at installation time"]
    if not foreign_known:
        notes.append("foreign status unknown")
    out.coverage.append(Coverage("packages", counts, notes))


def _backup_resources(out: PacmanResult, packages: list[PackageInfo], queried: bool) -> None:
    counts = {status: 0 for status in BACKUP_STATUSES}
    counts["other"] = 0
    for pkg in packages:
        for path, status in pkg.backups:
            counts[status if status in counts else "other"] += 1
            if status == "unmodified":
                continue
            rule = classify(path)
            evidence = [f"owned by {pkg.name}; listed as a backup (config) file"]
            if status == "modified":
                classification = C.SELECTED
                evidence.append("checksum differs from the installed package's recorded checksum")
            elif status == "missing":
                classification = C.REVIEW
                evidence.append("package config file is absent (deleted?)")
            elif status == "unreadable":
                classification = C.UNKNOWN
                evidence.append("not readable without elevated privileges; modification unknown")
            else:
                classification = C.UNKNOWN
                evidence.append(f"pacman reported status [{status}]")
            # Rules may explain a modification away, but an unreadable file stays
            # "unknown" unless it is sensitive (and so should stay out of view anyway).
            overridable = {
                "modified": (C.SENSITIVE, C.MACHINE, C.GENERATED),
                "unreadable": (C.SENSITIVE,),
            }.get(status, ())
            if rule is not None and rule.classification in overridable:
                classification = rule.classification
                evidence.append(f"rule: {rule.reason}")
            out.resources.append(
                Resource(
                    kind="config-file",
                    id=path,
                    provider="pacman",
                    scope="system",
                    classification=classification,
                    status=status,
                    evidence=evidence,
                    attrs={"package": pkg.name, "package_version": pkg.version},
                )
            )
    notes = [
        "baseline: package database checksums (detects change, does not recover original content)",
        "owned /etc files not listed as backup files are not checked (pacman -Qkk not run)",
    ]
    if not queried:
        notes.append("pacman -Qii failed; nothing checked")
    out.coverage.append(Coverage("package-config", counts, notes))
