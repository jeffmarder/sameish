"""Read-only rpm/dnf5 provider: package selection and package-owned /etc state.

Commands used (all read-only, run with LC_ALL=C):
  rpm -qa --qf ...                    installed packages with version, URL, summary
  rpm -qa --qf '[...FILENAMES...]'    owned paths with type and config flag
  rpm -Va --configfiles               config files that differ from the package
  dnf history list/info --json        transaction history (see dnfhistory.py)
Files read: /usr/lib/sysimage/libdnf5/packages.toml (install reasons).
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from ..model import Classification, Coverage, Resource
from ..rules import classify
from ..runner import Runner
from . import finish_index, index_path, mark_distro_specific
from .pacman import PacmanResult as ProviderResult
from .pacman import _failure

C = Classification

PACKAGES_TOML = "usr/lib/sysimage/libdnf5/packages.toml"
PRIMARY_ARCHES = {"noarch", "x86_64", "aarch64", "ppc64le", "s390x", "riscv64"}
DISTRO_REPOS = {
    "fedora", "updates", "updates-testing", "fedora-cisco-openh264", "anaconda", "@System",
}

QF_PACKAGES = "%{NAME}\\t%{ARCH}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\t%{URL}\\t%{SUMMARY}\\n"
QF_REQUIRES = "%{NAME}\\t[%{REQUIRENAME},]\\n"
QF_FILES = "[%{=NAME}\\t%{FILENAMES}\\t%{FILEMODES:perms}\\t%{FILEFLAGS:fflags}\\n]"

_VERIFY = re.compile(r"^(missing|[.?SM5DLUGTP]{9})\s+([cdglr]?)\s*(/.*?)(?: \(([^)]*)\))?$")


def parse_packages(text: str) -> list[dict[str, str]]:
    out = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 5 or not parts[0] or parts[0] == "gpg-pubkey":
            continue
        out.append({"name": parts[0], "arch": parts[1], "version": parts[2],
                    "url": "" if parts[3] == "(none)" else parts[3], "summary": "\t".join(parts[4:])})
    return out


def parse_reasons(text: str) -> dict[str, str]:
    """packages.toml -> {"name.arch": reason}."""
    data = tomllib.loads(text)
    pkgs = data.get("packages", {})
    return {k: v.get("reason", "") for k, v in pkgs.items() if isinstance(v, dict)}


def parse_files(text: str, prefix: str = "/etc/", index: dict | None = None
                ) -> tuple[set[str], set[str], dict[str, str], dict[str, str]]:
    """Return (owned files, owned dirs with '/', config file -> package, owned path -> package).

    With index, also record each package's executables and desktop app ids."""
    files: set[str] = set()
    dirs: set[str] = set()
    config: dict[str, str] = {}
    owner: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) != 4:
            continue
        pkg, path, perms, flags = parts
        if index is not None and not perms.startswith("d"):
            index_path(index, pkg, path)
        if not path.startswith(prefix):
            continue
        owner.setdefault(path, pkg)
        if perms.startswith("d"):
            dirs.add(path.rstrip("/") + "/")
        else:
            files.add(path)
            if "c" in flags and "g" not in flags:
                config.setdefault(path, pkg)
    if prefix.endswith("/"):
        dirs.add(prefix)
    return files, dirs, config, owner


def parse_verify(text: str) -> list[tuple[str, str, str | None]]:
    """rpm -V lines -> [(flags or 'missing', path, note)]."""
    out = []
    for line in text.splitlines():
        m = _VERIFY.match(line.rstrip())
        if m:
            out.append((m.group(1), m.group(3), m.group(4)))
    return out


def collect(runner: Runner, root: Path) -> tuple[ProviderResult, dict[str, str] | None]:
    """Returns the provider result and install reasons ({"name.arch": reason}, or None if unknown)."""
    out = ProviderResult()

    qa = runner.run(["rpm", "-qa", "--qf", QF_PACKAGES])
    packages = parse_packages(qa.stdout) if qa.ok else []
    if not qa.ok:
        out.warnings.append(_failure(qa) + "; packages not inventoried")

    reasons: dict[str, str] | None
    try:
        reasons = parse_reasons((root / PACKAGES_TOML).read_text())
    except (OSError, ValueError) as exc:
        reasons = None
        out.warnings.append(f"/{PACKAGES_TOML} unreadable ({exc}); install reasons unknown")

    _package_resources(out, packages, reasons)

    files = runner.run(["rpm", "-qa", "--qf", QF_FILES])
    config: dict[str, str] = {}
    owner: dict[str, str] = {}
    index: dict = {}
    if files.ok:
        out.owned_files, out.owned_dirs, config, owner = parse_files(files.stdout, index=index)
        out.ownership_known = True
    else:
        out.warnings.append(_failure(files) + "; /etc file ownership unknown")

    out.package_index = finish_index(index, {p["name"]: p["url"] for p in packages})
    chosen = sorted({r.attrs.get("name") or r.id for r in out.resources
                     if r.kind == "package" and r.status == "explicit"})
    depends: dict[str, list[str]] = {}
    if chosen:
        req = runner.run(["rpm", "-q", "--qf", QF_REQUIRES, "--", *chosen])
        for line in req.stdout.splitlines():
            name, _, reqs = line.partition("\t")
            depends[name] = [x.split(" ")[0] for x in reqs.split(",") if x]
    mark_distro_specific(out.resources, "fedora", out.package_index, depends)

    verify = runner.run(["rpm", "-Va", "--configfiles"])
    # rpm -V exits 1 when any file differs; that is the normal case.
    if verify.returncode in (0, 1) and (verify.stdout or verify.returncode == 0):
        _config_resources(out, parse_verify(verify.stdout), config, owner,
                          {p["name"]: p["version"] for p in packages})
    else:
        out.warnings.append(_failure(verify) + "; package config changes not checked")
    return out, reasons


def _package_resources(out: ProviderResult, packages: list[dict[str, str]], reasons: dict[str, str] | None) -> None:
    counts = {"installed": len(packages), "explicit": 0, "dependency": 0, "unknown_reason": 0}
    seen: set[str] = set()
    for p in packages:
        key = f"{p['name']}.{p['arch']}"
        reason = (reasons or {}).get(key, "")
        if reason in ("User", "External User"):
            counts["explicit"] += 1
        elif reason in ("Dependency", "Weak Dependency", "Group"):
            counts["dependency"] += 1
            continue
        else:
            counts["unknown_reason"] += 1
        ident = p["name"] if p["arch"] in PRIMARY_ARCHES else key
        if ident in seen:
            continue
        seen.add(ident)
        if reason in ("User", "External User"):
            classification, status = C.SELECTED, "explicit"
            evidence = ["dnf install reason: user"]
            if reason == "External User":
                evidence = ["installed outside dnf (e.g. rpm -i); dnf reason: external user"]
        else:
            classification, status = C.UNKNOWN, "unknown"
            evidence = ["install reason not recorded by dnf"]
        out.resources.append(Resource(
            kind="package", id=ident, provider="rpm", scope="system", classification=classification,
            status=status, evidence=evidence,
            attrs={"version": p["version"], "url": p["url"], "description": p["summary"], "arch": p["arch"],
                   "reason": reason or None, "name": p["name"]},
        ))
    notes = []
    if reasons is None:
        notes.append("install reasons unavailable; every package listed as unknown")
    out.coverage.append(Coverage("packages", counts, notes))


def _config_resources(out: ProviderResult, verify: list[tuple[str, str, str | None]],
                      config: dict[str, str], owner: dict[str, str], versions: dict[str, str]) -> None:
    counts = {"modified": 0, "metadata_changed": 0, "unreadable": 0, "missing": 0, "checked": len(config)}
    for flags, path, note in verify:
        pkg = config.get(path) or owner.get(path) or "?"
        evidence = [f"owned by {pkg}; marked as a config file"]
        if flags == "missing":
            if note and "Permission denied" in note:
                status, classification = "unreadable", C.UNKNOWN
                evidence.append("not readable without elevated privileges; modification unknown")
            else:
                status, classification = "missing", C.REVIEW
                evidence.append("package config file is absent (deleted?)")
        elif "S" in flags or "5" in flags:
            status, classification = "modified", C.SELECTED
            evidence.append("content differs from the installed package (rpm -V)")
        elif "?" in flags:
            status, classification = "unreadable", C.UNKNOWN
            evidence.append("not readable without elevated privileges; modification unknown")
        elif any(f in flags for f in "MUG"):
            status, classification = "metadata-changed", C.CANDIDATE
            evidence.append("permissions or ownership differ from the package; content unchanged")
        else:
            continue  # only timestamps or other non-content attributes differ
        counts[status.replace("-", "_")] += 1
        rule = classify(path)
        overridable = {"modified": (C.SENSITIVE, C.MACHINE, C.GENERATED),
                       "metadata-changed": (C.SENSITIVE, C.MACHINE, C.GENERATED),
                       "unreadable": (C.SENSITIVE,)}.get(status, ())
        if rule is not None and rule.classification in overridable:
            classification = rule.classification
            evidence.append(f"rule: {rule.reason}")
        out.resources.append(Resource(
            kind="config-file", id=path, provider="rpm", scope="system", classification=classification,
            status=status, evidence=evidence, attrs={"package": pkg, "package_version": versions.get(pkg, "")},
        ))
    out.coverage.append(Coverage("package-config", counts, [
        "baseline: rpm -V against the installed package (detects change, does not recover original content)",
    ]))
