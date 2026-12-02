"""`sameish inspect`: what makes this machine distinctive, read-only."""

from __future__ import annotations

import hashlib
import json
import platform
from pathlib import Path

from . import __version__
from .etcscan import scan_etc
from .homescan import scan_home
from .model import Coverage, Inventory
from .osinfo import is_arch_like, is_fedora_like, is_gentoo_like, read_os_release
from .provenance import apply_file_provenance, apply_package_provenance, package_events, read_installer_selections
from .providers import dconf, flatpak, pacman, portage, rpm
from .providers.dnfhistory import anaconda_install_end, parse_history
from .providers.pacmanlog import parse_log
from .runner import Runner

NOT_YET = [
    "systemd services beyond enablement links in /etc (runtime state, presets, masks)",
    "hardware and environment facts",
    "home: files below the first level of the config directory, ~/.local (except ~/.local/bin) "
    "and Flatpak app data",
    "software installed by other tools (cargo, pipx, npm, uv tool, mise)",
    "Arch: owned /etc files outside package backup lists (pacman -Qkk not run)",
]


def machine_key(root: Path) -> str | None:
    """Stable, app-specific peer identity derived from /etc/machine-id (the raw id is not exposed)."""
    try:
        mid = (root / "etc/machine-id").read_text().strip()
    except OSError:
        return None
    if not mid:
        return None
    return hashlib.sha256(f"sameish-peer:{mid}".encode()).hexdigest()[:24]


def inspect(
    runner: Runner, root: Path = Path("/"), machine: str | None = None, home: Path | None = None
) -> Inventory:
    os_release = read_os_release(root)
    host = {
        "os": {k: os_release.get(k, "") for k in ("ID", "ID_LIKE", "NAME", "VERSION_ID")}
        if os_release
        else None,
        "architecture": machine or platform.machine(),
        "hostname": platform.node() if machine is None else "fixture",
        "machine_key": machine_key(root),
    }
    inv = Inventory(host=host, generator=f"sameish {__version__}")

    if os_release is None:
        inv.warnings.append("os-release not found; operating system unknown")
    if os_release and is_arch_like(os_release):
        if runner.which("pacman") is None:
            inv.warnings.append("Arch-like OS but pacman not found; packages and /etc not inventoried")
        else:
            _inspect_arch(inv, runner, root)
    elif os_release and is_fedora_like(os_release):
        if (root / "run/ostree-booted").exists():
            inv.warnings.append("rpm-ostree (image-based) systems are not supported yet; packages and /etc not inventoried")
        elif runner.which("rpm") is None:
            inv.warnings.append("Fedora-like OS but rpm not found; packages and /etc not inventoried")
        else:
            _inspect_rpm(inv, runner, root)
    elif os_release and is_gentoo_like(os_release):
        _inspect_gentoo(inv, root)
    else:
        inv.warnings.append("no package provider for this OS yet (Arch, Fedora and Gentoo only); "
                            "packages and /etc not inventoried")

    fp = flatpak.collect(runner)
    inv.resources.extend(fp.resources)
    inv.warnings.extend(fp.warnings)
    if fp.coverage is not None:
        inv.coverage.append(fp.coverage)

    if home is not None:
        dc = dconf.collect(runner)
        inv.resources.extend(dc.resources)
        inv.warnings.extend(dc.warnings)
        if dc.coverage is not None:
            inv.coverage.append(dc.coverage)

    if home is not None:
        hs = scan_home(home, root)
        inv.resources.extend(hs.resources)
        inv.coverage.append(hs.coverage)

    inv.coverage.append(Coverage("not-yet-inspected", notes=NOT_YET))
    return inv


def _inspect_arch(inv: Inventory, runner: Runner, root: Path) -> None:
    result = pacman.collect(runner)
    inv.package_index = result.package_index
    inv.resources.extend(result.resources)
    inv.coverage.extend(result.coverage)
    inv.warnings.extend(result.warnings)

    if result.ownership_known:
        scan = scan_etc(root, result.owned_files, result.owned_dirs)
        inv.resources.extend(scan.resources)
        inv.coverage.append(scan.coverage)
    else:
        inv.warnings.append("/etc scan skipped: without package ownership every file looks unowned")

    log_path = root / "var/log/pacman.log"
    try:
        history = parse_log(log_path.read_text(errors="replace"))
    except OSError as exc:
        inv.warnings.append(
            f"pacman.log unreadable ({exc.strerror}); cannot tell installer choices from yours"
        )
    else:
        selected, problem = read_installer_selections(root)
        if problem:
            inv.warnings.append(problem)
        inv.coverage.append(apply_package_provenance(inv.resources, history, selected))
        if history.starts_with_installation:
            for cov in inv.coverage:
                if cov.area == "packages":
                    cov.notes = [n for n in cov.notes if not n.startswith("explicit installs include")]
        inv.coverage.append(apply_file_provenance(inv.resources, history, root))
        inv.history = package_events(history)


def _inspect_gentoo(inv: Inventory, root: Path) -> None:
    result = portage.collect(root)
    inv.package_index = result.package_index
    inv.resources.extend(result.resources)
    inv.coverage.extend(result.coverage)
    inv.warnings.extend(result.warnings)
    if result.ownership_known:
        scan = scan_etc(root, result.owned_files, result.owned_dirs)
        inv.resources.extend(scan.resources)
        inv.coverage.append(scan.coverage)
    # No package history yet: /var/log/emerge.log is usually readable by the portage group only,
    # and the world set already says which packages you chose.


def _inspect_rpm(inv: Inventory, runner: Runner, root: Path) -> None:
    result, _reasons = rpm.collect(runner, root)
    inv.package_index = result.package_index
    inv.resources.extend(result.resources)
    inv.coverage.extend(result.coverage)
    inv.warnings.extend(result.warnings)

    if result.ownership_known:
        scan = scan_etc(root, result.owned_files, result.owned_dirs)
        inv.resources.extend(scan.resources)
        inv.coverage.append(scan.coverage)
    else:
        inv.warnings.append("/etc scan skipped: without package ownership every file looks unowned")

    history = _dnf_history(inv, runner)
    if history is None:
        return
    history, repos = history
    history.install_end = anaconda_install_end(root, history)
    for r in inv.resources:
        if r.kind == "package" and r.provider == "rpm":
            repo = repos.get(r.attrs.get("name") or r.id)
            if repo:
                r.attrs["repository"] = repo
                r.attrs["foreign"] = repo not in rpm.DISTRO_REPOS
                if r.attrs["foreign"]:
                    r.evidence.append(f"installed from a non-distribution repository: {repo}")
    inv.coverage.append(apply_package_provenance(inv.resources, history))
    inv.coverage.append(apply_file_provenance(inv.resources, history, root))
    inv.history = package_events(history)


def _dnf_history(inv: Inventory, runner: Runner):
    if runner.which("dnf") is None:
        inv.warnings.append("dnf not found; cannot tell installer choices from yours")
        return None
    listing = runner.run(["dnf", "history", "list", "--json"])
    try:
        ids = [t["id"] for t in json.loads(listing.stdout) if isinstance(t, dict) and isinstance(t.get("id"), int)]
    except (ValueError, TypeError, KeyError):
        ids = []
    if not listing.ok or not ids:
        inv.warnings.append("dnf history unavailable; cannot tell installer choices from yours")
        return None
    info = runner.run(["dnf", "history", "info", f"{min(ids)}..{max(ids)}", "--json"])
    try:
        if not info.ok:
            raise ValueError(info.error or info.stderr.strip() or f"exit {info.returncode}")
        return parse_history(info.stdout)
    except ValueError as exc:
        inv.warnings.append(f"dnf history unreadable ({exc}); cannot tell installer choices from yours")
        return None
