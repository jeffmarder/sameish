"""`sameish inspect`: what makes this machine distinctive, read-only."""

from __future__ import annotations

import platform
from pathlib import Path

from . import __version__
from .etcscan import scan_etc
from .model import Coverage, Inventory
from .osinfo import is_arch_like, read_os_release
from .provenance import apply_file_provenance, apply_package_provenance
from .providers import pacman
from .providers.pacmanlog import parse_log
from .runner import Runner

NOT_YET = [
    "systemd services beyond enablement links in /etc (runtime state, presets, masks)",
    "hardware and environment facts",
    "home configuration",
    "owned /etc files outside package backup lists",
]


def inspect(runner: Runner, root: Path = Path("/"), machine: str | None = None) -> Inventory:
    os_release = read_os_release(root)
    host = {
        "os": {k: os_release.get(k, "") for k in ("ID", "ID_LIKE", "NAME", "VERSION_ID")}
        if os_release
        else None,
        "architecture": machine or platform.machine(),
    }
    inv = Inventory(host=host, generator=f"sameish {__version__}")

    if os_release is None:
        inv.warnings.append("os-release not found; operating system unknown")
    if not (os_release and is_arch_like(os_release)):
        inv.warnings.append("no supported provider for this OS yet (Arch only); nothing inventoried")
        inv.coverage.append(Coverage("not-yet-inspected", notes=NOT_YET))
        return inv
    if runner.which("pacman") is None:
        inv.warnings.append("Arch-like OS but pacman not found; packages not inventoried")
        inv.coverage.append(Coverage("not-yet-inspected", notes=NOT_YET))
        return inv

    result = pacman.collect(runner)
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
        inv.coverage.append(apply_package_provenance(inv.resources, history))
        if history.starts_with_installation:
            for cov in inv.coverage:
                if cov.area == "packages":
                    cov.notes = [n for n in cov.notes if not n.startswith("explicit installs include")]
        inv.coverage.append(apply_file_provenance(inv.resources, history, root))

    inv.coverage.append(Coverage("not-yet-inspected", notes=NOT_YET))
    return inv
