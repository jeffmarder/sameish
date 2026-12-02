"""Operating system detection from os-release."""

from __future__ import annotations

import shlex
from pathlib import Path


def parse_os_release(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, raw = line.partition("=")
        try:
            parts = shlex.split(raw)
        except ValueError:
            continue
        fields[key.strip()] = parts[0] if parts else ""
    return fields


def read_os_release(root: Path) -> dict[str, str] | None:
    for rel in ("etc/os-release", "usr/lib/os-release"):
        try:
            return parse_os_release((root / rel).read_text(errors="replace"))
        except OSError:
            continue
    return None


def family(os_release: dict[str, str] | None) -> str:
    """The package family a machine belongs to: "arch", "fedora", "gentoo", or "other"."""
    if not os_release:
        return "other"
    if is_arch_like(os_release):
        return "arch"
    if is_fedora_like(os_release):
        return "fedora"
    return "gentoo" if is_gentoo_like(os_release) else "other"


def is_arch_like(os_release: dict[str, str]) -> bool:
    ids = {os_release.get("ID", "")} | set(os_release.get("ID_LIKE", "").split())
    return "arch" in ids


def is_gentoo_like(os_release: dict[str, str]) -> bool:
    ids = {os_release.get("ID", "")} | set(os_release.get("ID_LIKE", "").split())
    return "gentoo" in ids


def is_fedora_like(os_release: dict[str, str]) -> bool:
    ids = {os_release.get("ID", "")} | set(os_release.get("ID_LIKE", "").split())
    return bool(ids & {"fedora", "rhel", "centos"})
