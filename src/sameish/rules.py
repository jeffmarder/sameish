"""Curated path rules for system configuration.

The design avoids maintained package-mapping databases, but some local
knowledge is unavoidable to keep `inspect` readable: which files are
generated state, machine identity, or secrets. Rules only reclassify; they
never hide a resource from JSON output.

Pattern forms:
  "/etc/foo"     exact path
  "/etc/foo/"    the directory itself and everything below it
  "/etc/foo-*"   fnmatch glob against the full path
"""

from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase

from .model import Classification

C = Classification


@dataclass(frozen=True)
class Rule:
    pattern: str
    classification: Classification
    reason: str

    def matches(self, path: str, is_dir: bool = False) -> bool:
        p = self.pattern
        if p.endswith("/"):
            candidate = path + "/" if is_dir else path
            if any(ch in p for ch in "*?["):
                return fnmatchcase(candidate, p + "*")
            return candidate.startswith(p)
        if any(ch in p for ch in "*?["):
            return fnmatchcase(path, p)
        return path == p


# Order matters: first match wins, so put SENSITIVE before broader rules.
ETC_RULES: tuple[Rule, ...] = (
    # Secrets and credentials: never read, never export.
    Rule("/etc/shadow", C.SENSITIVE, "password hashes"),
    Rule("/etc/gshadow", C.SENSITIVE, "group password hashes"),
    Rule("/etc/shadow-", C.SENSITIVE, "password hash backup"),
    Rule("/etc/gshadow-", C.SENSITIVE, "group password hash backup"),
    Rule("/etc/ssh/ssh_host_*", C.SENSITIVE, "SSH host key (machine identity)"),
    Rule("/etc/NetworkManager/system-connections/", C.SENSITIVE, "network credentials"),
    Rule("/etc/wireguard/", C.SENSITIVE, "VPN keys"),
    Rule("/etc/iwd/", C.SENSITIVE, "Wi-Fi credentials"),
    Rule("/etc/cryptsetup-keys.d/", C.SENSITIVE, "disk encryption keys"),
    Rule("/etc/brlapi.key", C.SENSITIVE, "authentication key"),
    Rule("/etc/sudoers", C.SENSITIVE, "privilege policy (root-only)"),
    Rule("/etc/mullvad-vpn/", C.SENSITIVE, "VPN account and device state"),
    # Machine identity and hardware layout: expected to differ.
    Rule("/etc/machine-id", C.MACHINE, "machine identity"),
    Rule("/etc/hostname", C.MACHINE, "machine identity"),
    Rule("/etc/fstab", C.MACHINE, "filesystem layout is hardware-specific"),
    Rule("/etc/crypttab", C.MACHINE, "disk layout is hardware-specific"),
    Rule("/etc/adjtime", C.MACHINE, "hardware clock state"),
    Rule("/etc/passwd", C.MACHINE, "local accounts (account changes need their own model)"),
    Rule("/etc/group", C.MACHINE, "local groups (membership changes need their own model)"),
    Rule("/etc/subuid", C.MACHINE, "local account id ranges"),
    Rule("/etc/subgid", C.MACHINE, "local account id ranges"),
    Rule("/etc/nvme/", C.MACHINE, "NVMe host identifiers"),
    Rule("/etc/machine-info", C.MACHINE, "machine identity"),
    # Generated state: produced by tools, not preferences.
    Rule("/etc/passwd-", C.GENERATED, "shadow-utils backup"),
    Rule("/etc/group-", C.GENERATED, "shadow-utils backup"),
    Rule("/etc/subuid-", C.GENERATED, "shadow-utils backup"),
    Rule("/etc/subgid-", C.GENERATED, "shadow-utils backup"),
    Rule("/etc/cups/*.O", C.GENERATED, "CUPS automatic backup"),
    Rule("/etc/cups/subscriptions.conf", C.GENERATED, "CUPS runtime state"),
    Rule("/etc/.pwd.lock", C.GENERATED, "account database lock"),
    Rule("/etc/ld.so.cache", C.GENERATED, "linker cache"),
    Rule("/etc/pacman.d/gnupg/", C.GENERATED, "pacman keyring (pacman-key)"),
    Rule("/etc/ssl/certs/", C.GENERATED, "CA bundle (update-ca-trust)"),
    Rule("/etc/ca-certificates/extracted/", C.GENERATED, "CA bundle (update-ca-trust)"),
    Rule("/etc/udev/hwdb.bin", C.GENERATED, "udev hardware database"),
    Rule("/etc/xml/catalog", C.GENERATED, "XML catalog"),
    Rule("/etc/resolv.conf", C.GENERATED, "usually managed by a network service"),
    Rule("/etc/lvm/archive/", C.GENERATED, "LVM metadata backups"),
    Rule("/etc/lvm/backup/", C.GENERATED, "LVM metadata backups"),
    Rule("/etc/.updated", C.GENERATED, "systemd update marker"),
    Rule("/etc/mkinitcpio.d/*.preset", C.GENERATED, "kernel preset (written per installed kernel)"),
    Rule("/etc/systemd/system.control/", C.GENERATED, "runtime unit properties (systemctl set-property)"),
    Rule("/etc/pki/ca-trust/extracted/", C.GENERATED, "CA bundle (update-ca-trust)"),
    Rule("/etc/selinux/targeted/active/", C.GENERATED, "compiled SELinux policy store"),
    Rule("/etc/alternatives/", C.GENERATED, "alternatives symlinks (managed by alternatives)"),
)

# Directory names never descended into anywhere under a scanned root.
SKIP_DIR_NAMES: frozenset[str] = frozenset({".snapshots", ".git", "timeshift", "timeshift-btrfs"})


def classify(path: str, is_dir: bool = False, rules: tuple[Rule, ...] = ETC_RULES) -> Rule | None:
    for rule in rules:
        if rule.matches(path, is_dir):
            return rule
    return None
