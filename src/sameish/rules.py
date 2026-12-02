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
    Rule("/etc/libvirt/secrets/", C.SENSITIVE, "VM secrets"),
    Rule("/etc/cups/ssl/", C.SENSITIVE, "printer server keys"),
    Rule("/etc/ppp/*secrets", C.SENSITIVE, "dial-up credentials"),
    Rule("/etc/ipsec.secrets", C.SENSITIVE, "VPN credentials"),
    Rule("/etc/samba/private/", C.SENSITIVE, "Samba password database"),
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
    # Gentoo: rewritten by other packages' install scripts (sgml-catalog-r1 eclass, DocBook ebuilds).
    Rule("/etc/sgml/catalog", C.GENERATED, "SGML catalog rebuilt when DocBook packages are installed"),
    Rule("/etc/sgml/sgml-docbook.cat", C.GENERATED, "SGML catalog rebuilt when DocBook packages are installed"),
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


# The parts of /etc people actually configure: a snapshot captures your changes here and only lists the
# rest by name. Patterns are fnmatch globs ("*" also crosses "/"); secrets are excluded by ETC_RULES first.
ETC_CONFIGURED: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Network and DNS", ("/etc/hosts", "/etc/resolv.conf", "/etc/nsswitch.conf", "/etc/systemd/resolved.conf*",
                         "/etc/systemd/network/*", "/etc/systemd/networkd.conf*", "/etc/NetworkManager/*",
                         "/etc/dnsmasq.conf", "/etc/dnsmasq.d/*", "/etc/avahi/*", "/etc/hosts.allow",
                         "/etc/hosts.deny", "/etc/hostname")),
    ("Printers", ("/etc/cups/*", "/etc/printcap", "/etc/sane.d/*")),
    ("Snapshots (snapper)", ("/etc/snapper/*", "/etc/conf.d/snapper")),
    ("Package manager", ("/etc/pacman.conf", "/etc/pacman.d/*", "/etc/makepkg.conf", "/etc/makepkg.conf.d/*",
                         "/etc/paru.conf", "/etc/xdg/reflector/*", "/etc/dnf/*", "/etc/yum.repos.d/*",
                         "/etc/flatpak/*")),
    ("Boot and kernel", ("/etc/mkinitcpio.conf", "/etc/mkinitcpio.conf.d/*", "/etc/mkinitcpio.d/*",
                         "/etc/default/grub", "/etc/grub.d/*", "/etc/kernel/*", "/etc/dracut.conf",
                         "/etc/dracut.conf.d/*", "/etc/sysctl.conf", "/etc/sysctl.d/*")),
    ("systemd", ("/etc/systemd/*.conf", "/etc/systemd/*.conf.d/*", "/etc/systemd/system/*", "/etc/systemd/user/*")),
    ("Hardware and drivers", ("/etc/modprobe.d/*", "/etc/modules-load.d/*", "/etc/udev/rules.d/*",
                              "/etc/X11/xorg.conf", "/etc/X11/xorg.conf.d/*", "/etc/tlp.conf", "/etc/tlp.d/*",
                              "/etc/bluetooth/*", "/etc/pipewire/*", "/etc/wireplumber/*")),
    ("Locale and console", ("/etc/locale.conf", "/etc/locale.gen", "/etc/vconsole.conf", "/etc/localtime",
                            "/etc/environment")),
    ("Login and desktop", ("/etc/sddm.conf", "/etc/sddm.conf.d/*", "/etc/gdm/*", "/etc/lightdm/*",
                           "/etc/profile.d/*", "/etc/zsh/*", "/etc/bash.bashrc", "/etc/security/limits.d/*",
                           "/etc/polkit-1/rules.d/*", "/etc/sudoers.d/*")),
    ("Firewall and SSH server", ("/etc/firewalld/*", "/etc/nftables.conf", "/etc/ufw/*", "/etc/ssh/sshd_config",
                                 "/etc/ssh/sshd_config.d/*", "/etc/ssh/ssh_config", "/etc/ssh/ssh_config.d/*")),
    ("Mounts and shares", ("/etc/fstab", "/etc/crypttab", "/etc/exports", "/etc/exports.d/*", "/etc/samba/*",
                           "/etc/auto.*")),
    ("Scheduled jobs", ("/etc/crontab", "/etc/cron.d/*", "/etc/anacrontab")),
    ("Containers and VMs", ("/etc/containers/*", "/etc/docker/daemon.json", "/etc/libvirt/*")),
)


def etc_category(path: str) -> str | None:
    """Which commonly configured part of /etc a path belongs to, if any."""
    from fnmatch import fnmatchcase

    for category, patterns in ETC_CONFIGURED:
        if any(fnmatchcase(path, p) for p in patterns):
            return category
    return None


def etc_may_hold_configured(directory: str) -> bool:
    """Whether a directory could contain a commonly configured file (so it's worth reading)."""
    d = directory.rstrip("/") + "/"
    below = any(p.split("*", 1)[0].startswith(d) for _, patterns in ETC_CONFIGURED for p in patterns)
    return below or etc_category(d + "x") is not None
