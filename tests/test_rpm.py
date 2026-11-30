"""Fedora provider tests. All output is synthetic, modelled on rpm 6 / dnf5 formats."""

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from conftest import touch
from sameish.inspection import inspect
from sameish.model import Classification as C
from sameish.providers import rpm
from sameish.providers.dnfhistory import command_verb, nevra_name, parse_history
from sameish.runner import CommandResult, FixtureRunner

T0 = datetime(2025, 10, 23, 4, 0, tzinfo=timezone.utc).timestamp()  # image build
T_INSTALL = datetime(2026, 2, 25, 18, 52, tzinfo=timezone.utc).timestamp()  # Anaconda
T_UPGRADE = datetime(2026, 2, 25, 18, 57, tzinfo=timezone.utc).timestamp()
T_USER = datetime(2026, 2, 25, 19, 10, tzinfo=timezone.utc).timestamp()
T_LATER = datetime(2026, 3, 10, 12, 0, tzinfo=timezone.utc).timestamp()

PACKAGES = "\n".join([
    "bash\tx86_64\t0:5.3.15-2.fc45\thttps://www.gnu.org/software/bash\tThe GNU Bourne Again shell",
    "kernel\tx86_64\t0:7.2.15-200.fc45\thttps://www.kernel.org/\tThe Linux kernel",
    "kernel-new\tx86_64\t0:7.3.1-200.fc45\thttps://www.kernel.org/\tThe Linux kernel",
    "plasma-desktop\tx86_64\t0:6.5.0-1.fc45\t(none)\tPlasma desktop",
    "glibc\ti686\t0:2.42-5.fc45\thttps://www.gnu.org/software/glibc/\tThe GNU libc libraries",
    "helix\tx86_64\t0:25.07-1.fc45\thttps://helix-editor.com\tA post-modern modal text editor",
    "ghostty\tx86_64\t0:1.2.3-2.fc45\thttps://ghostty.org\tFast terminal: GPU",
    "ql1100pdrv\ti386\t0:2.1.4-1\t(none)\tBrother driver",
    "libfoo\tx86_64\t0:1.0-1.fc45\t(none)\tA library",
    "gpg-pubkey\t(none)\t0:abc-def\t(none)\tgpg(key)",
]) + "\n"

PACKAGES_TOML = '''version = "1.0"

[packages]
"bash.x86_64" = {reason = "User"}
"kernel.x86_64" = {reason = "User"}
"kernel-new.x86_64" = {reason = "User"}
"helix.x86_64" = {reason = "User"}
"ghostty.x86_64" = {reason = "User"}
"ql1100pdrv.i386" = {reason = "External User"}
"libfoo.x86_64" = {reason = "Dependency"}
'''
# plasma-desktop and glibc.i686 have no recorded reason (image-build packages).

FILES = "\n".join([
    "setup\t/etc\tdrwxr-xr-x\t",
    "setup\t/etc/hosts\t-rw-r--r--\tc",
    "setup\t/etc/passwd\t-rw-r--r--\tc",
    "openssh-server\t/etc/ssh\tdrwxr-xr-x\t",
    "openssh-server\t/etc/ssh/sshd_config\t-rw-------\tc",
    "openssh-server\t/etc/ssh/sshd_config.d\tdrwx------\t",
    "printers\t/etc/printcap\t-rw-r--r--\tc",
    "livesys\t/etc/sysconfig\tdrwxr-xr-x\t",
    "livesys\t/etc/sysconfig/livesys\t-rw-r--r--\tc",
    "nft\t/etc/nftables\tdrwx------\t",
    "nft\t/etc/nftables/main.nft\t-rw-------\tc",
    "grub2-tools\t/etc/default\tdrwxr-xr-x\t",
    "grub2-tools\t/etc/default/grub\t-rw-r--r--\tc",
    "ghosty\t/etc/ghost.conf\t-rw-r--r--\tcg",
    "bash\t/usr/bin/bash\t-rwxr-xr-x\t",
]) + "\n"

VERIFY = "\n".join([
    "S.5....T.  c /etc/printcap",
    "..?......  c /etc/ssh/sshd_config",
    "missing   c /etc/nftables/main.nft (Permission denied)",
    "S.5....T.  c /etc/sysconfig/livesys",
    ".M.......  c /etc/default/grub",
    ".......T.  c /etc/hosts",
    "missing   c /etc/old.conf",
]) + "\n"


def tx(id_, start, desc, packages, user_id=1000):
    return {"id": id_, "start_time": start, "end_time": start + 60, "user_id": user_id,
            "description": desc, "packages": packages}


def pkg(nevra, action="Install", reason="Dependency", repo="fedora"):
    return {"nevra": nevra, "action": action, "reason": reason, "repository": repo}


HISTORY = [
    tx(1, T0, "dnf5 --config /kiwi_dnf5.config -y install bash kernel @kde-desktop", [
        pkg("bash-0:5.3-1.fc43.x86_64", reason="User"),
        pkg("kernel-0:7.0-1.fc43.x86_64", reason="User"),
        pkg("plasma-desktop-0:6.4-1.fc43.x86_64", reason="Group"),
        pkg("glibc-0:2.42-1.fc43.i686"),
    ], user_id=0),
    tx(2, T_UPGRADE, "dnf upgrade", [
        pkg("kernel-new-0:7.3.1-200.fc45.x86_64", reason="User", repo="updates"),
        pkg("bash-0:5.3.15-2.fc45.x86_64", action="Upgrade", reason="User", repo="updates"),
    ]),
    tx(3, T_USER, "dnf install helix ghostty", [
        pkg("helix-0:25.07-1.fc45.x86_64", reason="User"),
        pkg("ghostty-0:1.2.3-2.fc45.x86_64", reason="User", repo="terra"),
        pkg("libfoo-0:1.0-1.fc45.x86_64"),
    ]),
    tx(4, T_LATER, "dnf install ./ql1100pdrv-2.1.4-1.i386.rpm", [
        pkg("ql1100pdrv-0:2.1.4-1.i386", reason="External User", repo="@commandline"),
    ]),
]


def results():
    def ok(argv, out, rc=0):
        return CommandResult(tuple(argv), rc, out, "")
    hist_list = json.dumps([{"id": t["id"]} for t in HISTORY])
    return {
        ("rpm", "-qa", "--qf", rpm.QF_PACKAGES): ok(("rpm", "-qa", "--qf", rpm.QF_PACKAGES), PACKAGES),
        ("rpm", "-qa", "--qf", rpm.QF_FILES): ok(("rpm", "-qa", "--qf", rpm.QF_FILES), FILES),
        ("rpm", "-Va", "--configfiles"): ok(("rpm", "-Va", "--configfiles"), VERIFY, rc=1),
        ("dnf", "history", "list", "--json"): ok(("dnf", "history", "list", "--json"), hist_list),
        ("dnf", "history", "info", "1..4", "--json"): ok(
            ("dnf", "history", "info", "1..4", "--json"), json.dumps(list(reversed(HISTORY)))),
    }


@pytest.fixture
def fedora_root(tmp_path: Path) -> Path:
    root = tmp_path / "root"
    etc = root / "etc"
    etc.mkdir(parents=True)
    (etc / "os-release").write_text('NAME="Fedora Linux"\nID=fedora\nVERSION_ID=45\n')
    for rel in ("hosts", "passwd", "printcap", "ssh/sshd_config", "sysconfig/livesys", "default/grub"):
        (etc / rel).parent.mkdir(parents=True, exist_ok=True)
        (etc / rel).write_text("x\n")
    (etc / "sysconfig" / "anaconda").write_text("[General]\n")  # written by the installer
    (etc / "yum.repos.d").mkdir()
    (etc / "yum.repos.d" / "terra.repo").write_text("[terra]\n")  # added later by the user
    toml = root / rpm.PACKAGES_TOML
    toml.parent.mkdir(parents=True)
    toml.write_text(PACKAGES_TOML)
    logs = root / "var" / "log" / "anaconda"
    logs.mkdir(parents=True)
    (logs / "anaconda.log").write_text("log")

    iso = lambda ts: datetime.fromtimestamp(ts, timezone.utc).isoformat()  # noqa: E731
    touch(logs / "anaconda.log", iso(T_INSTALL))
    touch(logs, iso(T_INSTALL))
    touch(etc / "sysconfig" / "anaconda", iso(T_INSTALL - 30))
    touch(etc / "sysconfig" / "livesys", iso(T_INSTALL - 60))
    touch(etc / "printcap", iso(T_LATER + 86400))
    touch(etc / "yum.repos.d" / "terra.repo", iso(T_USER - 120))
    touch(etc / "yum.repos.d", iso(T_USER - 120))
    return root


def run(root):
    return inspect(FixtureRunner(results(), tools={"rpm", "dnf"}), root=root, machine="x86_64")


def by_id(inv):
    return {r.id: r for r in inv.resources}


def test_parsers():
    assert nevra_name("python3-foo-bar-0:1.0-1.fc43.noarch") == "python3-foo-bar"
    assert command_verb("dnf --setopt=x=y -y install foo") == "install"
    assert command_verb("dnf5 --config /kiwi.conf -y install foo") == "install"
    assert command_verb("dnf upgrade --refresh") == "upgrade"
    files, dirs, config, owner = rpm.parse_files(FILES)
    assert "/etc/ssh/" in dirs and "/etc/" in dirs
    assert config["/etc/ssh/sshd_config"] == "openssh-server"
    assert "/etc/ghost.conf" not in config  # ghost files are not verified
    assert "/usr/bin/bash" not in files
    assert ("missing", "/etc/nftables/main.nft", "Permission denied") in rpm.parse_verify(VERIFY)


def test_packages_and_provenance(fedora_root):
    rs = by_id(run(fedora_root))
    assert rs["helix"].classification == C.SELECTED
    assert rs["ghostty"].attrs["repository"] == "terra" and rs["ghostty"].attrs["foreign"] is True
    assert rs["ql1100pdrv.i386"].classification == C.SELECTED
    assert rs["ql1100pdrv.i386"].attrs["repository"] == "@commandline"
    assert rs["bash"].classification == C.BASELINE  # image build, never requested later
    assert rs["kernel-new"].classification != C.SELECTED  # installed by `dnf upgrade`, not requested
    assert rs["plasma-desktop"].classification == C.BASELINE  # no reason recorded; installer put it there
    assert rs["glibc.i686"].classification == C.BASELINE
    assert "libfoo" not in rs  # plain dependency
    assert "gpg-pubkey" not in rs


def test_config_verification(fedora_root):
    rs = by_id(run(fedora_root))
    assert rs["/etc/printcap"].classification == C.SELECTED
    assert rs["/etc/printcap"].attrs["package"] == "printers"
    assert rs["/etc/ssh/sshd_config"].classification == C.UNKNOWN  # '?' digest: unreadable
    assert rs["/etc/nftables/main.nft"].classification == C.UNKNOWN  # missing (Permission denied)
    assert rs["/etc/old.conf"].classification == C.REVIEW  # truly missing
    assert rs["/etc/default/grub"].status == "metadata-changed"
    assert "/etc/hosts" not in rs  # only the timestamp differs
    # Modified before installation finished: a live-image leftover, not a user change.
    assert rs["/etc/sysconfig/livesys"].classification == C.BASELINE


def test_installer_files_and_user_files(fedora_root):
    rs = by_id(run(fedora_root))
    assert rs["/etc/sysconfig/anaconda"].classification == C.BASELINE
    assert rs["/etc/yum.repos.d"].classification == C.CANDIDATE


def test_rpm_ostree_not_supported(fedora_root):
    (fedora_root / "run").mkdir()
    (fedora_root / "run" / "ostree-booted").write_text("")
    inv = run(fedora_root)
    assert any("rpm-ostree" in w for w in inv.warnings)
    assert not any(r.kind == "package" for r in inv.resources)


def test_history_installer_detection():
    h, repos = parse_history(json.dumps(HISTORY))
    assert [c.installer for c in h.commands] == [True, False, False, False]
    assert h.commands[1].targets == []  # `dnf upgrade` requests nothing
    assert h.commands[2].targets == ["helix", "ghostty"]
    assert repos["ghostty"] == "terra" and repos["bash"] == "updates"
