from datetime import datetime

from sameish.inspection import inspect
from sameish.model import Classification as C
from sameish.providers.pacmanlog import parse_command, parse_log

from conftest import FIXTURES


def history():
    return parse_log((FIXTURES / "pacman.log").read_text())


def test_parse_command_installer_and_targets():
    installer, op, asexp, targets = parse_command(
        "pacman -b /mnt//var/lib/pacman/ -r /mnt -Sy --noconfirm --needed --config=/tmp/x base sudo"
    )
    assert (installer, op, asexp, targets) == (True, "sync", False, ["base", "sudo"])
    assert parse_command("pacman -S core/zsh") == (False, "sync", False, ["zsh"])
    assert parse_command("pacman -Syu") == (False, "sync", False, [])
    assert parse_command("pacman -r / -S foo")[0] is False  # explicit root "/" is the live system


def test_parse_command_upgrade_files_and_asexplicit():
    _, op, _, targets = parse_command(
        "/usr/bin/pacman -U /tmp/paru/paru-2.2.0-1-x86_64.pkg.tar.zst /tmp/brave-bin-1:1.98.63-1-x86_64.pkg.tar.zst"
    )
    assert op == "upgrade" and targets == ["paru", "brave-bin"]
    assert parse_command("pacman --database --asexplicit -- yay-bin") == (False, "database", True, ["yay-bin"])
    # -D --asdeps does not count as a request
    h = parse_log("[2026-01-01T00:00:00+0000] [PACMAN] Running 'pacman -D --asdeps -- foo'\n")
    assert h.requested_on_live_system() == {}


def test_history_commands_and_windows():
    h = history()
    assert len(h.commands) == 6
    assert [c.installer for c in h.commands] == [True, True, False, False, False, False]
    # Each installer step is kept separately (archinstall "additional packages" stay identifiable).
    assert h.named_by_installer()["htop"].index == 1
    assert h.named_by_installer()["base"].index == 0
    # Hook lines after "transaction completed" extend the window.
    assert h.commands[0].end == datetime.fromisoformat("2026-01-01T10:00:06+00:00")
    # Timezone change between installer (UTC) and live system (-0500) is handled.
    assert h.commands[2].start == datetime.fromisoformat("2026-01-01T10:30:00+00:00")


def test_install_session_ends_at_first_live_command():
    start, end = history().install_session
    assert start == datetime.fromisoformat("2026-01-01T10:00:00+00:00")
    assert end == datetime.fromisoformat("2026-01-01T10:30:00+00:00")


def test_requested_on_live_system():
    req = history().requested_on_live_system()
    assert set(req) == {"sudo", "neovim", "yay-bin", "zsh"}
    assert req["yay-bin"].operation == "upgrade"  # first naming wins over the later -D --asexplicit


def test_file_origin():
    h = history()
    assert h.file_origin(datetime.fromisoformat("2026-01-01T10:00:20+00:00"))[0] == "installer"
    assert h.file_origin(datetime.fromisoformat("2026-01-01T10:15:00+00:00"))[0] == "installer"
    origin, cmd = h.file_origin(datetime.fromisoformat("2026-01-03T09:00:10-05:00"))
    assert origin == "package-tooling" and cmd.targets == ["zsh"]
    assert h.file_origin(datetime.fromisoformat("2026-01-05T12:00:00+00:00"))[0] == "other"


def test_package_provenance(runner, arch_root):
    inv = inspect(runner, root=arch_root, machine="x86_64")
    pkgs = {r.id: r for r in inv.resources if r.kind == "package"}
    assert pkgs["base"].classification == C.BASELINE
    assert pkgs["pacman"].classification == C.BASELINE
    assert pkgs["base"].attrs["installer_step"] == 0
    assert pkgs["sudo"].classification == C.SELECTED  # installer put it there, but you asked again
    assert pkgs["yay-bin"].classification == C.SELECTED
    assert pkgs["libfoo-git"].classification == C.CANDIDATE  # foreign dependency, untouched


def test_file_provenance(runner, arch_root):
    inv = inspect(runner, root=arch_root, machine="x86_64")
    rs = {r.id: r for r in inv.resources if r.kind != "package"}
    assert rs["/etc/localtime"].classification == C.BASELINE
    assert rs["/etc/systemd/system/backup.service"].classification == C.GENERATED
    assert "core/zsh" in rs["/etc/systemd/system/backup.service"].attrs["written_by"]
    assert rs["/etc/myapp"].classification == C.CANDIDATE
    assert rs["/etc/pacman.conf"].classification == C.SELECTED
    assert rs["/etc/systemd/system/multi-user.target.wants/sshd.service"].classification == C.CANDIDATE
    assert rs["/etc/machine-id"].classification == C.MACHINE  # rules are not overridden by time


def test_archinstall_additional_packages(runner, arch_root):
    cfg = arch_root / "var" / "log" / "archinstall"
    cfg.mkdir(parents=True)
    (cfg / "user_configuration.json").write_text('{"packages": ["pacman", 7], "profile": {}}')
    inv = inspect(runner, root=arch_root, machine="x86_64")
    pkgs = {r.id: r for r in inv.resources if r.kind == "package"}
    assert pkgs["pacman"].classification == C.SELECTED
    assert any("additional package" in e for e in pkgs["pacman"].evidence)
    assert pkgs["base"].classification == C.BASELINE
    assert inv.warnings == []


def test_archinstall_config_malformed(runner, arch_root):
    cfg = arch_root / "var" / "log" / "archinstall"
    cfg.mkdir(parents=True)
    (cfg / "user_configuration.json").write_text("{not json")
    inv = inspect(runner, root=arch_root, machine="x86_64")
    assert any("user_configuration.json unreadable" in w for w in inv.warnings)
    assert {r.id: r for r in inv.resources}["pacman"].classification == C.BASELINE
