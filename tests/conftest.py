"""Shared fixtures. All pacman output here is synthetic, not captured from a real host."""

from __future__ import annotations

import os
import shutil
from datetime import datetime
from pathlib import Path

import pytest

from sameish.runner import CommandResult, FixtureRunner

FIXTURES = Path(__file__).parent / "fixtures"

QII = ("pacman", "-Qii")
QQM = ("pacman", "-Qqm")
QLQ = ("pacman", "-Ql")


def touch(path: Path, iso: str) -> None:
    t = datetime.fromisoformat(iso).timestamp()
    os.utime(path, (t, t), follow_symlinks=False)


# Times relative to fixtures/pacman.log
INSTALL_SESSION = "2026-01-01T10:15:00+00:00"  # between installer steps and first live command
ZSH_HOOKS = "2026-01-03T09:00:10-05:00"  # inside the `pacman -S core/zsh` window
LATER = "2026-01-05T12:00:00+00:00"  # no pacman activity


def ok(argv: tuple[str, ...], stdout: str) -> CommandResult:
    return CommandResult(argv, 0, stdout, "")


@pytest.fixture
def pacman_results() -> dict[tuple[str, ...], CommandResult]:
    return {
        QII: ok(QII, (FIXTURES / "pacman_Qii.txt").read_text()),
        QQM: ok(QQM, "libfoo-git\nyay-bin\n"),
        QLQ: ok(QLQ, (FIXTURES / "pacman_Ql.txt").read_text()),
    }


@pytest.fixture
def runner(pacman_results) -> FixtureRunner:
    return FixtureRunner(pacman_results, tools={"pacman"})


@pytest.fixture
def arch_root(tmp_path: Path) -> Path:
    """A small fake root filesystem matching pacman_Ql.txt ownership."""
    root = tmp_path / "root"
    etc = root / "etc"
    etc.mkdir(parents=True)
    (etc / "os-release").write_text('NAME="Arch Linux"\nID=arch\nPRETTY_NAME="Arch Linux"\n')
    for name in ("crypttab", "fstab", "group", "hosts", "makepkg.conf", "pacman.conf", "sudoers"):
        (etc / name).write_text(f"# {name}\n")

    # Owned directory containing generated state and a pending .pacnew.
    (etc / "pacman.d" / "gnupg").mkdir(parents=True)
    (etc / "pacman.d" / "gnupg" / "pubring.gpg").write_text("x")
    (etc / "pacman.d" / "mirrorlist.pacnew").write_text("Server = x\n")

    # Unowned, identity, symlink, user-added directory tree.
    (etc / "machine-id").write_text("0123456789abcdef\n")
    (etc / "localtime").symlink_to("/usr/share/zoneinfo/Europe/Berlin")
    (etc / "myapp" / "conf.d").mkdir(parents=True)
    (etc / "myapp" / "main.conf").write_text("a=1\n")
    (etc / "myapp" / "extra.conf").write_text("b=2\n")
    (etc / "myapp" / "conf.d" / "10-local.conf").write_text("c=3\n")

    # Owned systemd dir with a custom unit and a symlink to a directory elsewhere.
    sysd = etc / "systemd" / "system"
    sysd.mkdir(parents=True)
    (sysd / "backup.service").write_text("[Unit]\n")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "must-not-appear.conf").write_text("x")
    (sysd / "linked").symlink_to(outside)

    # Snapshot directory must never be walked.
    (etc / ".snapshots" / "1" / "snapshot").mkdir(parents=True)
    (etc / ".snapshots" / "1" / "snapshot" / "old.conf").write_text("x")

    # A service enabled by the user, in an unowned .wants directory.
    wants = sysd / "multi-user.target.wants"
    wants.mkdir()
    (wants / "sshd.service").symlink_to("/usr/lib/systemd/system/sshd.service")

    # pacman history and file times that line up with it.
    (root / "var" / "log").mkdir(parents=True)
    shutil.copy(FIXTURES / "pacman.log", root / "var" / "log" / "pacman.log")
    touch(etc / "localtime", INSTALL_SESSION)
    touch(sysd / "backup.service", ZSH_HOOKS)
    touch(etc / "pacman.conf", LATER)
    touch(wants / "sshd.service", LATER)
    touch(sysd / "linked", LATER)
    for p in (etc / "myapp" / "conf.d" / "10-local.conf", etc / "myapp" / "main.conf",
              etc / "myapp" / "extra.conf", etc / "myapp" / "conf.d", etc / "myapp"):
        touch(p, LATER)

    # Owned directory we cannot read.
    sealed = etc / "sealed"
    sealed.mkdir()
    (sealed / "hidden.conf").write_text("x")
    sealed.chmod(0)

    yield root
    sealed.chmod(0o755)


needs_non_root = pytest.mark.skipif(os.geteuid() == 0, reason="permission tests need a non-root user")


@pytest.fixture
def machines(tmp_path):
    """Two fake machines; the desktop has Flathub system-wide, offering Obsidian."""
    from test_apply import FakeMachine, make_machine
    from test_flatpak import FLATHUB, dest_runner

    lroot, lhome = make_machine(tmp_path, "laptop")
    rroot, rhome = make_machine(tmp_path, "desktop")
    right = dest_runner(system=f"flathub\t{FLATHUB}\t\n", offers={("system", "flathub"): ["md.obsidian.Obsidian"]})
    return {"left": FakeMachine(lhome, lroot), "right": FakeMachine(rhome, rroot, right)}


@pytest.fixture
def server(tmp_path, monkeypatch):
    """The web UI over two fixture inventories, on a free local port."""
    import copy
    import threading
    from http.server import ThreadingHTTPServer

    from sameish.web.server import App, make_handler
    from test_compare import LEFT, RIGHT
    from test_web import TOKEN

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    left, right = copy.deepcopy(LEFT), copy.deepcopy(RIGHT)
    left["host"]["machine_key"], right["host"]["machine_key"] = "aaaa", "bbbb"
    inv = {"L": left, "R": right}
    app = App("L", "R", loader=lambda spec: copy.deepcopy(inv[spec]))
    port_ref = [0]
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app, TOKEN, port_ref))
    port_ref[0] = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port_ref[0]}"
    httpd.shutdown()
    httpd.server_close()
