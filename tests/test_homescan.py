from pathlib import Path

import pytest

from sameish.homescan import scan_home, stow_package
from sameish.inspection import inspect
from sameish.model import Classification as C
from sameish.runner import FixtureRunner


@pytest.fixture
def fake_home(tmp_path: Path) -> tuple[Path, Path]:
    root = tmp_path / "root"
    skel = root / "etc" / "skel"
    skel.mkdir(parents=True)
    (skel / ".bashrc").write_text("# skel bashrc\n")
    (skel / ".bash_profile").write_text("# skel profile\n")
    (root / "etc" / "os-release").write_text("ID=debian\nNAME=Debian GNU/Linux\n")

    home = tmp_path / "home" / "u"
    cfg = home / ".config"
    cfg.mkdir(parents=True)
    (home / ".bashrc").write_text("# skel bashrc\n")  # untouched
    (home / ".bash_profile").write_text("# skel profile\nexport EDITOR=hx\n")  # changed
    (home / ".bash_profile.bak").write_text("old")
    (home / ".zsh_history").write_text(": 1:0;secret command")
    (home / ".gitconfig").write_text("[user]\n")
    (home / ".zshrc").write_text("live zshrc\n")
    (home / ".cache" / "thing").mkdir(parents=True)
    ssh = home / ".ssh"
    ssh.mkdir()
    (ssh / "id_ed25519").write_text("PRIVATE KEY")

    dots = home / ".dotfiles"
    (dots / "kitty" / ".config" / "kitty").mkdir(parents=True)
    (dots / "kitty" / ".config" / "kitty" / "kitty.conf").write_text("font_size 14\n")
    (dots / "helix" / ".config" / "helix").mkdir(parents=True)
    (dots / "helix" / ".config" / "helix" / "config.toml").write_text("theme = 'x'\n")
    (dots / "zsh").mkdir()
    (dots / "zsh" / ".zshrc").write_text("repo zshrc\n")
    (dots / "tmux").mkdir()
    (dots / "tmux" / ".tmux.conf").write_text("set -g mouse on\n")
    (dots / ".git").mkdir()

    (cfg / "kitty").mkdir()
    (cfg / "kitty" / "kitty.conf").symlink_to("../../.dotfiles/kitty/.config/kitty/kitty.conf")
    (cfg / "helix").symlink_to("../.dotfiles/helix/.config/helix")  # folded directory link
    (cfg / "htop").mkdir()
    (cfg / "htop" / "htoprc").write_text("x")
    (cfg / "htop" / "htop.log").write_text("noise")
    (cfg / "htop" / "cache").mkdir()
    (cfg / "htop" / "cache" / "blob").write_text("noise")
    (cfg / "gtk-3.0" / "assets").mkdir(parents=True)
    (cfg / "gtk-3.0" / "assets" / "a.svg").write_text("<svg/>")
    (cfg / "gtk-3.0" / "settings.ini").write_text("[Settings]\n")
    (cfg / "kdeglobals").write_text("[General]\n")
    (cfg / "vivaldi" / "Default").mkdir(parents=True)
    (cfg / "vivaldi" / "Default" / "Cookies").write_text("x")
    (cfg / "vivaldi" / "Default" / "Preferences").write_text("{}")
    (cfg / "elsewhere").symlink_to("/opt/elsewhere")
    (cfg / "user-dirs.dirs").write_text("XDG_DESKTOP_DIR=x\n")
    (cfg / "kwinoutputconfig.json").write_text("[]")
    return root, home


def by_id(scan):
    resources = scan.resources if hasattr(scan, "resources") else scan
    return {r.id: r for r in resources}


def test_stow_package_detection(tmp_path):
    home = tmp_path
    link = home / ".config" / "kitty" / "kitty.conf"
    assert stow_package(home, link, "../../.dotfiles/kitty/.config/kitty/kitty.conf") == (
        str(home / ".dotfiles"), "kitty")
    assert stow_package(home, link, str(home / ".dotfiles/kitty/.config/kitty/kitty.conf")) == (
        str(home / ".dotfiles"), "kitty")
    assert stow_package(home, link, "/opt/kitty/.config/kitty/kitty.conf") is None  # outside home
    assert stow_package(home, link, "../../.dotfiles/kitty.conf") is None  # not mirrored


def test_skel_comparison(fake_home):
    root, home = fake_home
    rs = by_id(scan_home(home, root))
    assert rs["~/.bashrc"].classification == C.BASELINE
    assert rs["~/.bash_profile"].classification == C.SELECTED


def test_stow_links_and_directory(fake_home):
    root, home = fake_home
    scan = scan_home(home, root)
    rs = by_id(r for r in scan.resources if r.kind != "managed-link")
    links = {r.id: r for r in scan.resources if r.kind == "managed-link"}
    assert links["~/.config/kitty/kitty.conf"].attrs["package"] == "kitty"
    assert "~/.config/helix" in links
    # Stow-managed settings are still settings, fingerprinted by their source content.
    kitty = rs["~/.config/kitty"]
    assert kitty.status == "stow-managed"
    assert kitty.attrs["managed_files"] == {"kitty.conf": "~/.dotfiles/kitty/.config/kitty/kitty.conf"}
    assert kitty.attrs["contents"]["kitty.conf"].startswith("sha256:")
    helix = rs["~/.config/helix"]  # folded directory link
    assert helix.kind == "config-dir" and helix.attrs["managed"]["package"] == "helix"
    assert set(helix.attrs["contents"]) == {"config.toml"}
    stow = rs["~/.dotfiles"]
    assert stow.status == "stow-dir"
    assert stow.attrs["linked_packages"] == ["helix", "kitty"]
    assert stow.attrs["unlinked_packages"] == ["tmux", "zsh"]


def test_unlinked_stow_copy_flagged(fake_home):
    root, home = fake_home
    r = by_id(scan_home(home, root))["~/.zshrc"]
    assert r.classification == C.REVIEW
    assert r.status == "stow-copy-differs"
    assert r.attrs["stow_copy"] == "~/.dotfiles/zsh/.zshrc"


def test_exclusions(fake_home):
    root, home = fake_home
    rs = by_id(scan_home(home, root))
    assert rs["~/.ssh"].classification == C.SENSITIVE
    assert rs["~/.zsh_history"].classification == C.SENSITIVE
    assert rs["~/.bash_profile.bak"].classification == C.GENERATED
    assert rs["~/.cache"].classification == C.GENERATED
    assert rs["~/.config/user-dirs.dirs"].classification == C.GENERATED
    assert rs["~/.config/kwinoutputconfig.json"].classification == C.MACHINE
    assert rs["~/.config/vivaldi"].classification == C.SENSITIVE
    assert rs["~/.config/vivaldi"].status == "app-profile"
    assert not any(i.startswith("~/.ssh/") for i in rs)


def test_unclassified_and_candidates(fake_home):
    root, home = fake_home
    rs = by_id(scan_home(home, root))
    assert rs["~/.config/htop"].classification == C.UNCLASSIFIED
    assert rs["~/.config/htop"].attrs["contents"].keys() == {"htoprc"}  # log and cache not fingerprinted
    assert rs["~/.config/gtk-3.0"].attrs["contents"].keys() == {"settings.ini"}
    assert rs["~/.config/kdeglobals"].classification == C.UNCLASSIFIED
    assert rs["~/.config/elsewhere"].kind == "symlink"
    assert rs["~/.gitconfig"].classification == C.CANDIDATE


def test_sensitive_contents_never_read(fake_home, monkeypatch):
    root, home = fake_home
    real_open = Path.open

    def guarded(self, *a, **k):
        if any(part in str(self) for part in (".ssh", "_history", "Cookies")):
            raise AssertionError(f"read {self}")
        return real_open(self, *a, **k)

    monkeypatch.setattr(Path, "open", guarded)
    scan_home(home, root)


def test_home_scanned_on_unsupported_os(fake_home):
    root, home = fake_home
    inv = inspect(FixtureRunner({}, tools=set()), root=root, machine="x86_64", home=home)
    assert any(r.scope == "user" for r in inv.resources)
    assert any("Arch, Fedora and Gentoo only" in w for w in inv.warnings)


def test_stow_file_link_compares_with_plain_copy(fake_home):
    root, home = fake_home
    dots = home / ".dotfiles" / "krunner" / ".config"
    dots.mkdir(parents=True)
    (dots / "krunnerrc").write_text("[General]\nFreeFloating=true\n")
    (home / ".config" / "krunnerrc").symlink_to("../.dotfiles/krunner/.config/krunnerrc")
    scan = scan_home(home, root)
    (r,) = [x for x in scan.resources if x.id == "~/.config/krunnerrc" and x.kind == "config-file"]
    assert r.status == "stow-managed" and r.attrs["managed"]["source"] == "~/.dotfiles/krunner/.config/krunnerrc"
    import hashlib
    assert r.attrs["fingerprint"] == "sha256:" + hashlib.sha256(b"[General]\nFreeFloating=true\n").hexdigest()


def test_links_outside_home_or_through_symlinks_are_not_followed(fake_home, tmp_path):
    _root, home = fake_home
    outside = tmp_path / "elsewhere" / "pkg" / ".config"
    outside.mkdir(parents=True)
    (outside / "x.conf").write_text("secret")
    (home / ".config" / "x.conf").symlink_to(outside / "x.conf")
    from sameish.homescan import stow_target
    assert stow_target(home, home / ".config" / "x.conf") is None


def test_sockets_in_a_config_dir_are_ignored_not_partial(tmp_path, monkeypatch):
    """An app's runtime socket next to its config (herdr does this) is noise: it must not make the
    folder 'not fingerprinted completely', which blocks copying it."""
    import socket

    home = tmp_path / "h"
    app = home / ".config" / "app"
    app.mkdir(parents=True)
    (app / "config.toml").write_text("x = 1\n")
    monkeypatch.chdir(app)  # AF_UNIX paths are short: bind by relative name
    sock = socket.socket(socket.AF_UNIX)
    try:
        sock.bind("app.sock")
        res = next(r for r in scan_home(home, root=tmp_path / "root").resources if r.id == "~/.config/app")
    finally:
        sock.close()
    assert res.attrs["contents_partial"] is False
    assert set(res.attrs["contents"]) == {"config.toml"}
    assert res.attrs["files"] == 1


def test_herdr_session_state_is_not_a_setting(tmp_path):
    home = tmp_path / "h"
    app = home / ".config" / "herdr"
    app.mkdir(parents=True)
    (app / "config.toml").write_text("x = 1\n")
    (app / "session.json").write_text('{"panes": []}\n')
    res = next(r for r in scan_home(home, root=tmp_path / "root").resources if r.id == "~/.config/herdr")
    assert set(res.attrs["contents"]) == {"config.toml"}
