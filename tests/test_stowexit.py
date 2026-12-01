"""Stopping Stow for a package: its links become real copies; the dotfiles repo is left alone."""

import os
from pathlib import Path

import pytest

from sameish.stowexit import StowExitError, find_links, links_probe, unstow


def build(tmp_path: Path) -> Path:
    home = tmp_path / "home"
    dots = home / ".dotfiles"
    # kitty: file links (stow --no-folding, or a directory that already existed)
    (dots / "kitty" / ".config" / "kitty").mkdir(parents=True)
    (dots / "kitty" / ".config" / "kitty" / "kitty.conf").write_text("font_size 13\n")
    (dots / "kitty" / ".config" / "kitty" / "theme.conf").write_text("background #000\n")
    (home / ".config" / "kitty").mkdir(parents=True)
    for f in ("kitty.conf", "theme.conf"):
        (home / ".config" / "kitty" / f).symlink_to(f"../../.dotfiles/kitty/.config/kitty/{f}")
    # nvim: a folded directory link
    (dots / "nvim" / ".config" / "nvim" / "lua").mkdir(parents=True)
    (dots / "nvim" / ".config" / "nvim" / "init.lua").write_text("vim.o.number = true\n")
    (dots / "nvim" / ".config" / "nvim" / "lua" / "plugins.lua").write_text("return {}\n")
    (home / ".config" / "nvim").symlink_to("../.dotfiles/nvim/.config/nvim")
    # zsh: a top-level dotfile link; tmux: in the repo but not linked
    (dots / "zsh").mkdir()
    (dots / "zsh" / ".zshrc").write_text("bindkey -e\n")
    (home / ".zshrc").symlink_to(".dotfiles/zsh/.zshrc")
    (dots / "tmux").mkdir()
    (dots / "tmux" / ".tmux.conf").write_text("set -g mouse on\n")
    # ssh: a package holding a secrets location
    (dots / "ssh" / ".ssh").mkdir(parents=True)
    (dots / "ssh" / ".ssh" / "config").write_text("Host *\n")
    (home / ".ssh").symlink_to(".dotfiles/ssh/.ssh")
    # a link that isn't Stow's, and one into another package's path
    (home / ".config" / "other").symlink_to("/usr/share/doc")
    return home


def paths(links):
    return [(x["path"], x["kind"]) for x in links]


def test_find_links_the_way_stow_owns_them(tmp_path):
    home = build(tmp_path)
    assert paths(find_links(home, "~/.dotfiles", "kitty")) == [
        ("~/.config/kitty/kitty.conf", "file"), ("~/.config/kitty/theme.conf", "file")]
    assert paths(find_links(home, "~/.dotfiles", "nvim")) == [("~/.config/nvim", "dir")]
    assert paths(find_links(home, "~/.dotfiles", "zsh")) == [("~/.zshrc", "file")]
    assert find_links(home, "~/.dotfiles", "tmux") == []
    with pytest.raises(StowExitError, match="secrets"):
        find_links(home, "~/.dotfiles", "ssh")


def test_unstow_replaces_links_with_copies_and_leaves_the_repo(tmp_path):
    home = build(tmp_path)
    for pkg in ("kitty", "nvim", "zsh"):
        links = find_links(home, "~/.dotfiles", pkg)
        res = unstow(home, "~/.dotfiles", pkg, links)
        assert res["ok"], res
        assert res["replaced"] == [x["path"] for x in links]
    kitty = home / ".config" / "kitty" / "kitty.conf"
    assert not kitty.is_symlink() and kitty.read_text() == "font_size 13\n"
    nvim = home / ".config" / "nvim"
    assert not nvim.is_symlink() and nvim.is_dir()
    assert (nvim / "lua" / "plugins.lua").read_text() == "return {}\n"
    assert not (home / ".zshrc").is_symlink() and (home / ".zshrc").read_text() == "bindkey -e\n"
    # The dotfiles repo is untouched, and nothing is left behind.
    assert (home / ".dotfiles" / "nvim" / ".config" / "nvim" / "init.lua").read_text() == "vim.o.number = true\n"
    assert not list(home.rglob("*.sameish-tmp"))
    assert find_links(home, "~/.dotfiles", "kitty") == []  # no longer managed by Stow


def test_nothing_happens_when_the_links_changed_since_the_plan(tmp_path):
    home = build(tmp_path)
    links = find_links(home, "~/.dotfiles", "kitty")
    os.unlink(home / ".config" / "kitty" / "theme.conf")
    (home / ".config" / "kitty" / "theme.conf").write_text("edited by hand\n")
    res = unstow(home, "~/.dotfiles", "kitty", links)
    assert not res["ok"] and "changed since the plan" in res["error"] and res["replaced"] == []
    assert (home / ".config" / "kitty" / "kitty.conf").is_symlink()
    assert not unstow(home, "~/.dotfiles", "kitty", [])["ok"]  # an empty expectation never matches


@pytest.mark.parametrize("stow_dir, pkg", [("~/../etc", "x"), ("~/.dotfiles", "../ssh"), ("~/.dotfiles", "-D"),
                                          ("/etc", "x"), ("~/./.dotfiles", "kitty"), ("~/.dotfiles", "")])
def test_hostile_names_are_refused(tmp_path, stow_dir, pkg):
    home = build(tmp_path)
    assert links_probe(home, {"dir": stow_dir, "package": pkg})["ok"] is False
    assert unstow(home, stow_dir, pkg, [{"path": "~/.zshrc", "target": ".dotfiles/zsh/.zshrc"}])["ok"] is False
    assert (home / ".zshrc").is_symlink()


def test_a_symlinked_stow_dir_is_not_followed(tmp_path):
    home = build(tmp_path)
    (home / "linked-dots").symlink_to(".dotfiles")
    assert links_probe(home, {"dir": "~/linked-dots", "package": "kitty"})["ok"] is False


# --- plan, apply and bookkeeping --------------------------------------------------------------


def demo_app(tmp_path, monkeypatch):
    from sameish.demo import setup
    from sameish.web.server import App
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))  # restored after the test
    world = setup(tmp_path / "demo")
    return world, App("laptop", "desktop", world.inventory, world.machines)


def test_unstow_end_to_end_on_the_demo(tmp_path, monkeypatch):
    from sameish.apply import after_apply, apply_plan

    world, app = demo_app(tmp_path, monkeypatch)
    assert app.session()["stow"]["left"]["packages"] == ["alacritty"]
    with pytest.raises(ValueError):
        app.decide({"action": "unstow", "source": "right", "package": "alacritty"})  # not linked there
    app.decide({"action": "unstow", "source": "left", "package": "alacritty"})
    assert app.session()["unstow"][0]["package"] == "alacritty"
    plan = app.plan()
    (op,) = [o for o in plan["ops"] if o["kind"] == "stow-exit"]
    assert op["ready"] and op["target"] == "left" and "1 link" in op["summary"] and not op["destructive"]
    app.store.data.setdefault("agreed", {})["stow:alacritty"] = {"value": "linked", "at": "2026-10-01"}
    outcomes = apply_plan(app.last_plan, world.machines, echo=lambda s: None)
    assert [o.ok for o in outcomes] == [True]
    after_apply(outcomes, app.store)
    assert not app.store.unstow_decisions() and "stow:alacritty" not in app.store.data["agreed"]
    link = world.machines["left"].home / ".config" / "alacritty" / "alacritty.toml"
    assert not link.is_symlink() and "size = 12.5" in link.read_text()
    app.refresh()
    assert app.session()["stow"]["left"]["packages"] == []


def test_plan_blocks_a_package_that_is_no_longer_linked(tmp_path, monkeypatch):
    _world, app = demo_app(tmp_path, monkeypatch)
    app.store.decide_unstow(app.cmp.left["machine_key"], "tmux")
    (op,) = [o for o in app.plan()["ops"] if o["kind"] == "stow-exit"]
    assert op["status"] == "blocked" and "isn't linked" in op["reason"]


def test_a_peer_answer_that_names_odd_paths_blocks(tmp_path, monkeypatch):
    world, app = demo_app(tmp_path, monkeypatch)
    app.decide({"action": "unstow", "source": "left", "package": "alacritty"})
    real_probe = world.machines["left"].probe
    for answer in ({"ok": True, "links": [{"path": "~/./.ssh", "target": "x"}]},
                   {"ok": True, "links": [{"path": "/etc/passwd", "target": "x"}]},
                   {"ok": True, "links": []}, {"ok": True}, "nonsense"):
        world.machines["left"].probe = lambda reqs, refresh_metadata=False, a=answer: [a] * len(reqs)
        (op,) = [o for o in app.plan()["ops"] if o["kind"] == "stow-exit"]
        assert op["status"] == "blocked", answer
    world.machines["left"].probe = real_probe


def test_cli_decide_unstow(tmp_path, monkeypatch, capsys):
    from sameish.cli import main
    from sameish.session import DecisionStore, load_last_session

    _world, _app = demo_app(tmp_path, monkeypatch)  # writes the last session the CLI reads
    assert main(["decide", "unstow", "desktop", "alacritty"]) == 1  # not linked there
    assert "not a Stow package linked on desktop" in capsys.readouterr().err
    assert main(["decide", "unstow", "laptop", "alacritty"]) == 0
    last = load_last_session()
    store = DecisionStore.for_peers(last["left"], last["right"])
    ((key, d),) = store.unstow_decisions()
    assert d["package"] == "alacritty" and d["machine"] == last["left"]["machine_key"]
    assert main(["decisions"]) == 0 and "stop using Stow on laptop" in capsys.readouterr().out
    assert main(["decide", "clear", key]) == 0
    assert not DecisionStore.for_peers(last["left"], last["right"]).unstow_decisions()
