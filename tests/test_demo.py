import os

from sameish.availability import reconcilability
from sameish.demo import setup
from sameish.web.server import App


def test_demo_world_is_self_contained_and_interesting(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "real-state"))
    world = setup(tmp_path / "demo")
    assert os.environ["XDG_STATE_HOME"] == str(tmp_path / "demo" / "state")  # never the real state
    app = App("laptop", "desktop", world.inventory, world.machines)
    items = {i["key"]: i for i in app.session()["items"]}

    assert items["home:~/.config/htop"]["detail"]["drift"]["changed"] == "left"
    alacritty = items["home:~/.config/alacritty"]
    assert alacritty["state"] == "differs" and alacritty["left"]["stow"]["files"] == ["alacritty.toml"]
    assert "stow" not in alacritty["right"]
    pk = {k: i for k, i in items.items() if i["area"] == "package"}
    from sameish.session import Item
    kinds = {k: reconcilability(Item(**{f: v for f, v in i.items() if f not in ("sub_decisions", "sub_pending")})) for k, i in pk.items()}
    assert kinds["package:fd"] == "other-name"  # -> fd-find
    assert kinds["package:paru"] == "distro-specific"
    assert kinds["package:zed"] == "not-available"
    assert kinds["package:vulkan-radeon"] == "not-available"  # needs a confirmed counterpart
    detail = app.detail("home:~/.config/kdeglobals")
    assert any(e["key"] == "[General] ColorScheme" for f in detail["files"] for e in f.get("entries", []))

    # Apply in the demo writes only inside the demo directory and simulates installs.
    app.decide({"action": "use", "source": "left", "items": [{"key": "home:~/.config/htop"}, {"key": "package:fd"}]})
    plan = app.plan()
    assert plan["ready"] == 2
    from sameish.apply import apply_plan
    outcomes = apply_plan(app.last_plan, world.machines, echo=lambda s: None)
    assert all(o.ok for o in outcomes)
    assert "fd-find" in world.packages["desktop"]
    desktop_htop = tmp_path / "demo" / "desktop" / "home" / ".config" / "htop" / "htoprc"
    assert "tree_view=1" in desktop_htop.read_text()
    assert not (tmp_path / "real-state").exists()
