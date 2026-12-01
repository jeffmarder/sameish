"""GSettings via dconf. Output here is synthetic, shaped like `dconf dump` (keyfile, GVariant text)."""

import json

import pytest

from sameish.compare import InventoryError, compare, validate
from sameish.model import SCHEMA
from sameish.providers import dconf
from sameish.runner import CommandResult, FixtureRunner
from sameish.session import build_items
from test_compare import inventory

DUMP = """[org/gnome/desktop/interface]
color-scheme='prefer-dark'
font-name='Inter 11'
gtk-theme='a=b'

[org/example/app/window]
size=(800, 600)

[bad dir]
x=1

[org/ok]
-bad-key=1
fine=-1
"""


def test_parse_dump_from_root_and_from_a_directory():
    dirs, skipped = dconf.parse_dump(DUMP)
    assert dirs["/org/gnome/desktop/interface/"] == {"color-scheme": "'prefer-dark'", "font-name": "'Inter 11'",
                                                     "gtk-theme": "'a=b'"}
    assert dirs["/org/example/app/window/"] == {"size": "(800, 600)"}
    assert dirs["/org/ok/"] == {"fine": "-1"}
    assert skipped == 3  # "[bad dir]", its key, and "-bad-key"
    sub, _ = dconf.parse_dump("[/]\na=1\n\n[child]\nb=2\n", "/org/x/")
    assert sub == {"/org/x/": {"a": "1"}, "/org/x/child/": {"b": "2"}}


def test_collect_keeps_fingerprints_not_values():
    argv = ("dconf", "dump", "/")
    res = dconf.collect(FixtureRunner({argv: CommandResult(argv, 0, DUMP, "")}, tools={"dconf"}))
    dirs = {r.id: r for r in res.resources}
    assert dirs["/org/gnome/desktop/interface/"].attrs["keys"]["color-scheme"] == dconf.value_fp("'prefer-dark'")
    assert "prefer-dark" not in json.dumps([r.to_dict() for r in res.resources])
    assert res.coverage.counts == {"directories": 3, "keys": 5} and "not understood" in res.coverage.notes[0]
    assert dconf.collect(FixtureRunner({}, tools=set())).coverage.notes == ["dconf is not installed"]
    failed = dconf.collect(FixtureRunner({argv: CommandResult(argv, 1, "", "boom")}, tools={"dconf"}))
    assert failed.coverage is None and "dconf dump failed" in failed.warnings[0]


def rec(path, **keys):
    return {"kind": "dconf-dir", "id": path, "provider": "dconf", "scope": "user", "classification": "candidate",
            "status": "set", "evidence": [], "attrs": {"keys": {k: dconf.value_fp(v) for k, v in keys.items()}}}


def test_compare_by_key_fingerprints():
    left = inventory("laptop", "arch", [rec("/a/b/", x="1", y="2"), rec("/only/left/", z="1"), rec("/same/", s="1")],
                     areas=("dconf",))
    right = inventory("desktop", "fedora", [rec("/a/b/", x="9", w="3"), rec("/same/", s="1")], areas=("dconf",))
    left["host"]["machine_key"], right["host"]["machine_key"] = "L", "R"
    for inv in (left, right):
        validate(inv, "x")
    c = compare(left, right)
    (d,) = c.dconf_differing
    assert (d.changed, d.only_left, d.only_right) == (["x"], ["y"], ["w"])
    assert c.dconf_only_left == ["/only/left/"] and c.dconf_same == 1 and "dconf:/same/" in c.same
    items = {i.key: i for i in build_items(c)}
    assert items["dconf:/a/b/"].state == "differs" and items["dconf:/only/left/"].state == "only-left"


@pytest.mark.parametrize("bad", [
    {"id": "/../etc/"}, {"id": "/a/b"}, {"id": "a/b/"}, {"attrs": {"keys": {"-x": "f"}}},
    {"attrs": {"keys": {}}}, {"attrs": {"keys": "nope"}}, {"attrs": {"keys": {"k": "f" * 65}}},
])
def test_peer_dconf_records_are_validated(bad):
    r = {**rec("/a/b/", k="1"), **bad}
    with pytest.raises(InventoryError, match="dconf"):
        validate({"schema": SCHEMA, "host": {"machine_key": "x"}, "resources": [r]}, "peer")


def test_write_check_needs_dconf_and_a_session_bus(monkeypatch, tmp_path):
    assert "not installed" in dconf.write_check(FixtureRunner({}, tools=set()))["error"]
    monkeypatch.delenv("DBUS_SESSION_BUS_ADDRESS", raising=False)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    assert "no session bus" in dconf.write_check(FixtureRunner({}, tools={"dconf"}))["error"]
    (tmp_path / "bus").touch()
    assert dconf.write_check(FixtureRunner({}, tools={"dconf"}))["ok"]


def test_apply_changes_runs_argv_lists_and_stops_at_a_failure():
    ok = CommandResult((), 0, "", "")
    runner = FixtureRunner({("dconf", "write", "/a/b/k", "-1"): ok, ("dconf", "reset", "/a/b/r"): ok}, tools={"dconf"})
    assert dconf.apply_changes(runner, "/a/b/", {"k": "-1", "r": None}) == {"ok": True, "done": ["k", "r"]}
    res = dconf.apply_changes(runner, "/a/b/", {"k": "-1", "z": "'missing fixture'"})
    assert not res["ok"] and res["done"] == ["k"]
    for path, changes in (("/a/b", {"k": "1"}), ("/a/b/", {"-k": "1"}), ("/a/b/", {"k": "1\n2"}), ("/a/b/", "x")):
        assert dconf.apply_changes(runner, path, changes)["ok"] is False


# --- on the demo machines: drill-down, plan, apply ----------------------------------------------


@pytest.fixture
def demo(tmp_path, monkeypatch):
    from sameish.demo import setup
    from sameish.web.server import App
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    world = setup(tmp_path / "demo")
    world.dconf["laptop"]["/org/example/proxy/"] = {"auth-password": "'hunter2'", "host": "'proxy.example'"}
    world.dconf["desktop"]["/org/example/proxy/"] = {"host": "'other.example'"}
    return world, App("laptop", "desktop", world.inventory, world.machines)


def entry(app, key, name):
    (f,) = app.detail(key)["files"]
    return next(e for e in f["entries"] if e["key"] == name)


def test_key_level_choice_and_whole_directory(demo):
    from sameish.apply import apply_plan
    world, app = demo
    e = entry(app, "dconf:/org/gnome/desktop/interface/", "color-scheme")
    assert (e["left"], e["right"]) == ("'prefer-dark'", "'default'")
    app.decide({"action": "use", "source": "left", "items": [{"key": e["sub_key"], "fingerprint": e["fingerprint"]}]})
    app.decide({"action": "use", "source": "right", "items": [{"key": "dconf:/org/virt-manager/virt-manager/"}]})
    plan = app.plan(allow_removals=True)
    ops = {(o["target"], o["kind"]): o for o in plan["ops"] if o["kind"].startswith("dconf")}
    assert ops[("right", "dconf-write")]["ready"]
    reset = ops[("left", "dconf-reset")]  # the desktop has none of virt-manager's values: reset on the laptop
    assert reset["destructive"] and reset["ready"]
    outcomes = apply_plan(app.last_plan, world.machines, echo=lambda s: None)
    assert all(o.ok for o in outcomes) and len(outcomes) == 1  # the reset waits for --allow-removals
    assert world.dconf["desktop"]["/org/gnome/desktop/interface/"]["color-scheme"] == "'prefer-dark'"
    assert "font-name" not in world.dconf["desktop"]["/org/gnome/desktop/interface/"]  # only the chosen key
    apply_plan(app.last_plan, world.machines, allow_removals=True, echo=lambda s: None)
    assert not world.dconf["laptop"]["/org/virt-manager/virt-manager/"]


def test_nothing_is_written_when_a_value_changed_or_holds_a_secret(demo):
    from sameish.apply import apply_plan
    world, app = demo
    e = entry(app, "dconf:/org/example/proxy/", "auth-password")
    assert e["secret"]
    app.decide({"action": "use", "source": "left", "items": [{"key": e["sub_key"], "fingerprint": e["fingerprint"]}]})
    plan = app.plan()
    outcomes = apply_plan(app.last_plan, world.machines, echo=lambda s: None)
    assert [o.ok for o in outcomes] == [False] and "holds a secret" in outcomes[0].message
    assert "auth-password" not in world.dconf["desktop"]["/org/example/proxy/"]

    app.decide({"action": "use", "source": "left", "items": [{"key": "dconf:/org/example/proxy/"}]})
    plan = app.plan()
    world.dconf["laptop"]["/org/example/proxy/"]["host"] = "'changed.example'"  # after planning
    outcomes = apply_plan(app.last_plan, world.machines, echo=lambda s: None)
    assert not outcomes[0].ok and "changed since the plan" in outcomes[0].message
    assert world.dconf["desktop"]["/org/example/proxy/"]["host"] == "'other.example'"
    assert plan["ops"]


def test_no_session_bus_blocks_the_plan(demo, monkeypatch):
    world, app = demo
    app.decide({"action": "use", "source": "left", "items": [{"key": "dconf:/org/virt-manager/virt-manager/"}]})
    world.machines["right"].probe = lambda reqs, refresh_metadata=False: [
        {"ok": False, "error": "no session bus there (dconf write needs one); log in on that machine"}] * len(reqs)
    (op,) = [o for o in app.plan()["ops"] if o["kind"] == "dconf-write"]
    assert op["status"] == "blocked" and "session bus" in op["reason"]
