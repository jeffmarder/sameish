import base64
from pathlib import Path

import pytest

from sameish.apply import apply_plan, command_preview, set_keys
from sameish.compare import compare
from sameish.inspection import inspect
from sameish.machine import LocalMachine, write_files
from sameish.plan import Op, build_plan
from sameish.runner import CommandResult, FixtureRunner
from sameish.session import DecisionStore, apply_decisions, build_items


class FakeMachine(LocalMachine):
    """A local home directory standing in for a machine; commands are recorded, not run."""

    def __init__(self, home, root, runner=None, rc=0):
        super().__init__(home=home, root=root, runner=runner or FixtureRunner({}, tools=set()))
        self.commands = []
        self.rc = rc

    def run_interactive(self, argv, privileged):
        self.commands.append((privileged, argv))
        return self.rc


def make_machine(tmp: Path, name: str, os_id: str = "debian") -> tuple[Path, Path]:
    root = tmp / name / "root"
    (root / "etc").mkdir(parents=True)
    (root / "etc" / "os-release").write_text(f"ID={os_id}\nNAME={os_id}\n")
    (root / "etc" / "machine-id").write_text(f"{name}-machine-id\n")
    home = tmp / name / "home"
    (home / ".config").mkdir(parents=True)
    return root, home


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    lroot, lhome = make_machine(tmp_path, "laptop")
    rroot, rhome = make_machine(tmp_path, "desktop")
    (lhome / ".config" / "htop").mkdir()
    (lhome / ".config" / "htop" / "htoprc").write_text("tree_view=1\n")
    (rhome / ".config" / "htop").mkdir()
    (rhome / ".config" / "htop" / "htoprc").write_text("tree_view=0\n")
    (lhome / ".config" / "onlyhere.conf").write_text("x=1\n")
    (lhome / ".config" / "kdeglobals").write_text("[General]\nColorScheme=BreezeDark\nfont=Inter\n[KDE]\nSingleClick=false\npassword=hunter2\n")
    (rhome / ".config" / "kdeglobals").write_text("[General]\nColorScheme=Breeze\n[KDE]\nSingleClick=true\npassword=other\n")
    return {"left": (lroot, lhome), "right": (rroot, rhome), "tmp": tmp_path}


def session(world, machines=None):
    inv = {s: inspect(FixtureRunner({}, tools=set()), root=world[s][0], machine="x86_64", home=world[s][1]).to_dict()
           for s in ("left", "right")}
    inv["left"]["host"]["hostname"], inv["right"]["host"]["hostname"] = "laptop", "desktop"
    cmp = compare(inv["left"], inv["right"])
    items = build_items(cmp)
    store = DecisionStore.for_peers(cmp.left, cmp.right)
    apply_decisions(items, store)
    machines = machines or {s: FakeMachine(world[s][1], world[s][0]) for s in ("left", "right")}
    return cmp, items, store, inv, machines


def decide(world, key, action, side=None, fingerprint=None):
    cmp, items, store, _inv, _machines = session(world)
    item = next((i for i in items if i.key == key), None)
    if item is None:  # key-level decision
        from sameish.session import Item
        item = Item(key=key, area="home", title="", state="key", left=None, right=None, fingerprint=fingerprint)
    store.decide(item, action, cmp.left["machine_key"] if side == "left" else cmp.right["machine_key"] if side else None)
    store.save()


def plan_for(world, machines=None):
    cmp, items, store, inv, machines = session(world, machines)
    return build_plan(cmp, items, store.decisions, inv, machines), machines


def test_set_keys():
    text = "# c\n[General]\nColorScheme=Breeze\nfont=Noto\n\n[KDE]\nSingleClick=true\n"
    out = set_keys(text, {"[General] ColorScheme": "BreezeDark", "[General] font": None,
                          "[KDE] AnimationDurationFactor": "0.5", "[New] key": "v"})
    assert out == ("# c\n[General]\nColorScheme=BreezeDark\n\n[KDE]\nSingleClick=true\n"
                   "AnimationDurationFactor=0.5\n\n[New]\nkey=v\n")
    assert set_keys("a=1\nb=2\n", {"b": "3", "c": "4"}) == "a=1\nb=3\nc=4\n"


def test_copy_setting_with_backup(world):
    decide(world, "home:~/.config/htop", "use", "left")
    plan, machines = plan_for(world)
    (op,) = [o for o in plan.ops if o.item == "home:~/.config/htop"]
    assert (op.kind, op.target, op.status, op.destructive) == ("file-write", "right", "ready", False)
    outcomes = apply_plan(plan, machines, echo=lambda s: None)
    assert all(o.ok for o in outcomes)
    rhome = world["right"][1]
    assert (rhome / ".config/htop/htoprc").read_text() == "tree_view=1\n"
    (backup,) = outcomes[0].backups
    assert Path(backup).read_text() == "tree_view=0\n"


def test_destination_changed_after_plan_is_not_overwritten(world):
    decide(world, "home:~/.config/htop", "use", "left")
    plan, machines = plan_for(world)
    (world["right"][1] / ".config/htop/htoprc").write_text("tree_view=2\n")  # edited meanwhile
    outcomes = apply_plan(plan, machines, echo=lambda s: None)
    assert not outcomes[0].ok and "changed since the plan" in outcomes[0].message
    assert (world["right"][1] / ".config/htop/htoprc").read_text() == "tree_view=2\n"


def test_removal_needs_permission(world):
    decide(world, "home:~/.config/onlyhere.conf", "use", "right")  # wanted state: absent
    plan, machines = plan_for(world)
    (op,) = [o for o in plan.ops if o.item == "home:~/.config/onlyhere.conf"]
    assert (op.kind, op.target, op.destructive) == ("file-delete", "left", True)
    assert apply_plan(plan, machines, echo=lambda s: None) == []
    assert (world["left"][1] / ".config/onlyhere.conf").exists()
    outcomes = apply_plan(plan, machines, allow_removals=True, echo=lambda s: None)
    assert outcomes[0].ok and not (world["left"][1] / ".config/onlyhere.conf").exists()
    assert Path(outcomes[0].backups[0]).read_text() == "x=1\n"


def test_key_level_patch_and_secret_protection(world):
    from sameish.content import compare_setting, read_setting
    from sameish.web.server import _fp

    cmp, _items, _store, _inv, machines = session(world)
    left = read_setting("~/.config/kdeglobals", world["left"][1])
    right = read_setting("~/.config/kdeglobals", world["right"][1])
    (f,) = compare_setting(left, right)
    mk = (cmp.left["machine_key"], cmp.right["machine_key"])
    entries = {e["key"]: _fp({mk[0]: e["left"], mk[1]: e["right"]}) for e in f["entries"]}
    assert "[KDE] password" not in entries  # both redacted: looks equal, so never offered
    decide(world, "home:~/.config/kdeglobals#::[General] ColorScheme", "use", "left",
           fingerprint=entries["[General] ColorScheme"])
    decide(world, "home:~/.config/kdeglobals#::[General] font", "use", "left", fingerprint=entries["[General] font"])
    plan, machines = plan_for(world)
    (op,) = [o for o in plan.ops if o.kind == "keys-patch"]
    assert op.target == "right" and op.status == "ready"
    outcomes = apply_plan(plan, machines, echo=lambda s: None)
    assert outcomes[0].ok, outcomes[0].message
    assert (world["right"][1] / ".config/kdeglobals").read_text() == (
        "[General]\nColorScheme=BreezeDark\nfont=Inter\n[KDE]\nSingleClick=true\npassword=other\n")


def test_stale_key_decision_is_not_applied(world):
    decide(world, "home:~/.config/kdeglobals#::[KDE] SingleClick", "use", "left", fingerprint="stale")
    plan, machines = plan_for(world)
    outcomes = apply_plan(plan, machines, echo=lambda s: None)
    assert not outcomes[0].ok and "changed since you decided" in outcomes[0].message
    assert "SingleClick=true" in (world["right"][1] / ".config/kdeglobals").read_text()


def test_write_files_guards(tmp_path):
    home = tmp_path / "home"
    (home / ".config").mkdir(parents=True)
    target = tmp_path / "dotfiles" / "kitty"
    target.mkdir(parents=True)
    (target / "kitty.conf").write_text("repo")
    (home / ".config" / "kitty").symlink_to(target)
    (home / ".config" / "app.conf").symlink_to(target / "kitty.conf")
    data = base64.b64encode(b"x").decode()
    cases = [
        ({"id": "~/.ssh", "rel": "config", "action": "write", "data": data, "expect": None}, "excluded"),
        ({"id": "~/.config/x", "rel": "../../.ssh/k", "action": "write", "data": data, "expect": None}, "invalid"),
        ({"id": "~/.config/kitty", "rel": "kitty.conf", "action": "write", "data": data,
          "expect": None}, "symlink"),
        ({"id": "~/.config/app.conf", "rel": "", "action": "write", "data": data, "expect": None}, "symlink"),
    ]
    for op, expected in cases:
        (res,) = write_files([op], home, tmp_path / "backups")
        assert not res["ok"] and expected in res["error"], res
    assert (target / "kitty.conf").read_text() == "repo"


def test_package_and_service_ops(world):
    from sameish.repo import DNF_ROOT_CACHE
    from sameish.session import Item

    cmp, items, _store, inv, _ = session(world)
    index = "\n".join([
        "fzf\thttps://github.com/junegunn/fzf\tCommand-line fuzzy finder",
        "golang-github-jesseduffield-lazygit\thttps://github.com/jesseduffield/lazygit\tSimple terminal UI for git",
    ]) + "\n"
    argv = ("dnf", "repoquery", "-C", *DNF_ROOT_CACHE, "--available", "--qf", "%{name}\t%{url}\t%{summary}\n")
    res = {argv: CommandResult((), 0, index, ""),
           ("systemctl", "list-unit-files", "libvirtd.service", "--no-legend", "--no-pager"): CommandResult((), 0, "", "")}
    rroot = world["right"][0]
    (rroot / "etc" / "os-release").write_text("ID=fedora\nNAME=Fedora\n")
    right = FakeMachine(world["right"][1], rroot, FixtureRunner(res, tools={"dnf", "systemctl"}))
    machines = {"left": FakeMachine(world["left"][1], world["left"][0]), "right": right}
    mk = cmp.left["machine_key"]
    inv["left"]["package_index"] = {"fzf": {"url": "https://github.com/junegunn/fzf"},
                                    "lazygit": {"url": "https://github.com/jesseduffield/lazygit"},
                                    "ghostty": {"url": "https://ghostty.org"}}
    inv["left"]["resources"].append({"kind": "package", "id": "paru", "attrs": {
        "distro_specific": ["depends on the package manager (pacman)"]}})
    inv["left"]["host"]["os"] = {"ID": "arch"}
    pk = lambda n: Item(key=f"package:{n}", area="package", title=n, state="only-left",  # noqa: E731
                        left={"chosen": n}, right=None, view="planned", decision={"action": "use", "source": mk})
    sv = lambda u: Item(key=f"service:{u}", area="service", title=u, state="only-left",  # noqa: E731
                        left={"enabled": True}, right=None, view="planned", decision={"action": "use", "source": mk})
    items = [pk("fzf"), pk("lazygit"), pk("ghostty"), pk("paru"), sv("libvirtd.service"), sv("sshd.service")]
    plan = build_plan(cmp, items, {}, inv, machines)
    ops = {o.item: o for o in plan.ops}
    assert ops["package:fzf"].params["names"] == ["fzf"] and ops["package:fzf"].status == "ready"
    assert ops["package:lazygit"].params["names"] == ["golang-github-jesseduffield-lazygit"]
    assert ops["package:ghostty"].status == "unsupported"
    assert ops["package:paru"].status == "unsupported" and "specific to Arch Linux" in ops["package:paru"].reason
    assert ops["service:libvirtd.service"].status == "blocked"  # unit not installed there
    assert ops["service:sshd.service"].status == "blocked"  # protected: remote access
    assert command_preview(Op("", "right", "package-install", "", privileged=True,
                              params={"family": "fedora", "names": ["fzf"]})) == "sudo dnf install -- fzf"
    apply_plan(plan, machines, echo=lambda s: None)
    assert right.commands == [(True, ["dnf", "install", "--", "fzf", "golang-github-jesseduffield-lazygit"])]


def test_failed_command_stops(world):
    cmp, _items, _store, _inv, _ = session(world)
    machines = {s: FakeMachine(world[s][1], world[s][0], rc=1) for s in ("left", "right")}
    from sameish.plan import Plan
    plan = Plan(cmp.left, cmp.right, ops=[
        Op("a", "right", "service-enable", "enable a", params={"unit": "a.service", "scope": "user"}),
        Op("b", "right", "service-enable", "enable b", params={"unit": "b.service", "scope": "user"}),
    ])
    outcomes = apply_plan(plan, machines, echo=lambda s: None)
    assert [o.ok for o in outcomes] == [False]
    assert machines["right"].commands == [(False, ["systemctl", "--user", "enable", "--", "a.service"])]


def test_stow_commands_and_unsafe_names():
    class M:
        def home_path(self, rel):
            return "/h/" + rel if rel else "/h"
    from sameish.apply import ApplyError, _command
    link = Op("", "right", "stow-link", "", params={"dir": "~/.dotfiles", "package": "helix"})
    assert _command(link, M()) == ["stow", "--dir", "/h/.dotfiles", "--target", "/h", "-S", "helix"]
    for bad in ("-D", "--adopt", "a b"):
        with pytest.raises(ApplyError):
            _command(Op("", "right", "stow-link", "", params={"dir": "~/.dotfiles", "package": bad}), M())
        with pytest.raises(ApplyError):
            _command(Op("", "right", "package-install", "", params={"family": "arch", "names": [bad]}), M())


def _stow_krunner(world):
    lhome, rhome = world["left"][1], world["right"][1]
    src = lhome / ".dotfiles" / "krunner" / ".config"
    src.mkdir(parents=True)
    (src / "krunnerrc").write_text("[General]\nFreeFloating=true\n")
    (lhome / ".config" / "krunnerrc").symlink_to("../.dotfiles/krunner/.config/krunnerrc")
    (rhome / ".config" / "krunnerrc").write_text("[General]\nFreeFloating=false\n")
    return lhome / ".config" / "krunnerrc", src / "krunnerrc", rhome / ".config" / "krunnerrc"


def test_stow_managed_setting_compares_and_copies_out(world):
    _link, _source, plain = _stow_krunner(world)
    _cmp, items, *_ = session(world)
    item = next(i for i in items if i.key == "home:~/.config/krunnerrc")
    assert item.state == "differs"  # not "only on the desktop"
    assert item.left["stow"]["package"] == "krunner" and "stow" not in item.right
    decide(world, "home:~/.config/krunnerrc", "use", "left")
    plan, machines = plan_for(world)
    outcomes = apply_plan(plan, machines, echo=lambda s: None)
    assert all(o.ok for o in outcomes)
    assert plain.read_text() == "[General]\nFreeFloating=true\n"


def test_writes_to_stow_managed_side_go_to_the_source(world):
    link, source, _plain = _stow_krunner(world)
    decide(world, "home:~/.config/krunnerrc", "use", "right")
    plan, machines = plan_for(world)
    (op,) = [o for o in plan.ops if o.item == "home:~/.config/krunnerrc"]
    assert op.params["id"] == "~/.dotfiles/krunner/.config/krunnerrc" and "Stow source" in op.summary
    outcomes = apply_plan(plan, machines, echo=lambda s: None)
    assert all(o.ok for o in outcomes), outcomes[0].message
    assert link.is_symlink()  # the link itself is untouched
    assert source.read_text() == "[General]\nFreeFloating=false\n"


def test_stow_managed_file_is_never_deleted(world):
    link, source, plain = _stow_krunner(world)
    plain.unlink()
    decide(world, "home:~/.config/krunnerrc", "use", "right")  # wanted state: absent
    plan, machines = plan_for(world)
    (op,) = [o for o in plan.ops if o.item == "home:~/.config/krunnerrc"]
    assert op.status == "unsupported" and "Stow" in op.reason
    apply_plan(plan, machines, allow_removals=True, echo=lambda s: None)
    assert link.is_symlink() and source.exists()


def test_ui_plan_and_apply_flow(world):
    import json
    import threading
    import time
    from http.server import ThreadingHTTPServer

    from sameish.web.server import App, make_handler
    from test_web import TOKEN, call

    _cmp, _items, _store, inv, machines = session(world)
    snapshots = {"L": inv["left"], "R": inv["right"]}

    def loader(spec):
        side = "left" if spec == "L" else "right"
        fresh = inspect(FixtureRunner({}, tools=set()), root=world[side][0], machine="x86_64",
                        home=world[side][1]).to_dict()
        fresh["host"]["hostname"] = snapshots[spec]["host"]["hostname"]
        return fresh

    app = App("L", "R", loader, machines=machines)
    port = [0]
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app, TOKEN, port))
    port[0] = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port[0]}"
    try:
        assert call(f"{base}/api/decide", {"action": "use", "source": "left",
                                           "items": [{"key": "home:~/.config/htop"}]})[0] == 200
        plan = json.loads(call(f"{base}/api/plan")[1])
        assert plan["ready"] == 1 and plan["ops"][0]["kind"] == "file-write"
        assert call(f"{base}/api/apply", {"allow_removals": False})[0] == 400  # no explicit confirmation
        status, _body = call(f"{base}/api/apply", {"confirm": "apply", "allow_removals": False})
        assert status == 200
        for _ in range(100):
            job = json.loads(call(f"{base}/api/apply")[1])
            if job["state"] == "finished":
                break
            time.sleep(0.05)
        assert job["state"] == "finished" and job["done"] == 1 and not job["error"], job
        assert (world["right"][1] / ".config/htop/htoprc").read_text() == "tree_view=1\n"
        session_after = json.loads(call(f"{base}/api/session")[1])
        assert not any(i["key"] == "home:~/.config/htop" for i in session_after["items"])  # now the same
        # A decision change invalidates the reviewed plan.
        call(f"{base}/api/plan")
        call(f"{base}/api/decide", {"action": "ignore", "items": [{"key": "home:~/.config/kdeglobals"}]})
        assert call(f"{base}/api/apply", {"confirm": "apply"})[0] == 400
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_redacted_values_are_not_copied_key_by_key(world):
    from sameish.content import compare_setting, read_setting
    from sameish.web.server import _fp

    (world["left"][1] / ".config" / "app.conf").write_text("theme=dark\napi_token=s3cr3t\n")
    (world["right"][1] / ".config" / "app.conf").write_text("theme=light\n")
    cmp, *_ = session(world)
    (f,) = compare_setting(read_setting("~/.config/app.conf", world["left"][1]),
                           read_setting("~/.config/app.conf", world["right"][1]))
    e = next(x for x in f["entries"] if x["key"] == "api_token")
    assert e["left"] == "«redacted»"
    fp = _fp({cmp.left["machine_key"]: e["left"], cmp.right["machine_key"]: e["right"]})
    decide(world, "home:~/.config/app.conf#::api_token", "use", "left", fingerprint=fp)
    plan, machines = plan_for(world)
    outcomes = apply_plan(plan, machines, echo=lambda s: None)
    assert not outcomes[0].ok and "secret" in outcomes[0].message
    assert "s3cr3t" not in (world["right"][1] / ".config" / "app.conf").read_text()


# --- per-file choices inside a folder ------------------------------------------------------


def _herdr(world):
    for side, cfg in (("left", "theme = 'dark'\n"), ("right", "theme = 'light'\n")):
        d = world[side][1] / ".config" / "herdr"
        d.mkdir()
        (d / "config.toml").write_text(cfg)
        (d / "session.json").write_text(f'{{"from": "{side}"}}\n')
    (world["left"][1] / ".config" / "herdr" / "extra.toml").write_text("x = 1\n")


def decide_file(world, rel, side, fingerprint=None):
    from sameish.plan import home_file_fingerprint
    from sameish.session import Item, file_key

    cmp, _items, store, inv, _m = session(world)
    mk = {"left": cmp.left["machine_key"], "right": cmp.right["machine_key"]}
    fp = fingerprint or home_file_fingerprint(inv, mk, "~/.config/herdr", rel)
    item = Item(key=file_key("home:~/.config/herdr", rel), area="home", title=rel, state="file-differs",
                left=None, right=None, fingerprint=fp)
    store.decide(item, "use", mk[side], file=rel)
    store.save()


def test_one_file_of_a_folder_is_copied_alone(world):
    _herdr(world)
    decide_file(world, "config.toml", "left")
    plan, machines = plan_for(world)
    (op,) = [o for o in plan.ops if o.item == "home:~/.config/herdr"]
    assert (op.kind, op.target, op.status) == ("file-write", "right", "ready")
    assert op.summary == "update ~/.config/herdr/config.toml"
    outcomes = apply_plan(plan, machines, echo=lambda s: None)
    assert all(o.ok for o in outcomes)
    rdir = world["right"][1] / ".config" / "herdr"
    assert (rdir / "config.toml").read_text() == "theme = 'dark'\n"
    assert (rdir / "session.json").read_text() == '{"from": "right"}\n'  # untouched
    assert not (rdir / "extra.toml").exists()
    plan, _ = plan_for(world)  # done: nothing left to do for it, and no "changed" complaint
    assert not [o for o in plan.ops if o.item == "home:~/.config/herdr"]


def test_file_choice_made_before_a_change_is_not_applied(world):
    _herdr(world)
    decide_file(world, "config.toml", "left")
    (world["left"][1] / ".config/herdr/config.toml").write_text("theme = 'other'\n")
    plan, _ = plan_for(world)
    (op,) = [o for o in plan.ops if o.item == "home:~/.config/herdr"]
    assert op.status == "needs-review" and "changed since you chose" in op.reason


def test_file_choice_for_a_file_missing_on_the_source_is_an_opt_in_delete(world):
    _herdr(world)
    decide_file(world, "extra.toml", "right")  # right has none: the wanted state is absent
    plan, machines = plan_for(world)
    (op,) = [o for o in plan.ops if o.item == "home:~/.config/herdr"]
    assert (op.kind, op.target, op.destructive) == ("file-delete", "left", True)
    assert apply_plan(plan, machines, echo=lambda s: None) == []
    assert (world["left"][1] / ".config/herdr/extra.toml").exists()


def test_whole_folder_decision_wins_over_file_choices(world):
    _herdr(world)
    decide_file(world, "config.toml", "right")
    decide(world, "home:~/.config/herdr", "ignore")
    plan, _ = plan_for(world)
    assert not [o for o in plan.ops if o.item == "home:~/.config/herdr"]


def _plan_with_partial_source(world, side):
    """As if side's ~/.config/herdr had been read incompletely (e.g. a snapshot taken by a version
    that tripped over a socket there)."""
    cmp, items, store, inv, machines = session(world)
    for r in inv[side]["resources"]:
        if r["id"] == "~/.config/herdr":
            r["attrs"]["contents_partial"] = True
    return build_plan(cmp, items, store.decisions, inv, machines), machines, inv, cmp


def test_one_file_can_be_taken_from_a_folder_that_was_not_read_completely(world):
    _herdr(world)
    decide_file(world, "config.toml", "left")
    plan, machines, _inv, _cmp = _plan_with_partial_source(world, "left")
    (op,) = [o for o in plan.ops if o.item == "home:~/.config/herdr"]
    assert (op.kind, op.status) == ("file-write", "ready")
    assert all(o.ok for o in apply_plan(plan, machines, echo=lambda s: None))
    assert (world["right"][1] / ".config/herdr/config.toml").read_text() == "theme = 'dark'\n"


def test_a_file_missing_from_an_incompletely_read_folder_is_never_deleted_elsewhere(world):
    from sameish.plan import home_file_fingerprint

    _herdr(world)
    (world["left"][1] / ".config/herdr/extra.toml").unlink()
    (world["right"][1] / ".config/herdr/extra.toml").write_text("y = 2\n")
    _plan, _m, inv, cmp = _plan_with_partial_source(world, "left")
    mk = {"left": cmp.left["machine_key"], "right": cmp.right["machine_key"]}
    decide_file(world, "extra.toml", "left", fingerprint=home_file_fingerprint(inv, mk, "~/.config/herdr", "extra.toml"))
    plan, machines, _inv, _cmp = _plan_with_partial_source(world, "left")
    (op,) = [o for o in plan.ops if o.item == "home:~/.config/herdr"]
    assert (op.kind, op.status) == ("file-delete", "unsupported") and "isn't known to be missing" in op.reason
    apply_plan(plan, machines, allow_removals=True, echo=lambda s: None)
    assert (world["right"][1] / ".config/herdr/extra.toml").exists()


def test_package_removal_and_marking_use_the_target_machines_package_manager(world):
    """Remove and mark ops once carried no family, and apply fell through to dnf on any machine."""
    from sameish.session import Item

    cmp, _items, _store, inv, _ = session(world)
    inv["left"]["host"]["os"] = {"ID": "arch"}
    inv["right"]["host"]["os"] = {"ID": "fedora"}
    mk = {"left": cmp.left["machine_key"], "right": cmp.right["machine_key"]}
    remove = Item(key="package:fzf", area="package", title="fzf", state="only-left", left={"chosen": "fzf"},
                  right=None, view="planned", decision={"action": "use", "source": mk["right"]})
    mark = Item(key="package:git", area="package", title="git", state="dependency-on-right",
                left={"chosen": "git"}, right={"installed": ["git"]}, view="planned",
                detail={"candidates": ["git"]}, decision={"action": "use", "source": mk["left"]})
    plan = build_plan(cmp, [remove, mark], {}, inv, {})
    ops = {o.kind: o for o in plan.ops}
    assert command_preview(ops["package-remove"]) == "sudo pacman -Rs -- fzf"
    assert command_preview(ops["package-mark"]) == "sudo dnf mark user -- git"


def test_package_commands_refuse_a_distribution_they_dont_know():
    from sameish.apply import ApplyError, _command

    for kind in ("package-install", "package-remove", "package-mark"):
        for family in (None, "other", "gentoo"):
            params = {"names": ["fzf"], "reason": "explicit"} | ({"family": family} if family else {})
            with pytest.raises(ApplyError):
                _command(Op("", "right", kind, "", privileged=True, params=params), None)


# --- applying in a terminal of its own -------------------------------------------------------


def _demo(tmp_path, monkeypatch, terminal):
    from sameish.web.server import demo_app

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    app = demo_app(tmp_path / "demo")
    app.terminal = terminal
    return app


def test_plans_that_run_commands_are_applied_in_a_terminal(tmp_path, monkeypatch):
    import pytest

    app = _demo(tmp_path, monkeypatch, terminal=True)
    app.decide({"action": "use", "source": "left", "items": [{"key": "home:~/.config/htop"}]})
    plan = app.plan()
    assert plan["ready"] == 1 and plan["terminal"] is None  # a file write: applied in the browser
    app.decide({"action": "use", "source": "left", "items": [{"key": "package:fd"}]})
    plan = app.plan()
    assert plan["terminal"]["kinds"] == ["package-install"]
    assert plan["terminal"]["command"].split()[-3:] == ["apply", "laptop", "desktop"]
    with pytest.raises(ValueError, match="run it in a terminal"):
        app.start_apply(False)
    # Removals change the command; a removal that isn't included doesn't need a terminal.
    assert "--allow-removals" in app.plan(allow_removals=True)["terminal"]["command"]


def test_the_demo_still_applies_commands_in_the_browser(tmp_path, monkeypatch):
    app = _demo(tmp_path, monkeypatch, terminal=False)
    app.decide({"action": "use", "source": "left", "items": [{"key": "package:fd"}]})
    assert app.plan()["terminal"] is None


def test_terminal_command(tmp_path, monkeypatch):
    import shlex

    from sameish import cli

    monkeypatch.setattr(cli, "program_argv", lambda: ["sameish"])
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    snap = tmp_path / "arch.sameish"
    snap.write_text("x")
    monkeypatch.chdir(tmp_path)
    assert cli.terminal_command("local", "arch.sameish", False, False) == f"sameish apply {snap}"
    assert cli.terminal_command("laptop", "desktop", True, True) == \
        "sameish apply laptop desktop --allow-removals --refresh-metadata"
    monkeypatch.setenv("XDG_STATE_HOME", "/tmp/my state")
    assert cli.terminal_command("local", "desktop", False, False) == \
        f"XDG_STATE_HOME={shlex.quote('/tmp/my state')} sameish apply desktop"


def test_program_argv(monkeypatch, tmp_path):
    import sys

    from sameish import cli

    monkeypatch.setattr(sys, "argv", ["/x/sameish/__main__.py"])
    assert cli.program_argv() == [sys.executable, "-m", "sameish"]
    script = tmp_path / "sameish"
    script.write_text("#!/bin/sh\n")
    monkeypatch.setattr(sys, "argv", [str(script)])
    monkeypatch.setenv("PATH", "/nonexistent")
    assert cli.program_argv() == [str(script)]


def test_program_argv_from_a_virtualenv_is_a_full_path(monkeypatch, tmp_path):
    import sys

    from sameish import cli

    script = tmp_path / "bin" / "sameish"
    script.parent.mkdir()
    script.write_text("#!/bin/sh\n")
    script.chmod(0o755)
    monkeypatch.setattr(sys, "argv", [str(script)])
    monkeypatch.setenv("PATH", str(script.parent))  # as `uv run` sets it
    monkeypatch.setattr(sys, "prefix", str(tmp_path))
    monkeypatch.setattr(sys, "base_prefix", "/usr")
    assert cli.program_argv() == [str(script)]
    monkeypatch.setattr(sys, "base_prefix", str(tmp_path))  # not a virtualenv: on PATH for good
    assert cli.program_argv() == ["sameish"]
