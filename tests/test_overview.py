import copy
import json

from sameish.apply import MAX_SYNCS, Outcome, after_apply
from sameish.compare import compare, validate
from sameish.overview import diary, meter
from sameish.plan import Op, Plan
from sameish.providers.dnfhistory import parse_history
from sameish.providers.pacmanlog import parse_log
from sameish.provenance import package_events
from sameish.session import DecisionStore, apply_decisions, build_items
from test_compare import inventory, res

PACMAN_LOG = """\
[2026-01-01T10:00:00+0000] [PACMAN] Running 'pacman -r /mnt -Sy base vim'
[2026-01-01T10:00:05+0000] [ALPM] installed base (3-2)
[2026-01-01T10:00:06+0000] [ALPM] installed vim (9.1-1)
[2026-01-02T09:00:00+0000] [PACMAN] Running 'pacman -S obs-studio'
[2026-01-02T09:00:04+0000] [ALPM] installed libfoo (1.0-1)
[2026-01-02T09:00:05+0000] [ALPM] installed obs-studio (31.0-1)
[2026-01-03T09:00:00+0000] [PACMAN] Running 'pacman -Syu'
[2026-01-03T09:00:05+0000] [ALPM] upgraded vim (9.1-2)
[2026-01-04T09:00:00+0000] [PACMAN] Running 'pacman -S vim'
[2026-01-04T09:00:05+0000] [ALPM] reinstalled vim (9.1-2)
[2026-01-05T09:00:00+0000] [PACMAN] Running 'pacman -Rs obs-studio'
[2026-01-05T09:00:03+0000] [ALPM] removed obs-studio (31.0-1)
[2026-01-05T09:00:04+0000] [ALPM] removed libfoo (1.0-1)
"""


def test_pacman_events_are_what_the_user_asked_for():
    events = package_events(parse_log(PACMAN_LOG))
    assert events["begins"] == "2026-01-01T10:00:00+00:00"
    # Installer run, upgrade and reinstall are not events; dependencies are only counted.
    assert [(e["action"], e["names"], e["others"]) for e in events["events"]] == [
        ("install", ["obs-studio"], 1), ("remove", ["obs-studio"], 1)]
    assert events["events"][1]["command"] == "pacman -Rs obs-studio"


def test_events_from_odd_logs_are_skipped_rather_than_breaking_the_inventory():
    log = ("[2018-05-01 10:00] [PACMAN] Running 'pacman -S oldtool'\n"
           "[2018-05-01 10:00] [ALPM] installed oldtool (1-1)\n"
           "[2026-01-02T09:00:00+0000] [PACMAN] Running 'pacman -U ./-weird-1-1-any.pkg.tar.zst ok-1-1-any.pkg.tar.zst'\n"
           "[2026-01-02T09:00:01+0000] [ALPM] installed -weird (1-1)\n"
           "[2026-01-02T09:00:01+0000] [ALPM] installed ok (1-1)\n")
    events = package_events(parse_log(log))
    assert [e["names"] for e in events["events"]] == [["ok"]]
    inv = inventory("x", "arch", [])
    inv["history"] = events
    validate(inv, "peer")


def test_dnf_removals_name_what_the_user_had_chosen():
    txs = [
        {"id": 1, "start_time": 1700000000, "end_time": 1700000100, "description": "", "packages": [
            {"nevra": "bash-0:5.2-1.fc43.x86_64", "action": "Install", "reason": "User"}]},
        {"id": 2, "start_time": 1700100000, "end_time": 1700100100, "description": "dnf install tailscale",
         "packages": [{"nevra": "tailscale-0:1.80-1.x86_64", "action": "Install", "reason": "User"},
                      {"nevra": "libz-0:1-1.x86_64", "action": "Install", "reason": "Dependency"}]},
        {"id": 3, "start_time": 1700200000, "end_time": 1700200100, "description": "dnf remove tailscale",
         "packages": [{"nevra": "tailscale-0:1.80-1.x86_64", "action": "Remove", "reason": "User"},
                      {"nevra": "libz-0:1-1.x86_64", "action": "Remove", "reason": "Dependency"}]},
    ]
    history, _ = parse_history(json.dumps(txs))
    events = package_events(history)["events"]
    assert [(e["action"], e["names"], e["others"]) for e in events] == [
        ("install", ["tailscale"], 1), ("remove", ["tailscale"], 1)]


def _pair(left_res, right_res, left_history=None, right_history=None):
    left, right = inventory("laptop", "arch", left_res), inventory("desktop", "fedora", right_res)
    left["host"]["machine_key"], right["host"]["machine_key"] = "aaaa", "bbbb"
    for inv, hist in ((left, left_history), (right, right_history)):
        inv["package_index"] = {r["id"]: {} for r in inv["resources"] if r["kind"] == "package"}
        inv["history"] = hist
    return left, right


def pkg(name):
    return res("package", name, "selected", scope="system", status="explicit")


def test_meter_counts_honestly(tmp_path):
    left, right = _pair(
        [pkg("git"), pkg("fd"), pkg("tmux"), res("config-file", "~/.config/a", fingerprint="1"),
         res("config-file", "~/.config/b", fingerprint="x")],
        [pkg("git"), pkg("bat"), res("config-file", "~/.config/a", fingerprint="1"),
         res("config-file", "~/.config/b", fingerprint="y")])
    cmp = compare(left, right)
    items = build_items(cmp)
    store = DecisionStore.for_peers(cmp.left, cmp.right, base=tmp_path)
    by_key = {i.key: i for i in items}
    store.decide(by_key["package:tmux"], "ignore")
    store.decide(by_key["package:bat"], "use", "aaaa")
    apply_decisions(items, store)
    m = meter(cmp, items)
    t = m["total"]
    assert (t["same"], t["planned"], t["ignored"], t["differs"]) == (2, 1, 1, 2)
    assert t["counted"] == 5  # ignored isn't counted
    assert t["percent"] == 40 and t["projected"] == 60
    areas = {a["area"]: a for a in m["areas"]}
    assert areas["home"]["percent"] == 50 and areas["package"]["counted"] == 3


def test_meter_rounds_down_and_never_claims_100_with_a_difference():
    same = [pkg(f"p{i}") for i in range(199)]
    left, right = _pair([*same, pkg("only-here")], same)
    cmp = compare(left, right)
    assert meter(cmp, build_items(cmp))["total"]["percent"] == 99


def test_diary_says_where_each_entry_stands_now(tmp_path):
    lh = {"begins": "2026-01-01T00:00:00+00:00", "events": [
        {"at": "2026-01-02T09:00:00+00:00", "action": "install", "names": ["fd", "git", "zed"], "others": 0,
         "command": "pacman -S fd git zed"},
        {"at": "2026-01-03T09:00:00+00:00", "action": "remove", "names": ["zed", "bat", "nano"], "others": 2,
         "command": "pacman -Rs zed bat nano"},
    ]}
    left, right = _pair(
        [pkg("fd"), pkg("git"),
         res("config-file", "~/.config/a", fingerprint="x", modified="2026-01-04T10:00:00+00:00"),
         res("config-file", "~/.config/old", "baseline", fingerprint="z", modified="2025-12-31T10:00:00+00:00"),
         res("config-dir", "~/.config/brave", "sensitive", modified="2026-01-04T11:00:00+00:00"),
         res("config-file", "/etc/pacman.conf", "selected", scope="system", modified="2026-01-04T12:00:00+00:00")],
        [pkg("git"), pkg("bat"), res("config-file", "~/.config/a", fingerprint="y")], lh, None)
    cmp = compare(left, right)
    items = build_items(cmp)
    store = {"syncs": [{"at": "2026-01-05T00:00:00+00:00", "ops": [
        {"machine": "bbbb", "summary": "install fd", "item": "package:fd", "ok": True}]}]}
    d = diary({"left": left, "right": right}, cmp, items, store)
    ev = d["events"]
    assert [e["kind"] for e in ev] == ["sync", "etc", "setting", "remove", "install"]  # newest first
    assert ev[0]["ops"] == [{"side": "right", "summary": "install fd", "ok": True}]
    status = {(e["kind"], n["name"]): (n["status"], n["item"]) for e in ev for n in e.get("names", [])}
    assert status[("install", "fd")] == ("differs", "package:fd")
    assert status[("install", "git")] == ("same", None)
    assert status[("install", "zed")] == ("gone", None)  # removed again since
    assert status[("remove", "bat")] == ("differs", "package:bat")  # still on desktop
    assert status[("remove", "nano")] == ("gone-both", None)
    assert status[("setting", "~/.config/a")] == ("differs", "home:~/.config/a")
    assert status[("etc", "/etc/pacman.conf")] == (None, None)
    # Baseline and sensitive files are not diary material; file times are marked approximate.
    assert ("setting", "~/.config/old") not in status and ("setting", "~/.config/brave") not in status
    assert all(e["approx"] for e in ev if e["kind"] in ("setting", "etc"))
    assert any("desktop: no package history" in n for n in d["notes"])
    assert any("Flatpak" in n for n in d["notes"])


def test_syncs_are_remembered_per_machine_and_capped(tmp_path):
    store = DecisionStore(tmp_path / "s.json", {"schema": "x", "peers": {}, "decisions": {}})
    plan = Plan({"machine_key": "aaaa"}, {"machine_key": "bbbb"})
    for n in range(MAX_SYNCS + 5):
        outcomes = [Outcome(Op("package:fd", "right", "package-install", f"install fd {n}"), True),
                    Outcome(Op("home:~/.x", "left", "file-write", "update ~/.x"), False, "changed")]
        after_apply(outcomes, store, plan)
    syncs = store.data["syncs"]
    assert len(syncs) == MAX_SYNCS and syncs[-1]["ops"][0]["summary"] == f"install fd {MAX_SYNCS + 4}"
    assert [(o["machine"], o["ok"]) for o in syncs[-1]["ops"]] == [("bbbb", True), ("aaaa", False)]
    after_apply([], store, plan)  # nothing applied: no sync recorded
    assert len(store.data["syncs"]) == MAX_SYNCS


def test_demo_overview_is_consistent(tmp_path):
    from sameish.demo import setup
    from sameish.web.server import App

    world = setup(tmp_path / "demo")
    for name in ("laptop", "desktop"):
        validate(copy.deepcopy(world.inventory(name)), name)  # the demo history is valid peer data
    app = App("laptop", "desktop", world.inventory, world.machines)
    o = app.overview()
    assert o["meter"]["total"]["same"] == len(app.cmp.same) + app.cmp.home_same_partial
    kinds = {e["kind"] for e in o["diary"]["events"]}
    assert {"install", "remove", "setting", "service", "program", "sync"} <= kinds
    assert app.session()["meter"] == o["meter"]
