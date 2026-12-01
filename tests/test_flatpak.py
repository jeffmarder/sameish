"""Flatpak apps: inventory, comparison, planning and applying. All flatpak output here is
synthetic, shaped like flatpak 1.18's plain (non-terminal) output: tab-separated, no header."""

import pytest

from sameish.apply import _command, apply_plan
from sameish.compare import InventoryError, compare, validate
from sameish.plan import Op, Plan, build_plan
from sameish.providers import flatpak
from sameish.runner import CommandResult, FixtureRunner
from sameish.session import Item, build_items
from test_apply import FakeMachine
from test_compare import inventory

FLATHUB = "https://dl.flathub.org/repo/"
LIST = ("flatpak", "list", "--app", f"--columns={flatpak.LIST_COLUMNS}")


def remotes_argv(inst):
    return ("flatpak", "remotes", f"--{inst}", "--columns=name,url,options")


def ls_argv(inst, remote, cached=True):
    return ("flatpak", "remote-ls", f"--{inst}", *(["--cached"] if cached else []), "--app",
            "--columns=application,branch", "--", remote)


def ok(argv, out):
    return CommandResult(argv, 0, out, "")


def fail(argv, err="error: boom"):
    return CommandResult(argv, 1, "", err)


LISTING = (
    "org.gimp.GIMP\tflathub\tsystem\tstable\tx86_64\t3.0.4\tGNU Image Manipulation Program\n"
    "md.obsidian.Obsidian\tflathub\tuser\tstable\tx86_64\t\tObsidian\n"          # empty version
    "com.example.Tabbed\tflathub\tsystem\tbeta\tx86_64\t1.0\tName\twith a tab\n"  # tab in the free-text name
    "org.example.Custom\tflathub\tsdcard\tstable\tx86_64\t1\tCustom\n"           # another installation
    "Application ID\tOrigin\tInstallation\tBranch\tArch\tVersion\tName\n"         # a header row, if one appeared
    "-oProxyCommand.x.y\tflathub\tsystem\tstable\tx86_64\t1\tEvil\n"
    "too\tfew\n"
)


def test_parse_list_keeps_valid_rows_and_counts_the_rest():
    apps, bad = flatpak.parse_list(LISTING)
    assert [a["app"] for a in apps] == ["org.gimp.GIMP", "md.obsidian.Obsidian", "com.example.Tabbed",
                                        "org.example.Custom"]
    assert apps[1]["version"] == "" and apps[2]["name"] == "Name\twith a tab"
    assert len(bad) == 3


def test_app_id_branch_and_remote_rules_follow_flatpak():
    for good in ("org.gimp.GIMP", "com.github.tchx84.Flatseal", "io.github.Faugus.faugus-launcher", "a.b.c"):
        assert flatpak.valid_app(good), good
    for bad in ("org.gimp", "-org.a.b", "org.1a.b", "org.a-b.c", "org..b.c", ".org.a.b", "org.a.b.",
                "org.a.b c", "a" * 252 + ".b.c", "--installation=x.y.z"):
        assert not flatpak.valid_app(bad), bad
    assert flatpak.valid_branch("stable") and flatpak.valid_branch("23.08") and not flatpak.valid_branch("-x")
    assert flatpak.valid_remote("GeForceNOW") and flatpak.valid_remote("my-repo.1")
    for bad in ("", "-x", "--sideload-repos=/tmp", "a b", "a/b", ".x"):
        assert not flatpak.valid_remote(bad), bad


def test_collect():
    runner = FixtureRunner({
        LIST: ok(LIST, LISTING),
        remotes_argv("user"): ok(remotes_argv("user"), f"flathub\t{FLATHUB}\t\n"),
        remotes_argv("system"): ok(remotes_argv("system"), f"flathub\t{FLATHUB}\t\nfedora\toci+https://registry.example\toci\n"),
    }, tools={"flatpak"})
    res = flatpak.collect(runner)
    apps = {r.id: r for r in res.resources if r.kind == "flatpak-app"}
    assert set(apps) == {"org.gimp.GIMP", "md.obsidian.Obsidian", "com.example.Tabbed"}
    assert apps["md.obsidian.Obsidian"].scope == "user" and apps["org.gimp.GIMP"].attrs["origin_url"] == FLATHUB
    remotes = {(r.id, r.scope): r.attrs for r in res.resources if r.kind == "flatpak-remote"}
    assert remotes[("fedora", "system")]["options"] == ["oci"]
    assert res.coverage.counts == {"apps": 3, "remotes": 3}
    assert any("not understood" in n for n in res.coverage.notes)
    assert any("sdcard" in n for n in res.coverage.notes)


def test_collect_without_flatpak_or_when_it_fails():
    res = flatpak.collect(FixtureRunner({}, tools=set()))
    assert res.coverage.area == "flatpak" and res.coverage.notes == ["flatpak is not installed"]
    res = flatpak.collect(FixtureRunner({LIST: fail(LIST)}, tools={"flatpak"}))
    assert res.coverage is None and "flatpak list failed" in res.warnings[0]  # not compared, said so


# --- comparison ---------------------------------------------------------------------------


def app(ident, inst="system", origin="flathub", url=FLATHUB, branch="stable", name=""):
    return {"kind": "flatpak-app", "id": ident, "provider": "flatpak", "scope": inst, "classification": "candidate",
            "status": "installed", "evidence": [],
            "attrs": {"installation": inst, "origin": origin, "origin_url": url, "branch": branch,
                      "arch": "x86_64", "version": "1", "name": name}}


def pair(left_apps, right_apps, right_areas=("flatpak",)):
    left = inventory("laptop", "arch", left_apps, areas=("flatpak",))
    right = inventory("desktop", "fedora", right_apps, areas=right_areas)
    left["host"]["machine_key"], right["host"]["machine_key"] = "L", "R"
    return left, right


def test_compare_by_app_id_whatever_the_remote_or_installation():
    left, right = pair([app("org.gimp.GIMP"), app("md.obsidian.Obsidian", "user")],
                       [app("org.gimp.GIMP", "user", origin="fh", branch="beta"), app("org.libreoffice.LibreOffice")])
    for inv in (left, right):
        validate(inv, "x")
    c = compare(left, right)
    assert c.flatpak_both == 1 and c.same["flatpak:org.gimp.GIMP"] == "installed"
    assert c.flatpak_only_left == ["md.obsidian.Obsidian"] and c.flatpak_only_right == ["org.libreoffice.LibreOffice"]
    items = {i.key: i for i in build_items(c)}
    ob = items["flatpak:md.obsidian.Obsidian"]
    assert ob.area == "flatpak" and ob.state == "only-left" and ob.right is None
    assert ob.left["installed"][0]["installation"] == "user"


def test_flatpak_not_inventoried_on_one_side_is_not_compared():
    left, right = pair([app("org.gimp.GIMP")], [], right_areas=())
    c = compare(left, right)
    assert not c.flatpak_only_left and any("Flatpak apps not compared" in n for n in c.notes)


def test_a_version_update_does_not_reopen_a_decision():
    left, right = pair([app("md.obsidian.Obsidian")], [])
    before = next(i for i in build_items(compare(left, right)) if i.area == "flatpak").fingerprint
    left["resources"][0]["attrs"]["version"] = "2"
    after = next(i for i in build_items(compare(left, right)) if i.area == "flatpak").fingerprint
    assert before == after


# --- destination checks ---------------------------------------------------------------------


def dest_runner(user="", system="", offers=None, cached_ok=True, tools=("flatpak",)):
    results = {remotes_argv("user"): ok(remotes_argv("user"), user),
               remotes_argv("system"): ok(remotes_argv("system"), system)}
    for (inst, remote), apps in (offers or {}).items():
        text = "".join(f"{a}\tstable\n" for a in apps)
        results[ls_argv(inst, remote)] = ok((), text) if cached_ok else fail(())
        results[ls_argv(inst, remote, cached=False)] = ok((), text)
    return FixtureRunner(results, tools=set(tools))


REQ = {"app": "md.obsidian.Obsidian", "branch": "stable", "url": FLATHUB, "origin": "flathub", "installation": "user"}


def test_find_source_prefers_the_same_installation_and_matches_by_url():
    r = dest_runner(user=f"fh\t{FLATHUB}\t\n", system=f"flathub\t{FLATHUB}\t\n",
                    offers={("user", "fh"): [REQ["app"]], ("system", "flathub"): [REQ["app"]]})
    assert flatpak.find_source(r, REQ) == {"ok": True, "installation": "user", "remote": "fh"}
    r = dest_runner(system=f"flathub\t{FLATHUB.rstrip('/')}\t\n", offers={("system", "flathub"): [REQ["app"]]})
    assert flatpak.find_source(r, REQ) == {"ok": True, "installation": "system", "remote": "flathub"}


def test_find_source_falls_back_from_a_stale_cache():
    r = dest_runner(user=f"flathub\t{FLATHUB}\t\n", offers={("user", "flathub"): [REQ["app"]]}, cached_ok=False)
    assert flatpak.find_source(r, REQ)["ok"]


@pytest.mark.parametrize("runner, expect", [
    (dest_runner(tools=()), "not installed"),
    (dest_runner(user="flathub\thttps://evil.example/repo\t\n"), "points to https://evil.example/repo"),
    (dest_runner(), "no remote for"),
    (dest_runner(user=f"flathub\t{FLATHUB}\t\n", offers={("user", "flathub"): ["org.other.App"]}), "doesn't offer"),
])
def test_find_source_fails_closed(runner, expect):
    a = flatpak.find_source(runner, REQ)
    assert a["ok"] is False and expect in a["error"]


def test_find_source_rejects_malformed_requests():
    r = dest_runner(user=f"flathub\t{FLATHUB}\t\n", offers={("user", "flathub"): [REQ["app"]]})
    for bad in ({"app": "-x.y.z"}, {"branch": "--x"}, {"installation": "root"}, {"url": ""}):
        assert flatpak.find_source(r, {**REQ, **bad})["ok"] is False


# --- plan and apply -----------------------------------------------------------------------


def planned(key, state, value, source):
    return Item(key=key, area="flatpak", title=key.split(":", 1)[1], state=state,
                left=value if state.endswith("left") else None, right=value if state.endswith("right") else None,
                view="planned", decision={"action": "use", "source": source})


def test_install_and_remove_plan_and_apply(machines):
    left, right = pair([app("md.obsidian.Obsidian", "user", name="Obsidian"), app("org.example.Gone")],
                       [app("org.libreoffice.LibreOffice")])
    c = compare(left, right)
    items = build_items(c)
    for i in items:
        if i.key == "flatpak:md.obsidian.Obsidian":
            i.view, i.decision = "planned", {"action": "use", "source": "L"}  # install on desktop
        elif i.key == "flatpak:org.libreoffice.LibreOffice":
            i.view, i.decision = "planned", {"action": "use", "source": "L"}  # laptop lacks it: remove on desktop
    plan = build_plan(c, items, {}, {"left": left, "right": right}, machines)
    ops = {o.item: o for o in plan.ops}
    inst = ops["flatpak:md.obsidian.Obsidian"]
    # The laptop had it for the user; the desktop only has Flathub system-wide, so that's where it goes.
    assert inst.status == "ready" and inst.params["remote"] == "flathub" and inst.privileged
    assert inst.summary == "install md.obsidian.Obsidian (Obsidian) from flathub, system-wide"
    rm = ops["flatpak:org.libreoffice.LibreOffice"]
    assert rm.kind == "flatpak-remove" and rm.destructive and rm.status == "ready"

    apply_plan(plan, machines, echo=lambda s: None)
    assert machines["right"].commands == [
        (True, ["flatpak", "install", "--system", "--", "flathub", "md.obsidian.Obsidian//stable"])]
    machines["right"].commands.clear()
    apply_plan(plan, machines, allow_removals=True, echo=lambda s: None)
    assert machines["right"].commands[-1] == (True, ["flatpak", "uninstall", "--system", "--",
                                                     "org.libreoffice.LibreOffice//stable"])


def test_user_installs_never_use_sudo():
    op = Op("x", "right", "flatpak-install", "", params={"app": "a.b.c", "branch": "stable", "remote": "fh",
                                                        "installation": "user"})
    assert _command(op, None) == ["flatpak", "install", "--user", "--", "fh", "a.b.c//stable"]
    rm = Op("x", "right", "flatpak-remove", "", params={"app": "a.b.c", "branch": "stable", "installation": "user"})
    assert _command(rm, None) == ["flatpak", "uninstall", "--user", "--", "a.b.c//stable"]


def test_destination_that_cannot_be_checked_blocks(machines, tmp_path):
    left, right = pair([app("org.example.Elsewhere", url="https://other.example/repo")], [])
    c = compare(left, right)
    items = [planned("flatpak:org.example.Elsewhere", "only-left", {"installed": [app("org.example.Elsewhere")["attrs"]]}, "L")]
    items[0].left["installed"][0]["origin_url"] = "https://other.example/repo"
    plan = build_plan(c, items, {}, {"left": left, "right": right}, machines)
    # The desktop has a "flathub" remote, but at another URL: never assumed to be the same source.
    assert plan.ops[0].status == "blocked" and "points to" in plan.ops[0].reason

    class Silent(FakeMachine):
        def probe(self, requests, refresh_metadata=False):
            return []
    rroot, rhome = machines["right"].root, machines["right"].home
    plan = build_plan(c, items, {}, {"left": left, "right": right}, {**machines, "right": Silent(rhome, rroot)})
    assert plan.ops[0].status == "blocked" and "didn't answer" in plan.ops[0].reason


def test_old_inventory_schema_is_refused():
    with pytest.raises(InventoryError, match="not supported"):
        validate({"schema": "sameish.inventory/0", "host": {}, "resources": []}, "peer")


def test_plan_holds_nothing_unchecked():
    plan = Plan({}, {})
    from sameish.plan import _plan_flatpak
    _plan_flatpak(plan, Item(key="flatpak:bad", area="flatpak", title="bad", state="only-left",
                             left={"installed": []}, right=None), "left")
    assert plan.ops[0].status == "blocked"
