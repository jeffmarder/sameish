"""Gentoo: the Portage provider, against a made-up root (no real machine's data)."""

import hashlib
import os
from pathlib import Path

import pytest

from sameish.compare import match_package
from sameish.inspection import inspect
from sameish.model import Classification as C
from sameish.providers.portage import atom_name, collect, depend_names, parse_contents, parse_world, split_pf
from sameish.runner import FixtureRunner


def md5(text: str) -> str:
    return hashlib.md5(text.encode()).hexdigest()


def package(root: Path, cat: str, pf: str, contents: list[str], *, repo="gentoo", slot="0", desc="",
            home="", rdepend="") -> None:
    d = root / "var/db/pkg" / cat / pf
    d.mkdir(parents=True)
    (d / "CONTENTS").write_text("".join(line + "\n" for line in contents))
    for name, value in (("repository", repo), ("SLOT", slot), ("DESCRIPTION", desc), ("HOMEPAGE", home),
                        ("RDEPEND", rdepend)):
        (d / name).write_text(value + "\n")


@pytest.fixture
def gentoo(tmp_path) -> Path:
    root = tmp_path / "root"
    etc = root / "etc"
    (etc / "helix").mkdir(parents=True)
    (etc / "os-release").write_text("NAME='Gentoo'\nID='gentoo'\n")
    (etc / "helix" / "languages.toml").write_text("mine\n")  # changed by you
    (etc / "helix" / "themes.toml").write_text("stock\n")  # as installed
    (etc / "helix" / "._cfg0000_languages.toml").write_text("new upstream\n")  # update waiting
    os.mkfifo(etc / "pipe.conf")  # a package file now replaced by a FIFO: must never be opened
    (etc / "my file.conf").write_text("a\n")
    (etc / "portage" / "sets").mkdir(parents=True)
    (etc / "portage" / "sets" / "desktop").write_text("app-misc/screen\n# comment\n")
    package(root, "app-editors", "helix-25.07.1", [
        "dir /etc", "dir /etc/helix",
        f"obj /etc/helix/languages.toml {md5('stock langs\n')} 1700000000",
        f"obj /etc/helix/themes.toml {md5('stock\n')} 1700000000",
        "dir /usr/bin", f"obj /usr/bin/hx {md5('elf')} 1700000000",
        "obj /usr/share/applications/Helix.desktop 0123 1700000000",
        "obj /etc/helix/gone.toml 0123 1700000000",
        "obj /etc/pipe.conf 0123 1700000000",
        f"obj /etc/my file.conf {md5('a\n')} 1700000000",
    ], desc="A post-modern text editor", home="https://helix-editor.com/ https://github.com/helix-editor/helix",
            rdepend=">=sys-libs/glibc-2.41-r6 dev-vcs/git")
    package(root, "dev-lang", "python-3.13.5", [], slot="3.13")
    package(root, "dev-lang", "python-3.14.1_p1", [], slot="3.14")
    package(root, "sys-libs", "glibc-2.41-r6", [])  # a dependency: counted, not listed
    package(root, "app-misc", "screen-5.0.1", ["obj /usr/bin/screen 0 1"])
    package(root, "gui-apps", "tuigreet-0.9.1", ["obj /usr/bin/tuigreet 0 1"], repo="guru")
    package(root, "app-portage", "gentoolkit-0.7.0", ["obj /usr/bin/equery 0 1"], rdepend="sys-apps/portage")
    (root / "var/db/pkg/app-misc/-MERGING-screen-5.0.2").mkdir()
    world = root / "var/lib/portage"
    world.mkdir(parents=True)
    (world / "world").write_text("app-editors/helix\n=dev-lang/python-3.14.1_p1\ndev-lang/python:3.13\n"
                                 "app-portage/gentoolkit::gentoo\n")
    (world / "world_sets").write_text("@desktop\n@missing\n")
    yield root
    (etc / "pipe.conf").unlink()


def test_names_and_atoms():
    assert split_pf("helix-25.07.1") == ("helix", "25.07.1")
    assert split_pf("python-3.14.1_p1") == ("python", "3.14.1_p1")
    assert split_pf("glibc-2.41-r6") == ("glibc", "2.41-r6")
    assert split_pf("font-awesome-6.5.2") == ("font-awesome", "6.5.2")
    assert split_pf("noversion") is None
    assert atom_name(">=sys-libs/glibc-2.41-r6") == "sys-libs/glibc"
    assert atom_name("dev-lang/python:3.13") == "dev-lang/python"
    assert atom_name("=dev-lang/python-3.14*") == "dev-lang/python"
    assert atom_name("app-portage/gentoolkit::gentoo") == "app-portage/gentoolkit"
    assert atom_name("!!sys-apps/foo[bar(-)]") == "sys-apps/foo"
    assert atom_name("@world") is None and atom_name("||") is None and atom_name("python_targets_x?") is None
    assert depend_names("|| ( >=a-b/c-1 d-e/f ) foo? ( g-h/i:= )") == ["a-b/c", "d-e/f", "g-h/i"]
    assert parse_world("a-b/c\n# x\n\nnot an atom\n") == ({"a-b/c"}, ["not an atom"])


def test_contents_lines_including_spaces():
    assert parse_contents("dir /etc\nobj /etc/my file.conf abc 1700000000\nsym /usr/bin/a b -> c d 17\n"
                          "fif /run/x\ndev /dev/y\nbogus\n") == [
        ("dir", "/etc", ""), ("obj", "/etc/my file.conf", "abc"), ("sym", "/usr/bin/a b", "c d"),
        ("fif", "/run/x", ""), ("dev", "/dev/y", "")]


def test_packages_you_chose_versus_dependencies(gentoo):
    out = collect(gentoo)
    pkgs = {r.id: r for r in out.resources if r.kind == "package"}
    assert set(pkgs) == {"app-editors/helix", "dev-lang/python", "app-misc/screen", "gui-apps/tuigreet",
                         "app-portage/gentoolkit"}
    assert pkgs["app-editors/helix"].classification == C.SELECTED
    assert pkgs["app-editors/helix"].attrs["url"] == "https://helix-editor.com/"
    assert pkgs["app-misc/screen"].classification == C.SELECTED  # through the @desktop set
    py = pkgs["dev-lang/python"]
    assert py.attrs["slots"] == ["3.13", "3.14"] and py.attrs["version"] == "3.13.5, 3.14.1_p1"
    tg = pkgs["gui-apps/tuigreet"]
    assert tg.classification == C.CANDIDATE and tg.attrs["foreign"] and "guru" in tg.evidence[-1]
    assert pkgs["app-portage/gentoolkit"].attrs.get("distro_specific")
    (cov,) = [c for c in out.coverage if c.area == "packages"]
    assert cov.counts["installed"] == 7 and cov.counts["explicit"] == 4
    assert any("@missing" in n for n in cov.notes)
    assert not any("MERGING" in w for w in out.warnings)
    ix = out.package_index["app-editors/helix"]
    assert ix["bins"] == ["hx"] and ix["apps"] == ["Helix.desktop"]


def test_etc_files_you_changed(gentoo):
    out = collect(gentoo)
    cfg = {r.id: r for r in out.resources if r.kind == "config-file"}
    assert cfg["/etc/helix/languages.toml"].status == "modified"
    assert "/etc/helix/themes.toml" not in cfg and "/etc/my file.conf" not in cfg
    assert cfg["/etc/helix/gone.toml"].status == "missing"
    assert cfg["/etc/pipe.conf"].status == "modified" and "no longer a regular file" in cfg["/etc/pipe.conf"].evidence[-1]
    assert "/etc/helix/languages.toml" in out.owned_files and "/etc/helix/" in out.owned_dirs


def test_inspect_a_gentoo_machine(gentoo):
    inv = inspect(FixtureRunner({}, tools=set()), root=gentoo, machine="x86_64").to_dict()
    assert not any("no package provider" in w for w in inv["warnings"])
    by_id = {r["id"]: r for r in inv["resources"]}
    pending = by_id["/etc/helix/._cfg0000_languages.toml"]
    assert pending["classification"] == "review" and pending["attrs"]["for"] == "/etc/helix/languages.toml"
    assert "/etc/helix/themes.toml" not in by_id  # owned and unchanged


def test_unreadable_world_means_unknown_not_dependency(gentoo):
    (gentoo / "var/lib/portage/world").chmod(0)
    try:
        if os.access(gentoo / "var/lib/portage/world", os.R_OK):
            pytest.skip("running as root")
        out = collect(gentoo)
    finally:
        (gentoo / "var/lib/portage/world").chmod(0o644)
    pkgs = [r for r in out.resources if r.kind == "package"]
    assert len(pkgs) == 6 and all(r.status == "unknown" for r in pkgs)  # 7 installed, python in 2 slots
    assert any("world" in w and "unreadable" in w for w in out.warnings)


def test_names_match_across_gentoo_and_other_distributions():
    gentoo = {"app-editors/helix": {"bins": ["hx"]}, "dev-python/black": {}, "app-misc/screen": {},
              "sys-apps/fd": {}, "app-text/fd": {}}
    assert match_package("helix", {}, gentoo).candidates == ["app-editors/helix"]
    assert match_package("helix", {}, gentoo).status == "same-name"
    assert match_package("app-misc/screen", {}, {"screen": {}}).status == "same-name"
    with_accounts = {"net-dns/dnsmasq": {}, "acct-user/dnsmasq": {}, "acct-group/dnsmasq": {}}
    assert match_package("dnsmasq", {}, with_accounts).candidates == ["net-dns/dnsmasq"]
    assert match_package("black", {}, gentoo).status == "possible"  # a Python library on Gentoo
    assert match_package("fd", {}, gentoo).status == "possible"  # two Gentoo categories
    # Two Gentoo machines compare full names: the same name in another category is not a match.
    assert match_package("app-text/fd", {}, {"sys-apps/fd": {}}).status == "missing"


def test_catalogs_rewritten_by_other_packages_are_not_yours(tmp_path):
    root = tmp_path / "root"
    (root / "etc/sgml").mkdir(parents=True)
    (root / "etc/sgml/catalog").write_text('CATALOG "/etc/sgml/x.cat"\n')
    package(root, "app-text", "sgml-common-0.6.3-r7", [f"obj /etc/sgml/catalog {md5('')} 1"])
    (cfg,) = [r for r in collect(root).resources if r.kind == "config-file"]
    assert (cfg.status, cfg.classification) == ("modified", C.GENERATED)


def gentoo_pair(*resources):
    left = {"schema": "x", "host": {"os": {"ID": "arch"}, "machine_key": "a", "hostname": "arch"}, "resources": []}
    right = {"schema": "x", "host": {"os": {"ID": "gentoo"}, "machine_key": "g", "hostname": "gen"},
             "resources": [{"kind": "package", "id": atom, "attrs": {"selected_via": via}} for atom, via in resources]}
    return left, right


class Live:  # a live machine that answers what emerge left behind
    def __init__(self, state=None):
        self.state, self.ran = state or {}, []

    def probe(self, requests, refresh_metadata=False):
        if requests[0]["kind"] in ("emerge-pretend", "depclean-pretend"):
            self.asked = [*getattr(self, "asked", []), requests[0]]
            return [getattr(self, "pretend", None) or {"problems": {}, "error": None}]
        return [self.state]

    def run_interactive(self, argv, privileged):
        self.ran.append(argv)
        return 0


def gentoo_plan(items, *resources, gentoo=None):
    from sameish.compare import compare
    from sameish.plan import build_plan

    left, right = gentoo_pair(*resources)
    return build_plan(compare(left, right), items, {}, {"left": left, "right": right},
                      {"left": Live(), "right": gentoo or Live()})


def item(key, state, left=None, right=None, **detail):
    from sameish.session import Item
    return Item(key=key, area="package", title=key.split(":", 1)[1], state=state, left=left, right=right,
                view="planned", decision={"action": "use", "source": "a"}, detail=detail)


def test_installs_and_removals_on_gentoo_use_emerge():
    from sameish.apply import command_preview

    plan = gentoo_plan([
        item("package:fzf", "only-left", left={"chosen": "fzf"},
             availability={"status": "same-name", "candidates": ["app-shells/fzf"], "family": "gentoo", "keywords": "stable"}),
        item("package:app-misc/screen", "only-right", right={"chosen": "app-misc/screen"}),
    ], ("app-misc/screen", ["world"]))
    ops = {o.kind: o for o in plan.ops}
    assert ops["package-install"].status == "ready"
    assert command_preview(ops["package-install"]) == "sudo emerge --ask --noreplace -- app-shells/fzf"
    assert any("compiled" in n for n in plan.notes)
    rm = ops["package-remove"]
    assert rm.status == "ready" and rm.destructive  # still opt-in, like every removal
    assert command_preview(rm) == "sudo emerge --ask --depclean -- app-misc/screen"
    assert "only if nothing else needs it; its dependencies stay installed" in rm.summary


def test_a_package_chosen_through_your_set_is_left_to_you():
    plan = gentoo_plan([item("package:app-misc/screen", "only-right", right={"chosen": "app-misc/screen"})],
                       ("app-misc/screen", ["world", "@desktop"]))
    (op,) = plan.ops
    assert op.status == "needs-review" and "/etc/portage/sets/desktop" in op.reason
    plan = gentoo_plan([item("package:app-misc/screen", "only-right", right={"chosen": "app-misc/screen"})],
                       ("app-misc/screen", None))  # an inventory that doesn't say: never guessed
    assert plan.ops[0].status == "needs-review"


def test_marking_on_gentoo_edits_the_world_file_through_emerge():
    from sameish.apply import command_preview

    plan = gentoo_plan([
        item("package:git", "dependency-on-right", left={"chosen": "git"}, right={"installed": ["dev-vcs/git"]},
             candidates=["dev-vcs/git"]),
    ])
    assert command_preview(plan.ops[0]) == "sudo emerge --ask --noreplace -- dev-vcs/git"
    from sameish.session import Item
    deselect = Item(key="package:app-misc/screen", area="package", title="app-misc/screen", state="dependency-on-left",
                    left={"installed": ["screen"]}, right={"chosen": "app-misc/screen"}, view="planned",
                    decision={"action": "use", "source": "a"}, detail={"candidates": ["screen"]})
    plan = gentoo_plan([deselect], ("app-misc/screen", ["world"]))
    (op,) = plan.ops
    assert op.status == "ready" and command_preview(op) == "sudo emerge --ask --deselect -- app-misc/screen"


def test_emerge_keeping_a_package_is_a_failure_not_success(tmp_path):
    from sameish.apply import apply_plan

    rm = item("package:app-misc/screen", "only-right", right={"chosen": "app-misc/screen"})
    plan = gentoo_plan([rm], ("app-misc/screen", ["world"]))
    kept = Live({"app-misc/screen": {"installed": True, "in_world": True}})
    (out,) = apply_plan(plan, {"left": Live(), "right": kept}, allow_removals=True, echo=lambda s: None)
    assert not out.ok and "still installed" in out.message
    gone = Live({"app-misc/screen": {"installed": False, "in_world": False}})
    (out,) = apply_plan(plan, {"left": Live(), "right": gone}, allow_removals=True, echo=lambda s: None)
    assert out.ok and gone.ran == [["emerge", "--ask", "--depclean", "--", "app-misc/screen"]]
    (out,) = apply_plan(plan, {"left": Live(), "right": Live("nonsense")}, allow_removals=True, echo=lambda s: None)
    assert not out.ok and "couldn't confirm" in out.message


def test_world_state_and_set_membership(gentoo):
    from sameish.providers.portage import world_state

    assert world_state(gentoo, ["app-editors/helix", "app-misc/screen", "app-misc/none", "../../etc"]) == {
        "app-editors/helix": {"installed": True, "in_world": True},
        "app-misc/screen": {"installed": True, "in_world": False},  # chosen through @desktop, not world
        "app-misc/none": {"installed": False, "in_world": False}}
    pkgs = {r.id: r for r in collect(gentoo).resources if r.kind == "package"}
    assert pkgs["app-misc/screen"].attrs["selected_via"] == ["@desktop"]
    assert pkgs["app-editors/helix"].attrs["selected_via"] == ["world"]
    assert "in your @desktop set (/etc/portage/sets/desktop)" in pkgs["app-misc/screen"].evidence


def test_packages_chosen_on_both_match_without_their_gentoo_category():
    """gimp chosen on Arch and media-gfx/gimp in Gentoo's world file are the same choice, not two
    'installed as a dependency' differences."""
    from sameish.compare import compare
    from sameish.overview import _Lookup
    from sameish.session import build_items

    def inv(os_id, chosen, installed, key=None):
        return {"schema": "x", "host": {"os": {"ID": os_id}, "machine_key": key or os_id, "hostname": os_id},
                "coverage": [{"area": "packages"}],
                "resources": [{"kind": "package", "id": n, "classification": "selected", "attrs": {}} for n in chosen],
                "package_index": {n: {} for n in installed}}

    arch = inv("arch", ["gimp", "kitty", "fd"], ["gimp", "kitty", "fd"])
    gentoo = inv("gentoo", ["media-gfx/gimp", "x11-terms/kitty", "sys-apps/fd", "app-text/fd"],
                 ["media-gfx/gimp", "x11-terms/kitty", "sys-apps/fd", "app-text/fd"])
    for left, right in ((arch, gentoo), (gentoo, arch)):
        cmp = compare(left, right)
        keys = {i.key for i in build_items(cmp) if i.area == "package"}
        assert not any("gimp" in k or "kitty" in k for k in keys), keys
        assert cmp.packages_both == 2
        assert sum(1 for k in cmp.same if k.startswith("package:")) == 2  # each pair counted once
        assert any("fd" in k for k in keys)  # two Gentoo fd's chosen: not a one-to-one match
        lookup = _Lookup(cmp, [])
        assert lookup.package("gimp", "install", {"gimp": 1}, {})["status"] == "same"
        assert lookup.package("media-gfx/gimp", "install", {"media-gfx/gimp": 1}, {})["status"] == "same"
    # Two Gentoo machines (or two others) compare full names, as before.
    assert compare(gentoo, inv("gentoo", ["app-graphics/gimp"], ["app-graphics/gimp"], key="g2")).packages_both == 0


PULLED_IN = """Calculating dependencies ... done!
  app-misc/screen-5.0.1 pulled in by:
    app-admin/needrestart-3.11 requires app-misc/screen
    kde-apps/yakuake-26.08.3 requires app-misc/screen, >=app-misc/screen-5

>>> No packages selected for removal by depclean
"""
SELECTED = """Calculating dependencies ... done!
>>> These are the packages that would be unmerged:

 x11-misc/ydotool
    selected: 1.0.4-r4

All selected packages: =x11-misc/ydotool-1.0.4-r4 =app-misc/tmux-3.5a

Number to remove:     2
"""


def depclean_runner(stdout, rc=0, tools=("emerge",)):
    from sameish.runner import CommandResult

    class R:
        def __init__(self):
            self.calls = []

        def which(self, name):
            return f"/usr/bin/{name}" if name in tools else None

        def run(self, argv):
            self.calls.append(list(argv))
            return CommandResult(tuple(argv), rc, stdout, "")
    return R()


def test_depclean_dry_run_says_what_emerge_would_keep():
    from sameish.portagerepo import depclean_pretend

    r = depclean_runner(PULLED_IN)
    res = depclean_pretend(r, ["app-misc/screen"])
    assert res == {"problems": {"app-misc/screen": "emerge would keep app-misc/screen: needed by "
                                                   "app-admin/needrestart, kde-apps/yakuake"}, "error": None}
    assert r.calls == [["emerge", "--pretend", "--depclean", "--verbose", "--color=n", "--nospinner", "--",
                        "app-misc/screen"]]
    res = depclean_pretend(depclean_runner(SELECTED), ["x11-misc/ydotool", "app-misc/tmux", "app-misc/gone"])
    assert list(res["problems"]) == ["app-misc/gone"]  # neither kept nor removed: not confirmed
    assert depclean_pretend(depclean_runner("", rc=1), ["a/b"])["error"].startswith("emerge --depclean refused")
    assert depclean_pretend(depclean_runner("", tools=()), ["a/b"])["error"] == "emerge isn't installed"


def test_a_removal_emerge_would_keep_is_blocked_before_apply():
    box = Live()
    box.pretend = {"problems": {"app-misc/screen": "emerge would keep app-misc/screen: needed by kde-apps/yakuake"},
                   "error": None}
    plan = gentoo_plan([item("package:app-misc/screen", "only-right", right={"chosen": "app-misc/screen"})],
                       ("app-misc/screen", ["world"]), gentoo=box)
    (op,) = plan.ops
    assert box.asked == [{"kind": "depclean-pretend", "names": ["app-misc/screen"]}]
    assert op.status == "blocked" and op.reason.endswith("needed by kde-apps/yakuake")
    box = Live()
    box.pretend = {"error": "emerge isn't installed"}
    plan = gentoo_plan([item("package:app-misc/screen", "only-right", right={"chosen": "app-misc/screen"})],
                       ("app-misc/screen", ["world"]), gentoo=box)
    assert plan.ops[0].status == "blocked"
