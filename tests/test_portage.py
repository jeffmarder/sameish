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


def test_installs_on_gentoo_use_emerge_and_removals_wait(tmp_path):
    from sameish.apply import command_preview
    from sameish.compare import compare
    from sameish.plan import build_plan
    from sameish.session import Item

    left = {"schema": "x", "host": {"os": {"ID": "arch"}, "machine_key": "a", "hostname": "arch"}, "resources": []}
    right = {"schema": "x", "host": {"os": {"ID": "gentoo"}, "machine_key": "g", "hostname": "gen"}, "resources": []}
    cmp = compare(left, right)
    install = Item(key="package:fzf", area="package", title="fzf", state="only-left", left={"chosen": "fzf"},
                   right=None, view="planned", decision={"action": "use", "source": "a"},
                   detail={"availability": {"status": "same-name", "candidates": ["app-shells/fzf"],
                                            "family": "gentoo", "keywords": "stable"}})
    remove = Item(key="package:app-misc/screen", area="package", title="app-misc/screen", state="only-right",
                  left=None, right={"chosen": "app-misc/screen"}, view="planned", decision={"action": "use", "source": "a"})

    class Live:  # a live machine; nothing in these ops probes it
        pass

    plan = build_plan(cmp, [install, remove], {}, {"left": left, "right": right}, {"left": Live(), "right": Live()})
    ops = {o.kind: o for o in plan.ops}
    assert ops["package-install"].status == "ready"
    assert command_preview(ops["package-install"]) == "sudo emerge --ask --noreplace -- app-shells/fzf"
    assert any("compiled" in n for n in plan.notes)
    assert ops["package-remove"].status == "unsupported" and "can't remove packages on Gentoo yet" in ops["package-remove"].reason
