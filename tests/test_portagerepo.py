"""Gentoo availability: what a Gentoo machine could install, from a made-up root (offline)."""

import os
from pathlib import Path

import pytest

from sameish.portagerepo import gentoo_index, repositories
from sameish.repo import query, search
from sameish.runner import CommandResult, FixtureRunner


def cache(repo: Path, cat: str, pf: str, *, desc="", home="", kw="amd64") -> None:
    d = repo / "metadata/md5-cache" / cat
    d.mkdir(parents=True, exist_ok=True)
    (d / pf).write_text(f"DESCRIPTION={desc}\nEAPI=8\nHOMEPAGE={home}\nKEYWORDS={kw}\nSLOT=0\n")


@pytest.fixture
def root(tmp_path) -> Path:
    root = tmp_path / "root"
    conf = root / "usr/share/portage/config"
    conf.mkdir(parents=True)
    (conf / "repos.conf").write_text("[DEFAULT]\nmain-repo = gentoo\n\n[gentoo]\nlocation = /var/db/repos/gentoo\n")
    rc = root / "etc/portage/repos.conf"
    rc.mkdir(parents=True)
    (rc / "eselect-repo.conf").write_text("[guru]\nlocation = /var/db/repos/guru\n\n[gone]\nlocation = /var/db/repos/gone\n"
                                          "\n[relative]\nlocation = var/db/repos/x\n")
    (rc / "local.conf").write_text("[local]\nlocation = /var/db/repos/local\n")
    g = root / "var/db/repos/gentoo"
    cache(g, "app-editors", "helix-25.07.1", desc="A post-modern text editor", home="https://helix-editor.com/")
    cache(g, "app-editors", "helix-9999", kw="")
    cache(g, "dev-python", "requests-2.32.5", desc="HTTP library for human beings")
    cache(g, "dev-perl", "File-Which-1.270.0", desc="Perl module implementing which")
    cache(g, "app-office", "libreoffice-25.8.1", desc="A full office productivity suite")
    cache(g, "app-office", "libreoffice-bin-25.8.1", desc="A full office productivity suite (binary)")
    cache(g, "acct-user", "libreoffice-0", desc="System user")
    cache(g, "media-gfx", "krita-5.2.13", desc="Free digital painting application", kw="~amd64 ~arm64")
    cache(g, "games-util", "nohope-1", desc="Only for arm", kw="~arm64")
    cache(g, "dev-ml", "base-0.17", desc="Full standard library replacement for OCaml")
    cache(g, "app-misc", "accepted-1", desc="Testing, accepted per package", kw="~amd64")
    (g / "metadata/md5-cache/Manifest.gz").write_bytes(b"\x1f\x8b\x08junk")
    cache(root / "var/db/repos/guru", "app-backup", "vorta-0.10", desc="Desktop backup client for Borg",
          home="https://vorta.borgbase.com", kw="~amd64")
    ebuild = root / "var/db/repos/local/net-vpn/netbird-bin"
    ebuild.mkdir(parents=True)
    (ebuild / "netbird-bin-0.84.1.ebuild").write_text('EAPI=8\nDESCRIPTION="Connect your devices"\n'
                                                      'HOMEPAGE="https://netbird.io"\nKEYWORDS="~amd64"\n')
    other = root / "var/db/repos/local/app-misc/computed"
    other.mkdir(parents=True)
    (other / "computed-1.ebuild").write_text('DESCRIPTION="Computed"\nKEYWORDS="${ARCHES}"\n')
    (root / "var/db/repos/local/metadata").mkdir()
    ak = root / "etc/portage/package.accept_keywords"
    ak.mkdir()
    (ak / "local").write_text("net-vpn/netbird-bin ~amd64\n# a comment\napp-misc/accepted\n")
    return root


def test_index_reads_every_configured_repository(root):
    index, error, notes = gentoo_index(root, arch="amd64")
    assert error is None
    assert index["app-editors/helix"]["keywords"] == "stable"  # the live ebuild doesn't lower it
    assert index["app-editors/helix"]["url"] == "https://helix-editor.com/"
    assert index["media-gfx/krita"]["keywords"] == "testing"
    assert index["games-util/nohope"]["keywords"] == "none"
    assert index["app-misc/accepted"]["keywords"] == "accepted"
    assert index["app-backup/vorta"]["repos"] == ["guru"]
    assert index["net-vpn/netbird-bin"] == {"name": "net-vpn/netbird-bin", "description": "Connect your devices",
                                            "url": "https://netbird.io", "repos": ["local"], "keywords": "accepted"}
    assert index["app-misc/computed"]["keywords"] == "unknown"  # not a literal: never guessed
    assert any("gone" in n and "missing" in n for n in notes)
    repos, _ = repositories(root)
    assert set(repos) == {"gentoo", "guru", "gone", "local"}  # a relative location is ignored


def test_testing_accepted_everywhere_in_make_conf(root):
    (root / "etc/portage/make.conf").write_text('COMMON_FLAGS="-O2"\nACCEPT_KEYWORDS="~amd64"\n')
    index, _, _ = gentoo_index(root, arch="amd64")
    assert index["media-gfx/krita"]["keywords"] == "accepted"
    assert index["games-util/nohope"]["keywords"] == "none"


def test_no_repositories_is_an_error_not_an_empty_answer(tmp_path):
    index, error, _ = gentoo_index(tmp_path, arch="amd64")
    assert index == {} and "no ebuild repositories" in error


def look(root, *names, **pkg):
    pkgs = [{"name": n, **pkg} for n in names]
    out = search("gentoo", FixtureRunner({}, tools=set()), pkgs, root=root)
    assert out["error"] is None
    return out["results"]


def test_names_from_other_distributions_found_on_gentoo(root):
    r = look(root, "helix", "python-requests", "python3-requests", "perl-file-which", "libreoffice-fresh",
             "krita", "vorta", "base-devel", "nothing-like-it", "app-editors/helix")
    assert (r["helix"]["status"], r["helix"]["candidates"]) == ("same-name", ["app-editors/helix"])
    assert r["helix"]["keywords"] == "stable" and not r["helix"]["third_party"]
    assert r["app-editors/helix"]["status"] == "same-name"
    for n in ("python-requests", "python3-requests"):
        assert (r[n]["status"], r[n]["candidates"]) == ("other-name", ["dev-python/requests"])
    assert r["perl-file-which"]["candidates"] == ["dev-perl/File-Which"]
    # Not the system account, and the unsuffixed package before the -bin one.
    assert (r["libreoffice-fresh"]["status"], r["libreoffice-fresh"]["candidates"]) == ("other-name", ["app-office/libreoffice"])
    assert r["krita"]["keywords"] == "testing" and any("testing branch (~amd64)" in e for e in r["krita"]["evidence"])
    assert r["vorta"]["third_party"] and any("guru overlay" in e for e in r["vorta"]["evidence"])
    assert r["base-devel"]["status"] == "possible"  # only an OCaml library has that name
    assert r["nothing-like-it"]["status"] == "not-available"


def test_gentoo_names_in_another_category_are_only_possible(root):
    r = look(root, "app-text/helix")
    assert (r["app-text/helix"]["status"], r["app-text/helix"]["candidates"]) == ("possible", ["app-editors/helix"])


def test_gentoo_packages_found_on_arch():
    idx = "\n\n".join(f"Name            : {n}\nDescription     : {d}\nURL             : None"
                      for n, d in (("python-requests", "HTTP"), ("helix", "editor"), ("perl-file-which", "which")))
    runner = FixtureRunner({("pacman", "-Si"): CommandResult((), 0, idx + "\n", "")}, tools={"pacman"})
    r = search("arch", runner, [{"name": "dev-python/requests"}, {"name": "app-editors/helix"},
                                {"name": "dev-perl/File-Which"}])["results"]
    assert (r["dev-python/requests"]["status"], r["dev-python/requests"]["candidates"]) == ("other-name", ["python-requests"])
    assert (r["app-editors/helix"]["status"], r["app-editors/helix"]["candidates"]) == ("same-name", ["helix"])
    assert r["dev-perl/File-Which"]["candidates"] == ["perl-file-which"]


def test_query_a_gentoo_machine_by_hand(root):
    out = query("gentoo", FixtureRunner({}, tools=set()), "helix", root=root)
    assert out["results"][0]["name"] == "app-editors/helix"


class GentooBox:
    """A live Gentoo machine for the plan: answers the keywords-file probe, records commands."""

    def __init__(self, state=None, rc=0):
        self.state = state if state is not None else {"form": "dir", "expect": "absent", "content": ""}
        self.rc, self.ran = rc, []

    pretend = None  # emerge's dry-run answer; None: it would install everything

    def probe(self, requests, refresh_metadata=False):
        (req,) = requests
        if req["kind"] == "emerge-pretend":
            self.asked = req
            return [self.pretend or {"problems": {}, "error": None}]
        assert req["kind"] == "keywords-file"
        return [self.state]

    def run_interactive(self, argv, privileged):
        self.ran.append((argv, privileged))
        return self.rc


def plan_with_testing(box, keywords="testing", left_box=None):
    from sameish.compare import compare
    from sameish.plan import build_plan
    from sameish.session import Item

    left = {"schema": "x", "host": {"os": {"ID": "arch"}, "machine_key": "a", "hostname": "arch"}, "resources": []}
    right = {"schema": "x", "host": {"os": {"ID": "gentoo"}, "machine_key": "g", "hostname": "gen"}, "resources": []}
    items = [Item(key=f"package:{n}", area="package", title=n, state="only-left", left={"chosen": n}, right=None,
                  view="planned", decision={"action": "use", "source": "a"},
                  detail={"availability": {"status": "same-name", "candidates": [atom], "keywords": kw,
                                           "arch": "amd64", "family": "gentoo"}})
             for n, atom, kw in (("krita", "media-gfx/krita", keywords), ("gimp", "media-gfx/gimp", "stable"))]
    return build_plan(compare(left, right), items, {}, {"left": left, "right": right},
                      {"left": left_box or GentooBox(), "right": box})


def test_testing_only_install_accepts_the_package_first():
    from sameish.apply import command_preview

    plan = plan_with_testing(GentooBox())
    ops = [(o.kind, o.item, o.status) for o in plan.ops]
    assert ops == [("keywords-accept", "package:krita", "ready"), ("package-install", "package:gimp", "ready"),
                   ("package-install", "package:krita", "ready")]
    accept = plan.ops[0]
    assert accept.summary == "accept media-gfx/krita from Gentoo's testing branch (~amd64)"
    assert accept.params["expect"] == "absent"
    assert command_preview(accept) == "sudo (Sameish) add media-gfx/krita ~amd64 to /etc/portage/package.accept_keywords/sameish"


def test_a_single_package_accept_keywords_file_is_left_to_you():
    plan = plan_with_testing(GentooBox({"form": "file"}))
    by = {(o.kind, o.item): o for o in plan.ops}
    assert by[("keywords-accept", "package:krita")].status == "needs-review"
    assert "add 'media-gfx/krita ~amd64' to it yourself" in by[("keywords-accept", "package:krita")].reason
    assert by[("package-install", "package:krita")].status == "needs-review"
    assert by[("package-install", "package:gimp")].status == "ready"


def test_no_entry_is_written_for_an_install_that_wont_run():
    class Snapshot(GentooBox):
        writable = False

    plan = plan_with_testing(Snapshot())
    assert {o.status for o in plan.ops} == {"blocked"}


def test_unkeyworded_packages_still_need_review():
    plan = plan_with_testing(GentooBox(), keywords="none")
    by = {(o.kind, o.item): o for o in plan.ops}
    assert ("keywords-accept", "package:krita") not in by
    assert by[("package-install", "package:krita")].status == "needs-review"


def test_apply_writes_the_entry_before_emerge_and_keeps_a_backup(tmp_path, monkeypatch):
    from sameish.apply import apply_plan

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    box = GentooBox({"form": "dir", "expect": "a" * 64, "content": "# mine\napp-misc/x ~amd64\n"})
    plan = plan_with_testing(box)
    outcomes = apply_plan(plan, {"left": GentooBox(), "right": box}, echo=lambda s: None)
    assert all(o.ok for o in outcomes)
    (accept, _), (emerge, _) = box.ran
    assert accept[:3] == ["python3", "-I", "-c"] and accept[4:] == ["a" * 64, "amd64", "media-gfx/krita"]
    assert emerge == ["emerge", "--ask", "--noreplace", "--", "media-gfx/gimp", "media-gfx/krita"]
    (backup,) = (tmp_path / "state").rglob("package.accept_keywords/sameish")
    assert backup.read_text() == "# mine\napp-misc/x ~amd64\n"


def test_a_failed_entry_stops_before_emerge(tmp_path, monkeypatch):
    from sameish.apply import apply_plan

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    box = GentooBox(rc=1)
    outcomes = apply_plan(plan_with_testing(box), {"left": GentooBox(), "right": box}, echo=lambda s: None)
    assert len(box.ran) == 1 and not any(o.ok for o in outcomes)


def run_script(etc: Path, *args):
    """The root script, pointed at a scratch /etc/portage (it never takes a path argument)."""
    import subprocess
    import sys

    from sameish.portagerepo import KEYWORDS_SCRIPT

    code = KEYWORDS_SCRIPT.replace('"/etc/portage"', repr(str(etc)))
    assert code != KEYWORDS_SCRIPT
    return subprocess.run([sys.executable, "-I", "-c", code, *args], capture_output=True, text=True)


def test_the_root_script_appends_only_when_nothing_changed(tmp_path):
    import hashlib

    from sameish.portagerepo import keywords_file_state

    etc = tmp_path / "root/etc/portage"
    etc.mkdir(parents=True)
    assert keywords_file_state(tmp_path / "root")["form"] == "missing-dir"
    r = run_script(etc, "absent", "amd64", "media-gfx/krita")
    assert r.returncode == 0, r.stderr
    f = etc / "package.accept_keywords/sameish"
    assert f.read_text().splitlines()[1:] == ["media-gfx/krita ~amd64"] and f.read_text().startswith("# Written by Sameish")
    assert not list((etc / "package.accept_keywords").glob(".*"))  # no temporary file left behind
    state = keywords_file_state(tmp_path / "root")
    assert state["expect"] == hashlib.sha256(f.read_bytes()).hexdigest()
    stale = run_script(etc, "absent", "amd64", "dev-games/godot")  # planned before the first write
    assert stale.returncode != 0 and "changed since the plan" in stale.stderr
    again = run_script(etc, state["expect"], "amd64", "media-gfx/krita", "dev-games/godot")
    assert again.returncode == 0
    assert f.read_text().splitlines()[1:] == ["media-gfx/krita ~amd64", "dev-games/godot ~amd64"]


def test_the_root_script_never_writes_through_a_link_or_a_single_file(tmp_path):
    from sameish.portagerepo import keywords_file_state

    etc = tmp_path / "root/etc/portage"
    (etc / "package.accept_keywords").mkdir(parents=True)
    target = tmp_path / "elsewhere"
    target.write_text("")
    (etc / "package.accept_keywords/sameish").symlink_to(target)
    assert keywords_file_state(tmp_path / "root")["form"] == "other"
    assert run_script(etc, "absent", "amd64", "media-gfx/krita").returncode != 0
    assert target.read_text() == ""
    (etc / "package.accept_keywords/sameish").unlink()
    (etc / "package.accept_keywords").rmdir()
    (etc / "package.accept_keywords").write_text("app-misc/mine\n")
    assert keywords_file_state(tmp_path / "root") == {"form": "file"}
    assert run_script(etc, "absent", "amd64", "media-gfx/krita").returncode != 0
    assert (etc / "package.accept_keywords").read_text() == "app-misc/mine\n"


def test_fifo_or_symlink_in_a_repository_is_never_opened(root, tmp_path):
    os.mkfifo(root / "var/db/repos/local/app-misc/computed/computed-2.ebuild")
    secret = tmp_path / "secret"
    secret.write_text("DESCRIPTION=secret\n")
    os.symlink(secret, root / "var/db/repos/gentoo/metadata/md5-cache/app-editors/leak-1")
    index, _, _ = gentoo_index(root, arch="amd64")  # returns: the FIFO is never opened
    assert "app-editors/leak" not in index


# --- asking emerge before applying -----------------------------------------------------------

MASKED = """
!!! All ebuilds that could satisfy "dev-util/opencode-bin" have been masked.
!!! One of the following masked packages is required to complete your request:
- dev-util/opencode-bin-2.4.3::guru (masked by: package.mask)
"""


class EmergeRunner:
    """Answers `emerge --pretend` by the atoms asked for, and looks at the private config root."""

    def __init__(self, refuse=None, together_only=False, missing=False):
        self.refuse, self.together_only, self.missing = refuse or {}, together_only, missing
        self.calls, self.seen = [], {}

    def which(self, name):
        return None if self.missing else f"/usr/bin/{name}"

    def run(self, argv):
        from sameish.runner import CommandResult

        argv = list(argv)
        self.calls.append(argv)
        assert argv[:6] == ["emerge", "--pretend", "--quiet", "--noreplace", "--color=n", "--nospinner"]
        if "--config-root" in argv:
            etc = Path(argv[argv.index("--config-root") + 1]) / "etc/portage"
            kw = etc / "package.accept_keywords"
            self.seen = {"profile": os.readlink(etc / "make.profile"),
                         "keywords": sorted(p.read_text() for p in kw.iterdir()) if kw.is_dir() else kw.read_text()}
        atoms = argv[argv.index("--") + 1:]
        if self.together_only and len(atoms) > 1:
            return CommandResult(tuple(argv), 1, "", "!!! Multiple package instances within a single slot\n")
        bad = [a for a in atoms if a in self.refuse]
        if bad:
            return CommandResult(tuple(argv), 1, "", self.refuse[bad[0]])
        return CommandResult(tuple(argv), 0, "[ebuild  N    ] x\n", "")


def portage_root(tmp_path, keywords_dir=True):
    etc = tmp_path / "etc/portage"
    (etc / "package.use").mkdir(parents=True)
    (tmp_path / "var/db/repos/gentoo/profiles/default").mkdir(parents=True)
    (etc / "make.profile").symlink_to("../../var/db/repos/gentoo/profiles/default")
    (etc / "make.conf").write_text('USE="x"\n')
    (etc / "gnupg").mkdir()
    (etc / "gnupg/secret").write_text("key")
    if keywords_dir:
        (etc / "package.accept_keywords").mkdir()
        (etc / "package.accept_keywords/mine").write_text("app-misc/y ~amd64\n")
    return tmp_path


def test_pretend_names_the_package_emerge_refuses_and_checks_the_rest(tmp_path):
    from sameish.portagerepo import emerge_pretend

    r = EmergeRunner({"dev-util/opencode-bin": MASKED})
    res = emerge_pretend(portage_root(tmp_path), r, ["media-gfx/krita", "dev-util/opencode-bin"], [], None)
    assert res == {"problems": {"dev-util/opencode-bin": "emerge won't install dev-util/opencode-bin: "
                                                         "masked by package.mask"}, "error": None}
    assert [c[c.index("--") + 1:] for c in r.calls] == [["dev-util/opencode-bin", "media-gfx/krita"],
                                                         ["media-gfx/krita"]]


def test_pretend_accepts_the_planned_testing_entries_in_a_private_copy(tmp_path):
    from sameish.portagerepo import emerge_pretend

    root = portage_root(tmp_path)
    r = EmergeRunner()
    res = emerge_pretend(root, r, ["media-gfx/krita"], ["media-gfx/krita"], "amd64")
    assert res == {"problems": {}, "error": None}
    assert r.seen["keywords"] == ["app-misc/y ~amd64\n", "media-gfx/krita ~amd64\n"]
    assert r.seen["profile"] == str(root / "var/db/repos/gentoo/profiles/default")  # still found from the copy
    config_root = Path(r.calls[0][r.calls[0].index("--config-root") + 1])
    assert not config_root.exists()  # removed afterwards
    assert sorted(p.name for p in (root / "etc/portage/package.accept_keywords").iterdir()) == ["mine"]


def test_pretend_with_a_single_keywords_file_or_none(tmp_path):
    from sameish.portagerepo import emerge_pretend

    root = portage_root(tmp_path / "a", keywords_dir=False)
    r = EmergeRunner()
    assert emerge_pretend(root, r, ["media-gfx/krita"], ["media-gfx/krita"], "amd64")["error"] is None
    assert r.seen["keywords"] == ["media-gfx/krita ~amd64\n"]
    root = portage_root(tmp_path / "b", keywords_dir=False)
    (root / "etc/portage/package.accept_keywords").write_text("app-misc/y ~amd64\n")
    assert emerge_pretend(root, r, ["media-gfx/krita"], ["media-gfx/krita"], "amd64")["error"] is None
    assert r.seen["keywords"] == "app-misc/y ~amd64\n\nmedia-gfx/krita ~amd64\n"
    assert (root / "etc/portage/package.accept_keywords").read_text() == "app-misc/y ~amd64\n"


def test_pretend_tries_each_package_when_emerge_names_none(tmp_path):
    from sameish.portagerepo import emerge_pretend

    blocker = "!!! The following packages are blocking each other\n- a/b\n"
    r = EmergeRunner({"app-misc/b": blocker})
    res = emerge_pretend(portage_root(tmp_path), r, ["app-misc/a", "app-misc/b"], [], None)
    assert list(res["problems"]) == ["app-misc/b"] and "blocking each other" in res["problems"]["app-misc/b"]
    r = EmergeRunner(together_only=True)
    res = emerge_pretend(portage_root(tmp_path / "x"), r, ["app-misc/a", "app-misc/b"], [], None)
    assert set(res["problems"]) == {"app-misc/a", "app-misc/b"}
    assert all("together" in v for v in res["problems"].values())


def test_pretend_without_emerge_is_an_error(tmp_path):
    from sameish.portagerepo import emerge_pretend

    res = emerge_pretend(portage_root(tmp_path), EmergeRunner(missing=True), ["app-misc/a"], [], None)
    assert res["error"] == "emerge isn't installed"


def test_plan_blocks_an_install_emerge_refuses_and_its_entry():
    box = GentooBox()
    box.pretend = {"problems": {"media-gfx/krita": "emerge won't install media-gfx/krita: masked by package.mask"},
                   "error": None}
    plan = plan_with_testing(box)
    by = {(o.kind, o.item): o for o in plan.ops}
    assert box.asked == {"kind": "emerge-pretend", "names": ["media-gfx/gimp", "media-gfx/krita"],
                         "accept": ["media-gfx/krita"], "arch": "amd64"}
    install = by[("package-install", "package:krita")]
    assert install.status == "blocked" and install.reason.endswith("masked by package.mask")
    assert by[("keywords-accept", "package:krita")].status == "blocked"  # not worth writing now
    assert by[("package-install", "package:gimp")].status == "ready"


def test_plan_blocks_installs_when_emerge_couldnt_be_asked():
    box = GentooBox()
    box.pretend = {"problems": {}, "error": "emerge isn't installed"}
    plan = plan_with_testing(box)
    assert {o.status for o in plan.ops} == {"blocked"}
