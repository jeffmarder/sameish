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


def test_testing_only_install_needs_review():
    from sameish.plan import Plan, _resolve_packages
    from sameish.session import Item

    item = Item(key="package:krita", area="package", title="krita", state="only-left", left={"chosen": "krita"},
                right=None, view="planned", decision={"action": "use", "source": "a"},
                detail={"availability": {"status": "same-name", "candidates": ["media-gfx/krita"],
                                         "keywords": "testing", "arch": "amd64", "family": "gentoo"}})
    plan = Plan({}, {})
    _resolve_packages(plan, {"right": [(item, "left")]}, {}, {}, False)
    (op,) = plan.ops
    assert op.status == "needs-review" and "package.accept_keywords" in op.reason


def test_fifo_or_symlink_in_a_repository_is_never_opened(root, tmp_path):
    os.mkfifo(root / "var/db/repos/local/app-misc/computed/computed-2.ebuild")
    secret = tmp_path / "secret"
    secret.write_text("DESCRIPTION=secret\n")
    os.symlink(secret, root / "var/db/repos/gentoo/metadata/md5-cache/app-editors/leak-1")
    index, _, _ = gentoo_index(root, arch="amd64")  # returns: the FIFO is never opened
    assert "app-editors/leak" not in index
