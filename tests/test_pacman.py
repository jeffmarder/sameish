from sameish.model import Classification as C
from sameish.providers import pacman
from sameish.runner import CommandResult, FixtureRunner

from conftest import FIXTURES, QII, QLQ, QQM


def by_id(resources):
    return {r.id: r for r in resources}


def test_parse_qii_fields_and_backups():
    pkgs = {p.name: p for p in pacman.parse_qii((FIXTURES / "pacman_Qii.txt").read_text())}
    assert set(pkgs) == {"base", "filesystem", "glibc", "libfoo-git", "pacman", "sudo", "yay-bin"}
    assert pkgs["pacman"].reason == "explicit"
    assert pkgs["glibc"].reason == "dependency"
    assert pkgs["pacman"].backups == [("/etc/pacman.conf", "modified"), ("/etc/makepkg.conf", "unmodified")]
    assert pkgs["base"].backups == []
    # Colons inside values and continuation lines must not create bogus fields.
    assert pkgs["libfoo-git"].description == "Example foreign library: built from git"
    assert pkgs["libfoo-git"].url == ""
    assert pkgs["pacman"].version == "7.1.0.r9.g54d9411-1"


def test_parse_owned_filters_prefix():
    files, dirs = pacman.parse_owned((FIXTURES / "pacman_Qlq.txt").read_text())
    assert "/etc/pacman.conf" in files
    assert "/etc/pacman.d/" in dirs
    assert not any(p.startswith("/usr") for p in files | dirs)


def test_collect_packages(runner):
    result = pacman.collect(runner)
    rs = by_id(r for r in result.resources if r.kind == "package")
    # Explicit packages are listed; plain repo dependencies are only counted.
    assert set(rs) == {"base", "pacman", "sudo", "yay-bin", "libfoo-git"}
    assert rs["pacman"].classification == C.SELECTED
    assert rs["yay-bin"].attrs["foreign"] is True
    assert rs["libfoo-git"].classification == C.CANDIDATE
    assert rs["libfoo-git"].status == "dependency"
    assert not any("AUR" == e for e in rs["yay-bin"].evidence)  # foreign is not assumed AUR
    pkg_cov = next(c for c in result.coverage if c.area == "packages")
    assert pkg_cov.counts == {
        "installed": 7, "explicit": 4, "dependency": 3, "unknown_reason": 0, "foreign": 2,
    }


def test_collect_backup_files(runner):
    result = pacman.collect(runner)
    rs = by_id(r for r in result.resources if r.kind == "config-file")
    assert rs["/etc/pacman.conf"].classification == C.SELECTED
    assert rs["/etc/pacman.conf"].attrs["package"] == "pacman"
    assert rs["/etc/fstab"].classification == C.MACHINE
    assert rs["/etc/group"].classification == C.MACHINE
    assert rs["/etc/crypttab"].classification == C.UNKNOWN  # unreadable is not "unmodified"
    assert rs["/etc/sudoers"].classification == C.SENSITIVE
    assert rs["/etc/sudo.conf"].classification == C.REVIEW
    assert "/etc/hosts" not in rs and "/etc/makepkg.conf" not in rs
    cov = next(c for c in result.coverage if c.area == "package-config")
    assert cov.counts == {"modified": 3, "unmodified": 2, "unreadable": 2, "missing": 1, "other": 0}


def test_no_foreign_packages_is_not_an_error(pacman_results):
    pacman_results[QQM] = CommandResult(QQM, 1, "", "")
    result = pacman.collect(FixtureRunner(pacman_results, {"pacman"}))
    assert result.warnings == []
    assert not any(r.attrs.get("foreign") for r in result.resources)


def test_failed_queries_produce_partial_results(pacman_results):
    pacman_results[QQM] = CommandResult(QQM, 1, "", "error: could not open database\n")
    pacman_results[QLQ] = CommandResult(QLQ, None, error="timed out after 120s")
    result = pacman.collect(FixtureRunner(pacman_results, {"pacman"}))
    assert any("-Qqm" in w for w in result.warnings)
    assert any("-Qlq" in w and "timed out" in w for w in result.warnings)
    assert result.ownership_known is False
    # Packages still inventoried; foreign status left unknown rather than false.
    pkgs = by_id(r for r in result.resources if r.kind == "package")
    assert "pacman" in pkgs and "foreign" not in pkgs["pacman"].attrs


def test_qii_failure(pacman_results):
    pacman_results[QII] = CommandResult(QII, 1, "", "error: permission denied\n")
    result = pacman.collect(FixtureRunner(pacman_results, {"pacman"}))
    assert any("-Qii" in w for w in result.warnings)
    assert not [r for r in result.resources if r.kind == "package"]
