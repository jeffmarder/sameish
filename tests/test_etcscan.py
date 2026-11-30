from sameish.etcscan import scan_etc
from sameish.model import Classification as C
from sameish.providers.pacman import parse_owned

from conftest import FIXTURES, needs_non_root


def scan(root):
    files, dirs = parse_owned((FIXTURES / "pacman_Qlq.txt").read_text())
    return scan_etc(root, files, dirs)


def by_id(resources):
    return {r.id: r for r in resources}


def test_unowned_and_owned(arch_root):
    rs = by_id(scan(arch_root).resources)
    assert "/etc/pacman.conf" not in rs  # owned
    assert rs["/etc/machine-id"].classification == C.MACHINE
    assert rs["/etc/systemd/system/backup.service"].classification == C.CANDIDATE


def test_unowned_directory_reported_once_with_count(arch_root):
    rs = by_id(scan(arch_root).resources)
    assert rs["/etc/myapp"].kind == "config-dir"
    assert rs["/etc/myapp"].attrs == {"files": 3, "partial": False, "modified": "2026-01-05T12:00:00+00:00"}
    assert not any(i.startswith("/etc/myapp/") for i in rs)


def test_generated_directory(arch_root):
    rs = by_id(scan(arch_root).resources)
    assert rs["/etc/pacman.d/gnupg"].classification == C.GENERATED


def test_pacnew_is_review(arch_root):
    r = by_id(scan(arch_root).resources)["/etc/pacman.d/mirrorlist.pacnew"]
    assert r.classification == C.REVIEW
    assert r.attrs["for"] == "/etc/pacman.d/mirrorlist"


def test_symlinks_not_followed(arch_root):
    rs = by_id(scan(arch_root).resources)
    assert rs["/etc/localtime"].kind == "symlink"
    assert rs["/etc/localtime"].attrs["target"] == "/usr/share/zoneinfo/Europe/Berlin"
    assert rs["/etc/systemd/system/linked"].kind == "service-link"
    assert not any("must-not-appear" in i for i in rs)


def test_enablement_links_listed_individually(arch_root):
    rs = by_id(scan(arch_root).resources)
    link = rs["/etc/systemd/system/multi-user.target.wants/sshd.service"]
    assert link.kind == "service-link"
    assert link.attrs["unit"] == "sshd.service"
    assert link.attrs["wanted_by"] == "multi-user.target"
    assert "/etc/systemd/system/multi-user.target.wants" not in rs


def test_generated_owned_directory_not_walked(tmp_path):
    certs = tmp_path / "etc" / "ssl" / "certs"
    certs.mkdir(parents=True)
    for i in range(5):
        (certs / f"{i}.pem").symlink_to("/nowhere")
    result = scan_etc(tmp_path, set(), {"/etc/", "/etc/ssl/", "/etc/ssl/certs/"})
    assert [r.id for r in result.resources] == ["/etc/ssl/certs"]
    assert result.resources[0].classification == C.GENERATED


def test_snapshot_directories_skipped(arch_root):
    result = scan(arch_root)
    assert not any(".snapshots" in r.id for r in result.resources)
    assert result.coverage.counts["skipped_by_name"] == 1


@needs_non_root
def test_unreadable_owned_directory(arch_root):
    result = scan(arch_root)
    r = by_id(result.resources)["/etc/sealed"]
    assert r.classification == C.UNKNOWN
    assert r.status == "unreadable"
    assert result.coverage.counts["unreadable_dirs"] == 1


def test_missing_etc(tmp_path):
    result = scan_etc(tmp_path, set(), set())
    assert result.resources == []
    assert any("not accessible" in n for n in result.coverage.notes)


def test_contents_never_read(arch_root, monkeypatch):
    import builtins

    real_open = builtins.open

    def guarded(path, *a, **k):
        if str(path).startswith(str(arch_root)):
            raise AssertionError(f"scan opened {path}")
        return real_open(path, *a, **k)

    monkeypatch.setattr(builtins, "open", guarded)
    scan(arch_root)
