import json

from sameish.inspection import inspect
from sameish.model import SCHEMA
from sameish.osinfo import parse_os_release
from sameish.render import render
from sameish.runner import FixtureRunner


def test_os_release_parsing():
    fields = parse_os_release('NAME="Arch Linux"\n# comment\nID=arch\nID_LIKE="rhel fedora"\nBAD\n')
    assert fields == {"NAME": "Arch Linux", "ID": "arch", "ID_LIKE": "rhel fedora"}


def test_end_to_end_json(runner, arch_root):
    inv = inspect(runner, root=arch_root, machine="x86_64").to_dict()
    assert inv["schema"] == SCHEMA
    assert inv["host"]["os"]["ID"] == "arch"
    ids = {r["id"] for r in inv["resources"]}
    assert {"pacman", "yay-bin", "/etc/pacman.conf", "/etc/myapp", "/etc/machine-id"} <= ids
    assert inv["warnings"] == []
    areas = {c["area"] for c in inv["coverage"]}
    assert {"package-history", "file-history"} <= areas
    # Only the read-only commands we expect were run.
    assert set(runner.calls) == {("pacman", "-Qii"), ("pacman", "-Qqm"), ("pacman", "-Ql")}


def test_output_is_deterministic(pacman_results, arch_root):
    a = inspect(FixtureRunner(pacman_results, {"pacman"}), root=arch_root, machine="x86_64")
    b = inspect(FixtureRunner(pacman_results, {"pacman"}), root=arch_root, machine="x86_64")
    assert json.dumps(a.to_dict()) == json.dumps(b.to_dict())
    assert render(a, width=100) == render(b, width=100)


def test_unsupported_os(tmp_path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc" / "os-release").write_text("ID=debian\nNAME=Debian GNU/Linux\n")
    runner = FixtureRunner({}, tools=set())
    inv = inspect(runner, root=tmp_path, machine="x86_64")
    assert inv.resources == []
    assert any("Arch, Fedora and Gentoo only" in w for w in inv.warnings)
    assert runner.calls == []


def test_missing_pacman(arch_root):
    inv = inspect(FixtureRunner({}, tools=set()), root=arch_root, machine="x86_64")
    assert any("pacman not found" in w for w in inv.warnings)


def test_etc_scan_skipped_without_ownership(pacman_results, arch_root):
    del pacman_results[("pacman", "-Ql")]
    inv = inspect(FixtureRunner(pacman_results, {"pacman"}), root=arch_root, machine="x86_64")
    assert any("/etc scan skipped" in w for w in inv.warnings)
    assert not any(r.provider == "fs" for r in inv.resources)


def test_render_hides_by_default(runner, arch_root):
    inv = inspect(runner, root=arch_root, machine="x86_64")
    text = render(inv, width=100)
    assert "Packages you chose" in text
    assert "/etc/pacman.conf" in text
    assert "/etc/machine-id" not in text
    assert "Hidden:" in text and "--all" in text
    assert "chosen by the installer" in text
    full = render(inv, show_all=True, width=100)
    assert "/etc/machine-id" in full


def test_missing_pacman_log_warns(runner, arch_root):
    (arch_root / "var" / "log" / "pacman.log").unlink()
    inv = inspect(runner, root=arch_root, machine="x86_64")
    assert any("pacman.log unreadable" in w for w in inv.warnings)
    pkgs = {r.id: r for r in inv.resources if r.kind == "package"}
    assert pkgs["base"].classification == "selected"  # no history: nothing reclassified
