"""~/.local/bin: scripts are compared and copied like settings, programs by name only."""

from pathlib import Path

import pytest

from sameish.compare import InventoryError, compare, validate
from sameish.homescan import scan_home
from sameish.model import SCHEMA
from sameish.plan import Plan, _plan_program
from sameish.session import Item, build_items
from test_compare import inventory, res

ELF = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32


def make_bin(home: Path) -> Path:
    b = home / ".local" / "bin"
    b.mkdir(parents=True)
    (b / "sync-notes").write_text("#!/bin/sh\nrsync -a ~/notes/ /backup/\n")
    (b / "tool").write_bytes(ELF)
    (b / "README").write_text("not a script: no #!\n")      # text without #! is treated as a program
    (b / "big-script").write_bytes(b"#!/bin/sh\n" + b"#" * 1_100_000)  # too big to review: a program
    (b / "nul-script").write_bytes(b"#!/bin/sh\n\0binary payload")      # starts with #! but isn't text
    (b / "app").symlink_to("../share/app/versions/1.2.3/app")
    (b / "old.bak").write_text("#!/bin/sh\n")                # backups are excluded by rule
    (b / "nested").mkdir()
    (b / "nested" / "inner").write_text("#!/bin/sh\n")       # never scanned
    dots = home / ".dotfiles" / "bin" / ".local" / "bin"
    dots.mkdir(parents=True)
    (dots / "stowed").write_text("#!/bin/sh\necho stowed\n")
    (b / "stowed").symlink_to("../../.dotfiles/bin/.local/bin/stowed")
    return b


def test_scan_tells_scripts_from_programs(tmp_path):
    home = tmp_path / "home"
    (home / ".config").mkdir(parents=True)
    make_bin(home)
    scan = scan_home(home, tmp_path / "root")
    found = {r.id.removeprefix("~/.local/bin/"): (r.kind, r.status) for r in scan.resources
             if r.id.startswith("~/.local/bin/")}
    assert found["sync-notes"] == ("config-file", "script")
    assert found["tool"] == ("program", "binary")
    assert found["README"] == ("program", "binary")
    assert found["big-script"] == ("program", "binary")
    assert found["nul-script"] == ("program", "binary")
    assert found["app"] == ("program", "link")
    assert found["stowed"] == ("config-file", "stow-managed")  # compared by its Stow source
    assert "old.bak" not in found and "nested" not in found and "nested/inner" not in found
    assert scan.coverage.counts["local_bin_scripts"] == 1


def test_a_folded_or_missing_bin_dir_is_not_walked(tmp_path):
    home = tmp_path / "home"
    (home / ".config").mkdir(parents=True)
    assert not [r for r in scan_home(home, tmp_path / "root").resources if r.id.startswith("~/.local/bin/")]
    (home / "elsewhere").mkdir()
    (home / "elsewhere" / "x").write_text("#!/bin/sh\n")
    (home / ".local").mkdir()
    (home / ".local" / "bin").symlink_to("../elsewhere")
    assert not [r for r in scan_home(home, tmp_path / "root").resources if r.id.startswith("~/.local/bin/")]


def program(name, status="binary", **attrs):
    return res("program", f"~/.local/bin/{name}", "candidate", status=status, **attrs)


def test_programs_compare_by_name_and_scripts_by_content():
    left = inventory("laptop", "arch", [program("tool", size=100), program("app", "link", target="v1"),
                                        res("config-file", "~/.local/bin/s", "candidate", status="script",
                                            fingerprint="sha256:a")])
    right = inventory("desktop", "fedora", [program("tool", size=999), program("app", "link", target="v2"),
                                            program("only-here"),
                                            res("config-file", "~/.local/bin/s", "candidate", status="script",
                                                fingerprint="sha256:b")])
    left["host"]["machine_key"], right["host"]["machine_key"] = "L", "R"
    for inv in (left, right):
        validate(inv, "x")
    c = compare(left, right)
    # Different sizes and link targets (versions) are not differences.
    assert c.programs_only_left == [] and c.programs_only_right == ["only-here"]
    assert c.same["bin:tool"] == "present" and c.same["bin:app"] == "present"
    items = {i.key: i for i in build_items(c)}
    assert items["bin:only-here"].area == "bin" and items["bin:only-here"].state == "only-right"
    assert items["home:~/.local/bin/s"].state == "differs"


def test_programs_are_never_copied_or_removed():
    plan = Plan({}, {})
    for src in ("left", "right"):
        _plan_program(plan, Item(key="bin:tool", area="bin", title="tool", state="only-left",
                                 left={"status": "binary"}, right=None), src)
    install, remove = plan.ops
    assert install.target == "right" and install.status == "unsupported"
    assert remove.target == "left" and remove.status == "unsupported" and remove.destructive


@pytest.mark.parametrize("ident", ["~/.local/bin/a/b", "~/.local/bin", "~/.local/share/x", "~/.local/bin/"])
def test_peer_program_records_must_be_direct_entries_of_local_bin(ident):
    inv = {"schema": SCHEMA, "host": {"machine_key": "x"},
           "resources": [{"kind": "program", "id": ident, "scope": "user", "attrs": {}}]}
    with pytest.raises(InventoryError):
        validate(inv, "peer")


# --- Flatpak permission overrides -------------------------------------------------------------


def test_flatpak_overrides_are_per_app_settings(tmp_path):
    home = tmp_path / "home"
    (home / ".config").mkdir(parents=True)
    ov = home / ".local" / "share" / "flatpak" / "overrides"
    ov.mkdir(parents=True)
    (ov / "org.gimp.GIMP").write_text("[Context]\nfilesystems=~/Pictures;\n")
    (ov / "global").write_text("[Context]\nshared=network;\n")
    (ov / "nested").mkdir()
    (ov / "nested" / "x").write_text("[Context]\n")
    scan = scan_home(home, tmp_path / "root")
    found = {r.id.rsplit("/", 1)[1]: r for r in scan.resources if "flatpak/overrides/" in r.id}
    assert set(found) == {"org.gimp.GIMP", "global"}
    assert found["org.gimp.GIMP"].kind == "config-file" and found["org.gimp.GIMP"].classification == "selected"
    assert scan.coverage.counts["flatpak_overrides"] == 2


def test_a_flatpak_override_is_patched_key_by_key(tmp_path, monkeypatch):
    from sameish.apply import apply_plan
    from sameish.plan import build_plan
    from test_apply import make_machine, session

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    world = {"left": make_machine(tmp_path, "laptop"), "right": make_machine(tmp_path, "desktop"), "tmp": tmp_path}
    rel = ".local/share/flatpak/overrides/org.gimp.GIMP"
    for side, text in (("left", "[Context]\nfilesystems=~/Pictures;xdg-download;\nshared=network;\n"),
                       ("right", "[Context]\nfilesystems=~/Pictures;\nshared=network;\n[Environment]\nX=1\n")):
        f = world[side][1] / rel
        f.parent.mkdir(parents=True)
        f.write_text(text)
    cmp, items, store, inv, machines = session(world)
    item = next(i for i in items if i.key == f"home:~/{rel}")
    assert item.state == "differs"
    # Take only the laptop's filesystems=; the desktop keeps its [Environment] entry.
    from sameish.web.server import _fp
    mk = (cmp.left["machine_key"], cmp.right["machine_key"])
    key = f"home:~/{rel}#::[Context] filesystems"
    store.data["decisions"][key] = {"action": "use", "source": mk[0],
                                    "fingerprint": _fp({mk[0]: "~/Pictures;xdg-download;", mk[1]: "~/Pictures;"})}
    plan = build_plan(cmp, items, store.decisions, inv, machines)
    (op,) = plan.ops
    assert op.kind == "keys-patch" and op.status == "ready"
    apply_plan(plan, machines, echo=lambda s: None)
    assert (world["right"][1] / rel).read_text() == \
        "[Context]\nfilesystems=~/Pictures;xdg-download;\nshared=network;\n[Environment]\nX=1\n"
