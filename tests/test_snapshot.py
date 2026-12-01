import base64
import copy
import gzip
import json
import os
import stat

import pytest

from sameish import snapshot as S
from sameish.compare import InventoryError
from sameish.inspection import inspect
from sameish.machine import LocalMachine, fingerprint_bytes
from sameish.runner import FixtureRunner

KEY = b"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n"


def _home(tmp_path):
    home = tmp_path / "home"
    files = {
        ".config/kitty/kitty.conf": b"font_size 13\n",
        ".config/monitors.xml": b"<monitors/>\n",  # machine-specific: kept in this machine's own snapshot
        ".config/app/secret.pem": KEY,  # contains a private key: never copied
        ".ssh/config": b"Host x\n",  # a secret: never read
        ".gitconfig": b"[user]\n\tname = Demo\n",
    }
    for rel, data in files.items():
        (home / rel).parent.mkdir(parents=True, exist_ok=True)
        (home / rel).write_bytes(data)
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    (root / "etc" / "os-release").write_text('NAME="Arch Linux"\nID=arch\n')
    (root / "etc" / "machine-id").write_text("0123456789abcdef0123456789abcdef\n")
    return home, root


def _snapshot(tmp_path):
    home, root = _home(tmp_path)
    inv = inspect(FixtureRunner({}, tools=set()), root=root, machine="x86_64", home=home).to_dict()
    return S.capture(inv, LocalMachine(home=home, root=root)), inv


def test_snapshot_is_broad_but_never_holds_secrets(tmp_path):
    snap, _ = _snapshot(tmp_path)
    settings = snap["settings"]
    assert settings["~/.config/kitty"]["files"]["kitty.conf"]["b64"] == base64.b64encode(b"font_size 13\n").decode()
    assert "b64" in settings["~/.config/monitors.xml"]["files"][""]  # machine-specific, still kept
    assert "private key" in settings["~/.config/app"]["files"]["secret.pem"]["skipped"]
    assert not any(i.startswith("~/.ssh") for i in settings)
    assert any("secret.pem" in n for n in snap["notes"])


def test_snapshot_file_is_private_never_overwritten_and_reads_back(tmp_path):
    snap, _ = _snapshot(tmp_path)
    path = tmp_path / "laptop.sameish"
    S.write(path, snap)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 and S.is_snapshot(path)
    with pytest.raises(FileExistsError):
        S.write(path, snap)
    assert S.read(path)["settings"] == snap["settings"]


def test_snapshot_machine_reads_like_a_home_and_cannot_be_changed(tmp_path):
    snap, _ = _snapshot(tmp_path)
    m = S.SnapshotMachine(S.validate_snapshot(snap, "t"), "laptop snapshot")
    raw = m.read_raw(["~/.config/kitty"])["~/.config/kitty"]["files"]["kitty.conf"]
    assert base64.b64decode(raw["b64"]) == b"font_size 13\n" and raw["mode"] == 0o644
    assert m.read_setting("~/.gitconfig")["files"][""]["kind"] == "text"
    assert "error" in m.read_setting("~/.config/monitors.xml")  # never offered for copying elsewhere
    assert m.write_files([{"id": "~/.gitconfig"}]) == [{"ok": False, "error": "a snapshot can't be changed"}]
    assert m.dconf_apply("/org/x/", {"k": "1"})["ok"] is False
    home = m.home()
    assert stat.S_IMODE(home.stat().st_mode) == 0o700
    assert all(p.resolve().is_relative_to(home.resolve()) for p in home.rglob("*"))


def test_etc_changes_are_captured_where_people_configure_things(tmp_path):
    root = tmp_path / "root"
    for d in ("pacman.d", "snapper/configs", "cups", "audit"):
        (root / "etc" / d).mkdir(parents=True)
    (root / "etc" / "pacman.conf").write_text("ParallelDownloads = 5\n")
    (root / "etc" / "pacman.d" / "mirrorlist").write_text("Server = x\n")
    (root / "etc" / "pacman.d" / "link").symlink_to("/etc/pacman.conf")
    (root / "etc" / "snapper" / "configs" / "root").write_bytes(KEY)
    (root / "etc" / "cups" / "printers.conf").write_text("DeviceURI smb://me:hunter2@nas/printer\n")
    (root / "etc" / "cups" / "cupsd.conf").write_text("Listen localhost:631\n")
    (root / "etc" / "audit" / "audit.rules").write_text("-w /etc/passwd\n")
    (root / "etc" / "issue").write_text("hello\n")
    etc = S.read_etc(["/etc/pacman.conf", "/etc/pacman.d", "/etc/snapper", "/etc/cups", "/etc/audit",
                      "/etc/issue", "/etc/gone"], root)
    assert base64.b64decode(etc["/etc/pacman.conf"]["files"][""]["b64"]) == b"ParallelDownloads = 5\n"
    assert set(etc["/etc/pacman.d"]["files"]) == {"mirrorlist", "link"}
    assert etc["/etc/pacman.d"]["files"]["link"] == {"link": "/etc/pacman.conf"}
    assert "private key" in etc["/etc/snapper"]["files"]["configs/root"]["skipped"]
    assert "password in a URL" in etc["/etc/cups"]["files"]["printers.conf"]["skipped"]
    assert "b64" in etc["/etc/cups"]["files"]["cupsd.conf"]
    # Not where people configure things: not read at all (still listed by name from the inventory).
    assert "/etc/audit" not in etc and "/etc/issue" not in etc and "/etc/gone" not in etc


def _with(snap, **changes):
    bad = copy.deepcopy(snap)
    for path, value in changes.items():
        *parents, last = path.split("|")
        target = bad
        for p in parents:
            target = target[p]
        target[last] = value
    return bad


def test_tampered_snapshots_are_rejected_or_their_bad_entries_dropped(tmp_path):
    snap, _ = _snapshot(tmp_path)
    S.validate_snapshot(copy.deepcopy(snap), "ok")
    good_file = {"b64": base64.b64encode(b"x").decode(), "mode": 0o644, "fp": fingerprint_bytes(b"x")}
    inv_etc = copy.deepcopy(snap)
    inv_etc["inventory"]["resources"].append({"kind": "config-file", "id": "/etc/pacman.conf", "provider": "fs",
                                              "scope": "system", "classification": "candidate", "status": "unowned",
                                              "evidence": [], "attrs": {}})
    ok = S.validate_snapshot(_with(inv_etc, etc={"/etc/pacman.conf": {"kind": "file", "files": {"": good_file}}}), "ok")
    assert "/etc/pacman.conf" in ok["etc"] and ok["dropped"] == []
    # Broken structure: nothing is used.
    for bad in (_with(snap, schema="sameish.snapshot/0"), _with(snap, notes=[1]), _with(snap, settings=[]),
                _with(snap, inventory={"schema": "sameish.inventory/4"})):
        with pytest.raises(InventoryError):
            S.validate_snapshot(bad, "peer")
    # A bad entry: that entry is dropped (and named), never read or written; the rest stays usable.
    for group, key, bad in (
        ("settings", "~/.ssh", _with(snap, **{"settings|~/.ssh": {"kind": "dir", "files": {"config": good_file}}})),
        ("settings", "~/.config/kitty", _with(snap, **{"settings|~/.config/kitty": {"kind": "dir", "files": {
            "../../.ssh/authorized_keys": good_file}}})),
        ("settings", "~/.config/kitty", _with(snap, **{"settings|~/.config/kitty": {"kind": "dir", "files": {
            "": good_file}}})),
        ("settings", "~/.config/kitty", _with(snap, **{"settings|~/.config/kitty": {"kind": "dir", "files": {
            "/etc/passwd": good_file}}})),
        ("settings", "~/.config/kitty", _with(snap, **{"settings|~/.config/kitty": {"kind": "dir", "files": {
            ".": {"b64": good_file["b64"], "mode": 0o644, "fp": good_file["fp"]}}}})),  # "." only as a marker
        ("settings", "~/.gitconfig", _with(snap, **{"settings|~/.gitconfig": {"kind": "file", "files": {
            "": dict(good_file, mode=0o4755)}}})),
        ("settings", "~/.gitconfig", _with(snap, **{"settings|~/.gitconfig": {"kind": "file", "files": {
            "": dict(good_file, fp="sha256:0")}}})),
        ("settings", "~/.gitconfig", _with(snap, **{"settings|~/.gitconfig": {"kind": "file", "files": {
            "": dict(good_file, b64="!!")}}})),
        ("etc", "/etc/../root/.ssh", _with(inv_etc, etc={"/etc/../root/.ssh": {"kind": "file", "files": {"": good_file}}})),
        ("etc", "/home/u/.bashrc", _with(inv_etc, etc={"/home/u/.bashrc": {"kind": "file", "files": {"": good_file}}})),
        ("etc", "/etc/pacman.conf", _with(inv_etc, etc={"/etc/pacman.conf": {"kind": "file", "files": {
            "": {"link": "x" * 5000}}}})),
        ("dconf", "/org/x/", _with(snap, dconf={"/org/x/": {"bad key!": "1"}})),
    ):
        checked = S.validate_snapshot(bad, "peer")
        assert key not in checked[group] and checked["dropped"], key
        assert "~/.config/monitors.xml" in checked["settings"]  # the rest survives


def test_a_directory_only_root_can_read_reads_back(tmp_path):
    """Regression: a root-only directory (/etc/audit/plugins.d) made a real snapshot unreadable. Such a
    directory outside the configured places isn't read now; inside them it's a content-free marker."""
    snap, _ = _snapshot(tmp_path)
    for ident in ("/etc/audit/plugins.d", "/etc/cups"):
        snap["inventory"]["resources"].append({"kind": "config-dir", "id": ident, "provider": "fs",
                                               "scope": "system", "classification": "candidate",
                                               "status": "unowned", "evidence": [], "attrs": {}})
    locked = [tmp_path / "root" / "etc" / "audit" / "plugins.d", tmp_path / "root" / "etc" / "cups"]
    for d in locked:
        d.mkdir(parents=True)
        os.chmod(d, 0)
    try:
        etc = S.read_etc(["/etc/audit/plugins.d", "/etc/cups"], tmp_path / "root")
    finally:
        for d in locked:
            os.chmod(d, 0o755)
    assert "/etc/audit/plugins.d" not in etc
    if os.geteuid() != 0:
        assert etc["/etc/cups"]["files"] == {".": {"skipped": "only root can read it"}}
    snap["etc"] = etc
    path = tmp_path / "s.sameish"
    S.write(path, snap)
    back = S.read(path)
    assert back["dropped"] == []
    if os.geteuid() != 0:
        assert S.find_file(back, "/etc/cups") == "/etc/cups was not captured: only root can read it"
    assert "/etc/audit/plugins.d" in "\n".join(S.listing(back))  # listed by name, not captured


def test_unreadable_or_foreign_files_are_not_snapshots(tmp_path):
    plain = tmp_path / "inv.json"
    plain.write_text("{}")
    assert not S.is_snapshot(plain)
    junk = tmp_path / "junk.sameish"
    with gzip.open(junk, "wb") as f:
        f.write(json.dumps({"schema": "something/else"}).encode())
    with pytest.raises(InventoryError):
        S.read(junk)


def test_unpack_lists_and_prints(tmp_path, capsys):
    from sameish.cli import main

    snap, _ = _snapshot(tmp_path)
    snap["dconf"] = {"/org/gnome/desktop/interface/": {"color-scheme": "'prefer-dark'"}}
    path = tmp_path / "s.sameish"
    S.write(path, snap)
    assert main(["unpack", str(path)]) == 0
    out = capsys.readouterr().out
    assert "~/.config/kitty/  (1 file)" in out and "/org/gnome/desktop/interface/" in out
    assert S.find_file(snap, "~/.config/kitty/kitty.conf") == b"font_size 13\n"
    assert S.find_file(snap, "~/.config/kitty") == "~/.config/kitty/kitty.conf"
    assert "not captured" in S.find_file(snap, "~/.config/app/secret.pem")
    assert S.find_file(snap, "/org/gnome/desktop/interface/") == b"color-scheme='prefer-dark'\n"
    assert S.find_file(snap, "~/.ssh/config") is None
    assert main(["unpack", str(path), "~/.nope"]) == 1


def test_plans_never_change_a_snapshot_and_restore_works(tmp_path):
    from sameish.apply import apply_plan
    from sameish.web.server import demo_app

    app = demo_app(tmp_path, "new")
    session = app.session()
    assert session["readonly"] == {"left": False, "right": True}
    assert session["right"]["hostname"] == "laptop snapshot" and session["left"]["hostname"] == "laptop"
    app.decide({"action": "use", "source": "right", "items": [{"key": "home:~/.config/kitty"},
                                                              {"key": "package:obs-studio"}]})
    app.decide({"action": "use", "source": "left", "items": [{"key": "home:~/.config/kdeglobals"}]})
    ops = {o["summary"]: o for o in app.plan()["ops"]}
    assert ops["update ~/.config/kdeglobals"]["status"] == "blocked"
    assert ops["update ~/.config/kdeglobals"]["reason"] == "a snapshot can't be changed"
    assert ops["install obs-studio"]["status"] == "ready"
    outcomes = apply_plan(app.last_plan, app.machines, echo=lambda s: None)
    assert outcomes and all(o.ok for o in outcomes)
    restored = tmp_path / "fresh" / "home" / ".config" / "kitty" / "kitty.conf"
    assert "font_size 13.0" in restored.read_text()


def test_same_distribution_packages_are_not_called_distribution_specific(tmp_path):
    from sameish.web.server import demo_app

    app = demo_app(tmp_path, "new")  # Arch and an Arch snapshot: paru is from the AUR, not "Arch-only"
    paru = app.by_key["package:paru"]
    assert paru.detail["distro_specific"] == []
    assert paru.detail["availability"]["status"] == "not-available"


def test_snapshot_command_writes_a_private_file_and_says_what_is_missing(tmp_path, monkeypatch, capsys):
    from sameish import cli, inspection

    home, root = _home(tmp_path)
    inv = inspect(FixtureRunner({}, tools=set()), root=root, machine="x86_64", home=home)
    monkeypatch.setattr(inspection, "inspect", lambda *a, **k: inv)
    monkeypatch.setenv("HOME", str(home))
    path = tmp_path / "out.sameish"
    assert cli.main(["snapshot", str(path)]) == 0
    out = capsys.readouterr().out
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert "secret.pem" in out and "Keep it somewhere private" in out and "secrets:" in out
    assert cli.main(["snapshot", str(path)]) == 1  # never overwrites


def test_a_machine_can_be_compared_with_its_own_snapshot(tmp_path):
    from sameish.compare import compare

    snap, inv = _snapshot(tmp_path)
    path = tmp_path / "self.sameish"
    S.write(path, snap)
    snap_inv, _ = S.load(str(path))
    assert snap_inv["host"]["machine_key"] == inv["host"]["machine_key"] + "-snapshot"
    cmp = compare(inv, snap_inv)  # same /etc/machine-id underneath, but not the same identity
    assert cmp.right["hostname"].endswith(" snapshot")


def test_secrets_inside_an_etc_directory_are_skipped_file_by_file(tmp_path):
    root = tmp_path / "root"
    conns = root / "etc" / "NetworkManager" / "system-connections"
    conns.mkdir(parents=True)
    (conns / "home.nmconnection").write_text("[wifi-security]\npsk=hunter2\n")
    (root / "etc" / "NetworkManager" / "NetworkManager.conf").write_text("[main]\n")
    (root / "etc" / "shadow").write_text("root:x:\n")
    etc = S.read_etc(["/etc/NetworkManager", "/etc/shadow"], root)
    files = etc["/etc/NetworkManager"]["files"]
    assert "b64" in files["NetworkManager.conf"]
    assert files["system-connections"]["skipped"].startswith("excluded:")
    assert not any("home.nmconnection" in rel for rel in files)  # never even listed
    assert "/etc/shadow" not in etc  # not even considered


def test_root_etc_reader_reads_only_canonical_etc_paths():
    assert S.serve_read_etc("not json") == {}
    assert S.serve_read_etc('{"paths": "/etc/passwd"}') == {}
    assert S.serve_read_etc('{"paths": ["/root/.ssh/id_ed25519", "/etc/../root/x", "etc/hosts", "/etc/"]}') == {}


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read everything; the root-only path needs a user")
def test_sudo_reads_what_the_user_could_not(tmp_path):
    home, root = _home(tmp_path)
    (root / "etc" / "cups").mkdir()
    (root / "etc" / "cups" / "printers.conf").write_text("<Printer office>\n")
    os.chmod(root / "etc" / "cups" / "printers.conf", 0)
    inv = inspect(FixtureRunner({}, tools=set()), root=root, machine="x86_64", home=home).to_dict()
    inv["resources"].append({"kind": "config-file", "id": "/etc/cups/printers.conf", "provider": "fs", "scope": "system",
                             "classification": "candidate", "status": "unowned", "evidence": [], "attrs": {}})
    machine = LocalMachine(home=home, root=root)
    asked = []

    def as_root(paths):
        asked.append(paths)
        data = b"<Printer office>\n"
        return {"/etc/cups/printers.conf": {"kind": "file", "files": {"": {
            "b64": base64.b64encode(data).decode(), "mode": 0o600, "fp": fingerprint_bytes(data)}}}}

    snap = S.capture(inv, machine, root_reader=as_root)
    assert asked == [["/etc/cups/printers.conf"]] and "b64" in snap["etc"]["/etc/cups/printers.conf"]["files"][""]
    assert not any("printers.conf" in n for n in snap["notes"])
    assert S.validate_snapshot(json.loads(json.dumps(snap)), "t")["dropped"] == []

    def declined(paths):
        raise S.ContentError("sudo read of /etc failed: a password is required")

    snap = S.capture(inv, machine, root_reader=declined)
    assert snap["etc"]["/etc/cups/printers.conf"]["files"][""] == {"skipped": "only root can read it"}
    assert any("sudo read of /etc failed" in n for n in snap["notes"])
