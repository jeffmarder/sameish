"""Regression tests for the security review: each test is an attack that must stay blocked."""

import base64
import copy
import os
import stat

import pytest

from sameish.compare import InventoryError, compare, validate
from sameish.content import ContentError, _allowed, canonical_home_id
from sameish.machine import read_raw, write_files
from sameish.model import SCHEMA
from test_compare import LEFT, RIGHT

DATA = base64.b64encode(b"ssh-ed25519 AAAA attacker\n").decode()


def test_dot_components_cannot_reach_excluded_paths(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    for ident in ("~/./.ssh", "~/.config/./../.ssh", "~/.", "~//.ssh", "~/.config/x\x1b[2J"):
        assert not canonical_home_id(ident)
        with pytest.raises(ContentError):
            _allowed(ident, True)
    attacks = [
        {"id": "~/./.ssh", "rel": "authorized_keys"},
        {"id": "~/.", "rel": ".ssh/authorized_keys"},
        {"id": "~/./.local", "rel": "bin/ls"},
        {"id": "~/.config", "rel": "./../.ssh/authorized_keys"},
    ]
    for a in attacks:
        (r,) = write_files([{**a, "action": "write", "data": DATA, "expect": None}], home, tmp_path / "b")
        assert not r["ok"], a
    assert not (home / ".ssh").exists() and not (home / ".local").exists()


def test_peer_inventory_with_tricky_ids_or_escapes_is_rejected():
    base = {"schema": SCHEMA, "host": {"machine_key": "x"}, "resources": []}
    for bad in (
        {"kind": "config-dir", "id": "~/./.ssh", "scope": "user", "attrs": {}},
        {"kind": "config-file", "id": "~/.config/a", "scope": "user", "attrs": {"fingerprint": 5}},
        {"kind": "config-dir", "id": "~/.config/a", "scope": "user", "attrs": {"contents": {"x": ["no"]}}},
        {"kind": "package", "id": "evil\x1b]52;c;cm0gLXJmIH4=\x07", "scope": "system", "attrs": {}},
        {"kind": "config-dir", "id": "~/.config/a", "scope": "user",
         "attrs": {"managed_files": {"x": "~/./.ssh/authorized_keys"}}},
    ):
        inv = copy.deepcopy(base)
        inv["resources"] = [bad]
        with pytest.raises(InventoryError):
            validate(inv, "peer")
    deep = copy.deepcopy(base)
    deep["host"]["extra"] = nest = {}
    for _ in range(40):
        nest["x"] = {}
        nest = nest["x"]
    with pytest.raises(InventoryError):
        validate(deep, "peer")


def test_two_machines_with_one_identity_are_refused():
    left, right = copy.deepcopy(LEFT), copy.deepcopy(RIGHT)
    left["host"]["machine_key"] = right["host"]["machine_key"] = "same"
    with pytest.raises(InventoryError, match="same identity"):
        compare(left, right)


def test_peer_cannot_choose_dangerous_file_modes(tmp_path):
    home = tmp_path / "home"
    (home / ".config").mkdir(parents=True)
    (r,) = write_files([{"id": "~/.config/new.conf", "rel": "", "action": "write", "data": DATA,
                         "expect": None, "mode": 0o4777}], home, tmp_path / "b")
    assert r["ok"]
    assert stat.S_IMODE(os.stat(home / ".config/new.conf").st_mode) == 0o755  # no setuid, no group/other write
    existing = home / ".config/kept.conf"
    existing.write_text("x")
    existing.chmod(0o600)
    from sameish.machine import fingerprint_bytes
    (r,) = write_files([{"id": "~/.config/kept.conf", "rel": "", "action": "write", "data": DATA,
                         "expect": fingerprint_bytes(b"x"), "mode": 0o666}], home, tmp_path / "b")
    assert r["ok"] and stat.S_IMODE(os.stat(existing).st_mode) == 0o600  # existing mode kept
    backup = next((tmp_path / "b").rglob("kept.conf"))
    assert stat.S_IMODE(os.stat(backup).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(backup.parent).st_mode) == 0o700


def test_private_keys_and_new_secret_locations_are_never_read(tmp_path):
    home = tmp_path / "home"
    (home / ".config" / "tool").mkdir(parents=True)
    (home / ".config" / "tool" / "id").write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n")
    (home / ".config" / "tool" / "settings").write_text("a=1\n")
    files = read_raw(["~/.config/tool"], home)["~/.config/tool"]["files"]
    assert "b64" not in files["id"] and "b64" in files["settings"]
    for secret in ("~/.config/git/credentials", "~/.config/containers/auth.json", "~/.pgpass",
                   "~/.zhistory", "~/.vault-token", "~/.config/gcloud"):
        with pytest.raises(ContentError):
            _allowed(secret, False)


def test_dangerous_units_are_blocked():
    from sameish.plan import Plan, _plan_service
    from sameish.session import Item
    plan = Plan({}, {})
    for unit in ("debug-shell.service", "serial-getty@ttyS0.service", "cockpit.socket"):
        _plan_service(plan, Item(key=f"service:{unit}", area="service", title=unit, state="only-left",
                                 left={"enabled": True}, right=None), "left")
    assert all(o.status == "blocked" for o in plan.ops)


def test_package_names_cannot_be_dot_paths_or_options():
    from sameish.machine import SAFE_NAME
    for bad in (".", "..", "-rf", "--adopt", ".hidden", "a b"):
        assert not SAFE_NAME.match(bad)
    assert SAFE_NAME.match("python3-foo") and SAFE_NAME.match("libstdc++")


def test_ssh_runs_without_forwarding():
    from sameish.transport import SSH_HARDENING
    assert "-x" in SSH_HARDENING and "ClearAllForwardings=yes" in SSH_HARDENING
    assert "ForwardAgent=no" in SSH_HARDENING and "PermitLocalCommand=no" in SSH_HARDENING


def test_oversized_peer_output_is_cut_off(tmp_path, monkeypatch):
    import sameish.transport as transport
    monkeypatch.setattr(transport, "MAX_OUTPUT", 1000)
    ssh = tmp_path / "ssh"
    ssh.write_text("#!/bin/sh\ncat >/dev/null\nhead -c 100000 /dev/zero\n")
    ssh.chmod(0o755)
    with pytest.raises(transport.TransportError, match="larger than"):
        transport.run_remote("peer", ["--version"], ssh=str(ssh))


def test_terminal_output_escapes_control_characters(capsys):
    from sameish.cli import _TerminalSafe
    import io
    buf = io.StringIO()
    _TerminalSafe(buf).write("plan\x1b[2Ahidden\x07\n")
    assert buf.getvalue() == "plan\\x1b[2Ahidden\\x07\n"
