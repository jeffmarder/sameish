"""Regression tests for the security review: each test is an attack that must stay blocked."""

import base64
import copy
import json
import os
import stat

import pytest

from sameish.compare import InventoryError, compare, validate
from sameish.content import ContentError, _allowed, canonical_home_id
from sameish.machine import read_raw, write_files
from sameish.model import SCHEMA
from test_compare import LEFT, RIGHT
from test_web import call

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


def test_peer_flatpak_records_and_answers_are_held_to_flatpak_rules(machines):
    """A peer names Flatpak apps, remotes and branches that end up in `flatpak install` argv."""
    from sameish.apply import ApplyError, _command
    from sameish.plan import Op, build_plan
    from sameish.session import build_items
    from test_apply import FakeMachine
    from test_flatpak import FLATHUB, app, pair
    from sameish.model import SCHEMA
    base = {"schema": SCHEMA, "host": {"machine_key": "x"}, "resources": []}
    good = app("org.gimp.GIMP")
    for change in ({"id": "-oProxyCommand=x.y.z"}, {"id": "org.gimp.GIMP;rm"}, {"scope": "root"},
                   {"scope": "user"},  # scope must match the installation
                   {"attrs": {**good["attrs"], "origin": "--sideload-repos=/tmp"}},
                   {"attrs": {**good["attrs"], "branch": "-x"}},
                   {"attrs": {**good["attrs"], "installation": "root"}},
                   {"attrs": {**good["attrs"], "name": ["not", "text"]}}):
        inv = copy.deepcopy(base)
        inv["resources"] = [{**good, **change}]
        with pytest.raises(InventoryError, match="Flatpak"):
            validate(inv, "peer")
    bad_remote = {"kind": "flatpak-remote", "id": "--x", "scope": "user",
                  "attrs": {"installation": "user", "url": FLATHUB}}
    with pytest.raises(InventoryError):
        validate({**base, "resources": [bad_remote]}, "peer")

    # A destination that answers with an option instead of a remote name, or with terminal escapes.
    class Lying(FakeMachine):
        def __init__(self, *a, answer, **k):
            super().__init__(*a, **k)
            self.answer = answer

        def probe(self, requests, refresh_metadata=False):
            return [self.answer] * len(requests)
    left, right = pair([app("md.obsidian.Obsidian")], [])
    c = compare(left, right)
    rroot, rhome = machines["right"].root, machines["right"].home
    for answer, reason in (({"ok": True, "installation": "system", "remote": "--sideload-repos=/tmp"}, "unexpected"),
                           ({"ok": True, "installation": "root", "remote": "flathub"}, "unexpected"),
                           ({"ok": "yes"}, "couldn't check"),
                           ({"ok": False, "error": "nope\x1b[2J\x07"}, "nope")):
        items = [i for i in build_items(c) if i.area == "flatpak"]
        items[0].view, items[0].decision = "planned", {"action": "use", "source": "L"}
        plan = build_plan(c, items, {}, {"left": left, "right": right},
                          {**machines, "right": Lying(rhome, rroot, answer=answer)})
        op = plan.ops[0]
        assert op.status == "blocked" and reason in op.reason and "\x1b" not in op.reason
    with pytest.raises(ApplyError):
        _command(Op("x", "right", "flatpak-install", "", params={"app": "a.b.c", "branch": "stable",
                                                                "remote": "--x", "installation": "user"}), None)
    with pytest.raises(ApplyError):
        _command(Op("x", "right", "flatpak-remove", "", params={"app": "a.b.c", "branch": "stable",
                                                               "installation": "root"}), None)


def test_peer_cannot_write_below_or_over_local_bin(tmp_path):
    """Scripts in ~/.local/bin are copyable, but only as direct entries: never nested paths, the
    directory itself, or the rest of ~/.local."""
    home = tmp_path / "home"
    (home / ".local" / "bin").mkdir(parents=True)
    for ident, rel in (("~/.local/bin/sub/evil", ""), ("~/.local/bin", "evil"), ("~/.local/bin/x", "y"),
                       ("~/.local/share/applications/evil.desktop", ""), ("~/.local/bin/x.bak", "")):
        (r,) = write_files([{"id": ident, "rel": rel, "action": "write", "data": DATA, "expect": None}],
                           home, tmp_path / "b")
        assert not r["ok"], ident
    assert list((home / ".local" / "bin").iterdir()) == []
    (r,) = write_files([{"id": "~/.local/bin/ok", "rel": "", "action": "write", "data": DATA, "expect": None,
                         "mode": 0o4777}], home, tmp_path / "b")
    assert r["ok"] and stat.S_IMODE(os.stat(home / ".local/bin/ok").st_mode) == 0o755  # no setuid


def test_peer_cannot_write_below_or_over_flatpak_overrides(tmp_path):
    home = tmp_path / "home"
    ov = home / ".local" / "share" / "flatpak" / "overrides"
    ov.mkdir(parents=True)
    for ident, rel in (("~/.local/share/flatpak/overrides/a/b", ""), ("~/.local/share/flatpak/overrides", "x"),
                       ("~/.local/share/flatpak", "overrides/x"), ("~/.local/share/flatpak/repo/config", "")):
        (r,) = write_files([{"id": ident, "rel": rel, "action": "write", "data": DATA, "expect": None}],
                           home, tmp_path / "b")
        assert not r["ok"], ident
    assert list(ov.iterdir()) == []


def test_peer_unstow_request_cannot_copy_from_outside_the_package(tmp_path, monkeypatch):
    """The helper's "unstow" op only replaces links it finds itself, whose targets are real files
    inside the package; a request can't widen that."""
    import json

    from sameish.machine import serve_helper_request

    home = tmp_path / "home"
    pkg = home / ".dotfiles" / "evil" / ".config"
    pkg.mkdir(parents=True)
    (pkg / "shadow").symlink_to("/etc/hostname")  # a symlink inside the package, pointing out
    (home / ".config").mkdir()
    (home / ".config" / "shadow").symlink_to("../.dotfiles/evil/.config/shadow")
    monkeypatch.setenv("HOME", str(home))
    req = {"op": "unstow", "dir": "~/.dotfiles", "package": "evil",
           "links": [{"path": "~/.config/shadow", "target": "../.dotfiles/evil/.config/shadow"}]}
    res = serve_helper_request(json.dumps(req).encode())["result"]
    assert res["ok"] is False and (home / ".config" / "shadow").is_symlink()
    for bad in ({"dir": "~/../..", "package": "etc"}, {"dir": "~/.dotfiles", "package": "--adopt"},
                {"links": "not a list"}):
        res = serve_helper_request(json.dumps({**req, **bad}).encode())["result"]
        assert res["ok"] is False


def test_dconf_changes_never_pass_through_a_shell_and_are_validated(monkeypatch):
    """dconf values come from the other machine; they reach `dconf write` only as one argv element."""
    import json

    from sameish.machine import LocalMachine, serve_helper_request
    from sameish.runner import CommandResult

    calls = []

    class Recorder:
        def which(self, name):
            return "/usr/bin/" + name

        def run(self, argv):
            calls.append(tuple(argv))
            return CommandResult(tuple(argv), 0, "", "")

    m = LocalMachine(runner=Recorder())
    hostile = "'$(touch /tmp/pwned)'; rm -rf ~ #"
    assert m.dconf_apply("/org/x/", {"k": hostile})["ok"]
    assert calls == [("dconf", "write", "/org/x/k", hostile)]  # one argv element, as given
    calls.clear()
    for path, changes in (("/org/x/../", {"k": "1"}), ("/org/x", {"k": "1"}), ("org/x/", {"k": "1"}),
                          ("/org/x/", {"k/../../y": "1"}), ("/org/x/", {"--help": "1"}),
                          ("/org/x/", {"k": "1\nmalicious=2"}), ("/org/x/", {"k": "\x1b[2J"}),
                          ("/org/x/", ["k"])):
        assert m.dconf_apply(path, changes)["ok"] is False, (path, changes)
    assert calls == []
    monkeypatch.setattr(LocalMachine, "__init__", lambda self, *a, **k: setattr(self, "runner", Recorder()))
    res = serve_helper_request(json.dumps({"op": "dconf_apply", "path": "/a/../", "changes": {"k": "1"}}).encode())
    assert res["result"]["ok"] is False and calls == []


def test_peer_package_history_is_held_to_the_shapes_sameish_makes():
    from sameish.provenance import MAX_EVENT_NAMES, MAX_EVENTS

    good = {"at": "2026-01-02T09:00:00+00:00", "action": "install", "names": ["fd"], "others": 0,
            "command": "pacman -S fd"}
    base = {"schema": SCHEMA, "host": {"machine_key": "x"}, "resources": []}
    for history in (None, {"begins": None, "events": []}, {"begins": "2026-01-01T00:00:00+00:00", "events": [good]}):
        validate(dict(copy.deepcopy(base), history=history), "peer")
    for bad in (
        "nope", {"events": "x"}, {"begins": "yesterday", "events": []},
        {"events": [dict(good, names=["-rf"])]},  # an option, not a package name
        {"events": [dict(good, names=["a;rm -rf ~"])]},
        {"events": [dict(good, names=[])]},
        {"events": [dict(good, names=["p"] * (MAX_EVENT_NAMES + 1))]},
        {"events": [good] * (MAX_EVENTS + 1)},
        {"events": [dict(good, at="2026-01-02T09:00:00")]},  # no time zone: can't be placed on a timeline
        {"events": [dict(good, action="upgrade")]},
        {"events": [dict(good, others=-1)]}, {"events": [dict(good, others=True)]},
        {"events": [dict(good, command="x" * 201)]},
        {"events": [dict(good, command="pacman -S \x1b]52;c;cm0gLXJmIH4=\x07")]},
    ):
        with pytest.raises(InventoryError):
            validate(dict(copy.deepcopy(base), history=bad), "peer")


def test_a_fifo_in_home_never_hangs_or_is_read(tmp_path):
    """Opening a FIFO for reading blocks until a writer appears: a FIFO planted in a config folder
    must be skipped, not opened, by the scan (and fingerprint_file refuses it outright)."""
    import threading

    from sameish.homescan import fingerprint_file, scan_home

    home = tmp_path / "h"
    app = home / ".config" / "app"
    app.mkdir(parents=True)
    (app / "config.toml").write_text("x = 1\n")
    os.mkfifo(app / "trap")
    result = {}
    t = threading.Thread(target=lambda: result.update(scan=scan_home(home, root=tmp_path / "root")), daemon=True)
    t.start()
    t.join(10)
    if t.is_alive():
        with open(app / "trap", "wb"):  # release the blocked reader so the test process can exit
            pass
        pytest.fail("scan blocked on a FIFO")
    res = next(r for r in result["scan"].resources if r.id == "~/.config/app")
    assert set(res.attrs["contents"]) == {"config.toml"} and res.attrs["contents_partial"] is False
    with pytest.raises(OSError):
        fingerprint_file(app / "trap", os.lstat(app / "trap"))


def test_file_choice_is_checked_by_the_server_not_the_page(server):
    """The page names a file; the server decides whether it's a real, choosable file of that item
    and computes the fingerprint itself."""
    for rel in ("../../.ssh/id_ed25519", "/etc/shadow", "nothere", ""):
        status, _ = call(f"{server}/api/decide", {"action": "use", "source": "left",
                                                     "items": [{"key": "home:~/.config/htop", "file": rel}]})
        assert status == 400, rel
    status, _ = call(f"{server}/api/decide", {"action": "use", "source": "left",
                                              "items": [{"key": "package:helix", "file": "x"}]})
    assert status == 400
    data = json.loads(call(f"{server}/api/session")[1])
    assert next(i for i in data["items"] if i["key"] == "home:~/.config/htop")["sub_decisions"] == 0


def test_gentoo_package_names_cant_become_options_or_paths():
    from sameish.equivalence import _valid
    from sameish.machine import SAFE_ATOM, SAFE_NAME

    assert SAFE_ATOM.match("app-editors/helix") and SAFE_ATOM.match("dev-libs/libsigc++")
    for bad in ("-a/b", "a/-b", "../etc", "a/b/c", "a/b c", "a/b;rm", "/etc", "a/", "a/b\n"):
        assert not SAFE_ATOM.match(bad), bad
    assert not SAFE_NAME.match("app-editors/helix")  # a "/" never passes as a plain name
    rec = lambda fam, n: {"a": {"family": "arch", "names": ["helix"]}, "b": {"family": fam, "names": [n]}}  # noqa: E731
    assert _valid(rec("gentoo", "app-editors/helix"))
    assert not _valid(rec("gentoo", "--ask/x")) and not _valid(rec("fedora", "app-editors/helix"))


def test_name_checks_reject_a_trailing_newline():
    """Python's "$" also matches before a final newline: every name check must reject "name\\n"."""
    from sameish.machine import SAFE_ATOM, SAFE_NAME
    from sameish.providers import dconf, flatpak
    from sameish.providers.portage import split_pf
    from sameish.transport import _HOST

    for pattern, good in ((SAFE_NAME, "fzf"), (SAFE_ATOM, "app-editors/helix"), (flatpak.APP_ID, "org.gimp.GIMP"),
                          (flatpak.BRANCH, "stable"), (flatpak.REMOTE, "flathub"), (flatpak.ARCH, "x86_64"),
                          (dconf.DIR, "/org/gnome/"), (dconf.KEY, "font-name"), (_HOST, "desktop")):
        assert pattern.match(good) and not pattern.match(good + "\n"), pattern.pattern
    assert split_pf("helix-25.07.1\n") is None


def test_peer_repository_notes_are_capped_strings():
    """A peer's search answer may carry notes; only short strings, and only a few, get through."""
    from sameish.availability import enrich
    from sameish.session import Item

    class Hostile:
        def probe(self, requests, refresh_metadata=False):
            return [{"family": "gentoo"},
                    {"error": None, "results": {}, "notes": ["x" * 10_000, {"html": "<script>"}, *["n"] * 50]}]

    item = Item(key="package:fd", area="package", title="fd", state="only-left", left={"chosen": "fd"},
                right=None, view="planned")
    inv = {"left": {"host": {"os": {"ID": "arch"}}, "resources": []},
           "right": {"host": {"os": {"ID": "gentoo"}}, "resources": []}}
    notes = enrich([item], inv, {"left": None, "right": Hostile()})
    assert all(isinstance(n, str) and len(n) <= 300 for n in notes) and len(notes) <= 10


def test_package_names_from_a_peer_cant_become_emerge_options():
    """Candidates come back from the machine that was searched; emerge only ever gets atoms."""
    from sameish.apply import ApplyError, _command
    from sameish.plan import Op

    ok = Op("", "right", "package-install", "", privileged=True,
            params={"family": "gentoo", "names": ["media-gfx/gimp", "kde-apps/filelight"]})
    assert _command(ok, None) == ["emerge", "--ask", "--noreplace", "--", "media-gfx/gimp", "kde-apps/filelight"]
    for bad in ("--root=/tmp/x", "-C", "gimp", "media-gfx/gimp\n", "@world", "a/b c", "../x/y", "media-gfx/-x",
                "=media-gfx/gimp-3", "media-gfx/gimp::evil"):
        op = Op("", "right", "package-install", "", privileged=True,
                params={"family": "gentoo", "names": ["media-gfx/gimp", bad]})
        with pytest.raises(ApplyError):  # one bad name refuses the whole command, never drops it
            _command(op, None)


def test_peer_folder_lists_are_held_to_this_machines_home_rules():
    """A peer (or an old snapshot) listing a secret or app-state file inside a folder never gets it
    offered: this machine's rules decide, not the peer's."""
    inv = copy.deepcopy(RIGHT)
    inv["resources"].append({"kind": "config-dir", "id": "~/.config/herdr", "scope": "user",
                             "classification": "candidate", "status": "present",
                             "attrs": {"contents": {"config.toml": "sha256:a", "session.json": "sha256:b",
                                                    "cache/x": "sha256:c"}}})
    inv["resources"].append({"kind": "config-dir", "id": "~/.config", "scope": "user",
                             "classification": "candidate", "status": "present",
                             "attrs": {"contents": {"keepassxc/keys": "sha256:d", "app.conf": "sha256:e"}}})
    out = validate(inv, "peer")
    by_id = {r["id"]: r for r in out["resources"]}
    assert by_id["~/.config/herdr"]["attrs"]["contents"] == {"config.toml": "sha256:a"}
    assert by_id["~/.config"]["attrs"]["contents"] == {"app.conf": "sha256:e"}


def test_testing_branch_entries_take_only_checked_arguments():
    """The keyword writer runs as root: every argument is checked here and again in the script."""
    from sameish.portagerepo import KEYWORDS_SCRIPT, keywords_command

    assert keywords_command("absent", "amd64", ["media-gfx/krita"])[4:] == ["absent", "amd64", "media-gfx/krita"]
    for expect, arch, names in (("x", "amd64", ["a/b"]), ("absent\n", "amd64", ["a/b"]),
                                ("absent", "amd64 **", ["a/b"]), ("absent", "~amd64", ["a/b"]),
                                ("absent", "amd64\n", ["a/b"]), ("absent", "amd64", []),
                                ("absent", "amd64", ["a/b c"]), ("absent", "amd64", ["--x/y"]),
                                ("absent", "amd64", ["a/b\nc/d **"]), ("absent", "amd64", ["*/*"])):
        with pytest.raises(ValueError):
            keywords_command(expect, arch, names)
    # The script's own checks: whole-string matches, and its only path is fixed.
    assert "fullmatch" in KEYWORDS_SCRIPT and "sys.argv" in KEYWORDS_SCRIPT
    assert KEYWORDS_SCRIPT.count('"/etc/portage"') == 1


def test_a_peer_cant_make_a_keyword_write_ready_with_a_strange_answer():
    from test_portagerepo import GentooBox, plan_with_testing

    for answer in ({"form": "dir", "expect": "absent; rm -rf /", "content": ""},
                   {"form": "dir", "expect": "absent", "content": "x" * 300_000},
                   {"form": "symlink", "expect": "absent"}, {"form": "dir"}, "nonsense", None):
        plan = plan_with_testing(GentooBox(answer if answer is not None else {}))
        by = {(o.kind, o.item): o for o in plan.ops}
        assert by[("keywords-accept", "package:krita")].status != "ready"
        assert by[("package-install", "package:krita")].status != "ready"


def test_portage_state_probe_names_cant_walk_out_of_the_package_database(tmp_path):
    from sameish.providers.portage import world_state

    (tmp_path / "var/db/pkg/app-misc/screen-5.0").mkdir(parents=True)
    (tmp_path / "etc").mkdir()
    assert world_state(tmp_path, ["../../etc", "app-misc/../../etc", "app-misc/screen/..", "/etc/x", 5]) == {}


def test_terminal_command_quotes_hostile_paths(tmp_path, monkeypatch):
    """The UI shows a command for the user to paste into a shell: a snapshot file name can't
    smuggle shell syntax into it."""
    import shlex

    from sameish import cli

    monkeypatch.setattr(cli, "program_argv", lambda: ["sameish"])
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    evil = tmp_path / "x; rm -rf ~ $(id) `id`.sameish"
    evil.write_text("x")
    cmd = cli.terminal_command("local", str(evil), False, False)
    assert shlex.split(cmd) == ["sameish", "apply", str(evil)]


def test_emerge_dry_run_names_cant_become_options(tmp_path):
    from test_portagerepo import EmergeRunner, portage_root

    from sameish.portagerepo import emerge_pretend

    root = portage_root(tmp_path)
    for names, accept, arch in ((["--sync"], [], None), (["a/b;rm -rf ~"], [], None),
                                (["a/b"], ["--config-root=/"], "amd64"), (["a/b"], ["a/b"], "amd64 --x"),
                                (["a/b"] * 101, [], None), ("a/b", [], None)):
        r = EmergeRunner()
        assert emerge_pretend(root, r, names, accept, arch)["error"] == "invalid package names or architecture"
        assert r.calls == []


def test_emerge_dry_run_never_writes_through_a_link(tmp_path):
    """The private copy keeps links as links; the planned entries must never land outside it."""
    from test_portagerepo import EmergeRunner, portage_root

    from sameish.portagerepo import emerge_pretend

    outside = tmp_path / "outside"
    outside.mkdir()
    root = portage_root(tmp_path / "a", keywords_dir=False)
    (root / "etc/portage/package.accept_keywords").symlink_to(outside)
    res = emerge_pretend(root, EmergeRunner(), ["a/b"], ["a/b"], "amd64")
    assert res["error"] and "link" in res["error"]
    root = portage_root(tmp_path / "b")
    (root / "etc/portage/package.accept_keywords/zzzz-sameish-check").symlink_to(outside / "planted")
    res = emerge_pretend(root, EmergeRunner(), ["a/b"], ["a/b"], "amd64")
    assert res["error"] and "couldn't prepare the check" in res["error"]
    assert list(outside.iterdir()) == []


def test_a_strange_emerge_dry_run_answer_never_makes_an_install_ready():
    from test_portagerepo import GentooBox, plan_with_testing

    for answer in ({"problems": ["x"], "error": None}, {"error": None}, "ok", {"problems": {}, "error": "x" * 5000}):
        box = GentooBox()
        box.pretend = answer
        plan = plan_with_testing(box)
        assert {o.status for o in plan.ops} == {"blocked"}, answer
        assert all(len(o.reason) <= 400 for o in plan.ops)  # bounded, prefix included


def test_depclean_dry_run_names_cant_become_options():
    from test_portage import depclean_runner

    from sameish.portagerepo import depclean_pretend

    for names in (["--unmerge"], ["a/b; rm -rf ~"], "a/b", ["a/b"] * 101, [7]):
        r = depclean_runner("")
        assert depclean_pretend(r, names)["error"] == "invalid package names"
        assert r.calls == []


def test_a_strange_depclean_answer_never_makes_a_removal_ready():
    from test_portage import Live, gentoo_plan, item

    for answer in ({"problems": ["x"], "error": None}, {"error": None}, "ok", {"problems": {}, "error": "x" * 5000}):
        box = Live()
        box.pretend = answer if answer else None
        plan = gentoo_plan([item("package:app-misc/screen", "only-right", right={"chosen": "app-misc/screen"})],
                           ("app-misc/screen", ["world"]), gentoo=box)
        assert plan.ops[0].status == "blocked", answer
        assert len(plan.ops[0].reason) <= 300
