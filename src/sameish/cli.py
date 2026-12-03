"""Command-line entry point."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__


class _TerminalSafe:
    """Escapes control characters (except newline and tab) in everything Sameish prints, so
    text that came from another machine can't rewrite the terminal (e.g. hide plan lines)."""

    def __init__(self, stream) -> None:
        self._stream = stream

    def write(self, text: str) -> int:
        import re
        return self._stream.write(re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]",
                                         lambda m: repr(m.group(0))[1:-1], text))

    def __getattr__(self, name):
        return getattr(self._stream, name)


def main(argv: list[str] | None = None) -> int:
    if not isinstance(sys.stdout, _TerminalSafe):
        sys.stdout, sys.stderr = _TerminalSafe(sys.stdout), _TerminalSafe(sys.stderr)
    parser = argparse.ArgumentParser(
        prog="sameish",
        description="Discover what makes a Linux machine yours, and keep machines same-ish.",
    )
    parser.add_argument("--version", action="version", version=f"sameish {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    p_inspect = sub.add_parser("inspect", help="show what makes this machine distinctive (read-only)")
    p_inspect.add_argument("--json", action="store_true", help="emit versioned JSON inventory")
    p_inspect.add_argument("--no-home", action="store_true", help="skip home directory discovery")
    p_inspect.add_argument(
        "--all", action="store_true", help="also list machine-specific, generated and sensitive items"
    )

    p_compare = sub.add_parser(
        "compare",
        help="show how two machines differ (read-only)",
        description="Each side is 'local' (this machine), a saved `inspect --json` file, "
        "or an SSH destination (Sameish runs there temporarily; nothing is installed).",
    )
    p_compare.add_argument("left", help="'local', an SSH host, a snapshot or an inventory JSON file")
    p_compare.add_argument("right", nargs="?", help="as LEFT; with one argument, LEFT is compared to this machine")
    p_compare.add_argument("--json", action="store_true", help="emit the review items as JSON")
    p_compare.add_argument("--all", action="store_true", help="also show accepted and ignored items")
    p_compare.add_argument("--refresh-metadata", action="store_true",
                           help="let dnf download repository metadata for availability lookups (network)")

    p_decide = sub.add_parser(
        "decide",
        help="record what to do about items from the last comparison",
        description="Actions: 'use HOST ITEM...' (make the same; HOST has the wanted version), "
        "'different ITEM...' (intentional difference), 'ignore ITEM...', 'clear ITEM...', "
        "'unstow HOST PACKAGE...' (stop managing a Stow package on HOST: its links become copies; "
        "the dotfiles repo is left as it is). "
        "ITEM is a key (package:fd), a title (fd, htop), or a unique key suffix.",
    )
    p_decide.add_argument("action", choices=["use", "different", "ignore", "clear", "unstow"])
    p_decide.add_argument("args", nargs="+", metavar="ITEM", help="for 'use' and 'unstow': HOST first")

    sub.add_parser("decisions", help="list decisions for the machines in the last comparison")

    p_snap = sub.add_parser("snapshot", help="save this machine to one file, to compare with after it's gone")
    p_snap.add_argument("file", nargs="?", help="where to write it (default: HOSTNAME-DATE.sameish here)")
    p_snap.add_argument("--sudo", action="store_true",
                        help="also read the /etc files only root can read (asks for your password; secrets stay out)")
    sub.add_parser("_read_etc")  # internal: the root-only /etc reader behind `snapshot --sudo`

    p_unpack = sub.add_parser("unpack", help="list what a snapshot holds, or print one file from it")
    p_unpack.add_argument("file", help="a snapshot made by `sameish snapshot`")
    p_unpack.add_argument("path", nargs="?", help="e.g. ~/.config/kitty/kitty.conf, /etc/pacman.conf or a "
                          "GSettings directory such as /org/gnome/desktop/interface/")

    p_ui = sub.add_parser("ui", help="review differences in your browser (local web UI)")
    p_ui.add_argument("left", nargs="?", help="'local', an SSH host, a snapshot or an inventory JSON file")
    p_ui.add_argument("right", nargs="?", help="as LEFT; with one argument, LEFT is compared to this machine")
    p_ui.add_argument("--no-browser", action="store_true", help="print the URL instead of opening a browser")
    p_ui.add_argument("--demo", nargs="?", const="pair", choices=["pair", "new"],
                      help="try it with made-up machines in a temporary directory (changes nothing real); "
                           "'--demo new': a freshly reinstalled laptop and a snapshot of the old one")
    p_ui.add_argument("--port", type=int, default=0, help="port on 127.0.0.1 (default: any free port)")
    p_ui.add_argument("--refresh-metadata", action="store_true",
                      help="let dnf download repository metadata for availability lookups (network)")

    for name, help_text in (("plan", "preview what your decisions would change (read-only)"),
                            ("apply", "carry out your decisions (asks before changing anything)")):
        sp = sub.add_parser(name, help=help_text)
        sp.add_argument("left", help="'local' or an SSH host")
        sp.add_argument("right", nargs="?", help="as LEFT; with one argument, LEFT is compared to this machine")
        sp.add_argument("--refresh-metadata", action="store_true",
                        help="let dnf download repository metadata when looking up packages (network)")
        sp.add_argument("--allow-removals", action="store_true",
                        help="include removals (packages, Flatpak apps, files, services, Stow links)")
        if name == "plan":
            sp.add_argument("--json", action="store_true", help="emit the plan as JSON")

    p_same = sub.add_parser(
        "same", help="confirm that packages on two distributions are the same software",
        description="Example: sameish same arch:vulkan-radeon fedora:mesa-vulkan-drivers. "
                    "Several names on one side are allowed (comma-separated). --forget removes it.")
    p_same.add_argument("first", help="FAMILY:NAME[,NAME...], e.g. arch:noto-fonts-cjk")
    p_same.add_argument("second", nargs="?", help="FAMILY:NAME[,NAME...], e.g. fedora:google-noto-sans-cjk-fonts")
    p_same.add_argument("--forget", action="store_true", help="remove the confirmation for FIRST")
    sub.add_parser("equivalences", help="list package equivalences you have confirmed")

    sub.add_parser("_machine")  # internal: helper for peer operations (request inside the archive)

    p_content = sub.add_parser("content", help="print one home setting's content as JSON (redacted)")
    p_content.add_argument("id", help="setting id, e.g. ~/.config/htop")

    args = parser.parse_args(argv)

    if args.command == "inspect":
        from .inspection import inspect
        from .render import render
        from .runner import LocalRunner

        from pathlib import Path

        inv = inspect(LocalRunner(), home=None if args.no_home else Path.home())
        if args.json:
            json.dump(inv.to_dict(), sys.stdout, indent=2)
            sys.stdout.write("\n")
        else:
            sys.stdout.write(render(inv, show_all=args.all))
        return 0
    if args.command == "compare":
        return _compare(args)
    if args.command == "decide":
        return _decide(args)
    if args.command == "decisions":
        return _decisions()
    if args.command in ("same", "equivalences"):
        return _same(args)
    if args.command in ("plan", "apply"):
        return _plan_or_apply(args)
    if args.command == "_machine":
        import zipfile

        from .machine import serve_helper_request
        try:
            payload = zipfile.ZipFile(sys.argv[0]).read("payload.json")
            json.dump(serve_helper_request(payload), sys.stdout)
        except (OSError, KeyError, ValueError, zipfile.BadZipFile) as exc:
            json.dump({"error": f"helper request unreadable: {exc}"}, sys.stdout)
        sys.stdout.write("\n")
        return 0
    if args.command == "content":
        from pathlib import Path

        from .content import ContentError, read_setting
        try:
            json.dump(read_setting(args.id, Path.home()), sys.stdout)
        except ContentError as exc:
            json.dump({"id": args.id, "error": str(exc)}, sys.stdout)
        sys.stdout.write("\n")
        return 0
    if args.command == "snapshot":
        return _snapshot(args)
    if args.command == "unpack":
        return _unpack(args)
    if args.command == "_read_etc":
        from .snapshot import serve_read_etc
        json.dump(serve_read_etc(sys.stdin.read()), sys.stdout)
        return 0
    if args.command == "ui":
        from .web.server import serve, serve_demo
        if args.demo:
            return serve_demo(open_browser=not args.no_browser, port=args.port, kind=args.demo)
        if not args.left:
            print("sameish: ui needs a machine to compare with (or --demo)", file=sys.stderr)
            return 2
        return serve(args.left, args.right, open_browser=not args.no_browser, port=args.port,
                     refresh_metadata=args.refresh_metadata)
    return 2


def _load_side(spec: str) -> dict:
    from pathlib import Path

    from .compare import validate
    from .inspection import inspect
    from .runner import LocalRunner
    from .transport import remote_inspect

    if spec == "local":
        data = inspect(LocalRunner(), home=Path.home()).to_dict()
    elif Path(spec).is_file() and _is_snapshot(spec):
        from .snapshot import load
        return load(spec)[0]  # validated as it's read
    elif Path(spec).is_file():
        try:
            data = json.loads(Path(spec).read_text())
        except RecursionError:
            raise ValueError(f"{spec}: data nested too deeply") from None
    else:
        print(f"sameish: inspecting {spec} over SSH...", file=sys.stderr)
        data = remote_inspect(spec)
    return validate(data, spec)


def _compare(args) -> int:
    from .availability import enrich
    from .compare import InventoryError, compare
    from .equivalence import Equivalences
    from .render import render_session
    from .session import (
        DecisionStore, annotate_drift, apply_decisions, build_items, record_agreement, save_last_session,
    )
    from .transport import TransportError

    left, right = ("local", args.left) if args.right is None else (args.left, args.right)
    try:
        a, b = _load_side(left), _load_side(right)
    except (InventoryError, TransportError, OSError, ValueError) as exc:
        print(f"sameish: {exc}", file=sys.stderr)
        return 1
    eqv = Equivalences.load()
    result = compare(a, b, eqv)
    items = build_items(result)
    store = DecisionStore.for_peers(result.left, result.right)
    apply_decisions(items, store)
    result.notes.extend(enrich(items, {"left": a, "right": b}, _machines_or_none(left, right),
                               args.refresh_metadata, eqv))
    annotate_drift(items, store)
    record_agreement(result, store)
    store.save()
    save_last_session(result, items)
    if args.json:
        from .session import stow_summary
        json.dump({"schema": "sameish.session/0", "left": result.left, "right": result.right,
                   "items": [i.to_dict() for i in items], "notes": result.notes, "stow": stow_summary(result)},
                  sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(render_session(result, items, show_all=args.all))
    return 0


def _decide(args) -> int:
    from .session import DecisionStore, Item, load_last_session, resolve

    try:
        last = load_last_session()
    except LookupError as exc:
        print(f"sameish: {exc}", file=sys.stderr)
        return 1
    left, right = last["left"], last["right"]
    queries = list(args.args)
    source = None
    if args.action == "unstow":
        return _decide_unstow(left, right, queries, last)
    if args.action == "use":
        host = queries.pop(0)
        matches = [s for s in (left, right) if host in (s["hostname"], s["machine_key"])]
        if host == "local":
            matches = [left]
        if len(matches) != 1 or not queries:
            print(f"sameish: usage: sameish decide use {left['hostname']}|{right['hostname']} ITEM...",
                  file=sys.stderr)
            return 2
        source = matches[0]["machine_key"]
    store = DecisionStore.for_peers(left, right)
    status = 0
    for q in queries:
        if args.action == "clear" and q.startswith("unstow:"):
            print(f"{q}: {'cleared' if store.clear(q) else 'no decision'}")
            continue
        found = resolve(last["items"], q)
        if len(found) != 1:
            what = "no item" if not found else "ambiguous: " + ", ".join(i["key"] for i in found[:6])
            print(f"sameish: {q}: {what}", file=sys.stderr)
            status = 1
            continue
        item = Item(**found[0])
        if args.action == "clear":
            print(f"{item.key}: {'cleared' if store.clear(item.key) else 'no decision'}")
        else:
            store.decide(item, args.action, source)
            how = f"use {matches[0]['hostname']}'s version" if source else args.action
            print(f"{item.key}: {how}")
    store.save()
    return status


def _decide_unstow(left, right, queries, last) -> int:
    from .session import DecisionStore

    host = queries.pop(0) if queries else ""
    side = next((s for s in ("left", "right") if host in (last[s]["hostname"], last[s]["machine_key"])), None)
    if host == "local":
        side = "left"
    if side is None or not queries:
        print(f"sameish: usage: sameish decide unstow {left['hostname']}|{right['hostname']} PACKAGE...",
              file=sys.stderr)
        return 2
    linked = set(last.get("stow", {}).get(side, {}).get("packages", []))
    store = DecisionStore.for_peers(left, right)
    status = 0
    for pkg in queries:
        if pkg not in linked:
            print(f"sameish: {pkg}: not a Stow package linked on {last[side]['hostname']}"
                  + (f" (linked: {', '.join(sorted(linked))})" if linked else ""), file=sys.stderr)
            status = 1
            continue
        key = store.decide_unstow(last[side]["machine_key"], pkg)
        print(f"{key}: stop using Stow on {last[side]['hostname']} (planned; see `sameish plan`)")
    store.save()
    return status


def _decisions() -> int:
    from .session import DecisionStore, load_last_session

    try:
        last = load_last_session()
    except LookupError as exc:
        print(f"sameish: {exc}", file=sys.stderr)
        return 1
    store = DecisionStore.for_peers(last["left"], last["right"])
    names = {last["left"]["machine_key"]: last["left"]["hostname"],
             last["right"]["machine_key"]: last["right"]["hostname"]}
    if not store.decisions:
        print("no decisions yet")
    for key, d in sorted(store.decisions.items()):
        what = (f"use {names.get(d.get('source'), '?')}'s version" if d["action"] == "use"
                else f"stop using Stow on {names.get(d.get('machine'), '?')}" if d["action"] == "unstow"
                else d["action"])
        print(f"{key:<50} {what:<28} {d['at'][:10]}")
    return 0


def program_argv() -> list[str]:
    """How to start this same Sameish from another terminal."""
    import os
    import shutil
    from pathlib import Path

    script = Path(sys.argv[0]) if sys.argv and sys.argv[0] else None
    if script is not None and script.name == "sameish" and script.is_file():
        # A virtualenv's bin (`uv run` puts it on PATH) isn't on a new terminal's PATH.
        in_venv = sys.prefix != sys.base_prefix
        on_path = shutil.which("sameish")
        if not in_venv and on_path and Path(on_path).resolve() == script.resolve():
            return ["sameish"]
        return [os.path.abspath(script)]
    return [sys.executable, "-m", "sameish"]


def terminal_command(left: str, right: str, allow_removals: bool, refresh_metadata: bool) -> str:
    """The `sameish apply` command line that rebuilds and applies the same plan: same machines,
    same saved decisions (and the same state directory, when it isn't the default)."""
    import os
    import shlex

    def spec(s: str) -> str:
        return os.path.abspath(s) if s != "local" and os.path.isfile(s) else s

    argv = [*program_argv(), "apply", *([spec(right)] if left == "local" else [spec(left), spec(right)])]
    if allow_removals:
        argv.append("--allow-removals")
    if refresh_metadata:
        argv.append("--refresh-metadata")
    env = os.environ.get("XDG_STATE_HOME")
    return (f"XDG_STATE_HOME={shlex.quote(env)} " if env else "") + shlex.join(argv)


def _machine_for(spec: str):
    from pathlib import Path

    from .machine import LocalMachine, RemoteMachine

    if spec == "local":
        return LocalMachine()
    if Path(spec).is_file() and _is_snapshot(spec):
        from .snapshot import load
        return load(spec)[1]  # read-only: plans never change it
    if Path(spec).is_file():
        raise ValueError(f"{spec}: a saved inventory cannot be changed; use 'local' or an SSH host")
    return RemoteMachine(spec)


def _plan_or_apply(args) -> int:
    from .apply import apply_plan
    from .availability import enrich
    from .compare import InventoryError, compare
    from .equivalence import Equivalences
    from .plan import build_plan
    from .render import render_plan
    from .session import DecisionStore, apply_decisions, build_items
    from .transport import TransportError

    left, right = ("local", args.left) if args.right is None else (args.left, args.right)
    try:
        machines = {"left": _machine_for(left), "right": _machine_for(right)}
        a, b = _load_side(left), _load_side(right)
    except (InventoryError, TransportError, OSError, ValueError) as exc:
        print(f"sameish: {exc}", file=sys.stderr)
        return 1
    eqv = Equivalences.load()
    cmp = compare(a, b, eqv)
    items = build_items(cmp)
    store = DecisionStore.for_peers(cmp.left, cmp.right)
    apply_decisions(items, store)
    print("sameish: checking the plan against both machines...", file=sys.stderr)
    planned = [i for i in items if i.view == "planned"]
    cmp.notes.extend(enrich(planned, {"left": a, "right": b}, machines, args.refresh_metadata, eqv))
    plan = build_plan(cmp, items, store.decisions, {"left": a, "right": b}, machines,
                      refresh_metadata=args.refresh_metadata, equivalences=eqv)
    if args.command == "plan" and args.json:
        json.dump(plan.to_dict(), sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0
    sys.stdout.write(render_plan(plan, allow_removals=args.allow_removals))
    if args.command == "plan":
        return 0
    ready = [o for o in plan.ops if o.status == "ready" and (args.allow_removals or not o.destructive)]
    if not ready:
        print("\nNothing ready to apply.")
        return 0
    if not sys.stdin.isatty():
        print("sameish: apply needs an interactive terminal to confirm", file=sys.stderr)
        return 2
    answer = input(f"\nApply {len(ready)} operation{'s' if len(ready) != 1 else ''}? Type 'yes' to continue: ")
    if answer.strip() != "yes":
        print("Nothing changed.")
        return 0
    outcomes = apply_plan(plan, machines, allow_removals=args.allow_removals)
    from .apply import after_apply
    after_apply(outcomes, store, plan)
    ok = sum(1 for o in outcomes if o.ok)
    failed = [o for o in outcomes if not o.ok]
    print(f"\n{ok} done, {len(failed)} failed." + (" If sameish ui is open, click “I've run it: check again” there; otherwise run `sameish compare` to see where things stand." if outcomes else ""))
    return 1 if failed else 0


def _machines_or_none(left: str, right: str) -> dict:
    out = {}
    for side, spec in (("left", left), ("right", right)):
        try:
            out[side] = _machine_for(spec)
        except ValueError:
            out[side] = None
    return out


def _same(args) -> int:
    from .equivalence import Equivalences

    eqv = Equivalences.load()
    if args.command == "equivalences":
        if not eqv.records:
            print("no confirmed equivalences yet")
        for r in eqv.records:
            print(f"{r['a']['family']}:{','.join(r['a']['names'])}  =  {r['b']['family']}:{','.join(r['b']['names'])}")
        return 0

    def parse(spec: str) -> tuple[str, list[str]]:
        fam, _, names = spec.partition(":")
        return fam, [n for n in names.split(",") if n]

    fam, names = parse(args.first)
    if args.forget:
        from .equivalence import FAMILIES

        others = [parse(args.second)[0]] if args.second else sorted(FAMILIES - {fam})
        removed = any([eqv.forget(fam, names, o) for o in others])
        eqv.save()
        print("forgotten" if removed else "nothing to forget")
        return 0
    if not args.second:
        print("sameish: give both sides, e.g. sameish same arch:fd fedora:fd-find", file=sys.stderr)
        return 2
    ofam, onames = parse(args.second)
    try:
        eqv.confirm(fam, names, ofam, onames)
    except ValueError as exc:
        print(f"sameish: {exc}", file=sys.stderr)
        return 2
    eqv.save()
    print(f"{fam}:{','.join(names)} = {ofam}:{','.join(onames)}")
    return 0


def _is_snapshot(spec: str) -> bool:
    from pathlib import Path

    from .snapshot import is_snapshot
    return is_snapshot(Path(spec))


def _snapshot(args) -> int:
    from pathlib import Path

    from .inspection import inspect
    from .machine import LocalMachine
    from .runner import LocalRunner
    from .snapshot import NOT_INCLUDED, capture, default_name, summary, validate_snapshot, write

    print("sameish: inspecting this machine...", file=sys.stderr)
    inventory = inspect(LocalRunner(), home=Path.home()).to_dict()
    path = Path(args.file or default_name(inventory["host"].get("hostname") or "machine"))
    if path.exists() or path.is_symlink():
        print(f"sameish: {path} already exists; choose another name", file=sys.stderr)
        return 1
    print("sameish: reading settings...", file=sys.stderr)
    root_reader = None
    if args.sudo:
        from .snapshot import read_etc_as_root
        print("sameish: reading the /etc files only root can read (sudo may ask for your password)...",
              file=sys.stderr)
        root_reader = read_etc_as_root
    snap = capture(inventory, LocalMachine(), root_reader)
    # Check it the way it will be read back, while this machine still exists to fix a problem.
    problems = validate_snapshot(json.loads(json.dumps(snap)), str(path))["dropped"]
    if problems:
        print(f"sameish: {len(problems)} entr{'y' if len(problems) == 1 else 'ies'} would not read back and "
              f"{'is' if len(problems) == 1 else 'are'} left out: {', '.join(problems[:10])}", file=sys.stderr)
        for key in problems:
            snap["settings"].pop(key, None)
            snap["etc"].pop(key, None)
            snap["dconf"].pop(key.removeprefix("GSettings "), None)
            snap["notes"].append(f"{key}: left out (would not read back)")
    try:
        write(path, snap)
    except OSError as exc:
        print(f"sameish: {path}: {exc.strerror or exc}", file=sys.stderr)
        return 1
    print(f"Saved {path} (readable only by you, {path.stat().st_size / 1024 / 1024:.1f} MB):")
    for line in summary(snap):
        print(f"  {line}")
    if snap["notes"]:
        print(f"\nNot captured ({len(snap['notes'])}):")
        for n in snap["notes"][:20]:
            print(f"  {n}")
        if len(snap["notes"]) > 20:
            print(f"  … and {len(snap['notes']) - 20} more")
    print("\nIt contains the contents of your settings files. Keep it somewhere private.")
    print("Not included, so back these up separately if you need them:")
    for n in NOT_INCLUDED:
        print(f"  - {n}")
    print(f"\nLater: sameish ui {path}   (compares this machine with the snapshot; the snapshot is never changed)")
    return 0


def _unpack(args) -> int:
    from pathlib import Path

    from .compare import InventoryError
    from .snapshot import find_file, listing, read

    try:
        snap = read(Path(args.file))
    except InventoryError as exc:
        print(f"sameish: {exc}", file=sys.stderr)
        return 1
    if not args.path:
        for line in listing(snap):
            print(line)
        return 0
    found = find_file(snap, args.path)
    if found is None:
        print(f"sameish: {args.path} is not in this snapshot (`sameish unpack {args.file}` lists what is)",
              file=sys.stderr)
        return 1
    if isinstance(found, str):  # a directory, a link or a skipped file: say what it is
        print(found)
        return 0
    if sys.stdout.isatty():
        if b"\0" in found:
            print("sameish: a binary file; redirect it into a file instead", file=sys.stderr)
            return 1
        sys.stdout.write(found.decode("utf-8", errors="replace"))  # control characters escaped
    else:
        sys.stdout.flush()
        sys.stdout.buffer.write(found)  # exact bytes, for restoring by hand
    return 0
