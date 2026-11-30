"""Command-line entry point."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sameish",
        description="Discover what makes a Linux machine yours, and keep machines same-ish.",
    )
    parser.add_argument("--version", action="version", version=f"sameish {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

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
    p_compare.add_argument("left", help="'local', an inventory JSON file, or an SSH host")
    p_compare.add_argument("right", nargs="?", help="as LEFT; with one argument, LEFT is compared to this machine")
    p_compare.add_argument("--json", action="store_true", help="emit the review items as JSON")
    p_compare.add_argument("--all", action="store_true", help="also show accepted and ignored items")

    p_decide = sub.add_parser(
        "decide",
        help="record what to do about items from the last comparison",
        description="Actions: 'use HOST ITEM...' (make the same; HOST has the wanted version), "
        "'different ITEM...' (intentional difference), 'ignore ITEM...', 'clear ITEM...'. "
        "ITEM is a key (package:fd), a title (fd, htop), or a unique key suffix.",
    )
    p_decide.add_argument("action", choices=["use", "different", "ignore", "clear"])
    p_decide.add_argument("args", nargs="+", metavar="ITEM", help="for 'use': HOST first, then items")

    sub.add_parser("decisions", help="list decisions for the machines in the last comparison")

    p_ui = sub.add_parser("ui", help="review differences in your browser (local web UI)")
    p_ui.add_argument("left", help="'local', an inventory JSON file, or an SSH host")
    p_ui.add_argument("right", nargs="?", help="as LEFT; with one argument, LEFT is compared to this machine")
    p_ui.add_argument("--no-browser", action="store_true", help="print the URL instead of opening a browser")
    p_ui.add_argument("--port", type=int, default=0, help="port on 127.0.0.1 (default: any free port)")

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
    if args.command == "content":
        from pathlib import Path

        from .content import ContentError, read_setting
        try:
            json.dump(read_setting(args.id, Path.home()), sys.stdout)
        except ContentError as exc:
            json.dump({"id": args.id, "error": str(exc)}, sys.stdout)
        sys.stdout.write("\n")
        return 0
    if args.command == "ui":
        from .web.server import serve
        return serve(args.left, args.right, open_browser=not args.no_browser, port=args.port)
    return 2


def _load_side(spec: str) -> dict:
    from pathlib import Path

    from .compare import validate
    from .inspection import inspect
    from .runner import LocalRunner
    from .transport import remote_inspect

    if spec == "local":
        data = inspect(LocalRunner(), home=Path.home()).to_dict()
    elif Path(spec).is_file():
        data = json.loads(Path(spec).read_text())
    else:
        print(f"sameish: inspecting {spec} over SSH...", file=sys.stderr)
        data = remote_inspect(spec)
    return validate(data, spec)


def _compare(args) -> int:
    from .compare import InventoryError, compare
    from .render import render_session
    from .session import DecisionStore, apply_decisions, build_items, save_last_session
    from .transport import TransportError

    left, right = ("local", args.left) if args.right is None else (args.left, args.right)
    try:
        a, b = _load_side(left), _load_side(right)
    except (InventoryError, TransportError, OSError, ValueError) as exc:
        print(f"sameish: {exc}", file=sys.stderr)
        return 1
    result = compare(a, b)
    items = build_items(result)
    store = DecisionStore.for_peers(result.left, result.right)
    apply_decisions(items, store)
    save_last_session(result, items)
    if args.json:
        json.dump({"schema": "sameish.session/0", "left": result.left, "right": result.right,
                   "items": [i.to_dict() for i in items], "notes": result.notes}, sys.stdout, indent=2)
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
        what = f"use {names.get(d.get('source'), '?')}'s version" if d["action"] == "use" else d["action"]
        print(f"{key:<50} {what:<28} {d['at'][:10]}")
    return 0
