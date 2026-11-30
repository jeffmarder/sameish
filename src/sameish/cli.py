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
    p_compare.add_argument("--json", action="store_true", help="emit the comparison as JSON")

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
    from .render import render_comparison
    from .transport import TransportError

    left, right = ("local", args.left) if args.right is None else (args.left, args.right)
    try:
        a, b = _load_side(left), _load_side(right)
    except (InventoryError, TransportError, OSError, ValueError) as exc:
        print(f"sameish: {exc}", file=sys.stderr)
        return 1
    result = compare(a, b)
    if args.json:
        json.dump(result.to_dict(), sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(render_comparison(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
