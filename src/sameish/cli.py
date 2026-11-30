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
    return 2


if __name__ == "__main__":
    sys.exit(main())
