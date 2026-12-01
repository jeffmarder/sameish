"""`python -m sameish`: the same as the `sameish` command (used to run the root-only /etc reader)."""

from .cli import main

raise SystemExit(main())
