"""CLI entry point that works under isolated Python (``python -I``).

Isolated mode omits the current directory from ``sys.path``; this wrapper
inserts the project root explicitly before delegating to the package CLI.

Usage::

    python -I run_jv.py <subcommand> [arguments...]
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from journalverdict.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
