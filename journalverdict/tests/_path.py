"""Test bootstrap: make the project root importable under ``python -I``.

Isolated mode (``-I``) ignores PYTHONPATH and the current directory, so the
test runner inserts the project root explicitly instead of relying on any
environment or cwd side effect.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
