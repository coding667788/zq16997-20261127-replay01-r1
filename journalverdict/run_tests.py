"""Project-root test runner usable with isolated Python (``python -I``).

Isolated mode ignores PYTHONPATH and the current directory; this runner
inserts both the project root (for the ``journalverdict`` package) and the
tests directory (for shared helpers) explicitly, then loads every
``test_*.py`` module directly without relying on package discovery rules.

Usage (from anywhere)::

    python -I run_tests.py
"""
import glob
import importlib.util
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.abspath(__file__))
TESTS = os.path.join(ROOT, "tests")
for path in (ROOT, TESTS):
    if path not in sys.path:
        sys.path.insert(0, path)


def _load(module_path: str):
    name = os.path.splitext(os.path.basename(module_path))[0]
    spec = importlib.util.spec_from_file_location(name, module_path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


if __name__ == "__main__":
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for path in sorted(glob.glob(os.path.join(TESTS, "test_*.py"))):
        module = _load(path)
        suite.addTests(loader.loadTestsFromModule(module))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
