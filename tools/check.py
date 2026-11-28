"""Run every Arisec test with a clean environment: python tools/check.py

Provider credentials and proxy settings are removed from the environment first,
so no test can reach a real provider by accident. Tests use temporary folders.
"""
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KEEP = {"SYSTEMROOT", "WINDIR", "COMSPEC", "PATH", "PATHEXT", "SYSTEMDRIVE", "TEMP", "TMP", "HOME", "USERPROFILE",
        "LOCALAPPDATA", "APPDATA", "PROGRAMDATA", "LANG", "LC_ALL", "TZ"}


def main() -> int:
    for key in list(os.environ):
        if key.upper() not in KEEP:
            del os.environ[key]
    sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
    pattern = sys.argv[1] if len(sys.argv) > 1 else "test_*.py"
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), pattern=pattern, top_level_dir=str(ROOT / "tests"))
    if suite.countTestCases() == 0:
        print("No tests found.", file=sys.stderr)
        return 1
    return 0 if unittest.TextTestRunner(verbosity=1).run(suite).wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
