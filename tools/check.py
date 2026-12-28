"""Run every Arisec test with a clean environment: python tools/check.py

One file: python tools/check.py test_web.py. Part of one, for running parts side by side:
python tools/check.py test_web.py 1/4 (the first of four parts; together the parts are every test).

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
    on_github = os.environ.get("GITHUB_ACTIONS") == "true"
    for key in list(os.environ):
        if key.upper() not in KEEP:
            del os.environ[key]
    sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
    pattern = sys.argv[1] if len(sys.argv) > 1 else "test_*.py"
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), pattern=pattern, top_level_dir=str(ROOT / "tests"))
    if len(sys.argv) > 2:
        part, parts = (int(x) for x in sys.argv[2].split("/"))
        if not 1 <= part <= parts:
            print("The part must be between 1 and the number of parts.", file=sys.stderr)
            return 1

        def flat(s):
            for t in s:
                if isinstance(t, unittest.TestSuite):
                    yield from flat(t)
                else:
                    yield t
        suite = unittest.TestSuite([t for i, t in enumerate(flat(suite)) if i % parts == part - 1])
    if suite.countTestCases() == 0:
        print("No tests found.", file=sys.stderr)
        return 1
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    if on_github:       # name each failure on the run's summary page
        for test, trace in result.failures + result.errors:
            message = " | ".join(trace.strip().splitlines()[-6:])[:1500].replace("%", "%25")
            print(f"::error title={test.id()}::{message}")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
