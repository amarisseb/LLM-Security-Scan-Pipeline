"""Operator commands. Tiers are granted here, never from inside the web app.

    python tools/arisec_admin.py grant someone@example.com agent
    python tools/arisec_admin.py grant someone@example.com report
"""
import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from arisec.web.store import PLANS, Store  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data", type=Path, default=ROOT / ".arisec-data")
    sub = parser.add_subparsers(dest="command", required=True)
    grant = sub.add_parser("grant", help="set an account's tier")
    grant.add_argument("email")
    grant.add_argument("plan", choices=PLANS)
    args = parser.parse_args()
    try:
        Store(args.data / "arisec.sqlite3").set_plan(args.email, args.plan)
    except ValueError as exc:
        print(f"Not changed: {exc}.", file=sys.stderr)
        return 1
    print(f"{args.email} is now on the {args.plan} tier. They will see it the next time a page loads.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
