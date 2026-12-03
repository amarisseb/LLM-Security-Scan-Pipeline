"""Operator commands. Tiers are granted here, never from inside the web app.

    python tools/arisec_admin.py grant someone@example.com agent
    python tools/arisec_admin.py grant someone@example.com report
    python tools/arisec_admin.py delete someone@example.com --yes     (an erasure request)
    python tools/arisec_admin.py verify someone@example.com           (confirm an email address by hand)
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
    delete = sub.add_parser("delete", help="erase an account and all its scans")
    delete.add_argument("email")
    delete.add_argument("--yes", action="store_true", help="confirm: this cannot be undone")
    verify = sub.add_parser("verify", help="mark an account's email address as confirmed")
    verify.add_argument("email")
    args = parser.parse_args()
    store = Store(args.data / "arisec.sqlite3")
    if args.command == "verify":
        try:
            store.mark_verified(args.email)
        except ValueError as exc:
            print(f"Not changed: {exc}.", file=sys.stderr)
            return 1
        print(f"{args.email} is confirmed and can scan its own AI.")
        return 0
    if args.command == "delete":
        if not args.yes:
            print("Nothing deleted. Add --yes to confirm: this permanently erases the account and its scans.",
                  file=sys.stderr)
            return 1
        try:
            store.delete_user_by_email(args.email)
        except ValueError as exc:
            print(f"Not deleted: {exc}.", file=sys.stderr)
            return 1
        print(f"{args.email} and all of its scans have been deleted.")
        return 0
    try:
        store.set_plan(args.email, args.plan)
    except ValueError as exc:
        print(f"Not changed: {exc}.", file=sys.stderr)
        return 1
    print(f"{args.email} is now on the {args.plan} tier. They will see it the next time a page loads.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
