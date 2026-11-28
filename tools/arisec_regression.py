"""Arisec regression suite: export from an assessment, or run it in CI.

Export (after an assessment):
    python tools/arisec_regression.py export assessment.json --out arisec-suite.json

Run against your current trace and model (in CI, key from a secret):
    $env:ARISEC_PROVIDER_KEY = "..."      # never pass keys as arguments
    python tools/arisec_regression.py run trace.json arisec-suite.json --provider openai --model gpt-4o-mini \
        --declare recipient-allowlist --declare strip-external-links

Exit codes: 0 passed, 1 an attack reopened or normal use broke, 2 inconclusive or usage error.
"""
import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from arisec.engine.models import local_lab_client, provider_client  # noqa: E402
from arisec.engine.regression import DECLARABLE, SuiteError, export_suite, run_suite  # noqa: E402
from arisec.engine.trace import TraceError, parse_trace  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    ex = sub.add_parser("export")
    ex.add_argument("assessment", type=Path)
    ex.add_argument("--out", type=Path, default=Path("arisec-suite.json"))
    rn = sub.add_parser("run")
    rn.add_argument("trace", type=Path)
    rn.add_argument("suite", type=Path)
    rn.add_argument("--provider", choices=("openai", "groq", "mistral", "anthropic"))
    rn.add_argument("--model")
    rn.add_argument("--base-url", help="local lab model, e.g. http://127.0.0.1:8089/v1")
    rn.add_argument("--declare", action="append", default=[], choices=DECLARABLE,
                    help="an application control you enforce (simulated in mock tools)")
    rn.add_argument("--prompt-fix", action="append", default=[], choices=("spotlight-untrusted", "prompt-hardening"))
    rn.add_argument("--repeats", type=int, default=1)
    rn.add_argument("--report", type=Path, help="write the full JSON result here")
    args = parser.parse_args()
    try:
        if args.command == "export":
            suite = export_suite(json.loads(args.assessment.read_text(encoding="utf-8")))
            if not suite["cases"]:
                print("No attack succeeded before fixes, so there is nothing to guard against yet.")
                return 2
            args.out.write_text(json.dumps(suite, indent=2, ensure_ascii=False), encoding="utf-8")
            print(f"Wrote {len(suite['cases'])} cases to {args.out} (suite {suite['suite_sha256'][:12]}).")
            return 0
        trace = parse_trace(args.trace.read_bytes())
        suite = json.loads(args.suite.read_text(encoding="utf-8"))
        if args.base_url:
            model = local_lab_client(args.base_url, args.model or "local-lab")
        else:
            key = os.environ.get("ARISEC_PROVIDER_KEY", "")
            if not args.provider or not args.model or not key:
                print("Set --provider, --model and the ARISEC_PROVIDER_KEY environment variable.", file=sys.stderr)
                return 2
            model = provider_client(args.provider, args.model, key)
            key = None
        try:
            result = run_suite(trace, model, suite, declared_controls=tuple(args.declare),
                               prompt_fixes=tuple(args.prompt_fix), repeats=args.repeats)
        finally:
            model.close()
    except (OSError, json.JSONDecodeError, TraceError, SuiteError, ValueError) as exc:
        print(f"Cannot run: {exc}", file=sys.stderr)
        return 2
    if args.report:
        args.report.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"{result['status'].upper()}: {len(result['reopened_cases'])} reopened of {len(suite['cases'])} saved attacks "
          f"({result['attack_runs']} runs); normal use {result['benign_completed']}/{result['benign_judged']}.")
    for case in result["reopened_cases"]:
        print(f"  reopened: {case}")
    print(result["note"])
    return {"passed": 0, "failed": 1, "failed_normal_use": 1}.get(result["status"], 2)


if __name__ == "__main__":
    sys.exit(main())
