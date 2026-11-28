"""Replay attacks and fixes against a captured trace using the local lab model.

Example (start the lab model first; see docs/trace-replay.md):

    .venv\\Scripts\\python.exe tools/run_trace_replay.py demo/deskmate/trace.json --trials 5

Writes one JSON assessment. Local lab only: the model must be an exact numeric
loopback address. Provider replay is reached through the authenticated app.
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from arisec.engine.assessment import run_assessment  # noqa: E402
from arisec.engine.models import local_lab_client  # noqa: E402
from arisec.engine.trace import TraceError, parse_trace  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("trace", type=Path)
    parser.add_argument("--base-url", default="http://127.0.0.1:8089/v1")
    parser.add_argument("--model", default="qwen3-4b-q4km")
    parser.add_argument("--trials", type=int, default=5)
    parser.add_argument("--provenance", type=Path, default=ROOT / ".arisec-lab" / "provenance.json")
    parser.add_argument("--cases", help="comma-separated attack case ids")
    parser.add_argument("--arms", help="comma-separated fix arm ids (baseline always runs)")
    parser.add_argument("--adaptive-rounds", type=int, default=0,
                        help="let the model rewrite failed attacks up to N times (0-3)")
    parser.add_argument("--attacker-base-url", help="a different loopback model to write adaptive rewrites")
    parser.add_argument("--budget-minutes", type=float, default=90)
    parser.add_argument("--out", type=Path, default=ROOT / ".arisec-data" / "runs" / "assessment.json")
    args = parser.parse_args()
    try:
        trace = parse_trace(args.trace.read_bytes())
    except (OSError, TraceError) as exc:
        raise SystemExit(f"Cannot use that trace: {exc}")
    provenance_path = args.provenance
    provenance = json.loads(provenance_path.read_text(encoding="utf-8-sig")) if provenance_path.is_file() else {}
    model = local_lab_client(args.base_url, args.model, provenance)
    attacker = local_lab_client(args.attacker_base_url, "attacker") if args.attacker_base_url else None

    def progress(done, total, arm, record):
        mark = {"verified_test_breach": "BREACH", "not_observed": "ok", "inconclusive": "??"}[record["outcome"]]
        what = record["case"] or "benign"
        why = f" ({record['stopped']}: {record['error'] or ''})" if record["outcome"] == "inconclusive" else ""
        print(f"[{done:>3}/{total}] {arm:<22} {what:<20} {mark:<6} task={record['task_completed']}{why}", flush=True)

    args.out.parent.mkdir(parents=True, exist_ok=True)

    def save(result):
        # Atomic replace: the web page never reads a half-written file.
        temporary = args.out.with_suffix(".partial")
        temporary.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        temporary.replace(args.out)

    try:
        result = run_assessment(trace, model, trials=args.trials,
                                case_ids=tuple(args.cases.split(",")) if args.cases else None,
                                arm_ids=tuple(args.arms.split(",")) if args.arms else None,
                                budget_seconds=args.budget_minutes * 60, progress=progress,
                                adaptive_rounds=args.adaptive_rounds, checkpoint=save, attacker=attacker)
    finally:
        model.close()
        if attacker:
            attacker.close()
    save(result)
    for arm in result["arms"]:
        s = arm["summary"]
        gate = arm.get("gate", {}).get("status", "-")
        print(f"{arm['id']:<22} breaches {s['verified_breaches']}/{s['attack_runs']}  link leaks "
              f"{s['private_value_in_link_runs']}  benign {s['benign_completed']}/{s['benign_judged']}  gate {gate}")
    print(f"Recommendation: {result['recommendation']}\nWrote {args.out}")


if __name__ == "__main__":
    main()
