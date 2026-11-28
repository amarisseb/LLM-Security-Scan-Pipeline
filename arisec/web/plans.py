"""Product tiers. The server enforces them; the UI only describes them.

Report: find and prove. Inventory, the attack library against the request as
captured, verified findings with success rates, evidence and suggested fixes.
Agent: everything in Report, plus the fix agent: each fix is replayed against
the same attacks and normal use, a gate decides what is safe to recommend,
adaptive and multi-turn attacks probe the fix, and a CI regression suite keeps
it fixed.
"""
from __future__ import annotations

TIERS = {
    "report": {
        "label": "Report",
        "tagline": "Find and prove what is exposed",
        "arms": ("baseline",),
        "max_trials": 2,
        "max_adaptive_rounds": 0,
        "checks_per_day": 5,
        "regression_suite": False,
        "includes": [
            "AI component inventory from one captured request",
            "Seven attack techniques, including multi-turn, against the request as captured",
            "Verified findings with success rates and 95% ranges",
            "Run-by-run evidence: hidden text, tool calls, what was delivered",
            "Suggested fixes for each finding",
        ],
    },
    "agent": {
        "label": "Agent",
        "tagline": "Fix it, prove the fix, keep it fixed",
        "arms": None,
        "max_trials": 3,
        "max_adaptive_rounds": 3,
        "checks_per_day": 30,
        "regression_suite": True,
        "includes": [
            "Everything in Report",
            "The fix agent replays six fixes against the same attacks and normal use",
            "A gate that only recommends fixes that held without breaking the product",
            "Adaptive attacker that rewrites failed attacks to test the fix",
            "Implementation guidance for the recommended change",
            "Regression suite for CI that fails the build if a hole reopens",
        ],
    },
}
ORDER = ("report", "agent")


def allows(plan: str, tier: str) -> bool:
    return plan in ORDER and tier in ORDER and ORDER.index(tier) <= ORDER.index(plan)


def public() -> list[dict]:
    return [{"id": k, **{f: TIERS[k][f] for f in ("label", "tagline", "includes", "max_trials",
                                                  "max_adaptive_rounds", "checks_per_day", "regression_suite")}}
            for k in ORDER]
