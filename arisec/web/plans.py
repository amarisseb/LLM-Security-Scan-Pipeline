"""Product tiers. The server enforces them; the UI only describes them.

Report: find and prove. Inventory, the attack library against the request as
captured, verified findings with success rates, evidence and suggested fixes.
Agent: everything in Report, plus the fix agent: each fix is replayed against
the same attacks and normal use, a gate decides what is safe to recommend,
adaptive and multi-turn attacks probe the fix, and a CI regression suite keeps
it fixed.
"""
from __future__ import annotations

from ..engine.attacks import CASES, FAMILIES

TIERS = {
    "free": {
        "label": "Free scan",
        "tagline": "Test one relevant technique three times",
        "arms": ("baseline",),
        "max_trials": 3,
        "default_trials": 3,
        "max_adaptive_rounds": 0,
        "checks_per_day": 1,
        "checks_total": 1,
        "single_technique": True,
        "regression_suite": False,
        "includes": [
            "A risk check of your AI's setup, from your code or three quick questions",
            "AI-related risks in your code, such as exposed keys or unchecked database access",
            "Choose a suggested technique or pick another applicable one",
            "A report with the evidence and a fix request for your builder or developer",
            "No card needed. Use a covered model where available or supply your own key",
        ],
    },
    "report": {
        "label": "Report",
        "tagline": "Test all applicable techniques and review the evidence",
        "arms": ("baseline",),
        "max_trials": 5,
        "default_trials": 3,
        "max_adaptive_rounds": 0,
        "checks_per_day": 5,
        "checks_total": None,
        "single_technique": False,
        "regression_suite": False,
        "includes": [
            f"Up to {len(CASES)} techniques across {len(FAMILIES)} families",
            "Choose a supported model. Your provider bills your own key separately",
            "Findings grouped by evidence, with severity in the details",
            "Choose 1–5 attempts per technique within the run limit",
            "A record of replies and actions on the test copy",
            "A suggested fix for each problem",
        ],
    },
    "agent": {
        "label": "Agent",
        "tagline": "Compare fixes on the same tests and share repeatable checks",
        "arms": None,
        "max_trials": 5,
        "default_trials": 3,
        "max_adaptive_rounds": 3,
        "checks_per_day": 30,
        "checks_total": None,
        "single_technique": False,
        "regression_suite": True,
        "includes": [
            "Everything in Report",
            "Compares proposed fixes and checks whether ordinary requests still get a response",
            "Explains the fix in plain English and writes the request to hand to whoever builds your app",
            "Review and approve a Python guard before download. Adapt it for other stacks",
            "Fresh wording to check the selected fix, plus optional follow-up attempts",
            "A repeatable test of the controls your developer declares",
        ],
    },
}
ORDER = ("free", "report", "agent")


def allows(plan: str, tier: str) -> bool:
    """The free scan is open to every account; paid tiers need that plan or a higher one."""
    if tier == "free":
        return plan in ORDER
    return plan in ORDER and tier in ORDER and ORDER.index(tier) <= ORDER.index(plan)


def public() -> list[dict]:
    return [{"id": k, **{f: TIERS[k][f] for f in ("label", "tagline", "includes", "max_trials",
                                                  "max_adaptive_rounds", "checks_per_day", "checks_total", "default_trials",
                                                  "single_technique", "regression_suite")}}
            for k in ORDER]
