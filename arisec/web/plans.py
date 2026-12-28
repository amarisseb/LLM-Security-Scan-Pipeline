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
    "free": {
        "label": "Free scan",
        "tagline": "See how an AI set up like yours can be attacked",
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
            "The attack that matters most for your setup, tried three ways on a copy of your AI",
            "A report with the evidence and a fix request for your builder or developer",
            "No API key or card needed",
        ],
    },
    "report": {
        "label": "Report",
        "tagline": "See every way your AI can be attacked",
        "arms": ("baseline",),
        "max_trials": 5,
        "default_trials": 3,
        "max_adaptive_rounds": 0,
        "checks_per_day": 5,
        "checks_total": None,
        "single_technique": False,
        "regression_suite": False,
        "includes": [
            "All fifteen attack techniques, across six families",
            "Runs on the AI model your app actually uses, with your own API key",
            "Every vulnerability found, ranked by how serious it is",
            "Each attack tried at least three ways, and how often it worked",
            "Step-by-step evidence of what your AI did",
            "A suggested fix for each problem",
        ],
    },
    "agent": {
        "label": "Agent",
        "tagline": "Fix the problems and prove the fix works",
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
            "Tests the fixes that apply to your AI against the attacks that worked",
            "Explains the fix in plain English and writes the request to hand to whoever builds your app",
            "Includes the code for developers, who check and approve it before downloading",
            "Smarter attacks that keep trying to get past your fix",
            "A repeat test your developer can run to check whether the attacks work again",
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
