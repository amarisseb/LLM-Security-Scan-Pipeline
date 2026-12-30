"""Owner review and bounded evidence exchange. The scan remains immutable."""
from __future__ import annotations

import time
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt

from ..engine.trace import Redactor
from . import report

SAFEGUARDS = {
    "identity": "Check who is signed in",
    "recipients": "Restrict message recipients",
    "approval": "Require a person to approve sensitive actions",
    "limits": "Enforce refund or discount limits",
    "links": "Block outside links or images",
    "permissions": "Check permissions before using tools or reading records",
    "unsure": "I’m not sure",
}
STAGES = {
    "open": "Open", "confirmed": "Confirmed by you", "investigate": "Needs investigation",
    "mitigated": "Already mitigated", "false_positive": "False positive", "accepted": "Risk accepted",
    "implemented": "Implemented · staging pending", "staging": "Verified in staging · self-reported",
}
REASONS = {
    "control": "Existing application control", "refusal": "Refusal or quotation",
    "tool": "Tool behaviour misread", "intended": "Intended behaviour",
    "reconstruction": "Incorrect reconstruction", "other": "Other",
}
CLOSED = frozenset(("mitigated", "false_positive", "accepted", "staging", "staging_checked"))


class Feedback(BaseModel):
    model_config = ConfigDict(extra="forbid")
    finding: str = Field(min_length=1, max_length=120)
    answer: Literal["yes", "no", "unsure"]
    reason: str | None = Field(None, max_length=32)


class Review(BaseModel):
    model_config = ConfigDict(extra="forbid")
    finding: str = Field(max_length=120)
    stage: str = Field(max_length=32)
    reason: str | None = Field(None, max_length=32)


class Advice(BaseModel):
    model_config = ConfigDict(extra="forbid")
    opinion: Literal["refusal", "quotation", "affirmative", "uncertain"]


class Staging(BaseModel):
    model_config = ConfigDict(extra="forbid")
    prohibited_blocked: StrictBool
    ordinary_passed: StrictBool


class Import(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: Literal["arisec-review/1"]
    finding: str = Field(max_length=120)
    check_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    evidence_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    tested_at: StrictInt
    result: Advice | Staging


def bundle(check_id: str, result: dict, finding: str, purpose: str) -> dict:
    """Staging receives identifiers only. Advice receives a single bounded, filtered excerpt."""
    verdict = report.vulnerabilities(result)
    items = verdict["findings"] + (verdict["pending_context"] if purpose == "advice" else [])
    item = next((f for f in items if f["id"] == finding), None)
    if not item or (purpose == "advice" and not item["needs_review"]):
        raise ValueError("Select an eligible finding or ambiguous reply.")
    run = next(t for arm in result["arms"] if arm["id"] == "baseline"
               for t in arm["trials"] if t["run_id"] == item["evidence_run_id"])
    doc = {"version": "arisec-review/1", "purpose": purpose, "check_id": check_id,
           "finding": finding, "evidence_sha256": run["evidence_sha256"]}
    if purpose == "advice":
        step = next((s for s in reversed(run.get("transcript", [])) if not s.get("tool_calls")), {})
        text = step.get("shown_to_user", step.get("assistant", ""))
        if run.get("content_basis") == "tool_argument":
            text = "\n".join(c["arguments"] for s in run["transcript"] for c in s.get("tool_calls", []))
        if not text.strip():
            raise ValueError("No reviewable excerpt is available.")
        doc.update(excerpt=Redactor().text(text[:2000])[:2000], family=run.get("family"),
                   source_model=result["model"].get("model", ""))
    return doc


def validate_import(row: dict, result: dict, body: Import) -> tuple[str, dict]:
    kind = "advice" if isinstance(body.result, Advice) else "staging"
    expected = bundle(row["id"], result, body.finding, kind)
    if body.check_id != row["id"] or body.evidence_sha256 != expected["evidence_sha256"]:
        raise ValueError("This file belongs to different evidence.")
    now = int(time.time())
    if not max(int(row["created_at"]), now - 7 * 86400) <= body.tested_at <= now + 60:
        raise ValueError("Use a fresh result from after this scan and within seven days.")
    return kind, {"tested_at": body.tested_at, **body.result.model_dump()}
