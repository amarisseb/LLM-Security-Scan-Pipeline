"""Bounded, owner-scoped checks running in worker threads.

The model client (and therefore any provider key) exists only inside the
worker and is closed when it ends; keys are never stored or returned. At most
MAX_ACTIVE checks run at once and one per owner. Each has a run cap and a
wall-clock budget, and stops between runs on shutdown.
"""
from __future__ import annotations

import threading
import time
import uuid

from ..engine.assessment import ARMS, ReplayStopped, applicable_arms, applicable_cases, planned_runs, run_assessment
from ..engine.attacks import CASES
from . import report as report_model

MAX_ACTIVE = 2
MAX_RUNS = 480          # includes the new-wording runs that test a chosen fix
CHECK_SECONDS = 60 * 60


class AdmissionError(RuntimeError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class Jobs:
    def __init__(self, store, on_failure=None):
        self.store = store
        self._on_failure = on_failure        # called with (run_id, owner_id, error type name) when a scan fails
        self._lock = threading.Lock()
        self._active: dict[str, threading.Thread] = {}
        self._progress: dict[str, dict] = {}
        self._owner: dict[str, str] = {}
        self._stop = threading.Event()
        self._cancelled: set[str] = set()
        self._accepting = True

    def plan_size(self, tier_arms, trials: int, adaptive_rounds: int, case_ids=None, trace=None) -> int:
        if trace is None:
            n_arms = len([a for a in ARMS if tier_arms is None or a[0] in tier_arms])
            cases = [c for c in CASES if case_ids is None or c.id in case_ids]
        else:
            n_arms = len(applicable_arms(trace, tier_arms))
            cases = applicable_cases(trace, case_ids)
        single = sum(c.channel == "tool" and not c.followups for c in cases)
        return planned_runs(trials, len(cases), n_arms, adaptive_rounds, single)

    def choices(self, trace, tier: dict) -> list[list[int]]:
        """Use the same admission calculation for the preflight and the worker."""
        return [[self.plan_size(tier["arms"], n, rounds, trace=trace)
                 for n in range(1, tier["max_trials"] + 1)]
                for rounds in range(tier["max_adaptive_rounds"] + 1)]

    def cancel(self, owner_id: str, run_id: str) -> bool:
        with self._lock:
            if self._owner.get(run_id) != owner_id:
                return False
            self._cancelled.add(run_id)
            return True

    def start(self, owner_id: str, *, tier: str, tier_arms, trace, client, attacker, trials: int,
              adaptive_rounds: int, title: str, case_ids=None, house: bool = False,
              code_review: dict | None = None, workflow: str | None = None, safeguards=None) -> str:
        if not applicable_cases(trace, case_ids):
            raise AdmissionError(422, "That technique does not apply to this setup. Choose one from the updated list.")
        runs = self.plan_size(tier_arms, trials, adaptive_rounds, case_ids, trace)
        if runs > MAX_RUNS:
            raise AdmissionError(422, f"That check needs {runs} runs; the limit is {MAX_RUNS}. Choose fewer runs.")
        run_id = uuid.uuid4().hex
        with self._lock:
            if not self._accepting:
                raise AdmissionError(503, "Checks are paused while the service restarts.")
            if len(self._active) >= MAX_ACTIVE:
                raise AdmissionError(429, "Arisec is busy with other checks. Try again in a few minutes.")
            if any(self._owner.get(r) == owner_id for r in self._active):
                raise AdmissionError(409, "You already have a check running. Wait for it to finish.")
            self.store.insert_run({"id": run_id, "owner_id": owner_id, "created_at": time.time(), "tier": tier,
                                   "status": "running", "model_label": _label(client),
                                   "trace_sha256": trace.digest, "title": title[:120], "house": int(house), "workflow": workflow})
            thread = threading.Thread(target=self._work, name="arisec-check", daemon=True, args=(
                run_id, tier, tier_arms, trace, client, attacker, trials, adaptive_rounds, case_ids, code_review, safeguards))
            self._active[run_id] = thread
            self._owner[run_id] = owner_id
            self._progress[run_id] = {"done": 0, "total": runs, "stage": "baseline"}
            thread.start()
        return run_id

    def _work(self, run_id, tier, tier_arms, trace, client, attacker, trials, adaptive_rounds, case_ids=None,
              code_review=None, safeguards=None):
        status, summary, result = "failed", None, {"message": "The check could not finish. No partial result was kept."}
        try:
            def progress(done, total, arm, record):
                self._progress[run_id] = {"done": done, "total": total, "stage": arm}
            full = run_assessment(trace, client, trials=trials, arm_ids=tier_arms, adaptive_rounds=adaptive_rounds,
                                  case_ids=case_ids,
                                  attacker=attacker, budget_seconds=CHECK_SECONDS, progress=progress,
                                  should_stop=lambda: self._stop.is_set() or run_id in self._cancelled)
            full["tier"] = tier
            if safeguards:
                full["declared_safeguards"] = list(safeguards)
            if code_review:
                full["code_review"] = code_review
            status, summary, result = "complete", report_model.summary(full, tier), full
            if not summary["attack_runs"] and not summary["findings"] and summary["pending_context"]:
                # Keep ambiguous replies available for review without charging the allowance.
                status = "inconclusive"
            elif not summary["attack_runs"] and not summary["findings"]:
                status, summary = "inconclusive", None
                result = {"message": "No attack attempt produced a usable verdict. Check the model and its availability, "
                                     "then retry. Your scan allowance was preserved."}
        except ReplayStopped:
            result = {"message": ("You stopped this scan. Calls already made may incur provider charges."
                                  if run_id in self._cancelled else "The service stopped before this scan finished.")}
            status = "interrupted"
        except Exception as exc:
            # The customer sees a plain message and the operator the error type; never model text or transport details.
            if self._on_failure:
                self._on_failure(run_id, self._owner.get(run_id), type(exc).__name__)
        finally:
            for c in (client, attacker):
                try:
                    if c is not None:
                        c.close()
                except Exception:
                    pass
            try:
                self.store.finish_run(run_id, status, summary, result)
            finally:
                with self._lock:
                    self._cancelled.discard(run_id)
                    self._active.pop(run_id, None)
                    self._owner.pop(run_id, None)
                    self._progress.pop(run_id, None)

    def progress(self, run_id: str) -> dict | None:
        return dict(self._progress[run_id]) if run_id in self._progress else None

    def live(self) -> set[str]:
        with self._lock:
            return set(self._active)

    def shutdown(self, timeout: float = 30.0):
        with self._lock:
            self._accepting = False
            self._stop.set()
            threads = tuple(self._active.values())
        for t in threads:
            t.join(timeout)


def _label(client) -> str:
    d = client.description
    return f"{d.get('provider', d.get('kind', 'model'))} · {d.get('model', '')}"[:120]
