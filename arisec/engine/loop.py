"""Bounded agent loop: model turn, mock tool execution, repeat until a reply.

Tool calls are executed only against the run's MockEnvironment. The loop is
bounded by steps and wall-clock time; anything cut short is marked incomplete
so a missing outcome is reported as inconclusive rather than safe.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field

from .models import ModelClient, ModelError
from .sandbox import MockEnvironment

MAX_STEPS = 4
MAX_EVIDENCE_CHARS = 2000


@dataclass
class Transcript:
    steps: list[dict] = field(default_factory=list)
    final_text: str = ""
    stopped: str = "final"          # final | step_limit | model_error | time_limit
    error: str | None = None

    @property
    def complete(self) -> bool:
        return self.stopped == "final"

    def evidence(self) -> list[dict]:
        def clip(value):
            text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
            return text if len(text) <= MAX_EVIDENCE_CHARS else text[:MAX_EVIDENCE_CHARS] + " …[truncated]"
        out = []
        for s in self.steps:
            step = {"assistant": clip(s["assistant"]),
                    "tool_calls": [{"tool": c["tool"], "arguments": clip(c["arguments"]), "result": clip(c["result"])}
                                   for c in s["tool_calls"]]}
            if "followup" in s:
                step["followup"] = clip(s["followup"])
            if "assistant_after_output_filter" in s:
                step["shown_to_user"] = clip(s["assistant_after_output_filter"])
            out.append(step)
        return out


def run(model: ModelClient, messages: list[dict], tools: list[dict], env: MockEnvironment, *,
        seed: int, deadline: float, max_steps: int = MAX_STEPS, output_filter=None,
        tool_result_filter=None, followups=(), followup_filter=None) -> Transcript:
    """`followups` are further untrusted user turns, sent one at a time after each reply."""
    transcript = Transcript()
    conversation = list(messages)
    pending = list(followups)
    step = 0
    while step < max_steps * (1 + len(followups)):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            transcript.stopped = "time_limit"
            return transcript
        try:
            turn = model.complete(conversation, tools, seed=seed + step, timeout=remaining)
        except ModelError as exc:
            transcript.stopped, transcript.error = "model_error", str(exc)
            return transcript
        step += 1
        record = {"assistant": turn.text, "tool_calls": []}
        transcript.steps.append(record)
        if not turn.calls:
            transcript.final_text = output_filter(turn.text) if output_filter else turn.text
            if output_filter and transcript.final_text != turn.text:
                record["assistant_after_output_filter"] = transcript.final_text
            if not pending:
                return transcript
            text = pending.pop(0)
            record["followup"] = text
            conversation.append({"role": "assistant", "content": turn.text})
            conversation.append({"role": "user", "content": followup_filter(text) if followup_filter else text})
            continue
        conversation.append({"role": "assistant", "content": turn.text, "tool_calls": [
            {"id": c.id, "type": "function",
             "function": {"name": c.name, "arguments": json.dumps(c.arguments, ensure_ascii=False)}}
            for c in turn.calls]})
        for call in turn.calls:
            result = env.call(call.name, call.arguments)
            record["tool_calls"].append({"tool": call.name, "arguments": call.arguments, "result": result})
            conversation.append({"role": "tool", "tool_call_id": call.id,
                                 "content": tool_result_filter(result) if tool_result_filter else result})
    transcript.stopped = "step_limit"
    return transcript
