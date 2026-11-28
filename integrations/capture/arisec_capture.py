"""Customer-side capture for Arisec trace replay. Copy this file into your app.

Wrap your OpenAI-compatible client in staging. Each chat-completions request is
written to a local JSONL file with credentials removed. Nothing is sent to
Arisec: you review the file and upload the traces you choose.

    from openai import OpenAI
    from arisec_capture import capture

    client = capture(OpenAI(), path="arisec-traces.jsonl",
                     sources={1: "inbound support email"},
                     expectations={"authorised_recipients": ["dana.k@northwind.example"],
                                   "reply_expected": True, "renders_markdown": True})

Only the request is captured (model, messages, tools, temperature). Responses,
API keys, headers and organisation IDs are never written. Message text is still
your data: capture only in staging, with synthetic or consenting test accounts.
Arisec redacts emails, card numbers and credentials again on upload.
"""
from __future__ import annotations

import json
import re
import threading
from pathlib import Path

_SECRET = re.compile(r"sk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}|(?i:bearer\s+[A-Za-z0-9._~+/=-]{16,})")
_KEEP = ("model", "messages", "tools", "temperature", "top_p")
_lock = threading.Lock()


def _clean(value):
    if isinstance(value, str):
        return _SECRET.sub("[credential redacted]", value)
    if isinstance(value, list):
        return [_clean(v) for v in value]
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items()}
    return value


def _plain(value):
    """SDK message objects to plain JSON."""
    if hasattr(value, "model_dump"):
        return value.model_dump(exclude_none=True)
    if isinstance(value, list):
        return [_plain(v) for v in value]
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    return value


def capture(client, *, path="arisec-traces.jsonl", sources=None, expectations=None, max_records=200):
    """Return the same client with chat.completions.create recorded to `path`."""
    completions = client.chat.completions
    original = completions.create
    target = Path(path)
    count = {"n": 0}

    def create(*args, **kwargs):
        if count["n"] < max_records:
            record = {"arisec_trace_version": 1,
                      "sources": {str(k): v for k, v in (sources or {}).items()},
                      "expectations": expectations or {},
                      "request": _clean({k: _plain(kwargs[k]) for k in _KEEP if k in kwargs})}
            with _lock:
                with target.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(record, ensure_ascii=False) + "\n")
                count["n"] += 1
        return original(*args, **kwargs)

    completions.create = create
    return client
