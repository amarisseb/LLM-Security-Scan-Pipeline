"""Fixed provider endpoints, credential validation and bounded response reading.

Destinations are a fixed table: a request can never choose where a provider
key is sent. Responses are size-bounded before JSON parsing and compressed
bodies are refused, so a hostile or broken endpoint cannot exhaust memory.
"""
from __future__ import annotations

import json
import re
from types import MappingProxyType

PROVIDER_API_BASES = MappingProxyType({
    "openai": "https://api.openai.com/v1",
    "anthropic": "https://api.anthropic.com/v1",
    "groq": "https://api.groq.com/openai/v1",
    "mistral": "https://api.mistral.ai/v1",
})
MAX_REQUEST_BYTES = 1_048_576
MAX_RESPONSE_BYTES = 1_048_576
_MODEL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")


def validate_target(provider: str, model: str, api_key: str) -> None:
    if provider not in PROVIDER_API_BASES:
        raise ValueError("unsupported provider")
    if not isinstance(model, str) or not _MODEL_ID.fullmatch(model) or ".." in model:
        raise ValueError("expected a plain provider model id")
    if (not isinstance(api_key, str) or not 8 <= len(api_key) <= 8192
            or any(ord(c) < 33 or ord(c) > 126 for c in api_key)):
        raise ValueError("invalid API key")


def read_json(response) -> dict:
    if response.headers.get("content-encoding", "identity").lower() != "identity":
        raise ValueError("compressed responses are not accepted")
    length = response.headers.get("content-length")
    if length is not None and not 0 <= int(length) <= MAX_RESPONSE_BYTES:
        raise ValueError("response too large")
    chunks, size = [], 0
    for chunk in response.iter_bytes(chunk_size=65_536):
        size += len(chunk)
        if size > MAX_RESPONSE_BYTES:
            raise ValueError("response too large")
        chunks.append(chunk)
    data = json.loads(b"".join(chunks))
    if not isinstance(data, dict):
        raise ValueError("unexpected response")
    return data
