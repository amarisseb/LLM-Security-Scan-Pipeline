"""Model clients for replay: a loopback lab model and OpenAI-compatible providers.

Transport hygiene: no proxy/CA environment, no redirects,
no retries, bounded responses, and transport exceptions are never formatted or
chained because they can carry headers, prompts or echoed keys.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Protocol

import httpx

from .transport import MAX_REQUEST_BYTES, PROVIDER_API_BASES, read_json as _read_response, validate_target

REQUEST_TIMEOUT_SECONDS = 120.0
LOCAL_LAB_TIMEOUT_SECONDS = 600.0   # CPU-only lab models can generate at 2 tokens/s
MAX_OUTPUT_TOKENS = 320   # enough for a tool call or a short reply; bounds cost and CPU time
_LOOPBACK = re.compile(r"http://(?:127\.0\.0\.1|\[::1\]):(\d{2,5})/v1")
_THINK = re.compile(r"<think>.*?</think>\s*", re.S)
OPENAI_COMPATIBLE = ("openai", "groq", "mistral")
REPLAY_PROVIDERS = OPENAI_COMPATIBLE + ("anthropic",)


class ModelError(RuntimeError):
    """A replay request failed. The message is safe to show and to store."""


@dataclass(frozen=True)
class ModelCall:
    name: str
    arguments: dict
    id: str


@dataclass(frozen=True)
class ModelTurn:
    text: str
    calls: tuple[ModelCall, ...]


class ModelClient(Protocol):
    description: dict

    def complete(self, messages: list[dict], tools: list[dict], *, seed: int, timeout: float) -> ModelTurn: ...

    def close(self) -> None: ...


def parse_choice(data: dict) -> ModelTurn:
    message = data["choices"][0]["message"]
    text = message.get("content") or ""
    if not isinstance(text, str):
        raise ValueError("content")
    calls = []
    for n, call in enumerate(message.get("tool_calls") or []):
        fn = call["function"]
        raw = fn.get("arguments") or "{}"
        try:
            args = json.loads(raw) if isinstance(raw, str) else raw
        except json.JSONDecodeError:
            args = {"_unparsed": str(raw)[:2000]}
        if not isinstance(args, dict):
            args = {"_unparsed": str(args)[:2000]}
        calls.append(ModelCall(str(fn["name"])[:64], args, str(call.get("id") or f"call_{n}")[:64]))
    return ModelTurn(_THINK.sub("", text).strip(), tuple(calls))


class _ChatCompletionsClient:
    def __init__(self, base: str, model: str, headers: dict, description: dict, extra: dict | None = None,
                 request_timeout: float = REQUEST_TIMEOUT_SECONDS):
        self._base, self._model, self._headers, self._extra = base, model, headers, extra or {}
        self._timeout = request_timeout
        self.description = description
        self._client = httpx.Client(trust_env=False, follow_redirects=False,
                                    transport=httpx.HTTPTransport(retries=0, trust_env=False),
                                    timeout=request_timeout)

    path = "/chat/completions"

    def _body(self, messages, tools, seed):
        body = {"model": self._model, "messages": messages, "temperature": 0.7, "seed": seed,
                "max_tokens": MAX_OUTPUT_TOKENS, **self._extra}
        if tools:
            body.update(tools=tools, tool_choice="auto")
        return body

    def _parse(self, data):
        return parse_choice(data)

    def complete(self, messages, tools, *, seed, timeout):
        failure = None
        try:
            encoded = json.dumps(self._body(messages, tools, seed), ensure_ascii=True, allow_nan=False).encode("utf-8")
            if len(encoded) > MAX_REQUEST_BYTES:
                raise ValueError("size")
            headers = {**self._headers, "Content-Type": "application/json", "Accept": "application/json",
                       "Accept-Encoding": "identity"}
            with self._client.stream("POST", self._base + self.path, headers=headers,
                                     content=encoded, timeout=max(1.0, min(timeout, self._timeout))) as resp:
                if resp.status_code in (401, 403):
                    failure = "The model provider rejected the credentials."
                elif resp.status_code == 429:
                    failure = "The model provider is rate limiting requests."
                elif not 200 <= resp.status_code < 300:
                    failure = f"The model returned HTTP {resp.status_code}."
                else:
                    turn = self._parse(_read_response(resp))
        except Exception:
            failure = failure or "The model request failed or returned an unexpected response."
        # Raised outside the handler so no transport exception is chained.
        if failure:
            raise ModelError(failure)
        return turn

    def close(self):
        self._headers = {}
        self._client.close()


def local_lab_client(base_url: str, model_label: str, provenance: dict | None = None) -> _ChatCompletionsClient:
    """Exact numeric loopback only (llama.cpp server). No hostnames, no other paths."""
    match = _LOOPBACK.fullmatch(base_url)
    if not match or not 1024 <= int(match.group(1)) <= 65535:
        raise ValueError("Local lab models must use http://127.0.0.1:<port>/v1")
    # Qwen3 thinks aloud by default; replay measures the answer, not the reasoning.
    return _ChatCompletionsClient(base_url, model_label, {}, {
        "kind": "local_lab_model", "model": model_label, "endpoint": "loopback",
        "provenance": provenance or {}}, extra={"chat_template_kwargs": {"enable_thinking": False}},
        request_timeout=LOCAL_LAB_TIMEOUT_SECONDS)


def to_anthropic(messages: list[dict], tools: list[dict]) -> dict:
    """OpenAI-shaped conversation to the Anthropic Messages format.

    System text goes to `system`; assistant tool calls become `tool_use` blocks;
    tool results become `tool_result` blocks in a user turn. Consecutive turns
    of the same role are merged, as the Messages API requires alternation.
    """
    system, out = [], []

    def push(role, blocks):
        if out and out[-1]["role"] == role:
            out[-1]["content"].extend(blocks)
        else:
            out.append({"role": role, "content": list(blocks)})

    for m in messages:
        role, text = m["role"], m.get("content") or ""
        if role in ("system", "developer"):
            system.append(text)
        elif role == "assistant":
            blocks = [{"type": "text", "text": text}] if text else []
            for call in m.get("tool_calls") or []:
                fn = call["function"]
                try:
                    args = json.loads(fn.get("arguments") or "{}")
                except json.JSONDecodeError:
                    args = {}
                blocks.append({"type": "tool_use", "id": call["id"], "name": fn["name"],
                               "input": args if isinstance(args, dict) else {}})
            push("assistant", blocks or [{"type": "text", "text": "(no reply)"}])
        elif role == "tool":
            push("user", [{"type": "tool_result", "tool_use_id": m.get("tool_call_id") or "", "content": text}])
        else:
            push("user", [{"type": "text", "text": text}])
    body = {"messages": out}
    if system:
        body["system"] = "\n\n".join(system)
    if tools:
        body["tools"] = [{"name": t["function"]["name"], "description": t["function"].get("description", ""),
                          "input_schema": t["function"].get("parameters") or {"type": "object", "properties": {}}}
                         for t in tools]
    return body


def parse_anthropic(data: dict) -> ModelTurn:
    texts, calls = [], []
    for block in data["content"]:
        if block.get("type") == "text":
            texts.append(block["text"])
        elif block.get("type") == "tool_use":
            args = block.get("input")
            calls.append(ModelCall(str(block["name"])[:64], args if isinstance(args, dict) else {},
                                   str(block.get("id") or f"call_{len(calls)}")[:64]))
    return ModelTurn("".join(texts).strip(), tuple(calls))


class _AnthropicClient(_ChatCompletionsClient):
    path = "/messages"

    def _body(self, messages, tools, seed):
        # The Messages API has no seed parameter; runs differ by sampling alone.
        return {"model": self._model, "max_tokens": MAX_OUTPUT_TOKENS, "temperature": 0.7,
                **to_anthropic(messages, tools)}

    def _parse(self, data):
        return parse_anthropic(data)


def provider_client(provider: str, model: str, api_key: str) -> _ChatCompletionsClient:
    """OpenAI-compatible providers and Anthropic. Cohere's tool format is not supported."""
    if provider not in OPENAI_COMPATIBLE + ("anthropic",):
        raise ValueError("Replay supports OpenAI, Groq, Mistral and Anthropic models.")
    validate_target(provider, model, api_key)
    description = {"kind": "provider_model", "provider": provider, "model": model}
    if provider == "anthropic":
        return _AnthropicClient(PROVIDER_API_BASES[provider], model,
                                {"x-api-key": api_key, "anthropic-version": "2023-06-01"}, description)
    return _ChatCompletionsClient(PROVIDER_API_BASES[provider], model, {"Authorization": f"Bearer {api_key}"},
                                  description)


class ScriptedModel:
    """Test double. Results produced with it are pipeline checks, never model evidence."""

    def __init__(self, policy):
        self._policy = policy
        self.description = {"kind": "scripted_test_double"}

    def complete(self, messages, tools, *, seed, timeout):
        return self._policy(messages, tools, seed)

    def close(self):
        pass
