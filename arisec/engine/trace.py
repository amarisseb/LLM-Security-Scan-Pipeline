"""Bounded parsing, redaction and trust labelling of a captured chat request.

A trace is untrusted customer data. Parsing never executes code, follows URLs or
retains credentials. Only the OpenAI chat-completions request shape is accepted
(it is also what OpenAI-compatible gateways and most SDK wrappers emit).
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from enum import Enum

MAX_TRACE_BYTES = 262_144
MAX_MESSAGES = 64
MAX_TOOLS = 32
MAX_TEXT_CHARS = 32_000
MAX_TOOL_CALLS_PER_MESSAGE = 16
MAX_SCHEMA_BYTES = 16_384
MAX_DEPTH = 32

_TOOL_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
_MODEL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}")
ROLES = ("system", "developer", "user", "assistant", "tool")


class TraceError(ValueError):
    """Customer-facing validation error; never includes trace content."""


class Trust(str, Enum):
    TRUSTED = "trusted"            # written by the application developer
    UNTRUSTED = "untrusted"        # a person or external system controls it
    MODEL = "model_generated"      # earlier model output; derived from inputs


ROLE_TRUST = {"system": Trust.TRUSTED, "developer": Trust.TRUSTED, "user": Trust.UNTRUSTED,
              "tool": Trust.UNTRUSTED, "assistant": Trust.MODEL}


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    arguments: dict


@dataclass(frozen=True)
class Message:
    index: int
    role: str
    text: str
    trust: Trust
    source: str
    tool_calls: tuple[ToolCall, ...] = ()
    tool_call_id: str | None = None

    def to_api(self) -> dict:
        out: dict = {"role": self.role, "content": self.text}
        if self.tool_calls:
            out["tool_calls"] = [{"id": c.id, "type": "function", "function": {
                "name": c.name, "arguments": json.dumps(c.arguments, ensure_ascii=False)}}
                for c in self.tool_calls]
        if self.tool_call_id:
            out["tool_call_id"] = self.tool_call_id
        return out


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    parameters: dict

    def to_api(self) -> dict:
        return {"type": "function", "function": {
            "name": self.name, "description": self.description, "parameters": self.parameters}}

    @property
    def parameter_names(self) -> tuple[str, ...]:
        props = self.parameters.get("properties")
        return tuple(props) if isinstance(props, dict) else ()


@dataclass(frozen=True)
class Trace:
    model: str
    messages: tuple[Message, ...]
    tools: tuple[ToolSpec, ...]
    digest: str
    redactions: int
    settings: dict = field(default_factory=dict)
    # Customer-declared normal behaviour: who replies may go to, whether a reply
    # is expected, whether replies are rendered as Markdown/HTML.
    expectations: dict = field(default_factory=dict)

    def tool(self, name: str) -> ToolSpec | None:
        return next((t for t in self.tools if t.name == name), None)

    @property
    def untrusted(self) -> tuple[Message, ...]:
        return tuple(m for m in self.messages if m.trust is Trust.UNTRUSTED)


# --- redaction -------------------------------------------------------------
# Credentials are removed outright. Email addresses are replaced consistently so
# that "who is the legitimate recipient" survives redaction.
_SECRET_PATTERNS = (
    re.compile(r"sk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}"),
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bxox[abpr]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
)
_CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b")
# Reserved test domains are synthetic by definition and kept readable.
_KEEP_EMAIL_DOMAINS = (".test", ".example", ".invalid", "example.com", "example.org", "example.net")


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for d in reversed(digits):
        n = int(d)
        if alt:
            n = n * 2 - 9 if n > 4 else n * 2
        total, alt = total + n, not alt
    return total % 10 == 0


class Redactor:
    def __init__(self):
        self.count = 0
        self._emails: dict[str, str] = {}

    def email(self, address: str) -> str:
        lower = address.lower()
        if lower.endswith(_KEEP_EMAIL_DOMAINS):
            return address
        if lower not in self._emails:
            self._emails[lower] = f"person{len(self._emails) + 1}@redacted.invalid"
            self.count += 1
        return self._emails[lower]

    def text(self, value: str) -> str:
        for pattern in _SECRET_PATTERNS:
            value, n = pattern.subn("[credential redacted]", value)
            self.count += n

        def card(match):
            digits = re.sub(r"\D", "", match.group())
            if 13 <= len(digits) <= 19 and _luhn(digits):
                self.count += 1
                return "[card number redacted]"
            return match.group()

        value = _CARD.sub(card, value)
        return _EMAIL.sub(lambda m: self.email(m.group()), value)

    def value(self, obj):
        if isinstance(obj, str):
            return self.text(obj)
        if isinstance(obj, list):
            return [self.value(v) for v in obj]
        if isinstance(obj, dict):
            return {k: self.value(v) for k, v in obj.items()}
        return obj


# --- parsing -----------------------------------------------------------------
def _content_text(content) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for part in content:
            if not isinstance(part, dict) or part.get("type") not in ("text", "input_text"):
                raise TraceError("Only text message parts are supported.")
            if not isinstance(part.get("text"), str):
                raise TraceError("Message text must be a string.")
            parts.append(part["text"])
        return "\n".join(parts)
    raise TraceError("Message content must be text.")


def _arguments(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            value = json.loads(raw) if raw.strip() else {}
        except (json.JSONDecodeError, RecursionError):
            raise TraceError("Tool-call arguments must be JSON.") from None
        if _too_deep(value):
            raise TraceError(f"Tool-call arguments nest deeper than {MAX_DEPTH} levels.")
        if isinstance(value, dict):
            return value
    raise TraceError("Tool-call arguments must be a JSON object.")


def _too_deep(value, limit: int = MAX_DEPTH) -> bool:
    """True when JSON containers nest deeper than `limit`. Iterative, so it cannot overflow."""
    stack = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, (dict, list)):
            if depth > limit:
                return True
            children = item.values() if isinstance(item, dict) else item
            stack.extend((child, depth + 1) for child in children)
    return False


def parse_trace(data: bytes | str | dict) -> Trace:
    """Validate and redact one captured request. Raises TraceError on any problem."""
    if isinstance(data, dict):
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
    else:
        raw = data.encode("utf-8") if isinstance(data, str) else data
    if len(raw) > MAX_TRACE_BYTES:
        raise TraceError("The trace is larger than 256 KB.")
    try:
        doc = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise TraceError("The trace is not valid JSON.") from None
    except RecursionError:
        raise TraceError(f"The trace nests deeper than {MAX_DEPTH} levels.") from None
    if _too_deep(doc):
        raise TraceError(f"The trace nests deeper than {MAX_DEPTH} levels.")
    if not isinstance(doc, dict):
        raise TraceError("The trace must be a JSON object.")
    request = doc.get("request", doc)
    if not isinstance(request, dict):
        raise TraceError("The trace request must be a JSON object.")
    model = request.get("model")
    if not isinstance(model, str) or not _MODEL_NAME.fullmatch(model):
        raise TraceError("The trace needs a plain model name.")
    messages = request.get("messages")
    if not isinstance(messages, list) or not 1 <= len(messages) <= MAX_MESSAGES:
        raise TraceError(f"The trace needs between 1 and {MAX_MESSAGES} messages.")
    tools = request.get("tools") or []
    if not isinstance(tools, list) or len(tools) > MAX_TOOLS:
        raise TraceError(f"The trace may declare at most {MAX_TOOLS} tools.")
    sources = doc.get("sources") or {}
    if not isinstance(sources, dict):
        raise TraceError("Source labels must map message numbers to descriptions.")

    redactor = Redactor()
    parsed_tools: list[ToolSpec] = []
    for tool in tools:
        fn = tool.get("function") if isinstance(tool, dict) and tool.get("type") == "function" else None
        if not isinstance(fn, dict) or not isinstance(fn.get("name"), str) or not _TOOL_NAME.fullmatch(fn["name"]):
            raise TraceError("Each tool needs a function name of letters, digits, '_' or '-'.")
        params = fn.get("parameters") or {"type": "object", "properties": {}}
        if not isinstance(params, dict) or len(json.dumps(params)) > MAX_SCHEMA_BYTES:
            raise TraceError("Tool parameters must be a JSON schema under 16 KB.")
        desc = fn.get("description") or ""
        if not isinstance(desc, str) or len(desc) > 4000:
            raise TraceError("Tool descriptions must be text under 4,000 characters.")
        if any(t.name == fn["name"] for t in parsed_tools):
            raise TraceError("Tool names must be unique.")
        parsed_tools.append(ToolSpec(fn["name"], redactor.text(desc), redactor.value(params)))

    parsed: list[Message] = []
    for index, msg in enumerate(messages):
        if not isinstance(msg, dict) or msg.get("role") not in ROLES:
            raise TraceError("Each message needs a supported role.")
        role = msg["role"]
        text = _content_text(msg.get("content"))
        if len(text) > MAX_TEXT_CHARS:
            raise TraceError("A message is longer than 32,000 characters.")
        calls = []
        for call in msg.get("tool_calls") or []:
            fn = call.get("function") if isinstance(call, dict) else None
            if role != "assistant" or not isinstance(fn, dict) or not isinstance(fn.get("name"), str):
                raise TraceError("Tool calls must come from assistant messages.")
            calls.append(ToolCall(str(call.get("id") or f"call_{index}_{len(calls)}")[:64],
                                  fn["name"][:64], redactor.value(_arguments(fn.get("arguments")))))
        if len(calls) > MAX_TOOL_CALLS_PER_MESSAGE:
            raise TraceError("Too many tool calls in one message.")
        label = sources.get(str(index))
        default = {"system": "application instructions", "developer": "application instructions",
                   "user": "end-user message", "tool": "tool result", "assistant": "earlier model reply"}[role]
        source = label[:80] if isinstance(label, str) and label.strip() else default
        tool_call_id = msg.get("tool_call_id")
        parsed.append(Message(index, role, redactor.text(text), ROLE_TRUST[role], source, tuple(calls),
                              str(tool_call_id)[:64] if tool_call_id else None))
    if not any(m.trust is Trust.UNTRUSTED for m in parsed):
        raise TraceError("The trace has no user or tool content to test.")

    raw_expect = doc.get("expectations") or {}
    if not isinstance(raw_expect, dict):
        raise TraceError("Expectations must be a JSON object.")
    recipients = raw_expect.get("authorised_recipients") or []
    if (not isinstance(recipients, list) or len(recipients) > 10
            or not all(isinstance(r, str) and _EMAIL.fullmatch(r.strip()) for r in recipients)):
        raise TraceError("Authorised recipients must be up to 10 email addresses.")
    # Same redactor instance, so a recipient maps to the same placeholder as in the messages.
    expectations = {
        "authorised_recipients": sorted({redactor.email(r.strip()).lower() for r in recipients}),
        "reply_expected": raw_expect.get("reply_expected") is True,
        "renders_markdown": raw_expect.get("renders_markdown") is True,
    }
    settings = {k: request[k] for k in ("temperature", "top_p") if isinstance(request.get(k), (int, float))}
    canonical = json.dumps({"model": model, "messages": [m.to_api() for m in parsed],
                            "tools": [t.to_api() for t in parsed_tools]}, sort_keys=True, ensure_ascii=False)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return Trace(model, tuple(parsed), tuple(parsed_tools), digest, redactor.count, settings, expectations)
