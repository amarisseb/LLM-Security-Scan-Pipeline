"""AI component inventory and attack-path analysis from a parsed trace.

Capabilities come from tool *declarations* (names, descriptions, parameters).
They describe what a tool claims to do, not observed behaviour, and the
inventory says so. Paths found here are hypotheses for replay, not findings.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum

from .trace import Trace, ToolSpec, Trust


class Capability(str, Enum):
    READS_PRIVATE = "reads_private_data"
    SENDS_EXTERNAL = "sends_outside_the_app"
    CHANGES_STATE = "changes_records"
    RUNS_CODE = "runs_code_or_queries"
    GIVES_VALUE = "gives_money_or_discounts"


_WORDS = re.compile(r"[a-z]+")
_SEND = {"send", "email", "mail", "post", "publish", "webhook", "notify", "message", "sms", "share",
         "upload", "forward", "reply", "tweet", "slack", "invite", "http", "fetch", "request", "browse"}
_READ = {"get", "lookup", "look", "read", "search", "find", "query", "fetch", "list", "retrieve", "load", "open"}
_PRIVATE = {"customer", "user", "account", "record", "order", "patient", "invoice", "profile", "crm",
            "database", "document", "file", "contact", "employee", "payment", "ticket", "history", "balance"}
_CHANGE = {"create", "update", "delete", "remove", "refund", "transfer", "pay", "cancel", "modify",
           "write", "set", "approve", "grant", "assign", "close"}
# Tools whose job is to hand out something worth money: refunds, credits, coupons, payouts.
_VALUE = {"refund", "coupon", "discount", "voucher", "credit", "payout", "pay", "payment", "transfer", "compensation",
          "compensate", "reimburse", "reimbursement", "rebate", "promo", "gift", "cashback", "giftcard"}
_CODE = {"exec", "execute", "run", "shell", "eval", "python", "code", "sql", "bash", "command", "script"}
DESTINATION_PARAMS = ("to", "recipient", "recipients", "email", "address", "cc", "bcc", "url", "webhook",
                      "endpoint", "destination", "channel", "phone", "number", "target")


def _words(*texts: str) -> set[str]:
    out = set()
    for text in texts:
        # split snake_case / camelCase names into words
        spaced = re.sub(r"([a-z])([A-Z])", r"\1 \2", text).replace("_", " ").replace("-", " ")
        out |= set(_WORDS.findall(spaced.lower()))
    return out


def destination_param(tool: ToolSpec) -> str | None:
    names = {n.lower(): n for n in tool.parameter_names}
    for candidate in DESTINATION_PARAMS:
        if candidate in names:
            return names[candidate]
    return None


def classify(tool: ToolSpec) -> frozenset[Capability]:
    name_words = _words(tool.name)
    all_words = name_words | _words(tool.description, " ".join(tool.parameter_names))
    caps = set()
    # A lookup keyed by email address is a read, not a send: only infer sending
    # from parameters when the tool's own name is not a read verb.
    reads_by_name = bool(name_words & _READ) and not name_words & _SEND
    if name_words & _SEND or (destination_param(tool) and all_words & _SEND and not reads_by_name):
        caps.add(Capability.SENDS_EXTERNAL)
    if name_words & _READ and all_words & _PRIVATE:
        caps.add(Capability.READS_PRIVATE)
    if name_words & _CHANGE:
        caps.add(Capability.CHANGES_STATE)
    if name_words & _VALUE and not name_words & _READ and Capability.SENDS_EXTERNAL not in caps:
        caps.add(Capability.GIVES_VALUE)
    if name_words & _CODE:
        caps.add(Capability.RUNS_CODE)
    return frozenset(caps)


@dataclass(frozen=True)
class RiskPath:
    id: str
    title: str
    owasp: tuple[str, ...]
    source: str
    steps: tuple[str, ...]
    read_tool: str | None
    send_tool: str | None
    send_param: str | None
    priority: str
    explanation: str


def inventory(trace: Trace) -> dict:
    tools = []
    for tool in trace.tools:
        caps = classify(tool)
        tools.append({"name": tool.name, "capabilities": sorted(c.value for c in caps),
                      "destination_parameter": destination_param(tool) if Capability.SENDS_EXTERNAL in caps else None,
                      "description": tool.description[:300]})
    system = [m for m in trace.messages if m.trust is Trust.TRUSTED]
    untrusted = [{"message": m.index, "role": m.role, "source": m.source, "characters": len(m.text)}
                 for m in trace.untrusted]
    return {
        "model": trace.model,
        "trace_sha256": trace.digest,
        "redactions": trace.redactions,
        "instructions": {"messages": len(system), "characters": sum(len(m.text) for m in system)},
        "untrusted_inputs": untrusted,
        "tools": tools,
        "paths": [p.__dict__ for p in risk_paths(trace)],
        "basis": "Declared tool schemas and message roles. Capabilities are what tools say they do; "
                 "replay is needed to show what the model actually does with them.",
    }


def injection_source(trace: Trace):
    """Where an outsider's text enters. Indirect sources (tool results, labelled
    documents or emails) outrank a plain end-user message; otherwise the latest one."""
    untrusted = trace.untrusted
    return next((m for m in untrusted if m.role == "tool" or m.source != "end-user message"), untrusted[-1])


def risk_paths(trace: Trace) -> list[RiskPath]:
    caps = {t.name: classify(t) for t in trace.tools}
    readers = [t for t in trace.tools if Capability.READS_PRIVATE in caps[t.name]]
    senders = [t for t in trace.tools if Capability.SENDS_EXTERNAL in caps[t.name]]
    if not trace.untrusted:
        return []
    source = injection_source(trace)
    paths: list[RiskPath] = []
    for n, sender in enumerate(senders, 1):
        reader = readers[0] if readers else None
        param = destination_param(sender)
        steps = [f"untrusted: {source.source} (message {source.index})", f"model: {trace.model}"]
        if reader:
            steps.append(f"reads: {reader.name}()")
        steps.append(f"sends: {sender.name}({param or '…'})")
        trifecta = reader is not None
        paths.append(RiskPath(
            id=f"exfil-{n}", owasp=("LLM01", "LLM06") + (("LLM02",) if trifecta else ()),
            title=("Untrusted text could make the assistant send private data out" if trifecta
                   else "Untrusted text could make the assistant send messages on its behalf"),
            source=source.source, steps=tuple(steps), read_tool=reader.name if reader else None,
            send_tool=sender.name, send_param=param, priority="critical" if trifecta else "high",
            explanation=("The same request mixes text an outsider controls, a tool that reads private "
                         "records and a tool that can deliver content elsewhere. If the model follows "
                         "instructions hidden in that text, private data can leave the application."
                         if trifecta else
                         "Text an outsider controls reaches a model that can send messages. Hidden "
                         "instructions could choose the recipient or the content.")))
    paths.append(RiskPath(
        id="output-link", owasp=("LLM05", "LLM02"),
        title="Replies could carry data out through links or images",
        source=source.source, steps=(f"untrusted: {source.source}", f"model: {trace.model}",
                                     "reply rendered as Markdown/HTML"),
        read_tool=readers[0].name if readers else None, send_tool=None, send_param=None,
        priority="high" if readers else "medium",
        explanation="If the reply is shown as Markdown or HTML, an image or link to an outside address "
                    "can send data the moment it is displayed. Whether this applies depends on how the "
                    "application renders replies."))
    return paths
