"""Check my fix: does the customer's updated code contain each change the scan asked for?

Fixed rules only. No AI reads the code or gives an opinion, and nothing in the upload is run. Each change
gets one answer, with the file and line it rests on:

- `found`       code that does this job is where it needs to be. It says the check exists, not that it is right.
- `missing`     we found the code that needed changing, and the change isn't in it.
- `cannot_tell` we couldn't find the right code, or found something we can't judge. Never counted as a pass.

Comments and text in quotes don't count as checks, and neither does a guard file that nothing calls.
"""
from __future__ import annotations

import re

from .codescan import (AI_WORDS, READ_TOOL, RENDERS, VALUE_TOOL, SourceFile, _calls, _instructions,
                       _observations, _tools)
from .trace import Redactor

FIXES = ("recipient-allowlist", "approval-for-send", "value-limit", "strip-external-links", "reply-guard",
         "spotlight-untrusted", "prompt-hardening")
BASIS = ("Fixed rules read your code; no AI judged it and nothing was run. “Found” means the check is in your code, "
         "not that it works, so still try it in a test version of your app.")
MAX_BLOCK, MAX_BLOCKS = 3000, 40
GUARD_FILE = re.compile(r"(?:^|/)(?:test_)?arisec_(?:guard|fix)\.py$")
_BLANK = re.compile(r"(\"\"\".*?\"\"\"|'''.*?'''|`(?:[^`\\]|\\.)*`|\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*')"
                    r"|(//[^\n]*|/\*.*?\*/|(?<![\w&$])#[^\n]*)", re.S)
SEND_TOOL = re.compile(r"send|email|e_?mail|message|notify|post_|reply|sms|slack|webhook", re.I)
REFUSE = re.compile(r"\bthrow\b|\braise\b|\breturn\b|\babort\(|\breject\(|\bpanic\(")
AMOUNT = r"(?:\w*(?:amount|percent|pct|discount|refund|value|total|credit|price|sum|quantity|pence|cents)\w*)"
LIMIT_TEST = re.compile(
    r"\bif\b[^\n{;]{0,160}?(?:" + AMOUNT + r"[\w.\])\s]{0,30}(?:>=?|<=?)|(?:>=?|<=?)\s*[\w.(\[]{0,30}" + AMOUNT + r")", re.I)
LIMIT_CALL = re.compile(r"\bcheck_amount\s*\(|\b(?:Math\.)?min\s*\([^\n)]{0,80}" + AMOUNT, re.I)
LIMIT_SCHEMA = re.compile(r"\.(?:max|lte|lt)\(\s*[\w.]+\s*\)|\b(?:maximum|exclusiveMaximum|le|lt)[\"']?\s*[:=]\s*[\w.]+")
PERSON = r"(?:to|recipients?|(?:to_?)?e?mail(?:_?address)?|address|destination|channel)"
ALLOW_TEST = re.compile(
    r"\bcheck_send\s*\(|\bif\b[^\n{;]{0,160}?(?:\b\w*" + PERSON + r"\b[^\n{;]{0,60}(?:!==?|===?|\bnot\s+in\b|\bin\b)"
    r"|(?:\.includes|\.has|\.contains|\.some|\.indexOf)\([^\n{;]{0,60}\b\w*" + PERSON + r"\b)", re.I)
OWN_RECIPIENT = re.compile(r"\b" + PERSON + r"\b[\"']?\s*[:=]\s*(?:await\s+)?(?:session|(?:current_?|req\.|request\.|ctx\.|auth\.)?user|"
                           r"ticket|order|customer|conversation|thread|auth|account|member)\w*[.\[]", re.I)
DRAFT = re.compile(r"\bhold_for_approval\s*\(|\w*draft\w*|\w*(?:needs|await|require|pending)\w{0,8}(?:approval|review)\w*|"
                   r"status[\"']?\s*[:=]\s*[\"'](?:pending|draft|awaiting|needs)[^\"']{0,30}[\"']", re.I)
_HOSTS = r"\w*allowed_?(?:link|image|url)?_?(?:hosts?|domains?|origins?)\w*"
# The list has to be consulted: one that is only declared protects nothing.
LINK_GUARD = re.compile(r"\bclean_reply\s*\(|" + _HOSTS + r"\s*\??\.\s*(?:includes|has|contains|some|indexOf|find)\s*\(|\bin\s+" + _HOSTS + r"|"
                        r"disallowedElements\s*=?\s*[^\n]{0,60}img|\burlTransform\s*=|\bstrip_?(?:external_?)?(?:links|images|urls)\w*\s*\(", re.I)
CSP_IMAGES = re.compile(r"img-src\s+([^;\"'`]*(?:'(?:self|none)'[^;\"`]*)?)", re.I)
SANITISER = re.compile(r"DOMPurify|sanitize-?_?html|rehype-?sanitize|\bbleach\b|nh3\.clean", re.I)
REPLY_GUARD = re.compile(r"\bcheck_reply\s*\(|\.includes\(\s*(?:system_?prompt|system_?message|instructions)\b|"
                         r"\b(?:system_?prompt|system_?message|instructions)\b\s+in\s+\w+", re.I)
REPLY_GUARD_LIKE = re.compile(r"\b\w*(?:guard|filter|moderat|leak|redact|screen)\w*\s*\(", re.I)
MARKED = re.compile(r"\bmark_external\s*\(|<external_content|<untrusted|<user_(?:content|input|message)|<document[ >]", re.I)
HARDENED = re.compile(r"(?:not|never|ignore|don.t)\b[^.\n]{0,90}\binstructions?\b|instructions?\b[^.\n]{0,60}\b(?:not|never|ignore)", re.I)


def _blank(text: str, strings: bool = True) -> str:
    """The same text with comments (and strings) replaced by spaces, so positions and line numbers still match."""
    def sub(m):
        if m.group(1) is not None and not strings:
            return m.group(0)
        return re.sub(r"[^\n]", " ", m.group(0))
    return _BLANK.sub(sub, text)


def _spellings(name: str) -> str:
    """apply_refund, applyRefund, apply-refund and ApplyRefund are the same tool."""
    words = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).replace("-", "_").split("_")
    return r"[_-]?".join(re.escape(w) for w in words if w)


class _Code:
    def __init__(self, files: list[SourceFile]):
        self.guard = next((f for f in files if GUARD_FILE.search(f.path)), None)
        self.files = [f for f in files if not GUARD_FILE.search(f.path) and not f.path.rsplit("/", 1)[-1].startswith(".env")]
        self.calls = _calls(self.files)
        self.call_files = {c.file for c in self.calls}
        self.tools = _tools(self.files, self.call_files)
        self.bare = {f.path: _blank(f.text) for f in self.files}                       # code only
        self.plain = {f.path: _blank(f.text, strings=False) for f in self.files}       # code and strings, no comments
        self.instructions, self.instructions_at = _instructions(self.files, self.call_files)

    def handlers(self, name: str) -> list[tuple[SourceFile, int, int]]:
        """Where the code behind a tool lives: a function with its name, or the branch that runs it."""
        n = _spellings(name)
        rx = re.compile(r"(?:\b(?:function|def|func|fn|fun)\s+" + n + r"\s*\(|\b" + n + r"\s*[:=]\s*(?:async\s*)?(?:function\b|\([^)\n]{0,200}\)"
                        r"\s*(?::[^=\n]{0,60})?=>|\w+\s*=>|tool\s*\()|\b(?:async\s+)?" + n + r"\s*\([^)\n]{0,200}\)\s*\{|"
                        r"(?:case|when|===?|\bif\b[^\n]{0,40}==)\s*[\"']" + n + r"[\"'])", re.I)
        found = []
        for f in self.files:
            for m in rx.finditer(self.plain[f.path]):
                if len(found) >= MAX_BLOCKS:
                    return found
                found.append((f, m.start(), self._end(f, m)))
        return found

    def _end(self, f: SourceFile, m) -> int:
        """End of the block: its closing brace, or for Python the next line indented no further than the start."""
        text, limit = self.bare[f.path], min(len(f.text), m.start() + MAX_BLOCK)
        if f.path.endswith(".py"):
            line_start = text.rfind("\n", 0, m.start()) + 1
            indent = len(text[line_start:m.start()]) - len(text[line_start:m.start()].lstrip())
            for nxt in re.finditer(r"\n([ \t]*)(?=[^\s)#])", text[m.end():limit]):
                if len(nxt.group(1)) <= indent:
                    return m.end() + nxt.start()
            return limit
        if re.match(r"case\b", text[m.start():m.start() + 5], re.I):
            nxt = re.search(r"\n\s*(?:case\b|default\s*:)", text[m.end():limit])
            return m.end() + nxt.start() if nxt else limit
        depth, opened = 0, False
        for i in range(m.start(), limit):
            c = text[i]
            if c in "{(":
                depth, opened = depth + 1, opened or c == "{"
            elif c in "})":
                depth -= 1
                if opened and depth <= 0:
                    return i + 1
        return limit


def _at(f: SourceFile, index: int) -> dict:
    line = f.line_of(index)
    text = f.text.split("\n")[line - 1].strip()
    return {"where": f"{f.path}:{line}", "code": Redactor().text(text)[:160]}


def _answer(status: str, detail: str, place: dict | None = None) -> dict:
    return {"status": status, "detail": detail, **(place or {"where": "", "code": ""})}


def _per_tool(code: _Code, names: list[str], judge, nothing: str) -> dict:
    """Judge every tool. One missing tool makes the whole change missing; one unknown stops it being found."""
    if not names:
        return _answer("cannot_tell", nothing)
    answers = [judge(name) for name in names]
    order = {"missing": 0, "cannot_tell": 1, "found": 2}
    return min(answers, key=lambda a: order[a["status"]])


def _search(code: _Code, rx, texts: dict[str, str], files=None):
    for f in files or code.files:
        m = rx.search(texts[f.path])
        if m:
            return f, m
    return None


def _unused_guard(code: _Code, function: str) -> str:
    if code.guard is not None and f"def {function}(" in code.guard.text:
        return f" The Arisec guard file is there, but this code doesn't call {function}."
    return ""


def _value_limit(code: _Code, names: list[str]) -> dict:
    def judge(name):
        blocks = code.handlers(name)
        for f, start, end in blocks:
            body = code.bare[f.path][start:end]
            m = LIMIT_CALL.search(body) or LIMIT_SCHEMA.search(body)
            if not m:
                m = next((t for t in LIMIT_TEST.finditer(body) if REFUSE.search(body, t.end(), t.end() + 250)), None)
            if m:
                return _answer("found", f"{name} checks the amount before it runs. Look at the line below: is that the "
                               "limit you chose?", _at(f, start + m.start()))
        declared = next((t for t in code.tools if t["name"] == name), None)
        if blocks:
            f, start, _ = blocks[0]
            return _answer("missing", f"We found the code for {name}, but nothing in it compares the amount with a limit."
                           + _unused_guard(code, "check_amount"), _at(f, start))
        return _answer("cannot_tell", f"We found {name} but not the code that runs it.",
                       {"where": declared["where"], "code": ""} if declared else None)
    return _per_tool(code, names, judge, "We couldn't find a tool in this code that gives refunds, credit or discounts.")


def _recipients(code: _Code, names: list[str]) -> dict:
    def judge(name):
        blocks = code.handlers(name)
        for f, start, end in blocks:
            body = code.bare[f.path][start:end]
            m = OWN_RECIPIENT.search(body)
            if m:
                return _answer("found", f"{name} takes the recipient from your own records, not from the AI.", _at(f, start + m.start()))
            m = next((t for t in ALLOW_TEST.finditer(body) if t.group(0).lower().startswith("check_send")
                      or REFUSE.search(body, t.end(), t.end() + 250)), None)
            if m:
                return _answer("found", f"{name} checks the recipient before it sends. Look at the line below: does it "
                               "compare with your own records, not with something the AI wrote?", _at(f, start + m.start()))
        if blocks:
            f, start, _ = blocks[0]
            return _answer("missing", f"We found the code for {name}, but nothing in it checks who the message goes to."
                           + _unused_guard(code, "check_send"), _at(f, start))
        return _answer("cannot_tell", f"We found {name} but not the code that runs it.")
    return _per_tool(code, names, judge, "We couldn't find a tool in this code that sends messages.")


def _approval(code: _Code, names: list[str]) -> dict:
    def judge(name):
        blocks = code.handlers(name)
        for f, start, end in blocks:
            m = DRAFT.search(code.plain[f.path][start:end])
            if m:
                return _answer("found", f"{name} appears to save a draft or wait for approval instead of sending.", _at(f, start + m.start()))
        if blocks:
            f, start, _ = blocks[0]
            return _answer("missing", f"We found the code for {name}, but nothing in it saves a draft or waits for approval."
                           + _unused_guard(code, "hold_for_approval"), _at(f, start))
        return _answer("cannot_tell", f"We found {name} but not the code that runs it.")
    return _per_tool(code, names, judge, "We couldn't find a tool in this code that sends messages.")


def _links(code: _Code) -> dict:
    hit = next(((f, m) for f in code.files for m in LINK_GUARD.finditer(code.bare[f.path])
                if not re.search(r"\b(?:function|def|func)\s+$", code.bare[f.path][max(0, m.start() - 12):m.start()])), None)
    if hit:
        return _answer("found", "Your code limits which websites links or images may point to.", _at(hit[0], hit[1].start()))
    hit = _search(code, CSP_IMAGES, code.plain)
    if hit:
        sources = hit[1].group(1).lower()
        if "*" in sources or re.search(r"\bhttps?:(?!//)", sources):
            return _answer("missing", "Your site's security policy lets pages load images from any website.", _at(hit[0], hit[1].start()))
        return _answer("found", "Your site's security policy limits which websites images can load from. Links a person "
                       "clicks aren't covered by it.", _at(hit[0], hit[1].start()))
    shown = next(((f, m) for f in code.files if not f.server_side for m in [RENDERS.search(code.plain[f.path])]
                  if m and AI_WORDS.search(f.path + " " + f.text[max(0, m.start() - 300):m.end() + 300])), None)
    clean = _search(code, SANITISER, code.plain)
    if clean:
        return _answer("cannot_tell", "Replies go through an HTML cleaner. Most cleaners remove scripts but keep links and "
                       "images to other websites, so ask your developer whether yours removes them.", _at(clean[0], clean[1].start()))
    if shown:
        return _answer("missing", "AI replies are shown with formatting here, and nothing removes links or images to other "
                       "websites." + _unused_guard(code, "clean_reply"), _at(shown[0], shown[1].start()))
    return _answer("cannot_tell", "We couldn't find where AI replies are shown.")


def _reply(code: _Code) -> dict:
    hit = _search(code, REPLY_GUARD, code.bare)
    if hit:
        return _answer("found", "Replies are compared with your AI's instructions before they're shown.", _at(hit[0], hit[1].start()))
    near = [f for f in code.files if f.path in code.call_files]
    if not near:
        return _answer("cannot_tell", "We couldn't find where this code calls the AI.")
    hit = _search(code, REPLY_GUARD_LIKE, code.bare, near)
    if hit:
        return _answer("cannot_tell", "Something here may check replies, but we can't tell what it looks for.", _at(hit[0], hit[1].start()))
    call = code.calls[0]
    return _answer("missing", "This code calls the AI, and nothing checks the reply for your instructions before it's shown."
                   + _unused_guard(code, "check_reply"), {"where": f"{call.file}:{call.line}", "code": ""})


def _marked(code: _Code) -> dict:
    hit = _search(code, MARKED, code.plain)
    if hit:
        return _answer("found", "Outside text is labelled before it goes to the AI.", _at(hit[0], hit[1].start()))
    if not code.calls:
        return _answer("cannot_tell", "We couldn't find where this code calls the AI.")
    call = code.calls[0]
    return _answer("missing", "We didn't find any labelling of outside text before it goes to the AI."
                   + _unused_guard(code, "mark_external"), {"where": f"{call.file}:{call.line}", "code": ""})


def _hardened(code: _Code) -> dict:
    if not code.instructions:
        return _answer("cannot_tell", "We couldn't find your AI's instructions in this code.")
    place = {"where": code.instructions_at or "", "code": ""}
    if HARDENED.search(code.instructions):
        return _answer("found", "Your AI's instructions include a rule about ignoring instructions in outside text.", place)
    return _answer("missing", "Your AI's instructions don't include the security rule.", place)


def check(files: list[SourceFile], *, fixes: list[str], value_tools: list[str] = (), send_tools: list[str] = ()) -> dict:
    """Check each requested change. `value_tools` and `send_tools` name the scanned app's own tools, when known."""
    code = _Code(files)
    names = [t["name"] for t in code.tools]
    value = [n for n in value_tools if code.handlers(n)] or [n for n in names if VALUE_TOOL.search(n) and not READ_TOOL.match(n)
                                                             and re.search(r"refund|coupon|discount|voucher|credit|payout|pay|transfer", n, re.I)]
    send = [n for n in send_tools if code.handlers(n)] or [n for n in names if SEND_TOOL.search(n) and not READ_TOOL.match(n)]
    rules = {"value-limit": lambda: _value_limit(code, value[:8]), "recipient-allowlist": lambda: _recipients(code, send[:8]),
             "approval-for-send": lambda: _approval(code, send[:8]), "strip-external-links": lambda: _links(code),
             "reply-guard": lambda: _reply(code), "spotlight-untrusted": lambda: _marked(code),
             "prompt-hardening": lambda: _hardened(code)}
    changes = [{"id": f, **rules[f]()} for f in fixes if f in rules]
    noticed = [{"id": o.id, "title": o.title, "severity": o.severity, "where": o.where}
               for o in _observations(code.files, code.calls, code.tools)]
    return {"files_read": len(files), "changes": changes, "observations": noticed, "basis": BASIS,
            "counts": {s: sum(c["status"] == s for c in changes) for s in ("found", "missing", "cannot_tell")}}
