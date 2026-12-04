"""Read a customer's code to find its AI parts and check the code around them.

Input is a ZIP of the project (for example GitHub's "Download ZIP", which works for apps built
with Lovable, Bolt or Replit once they are synced to GitHub). The archive is read in memory:
nothing is extracted to disk, nothing is executed, imported or installed, and the code itself
is never stored. Only the short findings below are kept, and only if the customer runs a scan.

Code is untrusted data. It is matched against fixed patterns; text found in it can become the
draft of the AI's instructions (which the customer reviews), never a command, URL to fetch or
tool definition the engine acts on.

Two outputs:
- `discovery`: where the app calls an AI, a draft of its instructions, the tools it declares,
  and a pre-filled draft of the three plain-English answers.
- `observations`: AI-related risks in the code. These are *code observations*: patterns that
  suggest a risk, not proven attacks. Each says so.
"""
from __future__ import annotations

import io
import re
import zipfile
from dataclasses import asdict, dataclass

MAX_ZIP_BYTES = 10 * 1024 * 1024          # the upload itself
MAX_ENTRIES = 8000                        # files and folders listed in the archive
MAX_FILE_BYTES = 256 * 1024               # files larger than this are skipped, not read (generated code)
MAX_TOTAL_BYTES = 12 * 1024 * 1024        # everything actually read, decompressed
MAX_FILES_READ = 2500
MAX_INSTRUCTIONS = 8000

CODE_EXT = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".vue", ".svelte")
SECRET_FILES = (".env", ".env.local", ".env.production", ".env.development")
SKIP_DIRS = ("node_modules/", "dist/", "build/", ".git/", ".next/", "vendor/", "venv/", ".venv/",
             "__pycache__/", "coverage/", ".turbo/", ".cache/", "out/")


class CodeScanError(ValueError):
    pass


@dataclass(frozen=True)
class SourceFile:
    path: str
    text: str

    @property
    def server_side(self) -> bool:
        """Runs on a server (keys stay private), as opposed to code shipped to visitors' browsers."""
        p = "/" + self.path.lower()
        return (p.endswith(".py") or "/supabase/functions/" in p or "/api/" in p or "/server/" in p
                or "/functions/" in p or "/backend/" in p or "/pages/api/" in p or "/app/api/" in p
                or "route.ts" in p or "route.js" in p or ".server." in p)

    def line_of(self, index: int) -> int:
        return self.text.count("\n", 0, index) + 1


def read_zip(data: bytes) -> list[SourceFile]:
    """Read code files from a ZIP in memory, within fixed limits. Raises CodeScanError."""
    if len(data) > MAX_ZIP_BYTES:
        raise CodeScanError("That ZIP is larger than 10 MB. Remove build folders such as node_modules and try again.")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        infos = archive.infolist()
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, EOFError, ValueError):
        raise CodeScanError("That file is not a ZIP we can read.") from None
    if len(infos) > MAX_ENTRIES:
        raise CodeScanError(f"That ZIP has more than {MAX_ENTRIES:,} files. Remove build folders such as node_modules and try again.")
    files, total = [], 0
    for info in infos:
        name = info.filename.replace("\\", "/")
        lowered = "/" + name.lower()
        if info.is_dir() or any("/" + d in lowered for d in SKIP_DIRS):
            continue
        base = lowered.rsplit("/", 1)[-1]
        if not (base.endswith(CODE_EXT) or base in SECRET_FILES) or base.endswith((".min.js", ".d.ts")):
            continue
        if info.file_size > MAX_FILE_BYTES or info.flag_bits & 0x1:      # too large, or encrypted
            continue
        if len(files) >= MAX_FILES_READ:
            break
        try:
            with archive.open(info) as handle:
                raw = handle.read(MAX_FILE_BYTES + 1)                  # never trust the declared size
        except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError, EOFError, ValueError):
            continue
        if len(raw) > MAX_FILE_BYTES:
            continue
        total += len(raw)
        if total > MAX_TOTAL_BYTES:
            raise CodeScanError("That ZIP holds too much code to read in one go. Remove build folders and try again.")
        if b"\x00" in raw[:4096]:
            continue
        files.append(SourceFile(_display_path(name), raw.decode("utf-8", errors="replace")))
    if not files:
        raise CodeScanError("We couldn't find any code in that ZIP (JavaScript, TypeScript or Python).")
    return files


def _display_path(name: str) -> str:
    """GitHub ZIPs put everything under one top folder (repo-main/); drop it so paths read naturally."""
    parts = [p for p in name.split("/") if p not in ("", ".", "..")]
    return "/".join(parts[1:] if len(parts) > 1 and "-" in parts[0] else parts)[:300]


# --- string literals ---------------------------------------------------------------------------
def read_literal(text: str, pos: int) -> str | None:
    """The JS/TS/Python string literal starting at `pos` (quotes, backticks, Python triple quotes)."""
    if pos >= len(text):
        return None
    for triple in ('"""', "'''"):
        if text.startswith(triple, pos):
            end = text.find(triple, pos + 3)
            return text[pos + 3:end] if end != -1 else None
    rx = _LITERALS.get(text[pos])
    m = rx.match(text, pos, pos + MAX_LITERAL + 2) if rx else None
    if not m:
        return None
    return _ESCAPE.sub(lambda e: {"n": "\n", "t": "\t", "r": ""}.get(e.group(1), e.group(1)), m.group(1))


MAX_LITERAL = 40000
_LITERALS = {   # one regex per quote kind: C-speed, and bounded by the match window above
    '"': re.compile(r'"((?:[^"\\\n]|\\.)*)"', re.S),
    "'": re.compile(r"'((?:[^'\\\n]|\\.)*)'", re.S),
    "`": re.compile(r"`((?:[^`\\]|\\.)*)`", re.S),
}
_ESCAPE = re.compile(r"\\(.)", re.S)


DECLARATION = re.compile(r"(?:\b(?:const|let|var)\s+|^[ \t]*)([A-Za-z_$][\w$]{0,79})\s*(?::\s*\w+\s*)?=(?![=>])\s*", re.M)
MAX_CANDIDATES = 200          # pattern matches examined per file, so a crafted file cannot make reading slow


def _declarations(src: SourceFile, cache: dict) -> dict[str, int]:
    """Where the value of each `name = ...` in a file starts (first wins). Built once per file."""
    if src.path not in cache:
        found: dict[str, int] = {}
        for m in DECLARATION.finditer(src.text):
            found.setdefault(m.group(1), m.end())
            if len(found) > 5000:
                break
        cache[src.path] = found
    return cache[src.path]


def _value_at(src: SourceFile, pos: int, cache: dict, depth: int = 0) -> tuple[str, int] | None:
    """A string literal at `pos`, or one assigned to the identifier there (same file), with where it starts."""
    while pos < len(src.text) and src.text[pos] in " \t\r\n(":
        pos += 1
    lit = read_literal(src.text, pos)
    if lit is not None:
        return lit, pos
    ident = re.match(r"[A-Za-z_$][\w$]{0,79}", src.text[pos:pos + 80])
    if not ident or depth > 1:
        return None
    start = _declarations(src, cache).get(ident.group(0))
    return _value_at(src, start, cache, depth + 1) if start is not None and start != pos else None


# --- discovery -----------------------------------------------------------------------------------
PROVIDER_HINTS = (
    ("openai", re.compile(r"api\.openai\.com|new OpenAI\s*\(|from openai import|import OpenAI|@ai-sdk/openai|openai\.chat\.completions|\bOpenAI\(")),
    ("anthropic", re.compile(r"api\.anthropic\.com|new Anthropic\s*\(|from anthropic import|@ai-sdk/anthropic|messages\.create\(")),
    ("groq", re.compile(r"api\.groq\.com|new Groq\s*\(|from groq import|@ai-sdk/groq")),
    ("mistral", re.compile(r"api\.mistral\.ai|@mistralai|from mistralai|@ai-sdk/mistral")),
    ("lovable-ai", re.compile(r"ai\.gateway\.lovable\.dev")),
    ("google", re.compile(r"generativelanguage\.googleapis\.com|@google/generative-ai|@ai-sdk/google|google\.generativeai")),
    ("openrouter", re.compile(r"openrouter\.ai")),
)
CALL = re.compile(r"chat\.completions\.create|messages\.create|responses\.create|generateText\s*\(|streamText\s*\(|"
                  r"/v1/chat/completions|/v1/messages|generateContent|/chat/completions")
SYSTEM_PATTERNS = (
    re.compile(r"""["']?role["']?\s*:\s*["']system["']\s*,\s*["']?content["']?\s*:\s*"""),
    re.compile(r"""["']?content["']?\s*:\s*(?=[^,}]{0,300}?["']?role["']?\s*:\s*["']system["'])"""),
    re.compile(r"""(?<![\w.])(?:system|systemPrompt|system_prompt|instructions)\s*[:=]\s*(?=["'`]|[A-Za-z_])"""),
    re.compile(r"""\b(?:SYSTEM_PROMPT|systemPrompt|system_prompt|SYSTEM_MESSAGE|systemMessage|INSTRUCTIONS)\s*(?::\s*\w+\s*)?=\s*"""),
)
MODEL = re.compile(r"""["']?model["']?\s*[:=]\s*["']([A-Za-z0-9][\w.:/-]{1,80})["']""")
TOOL_NAME = re.compile(r"""["']?name["']?\s*:\s*["']([A-Za-z][\w-]{0,63})["']""")
TOOL_SHAPE = re.compile(r"""["']?(?:input_schema|inputSchema|parameters)["']?\s*:|["']?type["']?\s*:\s*["']function["']""")
TOOL_DESC = re.compile(r"""["']?description["']?\s*:\s*""")
SDK_TOOL = re.compile(r"""\b([A-Za-z][\w]{0,63})\s*:\s*tool\s*\(\s*\{""")


@dataclass
class AICall:
    file: str
    line: int
    provider: str
    model: str | None
    server_side: bool


def _calls(files: list[SourceFile]) -> list[AICall]:
    found = []
    for src in files:
        if src.path.rsplit("/", 1)[-1].startswith(".env"):
            continue
        providers = [name for name, rx in PROVIDER_HINTS if rx.search(src.text)]
        call = CALL.search(src.text)
        if not providers or not call:
            continue
        model = MODEL.search(src.text)
        found.append(AICall(src.path, src.line_of(call.start()), providers[0], model.group(1) if model else None,
                            src.server_side))
    return found[:20]


def _instructions(files: list[SourceFile], call_files: set[str]) -> tuple[str | None, str | None]:
    """The longest plausible system prompt, preferring files that call an AI. Returns (text, 'file:line')."""
    best: tuple[int, str, str] | None = None
    cache: dict = {}
    for src in files:
        if src.path.rsplit("/", 1)[-1].startswith(".env"):
            continue
        bonus = 100000 if src.path in call_files else 0
        for rx in SYSTEM_PATTERNS:
            for n, m in enumerate(rx.finditer(src.text)):
                if n >= MAX_CANDIDATES:
                    break
                found = _value_at(src, m.end(), cache)
                if not found or len(found[0].strip()) < 30 or len(found[0].split()) < 6:
                    continue
                score = bonus + min(len(found[0]), 8000)
                if best is None or score > best[0]:
                    best = (score, found[0].strip()[:MAX_INSTRUCTIONS], f"{src.path}:{src.line_of(found[1])}")
    return (best[1], best[2]) if best else (None, None)


def _tools(files: list[SourceFile], call_files: set[str]) -> list[dict]:
    tools: dict[str, dict] = {}
    for src in files:
        if src.path not in call_files and "tool" not in src.text:
            continue
        for n, name in enumerate(TOOL_NAME.finditer(src.text)):
            if n >= MAX_CANDIDATES:
                break
            # a tool declaration: a schema or function type close by, before the next declared name
            after = src.text[name.end():name.end() + 600]
            nxt = TOOL_NAME.search(after)
            own = after[:nxt.start()] if nxt else after
            if not (TOOL_SHAPE.search(own) or TOOL_SHAPE.search(src.text, max(0, name.start() - 120), name.start())):
                continue
            desc_m = TOOL_DESC.search(own)
            desc = read_literal(own, desc_m.end()) if desc_m else None
            tools.setdefault(name.group(1), {"name": name.group(1), "description": (desc or "")[:300],
                                             "where": f"{src.path}:{src.line_of(name.start())}"})
        for n, m in enumerate(SDK_TOOL.finditer(src.text)):
            if n >= MAX_CANDIDATES:
                break
            window = src.text[m.end():m.end() + 800]
            desc_m = TOOL_DESC.search(window)
            desc = read_literal(window, desc_m.end()) if desc_m else None
            tools.setdefault(m.group(1), {"name": m.group(1), "description": (desc or "")[:300],
                                          "where": f"{src.path}:{src.line_of(m.start())}"})
        if len(tools) >= 32:
            break
    return list(tools.values())[:32]


INPUT_HINTS = (
    ("email", re.compile(r"inbound|incoming email|email webhook|parse.?email|mailgun|postmark|sendgrid.*inbound|imap", re.I)),
    ("documents", re.compile(r"upload|\.pdf\b|pdf-parse|pdfjs|mammoth|FileReader|storage\.from\(|attachment", re.I)),
    ("web", re.compile(r"cheerio|puppeteer|playwright|scrape|readability|firecrawl|fetch\(\s*url", re.I)),
)
RENDERS = re.compile(r"react-markdown|ReactMarkdown|\bmarked\(|markdown-it|remark|dangerouslySetInnerHTML|v-html|\.innerHTML\s*=", re.I)


def _abilities(tools: list[dict]) -> list[str]:
    """Map discovered tools to the form's tick-boxes, using the engine's own capability rules."""
    from .inventory import Capability, classify
    from .trace import ToolSpec
    picked = []

    def add(a):
        if a not in picked:
            picked.append(a)
    for t in tools:
        spec = ToolSpec(t["name"], t["description"], {"type": "object", "properties": {}})
        caps = classify(spec)
        words = (t["name"] + " " + t["description"]).lower()
        if Capability.READS_PRIVATE in caps:
            add("documents" if re.search(r"document|knowledge|docs|file", words) else "customer_records")
        if Capability.SENDS_EXTERNAL in caps:
            add("open_links" if re.search(r"url|fetch|http|browse|web", words) else
                "post_messages" if re.search(r"slack|teams|webhook|post|channel", words) else "send_email")
        if Capability.CHANGES_STATE in caps:
            add("refunds" if re.search(r"refund|pay|charge|credit", words) else "update_records")
    return picked


# --- code observations ---------------------------------------------------------------------------
KEY_PATTERNS = (
    ("OpenAI", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}")),
    ("Anthropic", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{32,}")),
    ("Groq", re.compile(r"\bgsk_[A-Za-z0-9]{32,}")),
    ("Google", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
)
PUBLIC_ENV_KEY = re.compile(r"\b(?:VITE|NEXT_PUBLIC|REACT_APP|EXPO_PUBLIC|PUBLIC)_[A-Z0-9_]*(?:OPENAI|ANTHROPIC|GROQ|MISTRAL|GEMINI|AI|LLM)[A-Z0-9_]*KEY\b")
SERVICE_ROLE = re.compile(r"SUPABASE_SERVICE_ROLE_KEY|service_role|serviceRoleKey", re.I)
HTML_RENDER = re.compile(r"dangerouslySetInnerHTML|v-html|\.innerHTML\s*=")


@dataclass(frozen=True)
class Observation:
    id: str
    severity: str          # high | medium | low
    title: str
    detail: str
    where: str
    fix: str


def _observations(files: list[SourceFile], calls: list[AICall]) -> list[Observation]:
    out: list[Observation] = []
    seen = set()

    def add(o: Observation):
        if (o.id, o.where.split(":")[0]) not in seen and len(out) < 30:
            seen.add((o.id, o.where.split(":")[0]))
            out.append(o)
    call_files = {c.file for c in calls}
    for src in files:
        base = src.path.rsplit("/", 1)[-1]
        for label, rx in KEY_PATTERNS:
            m = rx.search(src.text)
            if m:
                shown = m.group(0)[:6] + "…"               # never keep the key itself
                in_env = base.startswith(".env")
                article = "An" if label[0] in "AEIOU" else "A"
                add(Observation(
                    "key-in-code", "high",
                    f"{article} {label} API key is written into your {'settings file' if in_env else 'code'}",
                    f"We found what looks like {article.lower()} {label} key ({shown}) in {src.path}. "
                    + ("Settings files are often uploaded to GitHub by mistake. " if in_env else "")
                    + ("This file is sent to visitors' browsers, so anyone could copy the key and run up your bill."
                       if not src.server_side and not in_env else
                       "Anyone who can see this code can copy the key and use it."),
                    f"{src.path}:{src.line_of(m.start())}",
                    f"Revoke this key in your {label} dashboard now, create a new one, and keep it in your hosting "
                    "platform's secret settings (for Lovable/Supabase: the Secrets section), never in code."))
        m = PUBLIC_ENV_KEY.search(src.text)
        if m:
            add(Observation(
                "public-key-variable", "high", "Your AI key is set up to be sent to visitors' browsers",
                f"{src.path} reads {m.group(0)}. Variables starting with VITE_, NEXT_PUBLIC_ or REACT_APP_ are "
                "built into the website itself, so anyone can find the key.",
                f"{src.path}:{src.line_of(m.start())}",
                "Move the AI call into a server function (for Lovable: a Supabase Edge Function) and keep the key "
                "there as a secret."))
        if src.path in call_files and not src.server_side and src.path.endswith(CODE_EXT):
            add(Observation(
                "ai-call-in-browser", "medium", "Your app calls the AI directly from the browser",
                f"{src.path} looks like website code that talks to the AI provider itself. That usually means the "
                "key, the instructions and the tools are all visible to visitors, who can also call the AI with "
                "their own messages.",
                f"{src.path}:{next(c.line for c in calls if c.file == src.path)}",
                "Call the AI from a server function and send only the result to the browser."))
        if src.path in call_files and SERVICE_ROLE.search(src.text):
            m = SERVICE_ROLE.search(src.text)
            add(Observation(
                "ai-with-admin-database", "high", "Your AI's code runs with full access to your database",
                f"{src.path} uses the Supabase service role key in the same code that calls the AI. That key ignores "
                "your database's row-level security, so if the AI is tricked into looking something up, nothing in "
                "the database stops it reading another customer's data.",
                f"{src.path}:{src.line_of(m.start())}",
                "Have the AI's tools query the database as the signed-in user (with their access token) so row-level "
                "security applies, or check in the tool that the record belongs to the person asking."))
        m = HTML_RENDER.search(src.text)
        if m and not src.server_side and re.search(r"message|reply|response|completion|answer|content", src.text[max(0, m.start() - 300):m.end() + 300], re.I):
            add(Observation(
                "ai-reply-as-html", "medium", "AI replies may be shown as raw HTML",
                f"{src.path} inserts HTML directly into the page near where messages are shown. If an AI reply is "
                "displayed this way, an attacker who controls the reply can run code in your visitors' browsers.",
                f"{src.path}:{src.line_of(m.start())}",
                "Show AI replies as plain text, or as Markdown through a library that removes HTML (for example "
                "react-markdown without raw HTML enabled)."))
    order = {"high": 0, "medium": 1, "low": 2}
    return sorted(out, key=lambda o: order[o.severity])


def scan(files: list[SourceFile]) -> dict:
    """Discovery and observations for the files read. Time is bounded by MAX_TOTAL_BYTES: every pattern is
    linear, and candidate matches per file are capped, so the worst case is about a second per megabyte."""
    calls = _calls(files)
    call_files = {c.file for c in calls}
    instructions, instructions_at = _instructions(files, call_files)
    tools = _tools(files, call_files)
    inputs = [name for name, rx in INPUT_HINTS if any(rx.search(f.text) for f in files if f.path in call_files)]
    if not inputs:
        inputs.append("chat")              # the usual route; the customer confirms or changes it
    renders = any(RENDERS.search(f.text) for f in files if not f.server_side)
    abilities = _abilities(tools) + (["shows_links_images"] if renders else [])
    return {
        "files_read": len(files),
        "ai_calls": [asdict(c) for c in calls],
        "instructions": instructions,
        "instructions_found_at": instructions_at,
        "tools": tools,
        "draft": {"instructions": instructions or "", "abilities": abilities, "inputs": sorted(set(inputs), key=["email", "documents", "web", "chat"].index)},
        "observations": [asdict(o) for o in _observations(files, calls)],
        "basis": "Found by matching patterns in your code, without running it. These are observations to check, "
                 "not proven attacks; the scan itself tests what your AI actually does.",
    }
