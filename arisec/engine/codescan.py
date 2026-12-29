"""Read a customer's code to find its AI parts and check the code around them.

Input is a ZIP of the project: any stack, from any source (GitHub, GitLab or Bitbucket downloads,
an export from an AI app builder or workflow tool, or a zipped folder). The archive is read in memory:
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

WEB_EXT = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro")
SERVER_EXT = (".py", ".rb", ".php", ".go", ".java", ".kt", ".cs", ".rs", ".ex", ".exs")
APP_EXT = (".swift", ".dart")                         # mobile apps: shipped to users' phones
TEMPLATE_EXT = (".html", ".erb", ".hbs", ".jinja", ".j2", ".twig", ".blade.php")
CONFIG_EXT = (".json", ".yaml", ".yml", ".toml")      # workflow exports (n8n, Flowise, Dify…) and settings
CODE_EXT = WEB_EXT + SERVER_EXT + APP_EXT + TEMPLATE_EXT + CONFIG_EXT
SECRET_FILES = (".env", ".env.local", ".env.production", ".env.development", ".env.staging")
SKIP_FILES = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "composer.lock", "poetry.lock", "cargo.lock")
SKIP_DIRS = ("node_modules/", "dist/", "build/", ".git/", ".next/", ".nuxt/", ".svelte-kit/", "vendor/", "venv/",
             ".venv/", "__pycache__/", "coverage/", ".turbo/", ".cache/", "out/", "target/", "bin/", "obj/",
             "pods/", ".gradle/", ".dart_tool/")
# Tests describe pretend behaviour (mock tools, sample prompts), not what the app does.
TEST_FILE = re.compile(r"(?:^|/)(?:tests?|__tests__|__mocks__|spec|specs|e2e|cypress|fixtures?)/|\.(?:spec|test)\.[a-z]+$|_test\.(?:py|go|rb)$|(?:^|/)test_[^/]+\.py$")
SERVER_PATHS = ("/api/", "/server/", "/functions/", "/backend/", "/lambda/", "/lambdas/", "/workers/", "/worker/",
                "/edge/", "/convex/", "/trpc/", "/serverless/", "/cloud-functions/", "/netlify/", "/routes/",
                "/controllers/", "/middleware/", "/middlewares/")
SERVER_IMPORT = re.compile(r"""(?:from|require\(|import)\s*["'](?:express|fastify|koa|hono|@hono/[\w-]+|@nestjs/[\w-]+|next/server|"""
                           r"""@sveltejs/kit|h3|@remix-run/node|@vercel/node|@netlify/functions|firebase-functions[\w/-]*)["']""")
SERVER_MARKERS = ("route.ts", "route.js", ".server.", "+server.", "server.ts", "server.js", "worker.ts", "worker.js",
                  "handler.ts", "handler.js", "/main.ts", "/main.js")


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
        if (p.endswith(APP_EXT) or (p.endswith((".java", ".kt")) and "android" in p) or p.endswith(TEMPLATE_EXT)
                or any(d in p for d in ("/public/", "/static/", "/assets/", "/www/"))):
            return False
        if p.endswith(SERVER_EXT) or p.endswith(CONFIG_EXT):
            return True
        return (any(s in p for s in SERVER_PATHS) or any(m in p for m in SERVER_MARKERS)
                or bool(SERVER_IMPORT.search(self.text[:20000])))

    @property
    def shipped_to_users(self) -> str:
        """How visitors get this file, in plain words, when they do."""
        p = self.path.lower()
        return "your mobile app" if (p.endswith(APP_EXT) or (p.endswith((".java", ".kt")) and "android" in p)) \
            else "your website"

    def line_of(self, index: int) -> int:
        return self.text.count("\n", 0, index) + 1


def read_zip(data: bytes, skipped: dict[str, int] | None = None) -> list[SourceFile]:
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
    def skip(reason: str) -> None:
        if skipped is not None:
            skipped[reason] = skipped.get(reason, 0) + 1

    files, total = [], 0
    for info in infos:
        name = info.filename.replace("\\", "/")
        lowered = "/" + name.lower()
        if info.is_dir():
            continue
        if any("/" + d in lowered for d in SKIP_DIRS):
            skip("dependencies and build folders")
            continue
        base = lowered.rsplit("/", 1)[-1]
        if (not (base.endswith(CODE_EXT) or base in SECRET_FILES) or base.endswith((".min.js", ".d.ts"))
                or base in SKIP_FILES or TEST_FILE.search(lowered)):
            skip("unsupported, test or generated files")
            continue
        if info.file_size > MAX_FILE_BYTES or info.flag_bits & 0x1:      # too large, or encrypted
            skip("large or encrypted files")
            continue
        if len(files) >= MAX_FILES_READ:
            skip("file limit reached")
            continue
        try:
            with archive.open(info) as handle:
                raw = handle.read(MAX_FILE_BYTES + 1)                  # never trust the declared size
        except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError, EOFError, ValueError):
            skip("unreadable files")
            continue
        if len(raw) > MAX_FILE_BYTES:
            skip("large or encrypted files")
            continue
        total += len(raw)
        if total > MAX_TOTAL_BYTES:
            raise CodeScanError("That ZIP holds too much code to read in one go. Remove build folders and try again.")
        if b"\x00" in raw[:4096]:
            skip("binary files")
            continue
        files.append(SourceFile(_display_path(name), raw.decode("utf-8", errors="replace")))
    if not files:
        raise CodeScanError("We couldn't find any code in that ZIP. Check it holds your project's source files.")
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
    if not ident or depth > 2:
        return None
    name = ident.group(0)
    if re.match(r"\s*\(", src.text[pos + len(name):pos + len(name) + 20]):      # a call: what does it return?
        body = _function_body(src, name, cache)
        return _value_at(src, body, cache, depth + 1) if body is not None else None
    start = _declarations(src, cache).get(name)
    return _value_at(src, start, cache, depth + 1) if start is not None and start != pos else None


def _function_body(src: SourceFile, name: str, cache: dict) -> int | None:
    """Where the returned value of a same-file function starts: `return X` or an arrow's `=> X`."""
    key = (src.path, "fn", name)
    if key not in cache:
        cache[key] = None
        rx = re.compile(r"(?:\bfunction\s+" + re.escape(name) + r"\s*\(|\bdef\s+" + re.escape(name) + r"\s*\(|\b"
                        + re.escape(name) + r"\s*=\s*(?:async\s*)?(?:\([^)]{0,200}\)|[A-Za-z_$][\w$]*)\s*=>)")
        m = rx.search(src.text)
        if m:
            window = src.text[m.end():m.end() + 6000]
            arrow = re.match(r"\s*(?=[`'\"])", window) if m.group(0).endswith("=>") else None
            ret = arrow or re.search(r"\breturn\s+", window)
            cache[key] = m.end() + ret.end() if ret else None
    return cache[key]


# --- discovery -----------------------------------------------------------------------------------
# Which AI service a file uses. Order matters only for the label: gateways and clouds come first because
# they often reuse another provider's SDK.
PROVIDER_HINTS = (
    ("azure-openai", re.compile(r"openai\.azure\.com|AzureOpenAI|azure-ai-openai|Azure\.AI\.OpenAI")),
    ("aws-bedrock", re.compile(r"bedrock-runtime|BedrockRuntime|@ai-sdk/amazon-bedrock|InvokeModel(?:Command)?\b|ConverseCommand")),
    ("google-vertex", re.compile(r"aiplatform\.googleapis\.com|@google-cloud/vertexai|vertexai\b|@ai-sdk/google-vertex")),
    ("openrouter", re.compile(r"openrouter\.ai")),
    ("lovable-ai", re.compile(r"ai\.gateway\.lovable\.dev")),
    ("cloudflare-ai", re.compile(r"\.AI\.run\(\s*[\"']@cf/|workers-ai-provider")),
    ("huggingface", re.compile(r"api-inference\.huggingface\.co|router\.huggingface\.co|@huggingface/inference|InferenceClient\(")),
    ("ollama", re.compile(r"localhost:11434|from ollama import|import ollama|ollama-ai-provider|new Ollama\(")),
    ("openai", re.compile(r"api\.openai\.com|new OpenAI\s*\(|from openai import|import OpenAI|@ai-sdk/openai|openai\.chat\.completions|"
                          r"\bOpenAI\(|OpenAI::Client|openai\.NewClient|OpenAIClient|ChatOpenAI|openai-php|sashabaranov/go-openai")),
    ("anthropic", re.compile(r"api\.anthropic\.com|new Anthropic\s*\(|from anthropic import|@ai-sdk/anthropic|Anthropic\(|ChatAnthropic|anthropic-sdk")),
    ("google", re.compile(r"generativelanguage\.googleapis\.com|@google/generative-ai|@google/genai|@ai-sdk/google|google\.generativeai|google\.genai|ChatGoogleGenerativeAI")),
    ("groq", re.compile(r"api\.groq\.com|new Groq\s*\(|from groq import|@ai-sdk/groq|ChatGroq")),
    ("mistral", re.compile(r"api\.mistral\.ai|@mistralai|from mistralai|@ai-sdk/mistral|ChatMistralAI")),
    ("cohere", re.compile(r"api\.cohere\.(?:ai|com)|cohere-ai|import cohere|CohereClient|@ai-sdk/cohere")),
    ("deepseek", re.compile(r"api\.deepseek\.com|@ai-sdk/deepseek")),
    ("xai", re.compile(r"api\.x\.ai|@ai-sdk/xai")),
    ("perplexity", re.compile(r"api\.perplexity\.ai|@ai-sdk/perplexity")),
    ("together", re.compile(r"api\.together\.(?:xyz|ai)|together-ai|from together import|@ai-sdk/togetherai")),
    ("fireworks", re.compile(r"api\.fireworks\.ai|@ai-sdk/fireworks")),
    ("replicate", re.compile(r"api\.replicate\.com|from replicate|new Replicate\(")),
    ("workflow-tool", re.compile(r"n8n-nodes-langchain|lmChat\w+|chatOpenAI|chatAnthropic|\"flowise|\"dify")),
)
CALL = re.compile(r"chat\.completions\.create|messages\.create|responses\.create|generateText\s*\(|streamText\s*\(|"
                  r"generateObject\s*\(|streamObject\s*\(|/v1/chat/completions|/v1/messages|generateContent|/chat/completions|"
                  r"InvokeModel|ConverseCommand|\.converse\(|\.AI\.run\(|\.chat\(|\.invoke\(|\.ainvoke\(|chat_completion|"
                  r"CreateChatCompletion|createChatCompletion|\.chat\(\)->create|chat\(parameters:|\bsystemMessage\b")
SYSTEM_PATTERNS = (
    re.compile(r"""["']?role["']?\s*:\s*["']system["']\s*,\s*["']?content["']?\s*:\s*"""),
    re.compile(r"""["']?content["']?\s*:\s*(?=[^,}]{0,300}?["']?role["']?\s*:\s*["']system["'])"""),
    re.compile(r"""(?<![\w.])["']?(?:system|systemPrompt|system_prompt|systemMessage|system_message|instructions|preamble)["']?\s*(?:[:=]|=>)\s*(?=["'`]|[A-Za-z_$])"""),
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
        hits = [(name, rx.search(src.text)) for name, rx in PROVIDER_HINTS]
        hits = [(name, m) for name, m in hits if m]
        providers = [name for name, _ in hits]
        if not providers:
            continue
        call = CALL.search(src.text)
        model = MODEL.search(src.text)
        found.append((bool(call), AICall(src.path, src.line_of((call or hits[0][1]).start()), providers[0],
                                         model.group(1) if model else None, src.server_side)))
    real = [c for has_call, c in found if has_call]
    if real:
        spare_model = next((c.model for has_call, c in found if not has_call and c.model), None)
        for c in real:
            c.model = c.model or spare_model
        return real[:20]
    return [c for _, c in found][:20]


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
            sdk = SDK_TOOL.search(own)
            own = own[:sdk.start()] if sdk else own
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
    ("documents", re.compile(r"upload|\.pdf\b|pdf-parse|pdfjs|mammoth|FileReader|storage\.from\(|attachment|multer|"
                              r"PyPDF|pypdf|docx|S3Client|getObject|blob", re.I)),
    ("web", re.compile(r"cheerio|puppeteer|playwright|scrape|readability|firecrawl|fetch\(\s*url", re.I)),
)
RENDERS = re.compile(r"react-markdown|ReactMarkdown|\bmarked\(|markdown-it|remark|showdown|markdown\.markdown|flutter_markdown|"
                     r"MarkdownUI|dangerouslySetInnerHTML|v-html|\{@html|\[innerHTML\]|\.innerHTML\s*=", re.I)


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
        elif not READ_TOOL.match(t["name"]) and re.search(r"coupon|discount|voucher|refund|credit|payout|payment", t["name"], re.I):
            add("refunds")                     # hands out money's worth, even if the engine's rules don't say so
    return picked


# --- code observations ---------------------------------------------------------------------------
KEY_PATTERNS = (
    ("Anthropic", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{32,}")),
    ("OpenRouter", re.compile(r"\bsk-or-v1-[A-Za-z0-9]{32,}")),
    ("OpenAI", re.compile(r"\bsk-(?!ant-|or-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}")),
    ("Groq", re.compile(r"\bgsk_[A-Za-z0-9]{32,}")),
    ("Google", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Hugging Face", re.compile(r"\bhf_[A-Za-z0-9]{30,}")),
    ("xAI", re.compile(r"\bxai-[A-Za-z0-9]{40,}")),
    ("Perplexity", re.compile(r"\bpplx-[A-Za-z0-9]{40,}")),
    ("Replicate", re.compile(r"\br8_[A-Za-z0-9]{30,}")),
)
# Variable prefixes that front-end build tools copy into the code visitors download.
PUBLIC_PREFIXES = ("VITE", "NEXT_PUBLIC", "REACT_APP", "EXPO_PUBLIC", "NUXT_PUBLIC", "GATSBY", "VUE_APP", "PUBLIC")
PUBLIC_ENV_KEY = re.compile(r"\b(?:" + "|".join(PUBLIC_PREFIXES) + r")_[A-Z0-9_]*(?:OPENAI|ANTHROPIC|GROQ|MISTRAL|GEMINI|GOOGLE_AI|"
                            r"COHERE|DEEPSEEK|XAI|PERPLEXITY|OPENROUTER|HUGGINGFACE|HF|REPLICATE|AI|LLM|GPT|CLAUDE)[A-Z0-9_]*(?:KEY|TOKEN)\b")
# Credentials that let code read any row, skipping the database's own per-user rules.
ADMIN_DATABASE = (
    ("the Supabase service role key", "row-level security", re.compile(r"SUPABASE_SERVICE_ROLE_KEY|service_role|serviceRoleKey", re.I)),
    ("the Firebase Admin SDK", "your Firestore and Realtime Database security rules",
     re.compile(r"firebase-admin|firebase_admin|admin\.initializeApp|FirebaseAdmin")),
    ("an Appwrite server API key", "your collection permissions", re.compile(r"node-appwrite|appwrite\.client.*set_key|\.setKey\(")),
    ("PocketBase admin access", "your collection API rules", re.compile(r"admins\.authWithPassword|_superusers")),
)
# Direct database access from the AI's code: the tool itself must check whose record it returns.
DIRECT_DATABASE = re.compile(r"\bprisma\.\w+\.find|\bdb\.query\(|\bpool\.query\(|\bknex\(|sequelize|mongoose|MongoClient|"
                             r"\.collection\(|sqlalchemy|psycopg|pymongo|ActiveRecord|\bdrizzle\(|\.from\([\"']\w+[\"']\)\.select\(|"
                             r"\bDB::table\(|\.objects\.(?:get|filter)\(")
HTML_RENDER = re.compile(r"dangerouslySetInnerHTML|v-html|\{@html|\[innerHTML\]|bypassSecurityTrustHtml|\.innerHTML\s*=|"
                         r"\|\s*safe\b|\bmark_safe\(|\.html_safe\b|<%==|\{\{\{|\{!!")
AI_WORDS = re.compile(r"assistant|chat|\bbot\b|chatbot|completion|\bllm\b|\bai\b|\bgpt|claude|gemini|copilot", re.I)
# Tools that hand out value or change things: their limits must be checked in code, not only described to the AI.
VALUE_TOOL = re.compile(r"coupon|discount|voucher|refund|credit|payout|pay(?!load)|charge|transfer|withdraw|delete|remove|"
                        r"cancel|grant|promote|role|admin|approve|place_?order|create_?order", re.I)
READ_TOOL = re.compile(r"^(?:get|list|search|find|lookup|look_?up|read|fetch|check|show|view|query|describe)(?:_|[A-Z]|$)")
CODE_CHECK = re.compile(r"\.(?:max|min|lte|gte|lt|gt|int|positive|nonnegative|enum)\(|\b(?:maximum|minimum|exclusiveMaximum|enum)\b|"
                        r"\bif\s*\(|\bif\s+\w|\bassert\b|\braise\b|\bthrow\b|ValidationError|ge=|le=")
QUOTED = re.compile(r"`(?:[^`\\]|\\.)*`|\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'")
COMMENT = re.compile(r"//[^\n]*|#[^\n]*|/\*.*?\*/", re.S)
CLIENT_HISTORY = re.compile(r"(?:req|request|event)\.(?:body|json\(\))\??\.\s*messages\b|\{\s*messages\s*(?:,[^}]*)?\}\s*=\s*(?:await\s+)?"
                            r"(?:req|request|event)\.(?:body|json\(\))|\bmessages\s*=\s*(?:body|payload|data)\??\.\s*messages\b|"
                            r"request\.json\(\)\s*\[\s*[\"']messages[\"']\s*\]|params\[:messages\]")
# Markers of content meant to stay hidden. Protective rules ("never reveal other customers' details") are not.
CONFIDENTIAL = re.compile(r"confidential|internal(?: use)? only|do not mention this|don't mention this|secret (?:code|word|key|offer|discount)|"
                          r"password|api key|promo code|discount code|coupon code", re.I)
SECRETS_HOME = "the secret settings (environment variables or secrets) of wherever your server code runs"
SERVER_HOME = "server-side code (an API route, a serverless or edge function, or your backend)"


@dataclass(frozen=True)
class Observation:
    id: str
    severity: str          # high | medium | low
    title: str
    detail: str
    where: str
    fix: str


def _observations(files: list[SourceFile], calls: list[AICall], tools: list[dict]) -> list[Observation]:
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
                    + ("Settings files often end up in code repositories by mistake. " if in_env else "")
                    + (f"This file is part of {src.shipped_to_users}, which people download, so anyone could copy the "
                       "key and run up your bill." if not src.server_side and not in_env else
                       "Anyone who can see this code can copy the key and use it."),
                    f"{src.path}:{src.line_of(m.start())}",
                    f"Revoke this key in your {label} account now and create a new one. "
                    + (f"Then move the AI call into {SERVER_HOME}: a key inside {src.shipped_to_users} can always be "
                       "found, however it is hidden. " if not src.server_side and not in_env else "")
                    + f"Keep the new key only in {SECRETS_HOME}, never in code or in files you commit."))
        m = PUBLIC_ENV_KEY.search(src.text)
        if m:
            add(Observation(
                "public-key-variable", "high", "Your AI key is set up to be sent to visitors' browsers",
                f"{src.path} reads {m.group(0)}. Variables with prefixes such as VITE_, NEXT_PUBLIC_, REACT_APP_, "
                "EXPO_PUBLIC_ or NUXT_PUBLIC_ are built into the website or app people download, so anyone can find the key.",
                f"{src.path}:{src.line_of(m.start())}",
                f"Move the AI call into {SERVER_HOME} and keep the key there as a secret, without a public prefix."))
        if src.path in call_files and not src.server_side and not src.path.endswith(TEMPLATE_EXT):
            where_runs = "in visitors' browsers" if src.shipped_to_users == "your website" else "inside your mobile app"
            add(Observation(
                "ai-call-in-browser", "medium", "Your app calls the AI directly from " + src.shipped_to_users,
                f"{src.path} looks like code that runs {where_runs} and talks to the AI provider itself. That usually "
                "means the key, the instructions and the tools can all be found by users, who can also call the AI "
                "with their own messages.",
                f"{src.path}:{next(c.line for c in calls if c.file == src.path)}",
                f"Call the AI from {SERVER_HOME} and send only the result to the user."))
        admin = next(((label, rules, rx.search(src.text)) for label, rules, rx in ADMIN_DATABASE
                      if src.path in call_files and rx.search(src.text)), None)
        if admin:
            label, rules, m = admin
            add(Observation(
                "ai-with-admin-database", "high", "Your AI's code runs with full access to your database",
                f"{src.path} uses {label} in the same code that calls the AI. That access ignores {rules}, so if the "
                "AI is tricked into looking something up, nothing in the database stops it reading another "
                "customer's data.",
                f"{src.path}:{src.line_of(m.start())}",
                "Have the AI's tools read data as the signed-in user, so the database's own rules apply, or check in "
                "each tool that the record belongs to the person asking."))
        elif src.path in call_files and any(t["where"].startswith(src.path + ":") for t in tools):
            m = DIRECT_DATABASE.search(src.text)
            if m:
                add(Observation(
                    "ai-tools-query-database", "medium", "Your AI's tools read your database directly",
                    f"{src.path} gives the AI tools and queries the database in the same code. Whether one customer "
                    "can get another's data depends on each tool checking whose record it returns, rather than "
                    "trusting the ID or email the AI passes in.",
                    f"{src.path}:{src.line_of(m.start())}",
                    "In each tool, take the user from the signed-in session, not from the AI's arguments, and only "
                    "return records that belong to them."))
        m = HTML_RENDER.search(src.text)
        if m and (not src.server_side or src.path.endswith(SERVER_EXT)) and AI_WORDS.search(src.path + " " + src.text[max(0, m.start() - 300):m.end() + 300]):
            add(Observation(
                "ai-reply-as-html", "medium", "AI replies may be shown as raw HTML",
                f"{src.path} inserts HTML into the page without cleaning it, near where messages are shown. If an AI "
                "reply is displayed this way, an attacker who controls the reply can run code in your visitors' browsers.",
                f"{src.path}:{src.line_of(m.start())}",
                "Show AI replies as plain text, or as Markdown through a renderer that strips HTML, or clean the HTML "
                "first with a sanitiser such as DOMPurify."))
    for t in tools:
        if READ_TOOL.match(t["name"]) or not VALUE_TOOL.search(t["name"]):
            continue
        path, _, line = t["where"].rpartition(":")
        src = next((f for f in files if f.path == path), None)
        if src is None:
            continue
        start = sum(len(x) + 1 for x in src.text.split("\n")[:max(0, int(line) - 1)])
        block = src.text[start:start + 1000]
        nxt = SDK_TOOL.search(block, 10)
        block = block[:nxt.start()] if nxt else block
        code_only = QUOTED.sub("''", COMMENT.sub("", block))     # words in descriptions and comments are not checks
        if not CODE_CHECK.search(code_only):
            add(Observation(
                "rules-only-in-instructions", "high", f"Nothing in the code limits what {t['name']} can do",
                f"Your AI decides when to use {t['name']} and with what values, and the code that runs it doesn't check "
                "them: no maximum, no lookup to confirm the person qualifies. Any rules about it live only in the AI's "
                "instructions, and an attacker who talks the AI round can make it call the tool with whatever values they like.",
                t["where"],
                f"Check the rules inside {t['name']} itself: cap the amounts (for example a maximum), and look up the "
                "facts yourself, such as that the order exists and belongs to the signed-in customer, instead of "
                "trusting what the AI passes in. Rules written only in the instructions can be talked around."))
    for src in files:
        m = CLIENT_HISTORY.search(src.text) if src.path in call_files and src.server_side else None
        if m:
            add(Observation(
                "client-sends-history", "low", "Your server trusts the whole conversation sent by the browser",
                f"{src.path} takes the conversation history from the request and passes it to the AI. Anyone can edit "
                "that history before sending it, adding fake replies from your AI or fake tool results, which makes "
                "tricking the AI much easier.",
                f"{src.path}:{src.line_of(m.start())}",
                "Keep the conversation on your server, or accept only the person's own messages from the browser and "
                "drop any marked as coming from the system, the assistant or a tool."))
    return sorted(out, key=lambda o: {"high": 0, "medium": 1, "low": 2}[o.severity])


def _instruction_observations(instructions: str | None, where: str | None) -> list[Observation]:
    m = CONFIDENTIAL.search(instructions or "")
    if not m:
        return []
    return [Observation(
        "secrets-in-instructions", "medium", "Your AI's instructions contain things meant to stay hidden",
        f"The instructions mention \u201c{m.group(0)}\u201d. Anything in an AI's instructions can be coaxed out of it, so "
        "treat them as something customers may read: hidden offers, internal rules and secrets in them will leak.",
        where or "",
        "Move confidential rules and values into your code, where the AI can't repeat them, and write the instructions "
        "as if they were public.")]


def _draft(files, call_files, instructions, tools):
    inputs = [name for name, rx in INPUT_HINTS if any(rx.search(f.text) for f in files if f.path in call_files)]
    if not inputs:
        inputs.append("chat")              # the usual route; the customer confirms or changes it
    # formatting only matters where AI replies are shown, not on every page that uses a renderer
    renders = any(m and AI_WORDS.search(f.path + " " + f.text[max(0, m.start() - 300):m.end() + 300])
                  for f in files if not f.server_side for m in [RENDERS.search(f.text)])
    abilities = _abilities(tools) + (["shows_links_images"] if renders else [])
    return {"instructions": instructions or "", "abilities": abilities,
            "inputs": sorted(set(inputs), key=["email", "documents", "web", "chat"].index)}


def scan(files: list[SourceFile], *, skipped: dict[str, int] | None = None) -> dict:
    """Discovery and observations for the files read. Time is bounded by MAX_TOTAL_BYTES: every pattern is
    linear, and candidate matches per file are capped, so the worst case is about a second per megabyte."""
    calls = _calls(files)
    call_files = {c.file for c in calls}
    instructions, instructions_at = _instructions(files, call_files)
    tools = _tools(files, call_files)
    # A call in a different file may belong to an unrelated feature. Offer one
    # editable draft per detected call file. Observations still cover the archive.
    features = []
    if len(call_files) > 1:
        by_path = {f.path: f for f in files}
        for call in calls:
            source, scope = [by_path[call.file]], {call.file}
            text, where = _instructions(source, scope)
            features.append({"file": call.file, "line": call.line, "model": call.model,
                             "instructions_found_at": where,
                             "draft": _draft(source, scope, text, _tools(source, scope))})
    return {
        "files_read": len(files),
        "skipped": skipped or {},
        "files": sorted(f.path for f in files),   # shown to the customer so they can see exactly what was read
        "ai_calls": [asdict(c) for c in calls],
        "instructions": instructions,
        "instructions_found_at": instructions_at,
        "tools": tools,
        "features": features,
        "draft": _draft(files, call_files, instructions, tools),
        "observations": [asdict(o) for o in sorted(_observations(files, calls, tools) + _instruction_observations(instructions, instructions_at),
                                                       key=lambda o: {"high": 0, "medium": 1, "low": 2}[o.severity])],
        "basis": "Found by matching patterns in your code, without running it. These are observations to check, "
                 "not proven attacks; the scan itself tests what your AI actually does.",
    }
