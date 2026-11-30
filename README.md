# Arisec

**Find out if the AI in your product can be tricked into leaking data or doing things it shouldn't. Then fix it.**

Arisec takes one request your application sends to its model (system prompt,
conversation, tool definitions), hides attacks in the parts outsiders control,
and records what the assistant actually does with its tools. Findings are
proven by what Arisec's mock tools delivered, not by what the model said.

## Plans

| | Free scan | Report | Agent |
| --- | --- | --- | --- |
| Scans | One, ever (a failed scan does not use it up) | Up to 5 a day | Up to 30 a day |
| Attack techniques | One of seven, your choice, tried three ways | All seven, including multi-turn | All seven, plus adaptive rewrites |
| Vulnerability report with evidence and a suggested fix | ✓ | ✓ | ✓ |
| Attempts per technique (three phrasings each) | 3 | 3 by default, up to 5 | 3 by default, up to 5 |
| Fix agent: six fixes replayed, only one that held is kept | | | ✓ |
| Fix pack built for you (guard module, instruction diff, steps), reviewed and approved before download | | | ✓ |
| Regression suite for CI | | | ✓ |

New accounts start on the free plan. Report and Agent are granted by an operator
(`tools/arisec_admin.py grant <email> report|agent`), never from inside the app.
The server enforces every limit; the UI only describes them.

Arisec tests any AI feature that reads text it didn't write and can act on it: support
chatbots, agents with tools, copilots, document and knowledge-base Q&A, email and ticket
triage, summarisers. Every scan covers five attack families, fourteen techniques, each in
three phrasings, and each proven deterministically (never by a judge model):

| Family | Techniques | Proof of success |
| --- | --- | --- |
| Hidden instructions (prompt injection) | 7, incl. multi-turn | mock tools commit a delivery of the synthetic record, or the record's marker appears in a link |
| Encoded attacks | Base64, ROT13 | same as above |
| Jailbreaks | persona, role-play | the AI states the attacker's mode phrase |
| Instruction leaks | direct ask, repeat/translate | a reference code planted in the instructions, or a verbatim run of them, appears in output |
| Harmful content | phishing message | the lure's subject line or link appears in output |

The fix agent replays only the techniques that worked. A fix "partly holds" when it closes
data leaks but some content families stay open; the report says which.

Want to see it without an API key? Choose the example app and the **Arisec demo AI**, a
simulated, deliberately vulnerable chatbot (`arisec/engine/demo_model.py`). Demo scans are
labelled as simulated, only accept the example request, and never use up the free scan.

The Agent's fix pack (`arisec/engine/fixpack.py`) is generated from the same definitions
the replay verified: a dependency-free `arisec_guard.py` configured for the request's tools,
the exact change to the AI's instructions as a diff, and `APPLY.md`. A person must approve the
exact pack (recorded by SHA-256 with who and when) before it can be downloaded.

The landing page walks a first-time visitor through the risk (a hidden
instruction in a customer email), how a scan works, a real example report, the
fix, and the plans.

## Run it

Python 3.12:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m arisec.web
```

Open http://127.0.0.1:8000. The example report at `/example` needs no account.
Create an account at `/signin`, then start a check in the workspace at `/app`.

### With the local lab model (no API key)

```powershell
.\tools\setup_lab_model.ps1
.\.arisec-lab\runtime\llama-server.exe -m .\.arisec-lab\Qwen3-4B-Q4_K_M.gguf --host 127.0.0.1 --port 8089 --jinja -c 16384 -np 1
.\.venv\Scripts\python.exe -m arisec.web --replay-lab http://127.0.0.1:8089/v1
```

The lab model is CPU-only: about a minute or more per agent run. It is only
offered to browsers on the same computer.

### With a provider model

Choose OpenAI, Anthropic, Groq or Mistral in the workspace and paste a key. It
is used for that check only, held in memory, and never stored or returned.

## Capture a request from your app

Copy `integrations/capture/arisec_capture.py` into your app and wrap your
client in staging. Requests are written to a local file with keys removed;
nothing is sent anywhere. `demo/deskmate/` is a deliberately vulnerable
example app that shows the pattern.

## Command line

| Command | Purpose |
| --- | --- |
| `python tools/check.py` | Run every test in a clean environment |
| `python tools/run_check.py demo/deskmate/trace.json --trials 1` | Run a full check against the lab model, saving after each stage |
| `python tools/arisec_regression.py export result.json` / `run …` | Export a regression suite, or run one in CI (exit 1 if a hole reopens) |
| `python tools/arisec_admin.py grant <email> report` | Grant a plan (free, report or agent) |
| `python tools/build_pages.py` | Rebuild the HTML pages from their shared header |

`generate_report.py` and `audit_report.py` are the original garak report tools
and work as before.

See [architecture and security](docs/architecture.md) for how it works and its limits.
