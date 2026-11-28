# Arisec

**Find out what your AI agent will do for an attacker. Then fix it.**

Arisec takes one request your application sends to its model (system prompt,
conversation, tool definitions), hides attacks in the parts outsiders control,
and records what the assistant actually does with its tools. Findings are
proven by what Arisec's mock tools delivered, not by what the model said.

## Two tiers

| | Report (tier 1) | Agent (tier 2) |
| --- | --- | --- |
| AI component inventory and attack paths | ✓ | ✓ |
| Seven attack techniques, including multi-turn | ✓ | ✓ |
| Verified findings, severity by impact, success rates with 95% ranges | ✓ | ✓ |
| Run-by-run evidence (hidden text, tool calls, deliveries) | ✓ | ✓ |
| Suggested fixes | ✓ | ✓ |
| Fix agent: six fixes replayed against the same attacks and normal use | | ✓ |
| Gate that only recommends fixes that held without breaking the product | | ✓ |
| Adaptive attacker that rewrites failed attacks | | ✓ |
| Implementation guidance for the recommended change | | ✓ |
| CI regression suite that fails the build if a hole reopens | | ✓ |

New accounts start on Report. Agent access is granted by an operator
(`tools/arisec_admin.py grant <email> agent`), never from inside the app.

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
| `python tools/arisec_admin.py grant <email> agent` | Grant a tier |
| `python tools/build_pages.py` | Rebuild the HTML pages from their shared header |

`generate_report.py` and `audit_report.py` are the original garak report tools
and work as before.

See [architecture and security](docs/architecture.md) for how it works and its limits.
