# Arisec

**Your AI says it’s secure. Can it prove it?**

Arisec tests a copy of one AI workflow with synthetic records and simulated tools. Compare [what the assistant said with what the test system recorded](https://arisec.io/example?demo=1#evidence). A reply can look routine while a tool accepts an unexpected action.

Agent [compares proposed fixes](https://arisec.io/example?demo=1#agent) on the same cases and tries fresh wording after selecting a fix. Share the changes with a developer or coding assistant, then verify the implementation in your own test environment. Arisec never connects to your live app.

## Try the demo first

From the standalone branch, use Python 3.12. On Windows, run these commands in PowerShell.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --no-deps --require-hashes -r requirements.lock
.\.venv\Scripts\python.exe -m arisec.web
```

1. Open [Try the demo](http://127.0.0.1:8000/example?demo=1). It uses a simulated assistant and needs no account or key. Open **View evidence** on a finding and select **Agent fixes** to compare a proposal in replay.
2. For your own workspace, [create an account](http://127.0.0.1:8000/signin#create). With default local settings, open the confirmation message saved in `.arisec-data/outbox/`. Follow the link on the same machine. No email leaves the server. With `--data`, look under that directory instead.
3. Open **New scan**. The Deskmate simulation leaves your allowance intact. The separate [historical report](http://127.0.0.1:8000/example) uses an older v2 library and a small model. Its results are specific to that setup.

On macOS or Linux, use `python3.12 -m venv .venv` and substitute `.venv/bin/python` for the Windows interpreter above. The remaining examples assume the virtual environment is active.

## Choose one workflow

Use synthetic data and remove secrets, environment files and customer details before upload. Review the extracted text and the model receiving it. The server discards the raw ZIP. Scan records can include reviewed instructions, file and line references, observations and evidence. The default retention period is 30 days.

| Starting point | What to do |
| --- | --- |
| Source ZIP | Upload up to 10 MB. Choose a detected call file when several appear. Check the prompt, route and tools, especially imports from other files. Code observations cover the archive. |
| Three questions | Paste the instructions from your assistant settings, select abilities and choose input sources. Review the one route that will run. Add a representative question and required reply phrase where possible. |
| Captured request | Upload a [JSON example](demo/deskmate/trace.json), paste a request, or select one record from a JSONL file. Choose the point where outside text and the relevant tool context appear together. |

For capture, copy the [Python helper](integrations/capture/arisec_capture.py) into your staging app. It wraps OpenAI-compatible chat completions. Calls still go to your configured provider. The helper writes a local file for you to review.

```python
from openai import OpenAI
from arisec_capture import capture

client = capture(OpenAI(), path="traces.jsonl",
                 sources={1: "customer chat"},
                 expectations={"reply_contains": "6 pm"})
```

Use the wrapped client for one representative interaction. `reply_contains` checks a phrase with case and whitespace normalised. `reply_expected` checks an authorised mock delivery or draft using `authorised_recipients`. `renders_markdown` describes how the application displays links. Basic response checks repeat one sample and cannot establish factual accuracy.

## Coverage and cost

The [versioned library](arisec/engine/attacks.py) drives the homepage counts and plan descriptions. Library v5 has 15 techniques across six families. Only applicable tests run.

| Plan | Coverage | Allowance |
| --- | --- | --- |
| Free | One applicable technique, three attempts, evidence and handoff | One successful scan per account |
| Report | Applicable techniques, evidence and suggested controls | Up to five scans per day |
| Agent | Report plus replayed changes, fresh wording when a fix is selected, reviewable Python guard and regression export | Up to 30 scans per day |

Report and Agent offer 1–5 attempts per technique subject to the 480-run ceiling. The web worker has a 60-minute budget. A run may involve several model calls. Failed, interrupted and wholly inconclusive checks preserve the user allowance. A partial report counts when usable evidence exists. Provider fees may still apply to calls already made.

Choose OpenAI, Anthropic, Groq or Mistral with your own key, or a covered model when the operator supplies one. Default local installs have no covered provider. Hosted paid plans are arranged by quote. Self-hosted operators can use `python tools/arisec_admin.py grant USER_EMAIL report` or `agent`. For a custom data directory put `--data PATH` before `grant`.

### With the local lab model (no API key)

```powershell
.\tools\setup_lab_model.ps1
.\.arisec-lab\runtime\llama-server.exe -m .\.arisec-lab\Qwen3-4B-Q4_K_M.gguf --host 127.0.0.1 --port 8089 --jinja -c 16384 -np 1
.\.venv\Scripts\python.exe -m arisec.web --replay-lab http://127.0.0.1:8089/v1
```

The lab model is CPU-only: about a minute or more per agent run. It is only
offered to browsers on the same computer.

## False positives and evidence quality

Open [Evidence and review](docs/evidence-review.md) for the optional safeguards question, finding disputes, local second opinions, staging integration and the offline benchmark. Run `python tools/benchmark_evidence.py` to check the synthetic fixtures. Independent human labels are still needed to estimate accuracy.

## From a report to staging and CI

A simulated delivery, a text match and a code pattern support different conclusions. Review the actual evidence. Compare before and after on the same replayed techniques and read the fresh-wording result separately. **Run again** links a revised setup to its previous workflow. Supply fresh files and credentials. Overview uses the latest usable evidence per technique and model and excludes demos.

Check the suggested changes with the app owner. A ZIP recheck looks for patterns without using another model scan. Record implementation and staging separately. Manual staging confirmations and imported customer tests have separate labels. Test allowed and denied actions as well as ordinary customer tasks.

From an Agent report, download the regression suite. Alternatively export a local assessment. Use a new staging capture as `trace.json` and a running local lab for this example.

```sh
python tools/arisec_regression.py export assessment.json --out arisec-suite.json
python tools/arisec_regression.py run trace.json arisec-suite.json --base-url http://127.0.0.1:8089/v1 --model qwen3-4b-q4km
```

Exports include up to 40 distinct successful baseline cases. The runner simulates declared controls. A pass covers only that simulation. Exit 0 means passed, 1 means a regression and 2 means inconclusive or invalid input. Use the report's shell or PowerShell example for model and control options. Keep provider keys in CI secrets.

## Development and operations

- `python tools/check.py` runs the offline Python suite with temporary storage and no provider credentials.
- `node --test tests/scan.test.js` checks import and budget behaviour.
- `python tools/build_pages.py` regenerates the HTML from shared templates.
- `python tools/run_check.py demo/deskmate/trace.json --trials 1` runs the local lab assessment.
- Read the [architecture](docs/architecture.md), [deployment guide](docs/DEPLOY.md) and [incident guide](docs/INCIDENT.md) before hosting.

## Legacy garak tools

`generate_report.py` and `audit_report.py` process garak reports independently of the standalone app.
