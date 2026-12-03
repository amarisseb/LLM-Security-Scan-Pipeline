# Putting Arisec on a domain

This guide covers **stage 1: a public preview**. Visitors can read the landing page and the
example report, create an account and run a full scan of the example app against the
**Arisec demo AI** (a simulated chatbot). Nothing else runs:

- the server never calls a model provider and never receives an API key;
- visitors cannot upload their own request for scanning;
- the local lab model cannot be enabled on a public address.

This is `ARISEC_DEMO_ONLY=1`, which the container image sets by default. Scanning customers'
own AI is stage 2 and needs the work listed at the end first.

## What the image does

| Setting | Value in the image | Why |
| --- | --- | --- |
| `ARISEC_HOST` | `0.0.0.0` | listen inside the container |
| `ARISEC_PORT` | `8000` (or the platform's `PORT`) | |
| `ARISEC_DATA` | `/data` | the only writable place; mount a volume here |
| `ARISEC_DEMO_ONLY` | `1` | public preview only |
| `ARISEC_PUBLIC_ORIGIN` | **you must set it** | e.g. `https://arisec.example`; the app refuses to start on a public address without an `https://` origin. It is used for CSRF checks, `Secure` cookies and HSTS |
| `ARISEC_FORWARDED_ALLOW_IPS` | unset | set to your proxy's address (or `*` only when the container cannot be reached except through the platform's proxy) so rate limits see each visitor, not the proxy |

The container runs as an unprivileged user, has a health check on `/`, and contains only the
`arisec` package and its four pinned dependencies (`requirements.txt`).

## Steps

1. **Pick a host that terminates HTTPS and supports a persistent volume** for one instance,
   for example Fly.io, Render or Railway. Arisec stores accounts in SQLite, so run exactly
   **one instance** with one volume.
2. **Build and deploy the image** from this repository's `Dockerfile`. Mount a volume at
   `/data`. Set `ARISEC_PUBLIC_ORIGIN=https://<your domain>` and
   `ARISEC_FORWARDED_ALLOW_IPS` as above.
3. **Point the domain** at the host (the host's instructions give the DNS records) and wait
   for its HTTPS certificate. Open `https://<your domain>` and check the padlock.
4. **Smoke test** (about five minutes):
   - the home page, `/example` and `/plans` load, with no console errors;
   - sign up, open *New scan*, choose *Use the Deskmate example*, run a free scan with the demo AI;
   - uploading any other request shows the preview message;
   - response headers include `strict-transport-security` and `content-security-policy`.
5. **Back up the database** daily. Copy it safely while the app runs:

   ```sh
   python -c "import sqlite3; s=sqlite3.connect('/data/arisec.sqlite3'); d=sqlite3.connect('/data/backup.sqlite3'); s.backup(d)"
   ```

   then move `backup.sqlite3` off the server (most hosts offer volume snapshots instead).
   Test a restore once before relying on it.
6. **Monitor**: turn on the host's health-check alerts and add an external uptime check on the
   home page.

## Before launch: not done yet

- **Privacy notice and terms.** Sign-up collects email addresses. A UK/EU-compliant privacy
  notice (who you are, what you collect, why, how long, how to delete) must be written and
  linked from the sign-in page before the preview is public.
- **The image has not been built or run here yet.** Docker Desktop failed to start on the
  development laptop. The same settings were tested by running the server directly (see the
  commit message). Build the image once and run the smoke test above before pointing the
  domain at it.
- **Dependency review.** `requirements.txt` pins the four direct dependencies; transitive
  packages are resolved at build time. Record the versions the tested image actually contains
  (`pip freeze` inside the container) and review licences before launch.

## Stage 2: scanning customers' own AI (not started)

Do not turn off `ARISEC_DEMO_ONLY` until these exist and are tested:

- outbound network controls so the server can reach only the supported model providers;
- a reviewed design for handling customers' API keys beyond the current in-memory approach;
- retention, deletion and storage location for customers' requests and results;
- billing for the Report and Agent tiers (plans are currently granted only with
  `tools/arisec_admin.py`);
- abuse controls for many accounts from one source (per-site caps, sign-up verification);
- an independent security review. A passing test suite is not an audit.
