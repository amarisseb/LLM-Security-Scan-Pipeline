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
| `ARISEC_PROXY_HOPS` | `0` | the number of proxies in front of the app (`1` on Fly.io), so rate limits see each visitor, not the proxy. Arisec takes the address the outermost proxy appended to `X-Forwarded-For` and ignores anything the visitor wrote further left |
| `ARISEC_OPERATOR` | **you must set it** | your name, shown in the privacy notice; required on a public origin |
| `ARISEC_CONTACT_EMAIL` | **you must set it** | where people send privacy and deletion requests; required on a public origin |

The container runs as an unprivileged user, has a health check on `/`, and contains only the
`arisec` package, the operator tool `tools/arisec_admin.py` and the pinned packages in
`constraints.txt`.

## Fly.io (the chosen host)

`fly.toml` is ready: one machine in London (`lhr`), a volume at `/data`, HTTPS forced, and the
preview settings. Personal details are set as Fly secrets so they never enter the repository.

```powershell
fly auth login                                   # you sign in (opens your browser)
fly apps create arisec-preview                   # pick another name if taken, and update fly.toml
fly volumes create arisec_data --region lhr --size 1 --yes
fly secrets set ARISEC_OPERATOR="Your Name" ARISEC_CONTACT_EMAIL="you@example.com"
fly deploy --ha=false                            # exactly one machine: accounts live in one SQLite file
```

The site is then at `https://arisec-preview.fly.dev`. For a custom domain later:
`fly certs add yourdomain.com`, add the DNS records it prints at your registrar, then change
`ARISEC_PUBLIC_ORIGIN` in `fly.toml` and deploy again.

Erasure request by email: `fly ssh console -C "python tools/arisec_admin.py --data /data delete someone@example.com --yes"`.
People can also delete their own account from the Plan page.

## Steps (any host)

1. **Pick a host that terminates HTTPS and supports a persistent volume** for one instance,
   for example Fly.io, Render or Railway. Arisec stores accounts in SQLite, so run exactly
   **one instance** with one volume.
2. **Build and deploy the image** from this repository's `Dockerfile`. Mount a volume at
   `/data`. Set `ARISEC_PUBLIC_ORIGIN=https://<your domain>` and
   `ARISEC_PROXY_HOPS` as above.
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

- **Privacy notice review.** `/privacy` describes what the app actually stores and is linked
  from sign-up and every footer. It is a plain-English draft, not legal advice: read it, and
  make sure the 30-day backup statement matches your host's snapshot retention.
- **Licence review.** The image's exact packages are pinned in `constraints.txt` (17 packages,
  Python 3.12.16, base image pinned by digest). Their licences have not been reviewed yet.
- **The host itself.** The image was tested locally (below), not yet on a hosting platform
  with a real domain and certificate. Run the smoke test in step 4 there.

## What was tested locally (3 Dec 2026)

The image `arisec:preview` was built and run with Docker 29.3.1 and a throwaway volume:

- it refuses to start without an `https://` public origin;
- it becomes healthy, runs as the unprivileged `arisec` user and cannot write to its own code;
- all pages load; responses carry HSTS, the CSP and `X-Frame-Options: DENY`, with no server header;
- sign-up sets an `HttpOnly; SameSite=Strict; Secure` session cookie;
- a real-AI scan is refused (403) and a request from another origin is refused (403);
- a demo scan completes and covers all five families;
- accounts survive a container restart, and `docker stop` exits cleanly (code 0) in about 2 s.

## Stage 2: scanning customers' own AI

Real free scans are switched on by setting `ARISEC_DEMO_ONLY = "0"` in `fly.toml` and deploying.

Built and tested (3 Dec 2026):

- terms of use at `/terms`; sign-up requires accepting them and records the version and time;
- the privacy notice covers uploaded requests, provider keys (memory only) and retention;
- finished scans are deleted automatically after `ARISEC_RETENTION_DAYS` (default 90);
- at most 200 real-model scans a day across the whole site, 2 running at once, 5 new accounts
  per address per hour, one free scan per account;
- upgrade buttons email `ARISEC_CONTACT_EMAIL`; plans are granted with `arisec_admin.py grant`;
- people can delete their own account; operators can erase one by email.

Still recommended before inviting the public:

- an independent security review of key handling, uploads and account isolation. A passing
  test suite is not an audit;
- email verification at sign-up (needs an email-sending service) to stop one person creating
  many accounts for extra free scans;
- outbound network controls at the host level, as defence in depth. Arisec only ever connects
  to the four providers' fixed addresses, but the host does not yet enforce that;
- billing, when you start charging for Report and Agent.
