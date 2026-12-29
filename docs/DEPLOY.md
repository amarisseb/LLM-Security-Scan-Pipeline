# Putting Arisec on a domain

## Choose the deployment mode first

| Mode | Configuration | Availability |
| --- | --- | --- |
| Local | Run `python -m arisec.web` on loopback | Local outbox by default. Simulation, optional local lab or provider with a key. |
| Public preview | Set `ARISEC_DEMO_ONLY = "1"` and the exact HTTPS origin for your preview | Built-in simulated example only. Remove provider keys and any unused SMTP settings from the preview configuration. |
| Hosted scans | `ARISEC_DEMO_ONLY = "0"` with HTTPS, operator contact and working SMTP | Real provider requests are possible. House keys are optional and incur charges. |

**The checked-in `fly.toml` selects hosted scans and the arisec.io origin.** The container default is overridden. For an isolated preview, set your own app name and origin, enable demo-only mode and review the email settings before deploying. Keep preview and production data separate.

## Launch checklist

**You** (accounts, payment and DNS; none of this can be done for you):

1. Buy a domain at any registrar.
2. Create a Fly.io account, add a card, install `flyctl`.
3. Choose an email service that offers SMTP and verify your domain with it (it gives you DNS
   records to add). Confirmation emails cannot come from a `fly.dev` address.
4. If you want to cover free scans, create one AI provider key and **set a monthly spending limit** on it in the
   provider's dashboard. Enter it only with `fly secrets set` on your own computer.

**Then, in order:**

1. Deploy the preview (below, "Fly.io"), add your domain with `fly certs add`, set
   `ARISEC_PUBLIC_ORIGIN` to it and deploy again. Run the smoke test in step 4.
2. Set the SMTP secrets and the house key (stage 2 below), set `ARISEC_HOUSE_SCANS_PER_DAY` low
   (for example `20`) and `ARISEC_DEMO_ONLY = "0"` in `fly.toml`, and deploy.
3. Sign up on the live site yourself, confirm your email, and run one real free scan on a small
   app of your own. Note the cost in your provider dashboard and read the whole report.
4. Invite a handful of people you know first. Tell them it is an early version and that a clean
   result means the attack Arisec tried did not work, not that their AI is secure.

In **stage 1**, run a public preview. Visitors can read the landing page and the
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
| `ARISEC_HOUSE_OPENAI_KEY`, `ARISEC_HOUSE_ANTHROPIC_KEY`, `ARISEC_HOUSE_GROQ_KEY`, `ARISEC_HOUSE_MISTRAL_KEY` | unset | optional: **your own** provider keys, so free scans need no customer key. Only free scans use them, only on one small model per provider (`gpt-4o-mini`, `claude-haiku-5-5`, `llama-3.3-70b-versatile`, `mistral-small-latest`), and `ARISEC_HOUSE_SCANS_PER_DAY` (default 50) caps them across all accounts. You pay for this usage: set a monthly spending limit in each provider's dashboard too. Set with `fly secrets set`; never in `fly.toml` |
| `ARISEC_SMTP_HOST`, `ARISEC_SMTP_PORT` (587), `ARISEC_SMTP_USERNAME`, `ARISEC_SMTP_PASSWORD`, `ARISEC_MAIL_FROM` | unset | the email service that sends sign-up confirmation links. **Required for stage 2** (real scans): a public site that scans real models refuses to start without it. Set the password with `fly secrets set`, never in `fly.toml`. The connection is always encrypted (TLS on 465, STARTTLS otherwise; a server without STARTTLS is refused) |

The container runs as an unprivileged user, has a health check on `/`, and contains only the
`arisec` package, the operator tool `tools/arisec_admin.py` and the pinned packages in
`constraints.txt`.

## Fly.io (the chosen host)

The supplied configuration uses London (`lhr`), a volume at `/data` and HTTPS. Select the intended mode above first. Personal details are set as Fly secrets so they never enter the repository.

```powershell
fly auth login                                   # you sign in (opens your browser)
fly apps create arisec                           # pick another name if taken, and update fly.toml
fly volumes create arisec_data --region lhr --size 1 --yes
fly secrets set ARISEC_OPERATOR="Your Name" ARISEC_CONTACT_EMAIL="you@example.com"
fly deploy --ha=false                            # exactly one machine: accounts live in one SQLite file
```

The site is then at `https://arisec.fly.dev`. For a custom domain later:
`fly certs add yourdomain.com`, add the DNS records it prints at your registrar, then change
`ARISEC_PUBLIC_ORIGIN` in `fly.toml` and deploy again.

Erasure request by email: `fly ssh console -C "python tools/arisec_admin.py --data /data delete someone@example.com --yes"`.
People can also delete their own account from **Account & security**.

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
   Test a restore once before relying on it. **No restore has been tested yet.**
6. **Monitor**: turn on the host's health-check alerts and add an external uptime check on the
   home page. Arisec emails `ARISEC_ALERT_EMAIL` (or the contact address) when failed sign-ins, failed scans
   or server errors pass an hourly limit; the limits are in `arisec/web/alerts.py`. Those emails need the email
   service to be working, so keep the outside check too. For a break-in, follow [INCIDENT.md](INCIDENT.md).

## Before launch: not done yet

- **Privacy notice review.** `/privacy` describes what the app actually stores and is linked
  from sign-up and every footer. It is a plain-English draft, not legal advice: read it, and
  make sure the 30-day backup statement matches your host's snapshot retention.
- **The host itself.** The image was tested locally (below), not yet on a hosting platform
  with a real domain and certificate. Run the smoke test in step 4 there.

## Dependency licences (reviewed 6 Dec 2026)

Read from the package metadata inside the built image, where every version matches
`constraints.txt` and nothing else is installed apart from pip:

| Licence | Packages |
| --- | --- |
| MIT | annotated-doc, annotated-types, anyio, fastapi, h11, pydantic, pydantic_core, typing-inspection, pip |
| BSD-3-Clause / BSD | click, httpcore, httpx, idna, starlette, uvicorn |
| Apache-2.0 | opentelemetry-api |
| PSF-2.0 | typing_extensions (and Python 3.12.16 itself) |
| MPL-2.0 | certifi (the list of trusted certificate authorities) |

All are permissive and allow commercial use, including running Arisec as a paid service. None is
GPL or AGPL. MPL-2.0 only requires sharing changes made to certifi's own files; Arisec uses it
unmodified. Keep the packages' licence notices if you ever distribute the image itself. The base
image is Debian with Python; its operating-system packages are used as supplied. This review
covers licences only, not the packages' security, and is not legal advice. Repeat it whenever
`constraints.txt` changes.

## What was tested locally (6 Dec 2026)

The image `arisec:preview` was rebuilt from the latest code (including code reading and fix
requests) and run with Docker 29.10.1 and a throwaway volume, with
`ARISEC_PUBLIC_ORIGIN=https://arisec.example` and `ARISEC_PROXY_HOPS=1`:

- it refuses to start without an `https://` public origin;
- it becomes healthy, runs as the unprivileged `arisec` user and cannot write to its own code;
- all pages load; responses carry HSTS, the CSP and `X-Frame-Options: DENY`, with no server header;
- sign-up sets an `HttpOnly; SameSite=Strict; Secure` session cookie;
- a real-AI scan, a free scan on Arisec's key and code reading are all refused in preview mode
  (403), and a request from another origin is refused (403);
- a free demo scan completes; its fix request correctly reports nothing to fix when the chosen
  attack did not get through; the example's fix request loads;
- a session and its scan survive a container restart, and `docker stop` exits cleanly (code 0).

Not tested yet: the image on Fly.io with a real domain and certificate, real SMTP, and a real
free scan against a provider (stage 2), including its cost.

## Stage 2: scanning customers' own AI

Real free scans are switched on by setting `ARISEC_DEMO_ONLY = "0"` in `fly.toml` and deploying.

Built and tested (3 Dec 2026):

- terms of use at `/terms`; sign-up requires accepting them and records the version and time;
- the privacy notice covers uploaded requests, provider keys (memory only) and retention;
- finished scans are deleted automatically after `ARISEC_RETENTION_DAYS` (default 30);
- at most 200 real-model scans a day across the whole site, 2 running at once, 5 new accounts
  per address per hour, one free scan per account;
- upgrade buttons email `ARISEC_CONTACT_EMAIL`; plans are granted with `arisec_admin.py grant`;
- people can delete their own account; operators can erase one by email;
- **email confirmation**: sign-up emails a one-time link (valid 24 hours, stored only as a hash,
  sent in the URL fragment so it never reaches server logs). Until it is used, an account can
  run the demo AI but not scan a real model. Resending is limited to once a minute and five a
  day per account. Operators can confirm by hand with `arisec_admin.py verify EMAIL`.
- **plain-English setup**: customers answer three questions (their AI's instructions, what it can
  do, where outside text reaches it) instead of uploading a captured request. Tools come from a
  fixed list, never from the customer's text. Refunds and record changes are noted but not yet
  tested, and the form says so. Developers can still upload a captured request;
- **reading the customer's code**: a .zip of the project, from any stack or source (a repository
  download, an app builder's export, a workflow tool's export file) is read in memory at `/api/code/scan`,
  never extracted, run or stored. Limits: 10 MB upload (this path only; everything else keeps
  300 KB), 8,000 entries, 256 KB per file, 12 MB of code read in all, 200 pattern matches per file;
  a crafted worst case takes about 10 seconds. Two reads at once across the site, ten an hour per
  account. It recognises about twenty AI providers, gateways and clouds across JavaScript/TypeScript,
  Python, Ruby, PHP, Go, Java/Kotlin, C#, Swift and Dart (discovery of instructions and tools is
  strongest for JavaScript/TypeScript and Python). It finds AI calls, the system prompt and declared
  tools, pre-fills the three questions, and lists AI-related code observations: keys in code or in
  public build variables; AI called from a website or mobile app; AI code with admin database access
  (Supabase service role, Firebase Admin, Appwrite server keys, PocketBase admin); AI tools querying
  the database directly; replies inserted as unescaped HTML. These are
  labelled as observations, not verified findings. They reach a report only with a signature made
  by this server process for that account, so a restart means uploading again. A GitHub App
  connection and fix pull requests are not built yet;
- **fix request**: every report with findings or code observations offers a plain-English request
  to paste into whatever AI builder or coding assistant the customer uses, or to send to a
  developer (`/api/checks/{id}/fix-request`, owner only). It names the app's own tools and files,
  asks to see changes before they are applied and to re-run the scan, and never includes attack
  text, model replies or customer data. It is guidance: nothing is changed automatically;
- **automatic attack choice**: the free scan runs the attack that matters most for what the AI
  can do (sending data out first, then links in replies, then instruction leaks);
- **password reset**: "Forgot your password?" on the sign-in page emails a link that works once
  for 1 hour. The reply is the same whether or not the address has an account, and the email is
  sent in the background so timing does not reveal it either. Setting a new password ends every
  other session. Same limits as confirmation emails. Only offered when an email service is set up.

To switch stage 2 on, choose an email service that offers SMTP (for example Postmark, Brevo,
Resend or Amazon SES; compare their free allowances yourself), verify your sending domain with
it, then:

```powershell
fly secrets set ARISEC_SMTP_HOST="smtp.provider.example" ARISEC_SMTP_USERNAME="..." ARISEC_SMTP_PASSWORD="..." ARISEC_MAIL_FROM="no-reply@yourdomain.com"
```

and set `ARISEC_DEMO_ONLY = "0"` in `fly.toml`. A sending address on `fly.dev` will not work:
email services need a domain you own, so stage 2 effectively needs your own domain.

### Our own security review (3 Dec 2026)

This was a review by the people who built Arisec, **not an independent audit**. It covered key
handling, uploads and account isolation.

Found and fixed:

- **Rate limits could be dodged behind a proxy.** The previous setting trusted the first
  `X-Forwarded-For` address, which a visitor can write themselves, so sign-in and sign-up limits
  could be bypassed. Arisec now uses `ARISEC_PROXY_HOPS` and reads the address the proxy added.
- **A deeply nested upload crashed the request** (a server error instead of a clear message).
  Uploads nesting deeper than 32 levels are now refused with an explanation.

Checked and found sound: provider keys stay in memory, are never logged or echoed in errors, and
are dropped when a scan ends; the HTTP client ignores proxy environment variables, follows no
redirects and reads bounded responses; uploads are size-, count- and depth-limited before
processing; every scan, report, fix pack and approval is looked up by both its id and its owner;
sessions expire and are stored only as hashes; cross-site requests are refused.

Still worth an independent review before real customer volume: the same areas by someone who did
not write them, plus a dependency licence review.

### Outbound network controls

Arisec connects out in only two ways: to the four AI providers' fixed addresses (customers
cannot supply a URL), and to the email service the operator configures. The local lab model,
which connects to this computer, refuses to run on a public origin.

**Fly.io does not offer an outbound firewall**, so the host cannot enforce this list. The
controls are therefore in the application: fixed provider addresses, TLS verification, no
redirects, no proxy settings from the environment, and the startup checks above. That is
reasonable for a small launch. Host-level enforcement would mean either an egress proxy with an
allow-list in front of the app, or moving to a platform with network policies (for example a
cloud VPC with firewall rules). Revisit this when you have paying customers or a security
questionnaire asks for it.

### Billing

Not built. Report and Agent are granted by hand (`arisec_admin.py grant`) after a customer
contacts you. Add card payments once prices are decided.
