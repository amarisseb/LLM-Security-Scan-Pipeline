"""Run Arisec: python -m arisec.web [--port 8000] [--replay-lab http://127.0.0.1:8089/v1]

Binds to 127.0.0.1 by default. Binding anywhere else requires an https
--public-origin (cookies become Secure and HSTS is sent): put Arisec behind a
TLS-terminating proxy before exposing it.

Every option can also come from the environment (ARISEC_HOST, ARISEC_PORT or PORT,
ARISEC_DATA, ARISEC_PUBLIC_ORIGIN, ARISEC_DEMO_ONLY=1, ARISEC_PROXY_HOPS,
ARISEC_OPERATOR, ARISEC_CONTACT_EMAIL, ARISEC_RETENTION_DAYS) so a container platform can configure it. A public
origin also needs the operator's name and contact email for the privacy notice. The local lab is never available on a public origin.

Sign-up confirmation emails go through SMTP when ARISEC_SMTP_HOST is set (with ARISEC_SMTP_PORT, default 587,
ARISEC_SMTP_USERNAME, ARISEC_SMTP_PASSWORD and ARISEC_MAIL_FROM). These come from the environment only, never
the command line, and the password is removed from the environment once read. Without SMTP, a server on this
computer saves the emails in <data>/outbox; a public site that scans real models refuses to start.

Free scans can run on Arisec's own provider accounts (so customers need no API key) when any of
ARISEC_HOUSE_OPENAI_KEY, ARISEC_HOUSE_ANTHROPIC_KEY, ARISEC_HOUSE_GROQ_KEY or ARISEC_HOUSE_MISTRAL_KEY
is set; ARISEC_HOUSE_SCANS_PER_DAY caps them across all accounts (default 50). Like the SMTP password,
these keys are read from the environment only and removed from it once read.

ARISEC_ALERT_EMAIL is where security alerts go; without it they go to the contact address.

ARISEC_TESTER_EMAILS (comma-separated) lists the operator's own confirmed accounts that may re-run free
scans while testing. Site-wide daily caps still apply.
"""
import argparse
import ipaddress
import json
import logging
import os
import re
from pathlib import Path

import uvicorn

from ..engine.codescan_worker import hide_from_other_processes
from .app import create_app
from .mail import OutboxMailer, SmtpMailer

ROOT = Path(__file__).resolve().parents[2]


def main():
    env = os.environ.get
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default=env("ARISEC_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(env("ARISEC_PORT") or env("PORT") or 8000))
    parser.add_argument("--data", type=Path, default=Path(env("ARISEC_DATA") or ROOT / ".arisec-data"))
    parser.add_argument("--public-origin", default=env("ARISEC_PUBLIC_ORIGIN"),
                        help="the https origin users reach Arisec on, when not local")
    parser.add_argument("--demo-only", action="store_true", default=env("ARISEC_DEMO_ONLY") == "1",
                        help="public preview: only the simulated demo AI runs; no provider calls or API keys")
    parser.add_argument("--operator", default=env("ARISEC_OPERATOR"),
                        help="who runs this site, named in the privacy notice")
    parser.add_argument("--contact-email", default=env("ARISEC_CONTACT_EMAIL"),
                        help="where people send privacy and deletion requests")
    parser.add_argument("--retention-days", type=int, default=int(env("ARISEC_RETENTION_DAYS") or 30),
                        help="delete finished scans this many days after they were created (default 30)")
    parser.add_argument("--proxy-hops", type=int, default=int(env("ARISEC_PROXY_HOPS") or 0),
                        help="how many trusted proxies sit in front (1 on Fly.io), so rate limits see each visitor")
    parser.add_argument("--replay-lab", metavar="URL", help="a local lab model, e.g. http://127.0.0.1:8089/v1")
    parser.add_argument("--replay-lab-model", default="qwen3-4b-q4km")
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("Choose a port from 1024 to 65535.")
    local = ipaddress.ip_address(args.host).is_loopback if args.host != "localhost" else True
    if not local and not (args.public_origin or "").startswith("https://"):
        parser.error("Binding beyond this computer needs --public-origin https://... behind a TLS proxy.")
    if args.public_origin and not args.public_origin.startswith("https://"):
        parser.error("--public-origin must be an https:// address.")
    if not 1 <= args.retention_days <= 3650:
        parser.error("--retention-days must be between 1 and 3650.")
    if args.public_origin and not (args.operator and args.contact_email and "@" in args.contact_email):
        parser.error("A public site needs --operator and --contact-email for its privacy notice.")
    if env("ARISEC_FORWARDED_ALLOW_IPS"):
        parser.error("ARISEC_FORWARDED_ALLOW_IPS is no longer used: set ARISEC_PROXY_HOPS to the number of proxies instead.")
    if not 0 <= args.proxy_hops <= 3:
        parser.error("--proxy-hops must be between 0 and 3.")
    if args.replay_lab and args.public_origin:
        parser.error("The local lab model is only for a server on this computer, never a public origin.")
    house_keys = {p: os.environ.pop(f"ARISEC_HOUSE_{p.upper()}_KEY", None) for p in ("openai", "anthropic", "groq", "mistral")}
    house_keys = {p: k for p, k in house_keys.items() if k}
    try:
        house_per_day = int(env("ARISEC_HOUSE_SCANS_PER_DAY") or 50)
    except ValueError:
        parser.error("ARISEC_HOUSE_SCANS_PER_DAY must be a whole number.")
    if not 0 <= house_per_day <= 10000:
        parser.error("ARISEC_HOUSE_SCANS_PER_DAY must be between 0 and 10000.")
    testers = frozenset(e.strip().lower() for e in (env("ARISEC_TESTER_EMAILS") or "").split(",") if e.strip())
    if any(not re.fullmatch(r"[^@\s,]+@[^@\s,]+\.[^@\s,]+", e) for e in testers) or len(testers) > 20:
        parser.error("ARISEC_TESTER_EMAILS must be up to 20 email addresses separated by commas.")
    alert_email = env("ARISEC_ALERT_EMAIL")
    if alert_email and not re.fullmatch(r"[^@\s,]+@[^@\s,]+\.[^@\s,]+", alert_email):
        parser.error("ARISEC_ALERT_EMAIL must be one email address.")
    # Uploaded code is read by a child process of the same user: it must not be able to look in here for keys.
    hide_from_other_processes()
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    logging.getLogger("arisec").setLevel(logging.INFO)
    smtp_host = env("ARISEC_SMTP_HOST")
    smtp_password = os.environ.pop("ARISEC_SMTP_PASSWORD", None)
    if smtp_host:
        try:
            mailer = SmtpMailer(host=smtp_host, port=int(env("ARISEC_SMTP_PORT") or 587),
                                username=env("ARISEC_SMTP_USERNAME"), password=smtp_password,
                                sender=env("ARISEC_MAIL_FROM") or "", sender_name="Arisec")
        except ValueError:
            parser.error("Email: set ARISEC_SMTP_HOST, a numeric ARISEC_SMTP_PORT and ARISEC_MAIL_FROM (an address).")
    elif args.public_origin:
        mailer = None
        if not args.demo_only:
            parser.error("A public site that scans real models needs an email service: set ARISEC_SMTP_HOST "
                         "and the other ARISEC_SMTP_* settings (see docs/DEPLOY.md).")
    else:
        mailer = OutboxMailer(args.data / "outbox")
    origin = (args.public_origin or f"http://127.0.0.1:{args.port}").rstrip("/")
    lab = None
    if args.replay_lab:
        provenance = ROOT / ".arisec-lab" / "provenance.json"
        lab = {"base_url": args.replay_lab, "model": args.replay_lab_model,
               "provenance": json.loads(provenance.read_text(encoding="utf-8-sig")) if provenance.is_file() else {}}
    # On a loopback-only server, both local spellings of the address are the same origin.
    extra = (f"http://localhost:{args.port}",) if local and not args.public_origin else ()
    asgi, _ = create_app(data_dir=args.data, public_origin=origin, secure_cookies=origin.startswith("https://"),
                         local_lab=lab, extra_origins=extra, demo_only=args.demo_only,
                         operator=args.operator, contact=args.contact_email, retention_days=args.retention_days,
                         proxy_hops=args.proxy_hops, mailer=mailer, house_keys=house_keys,
                         house_scans_per_day=house_per_day, testers=testers, alert_email=alert_email)
    house_keys = None
    print(f"Arisec is running at {origin}{' (demo-only preview)' if args.demo_only else ''}  (Ctrl+C to stop)", flush=True)
    if isinstance(mailer, OutboxMailer):
        print(f"Confirmation emails are saved in {mailer.folder} instead of being sent.", flush=True)
    # Forwarded headers are read by SecurityMiddleware (counting proxy hops from the right), never by uvicorn,
    # whose trust-all mode takes the leftmost address, which the visitor controls.
    uvicorn.run(asgi, host=args.host, port=args.port, log_level="warning", proxy_headers=False, server_header=False)


if __name__ == "__main__":
    main()
