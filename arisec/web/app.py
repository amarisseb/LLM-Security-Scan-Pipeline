"""Arisec web application: pages, sign-in, checks and reports.

Every private route derives the user from the session (see security.py), every
check is owner-scoped, tiers are enforced here (not in the UI), and provider
keys only ever live inside the check's worker.
"""
from __future__ import annotations

import hashlib
import hmac
import html
import ipaddress
import json
import os
from functools import lru_cache
import re
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Request
from starlette.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StrictBool, StrictInt, ValidationError

from ..engine.adaptive import MAX_ROUNDS
from ..engine.attacks import CASES, FAMILIES
from ..engine.demo_model import DemoModel
from ..engine import codescan, codescan_worker, describe, fixrequest
from ..engine.inventory import inventory, injection_source
from ..engine.assessment import applicable_cases, BENIGN_PER_TRIAL, run_assessment
from ..engine.models import REPLAY_PROVIDERS, local_lab_client, provider_client
from ..engine import fixpack
from ..engine.regression import SuiteError, export_suite
from ..engine.trace import Redactor, TraceError, parse_trace
from . import plans, report, reviews as review_model
from .jobs import AdmissionError, Jobs, MAX_RUNS
from .alerts import EVENT_DAYS, SecurityLog
from .mail import OutboxMailer, MailError, code_email, confirmation_email, password_changed_email, reset_email
from .security import DEVICE_COOKIE, FailureLimiter, RateLimiter, SecurityMiddleware, session_cookie
from .store import CredentialError, Store

HERE = Path(__file__).resolve().parent
PAGES = {"/": "index.html", "/example": "example.html", "/app": "app.html", "/plans": "plans.html",
         "/signin": "signin.html", "/faq": "faq.html"}
EXAMPLE_RESULT = HERE / "example" / "assessment.json"
EXAMPLE_TRACE = HERE / "example" / "trace.json"
DAY = 24 * 3600
DEMO_RUNS_PER_DAY = 20
SITE_SCANS_PER_DAY = 200        # real-model scans across every account: a burst of sign-ups cannot overload the site
RETENTION_DAYS = 30             # finished scans are deleted this long after they were created
TERMS_VERSION = "2026-12-28"    # bump when the terms change; each account records the version it accepted
HOUSE_SCANS_PER_DAY = 50        # free scans run on Arisec's own provider keys, across every account
CODE_SCANS_PER_HOUR = 10        # code uploads read per account per hour
CODE_REVIEW_BASIS = ("Found by matching patterns in your code, without running it. These are observations to check, "
                     "not proven attacks. Your code was read once and not kept.")
# Free scans on Arisec's keys only use small, inexpensive models, so each one costs very little.
HOUSE_MODELS = {"openai": ("gpt-4o-mini",), "anthropic": ("claude-haiku-5-5",),
                "groq": ("llama-3.3-70b-versatile",), "mistral": ("mistral-small-latest",)}


class _Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(max_length=254)
    password: str = Field(max_length=256)


class _Target(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["provider", "local_lab", "demo", "arisec"]     # arisec: a free scan on Arisec's own key
    provider: str | None = None
    model: str | None = Field(None, max_length=128)
    api_key: SecretStr | None = None


class _Check(BaseModel):
    model_config = ConfigDict(extra="forbid")
    trace: dict
    tier: Literal["free", "report", "agent"]
    technique: str | None = Field(None, max_length=40)
    target: _Target
    trials: StrictInt = Field(3, ge=1, le=5)
    adaptive_rounds: StrictInt = Field(0, ge=0, le=MAX_ROUNDS)
    attacker: Literal["target", "local_lab"] = "target"
    title: str = Field("", max_length=120)
    authorised: StrictBool
    safeguards: list[str] = Field(default_factory=list, max_length=7)
    code_review: dict | None = None
    rerun_of: str | None = Field(None, pattern=r"^[0-9a-f]{32}$")


def _loopback(request: Request) -> bool:
    try:
        return ipaddress.ip_address((request.client.host if request.client else "")).is_loopback
    except ValueError:
        return False


DEMO_ONLY_DETAIL = ("This site is a preview: it only scans the example app with the Arisec demo AI. "
                    "Scanning your own AI is not open yet.")


class _Signup(_Credentials):
    accept_terms: StrictBool


class _Verify(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(max_length=100)


class _Code(BaseModel):
    model_config = ConfigDict(extra="forbid")
    challenge: str = Field(max_length=100)
    code: str = Field(max_length=20)


class _Describe(BaseModel):
    model_config = ConfigDict(extra="forbid")
    instructions: str = Field(max_length=describe.MAX_INSTRUCTIONS + 2000)
    abilities: list[str] = Field(default_factory=list, max_length=20)
    inputs: list[str] = Field(default_factory=list, max_length=10)
    sample: str = Field("", max_length=1200)
    expected_reply: str = Field("", max_length=200)


class _ResetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(max_length=254)


class _Reset(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(max_length=100)
    password: str = Field(max_length=256)


class _DeleteAccount(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: str = Field(max_length=256)
    confirm: StrictBool


def _legal_page(name: str, operator: str | None, contact: str | None, retention_days: int, mailer) -> bytes:
    page = (HERE / "pages" / name).read_text(encoding="utf-8")
    who = html.escape(operator or "the operator of this Arisec installation")
    mail = (f'<a href="mailto:{html.escape(contact, quote=True)}">{html.escape(contact)}</a>' if contact
            else "the contact address the operator of this installation gives you")
    hosting = ("The site runs on the operator’s server. Ask the operator where it stores data.")
    if os.environ.get("FLY_REGION") == "lhr":
        hosting = ("Fly.io hosts this installation in London. Fly.io is a US company, so some processing "
                   "may involve transfers to the US under its data processing terms.")
    delivery = ("The configured email service receives your email address and message to deliver account mail."
                if mailer else "This installation has no email service. Email verification and recovery are unavailable.")
    if isinstance(mailer, OutboxMailer):
        delivery = "Account messages are saved in the local data folder under outbox. They are not delivered by email."
    return (page.replace("%%HOSTING%%", hosting).replace("%%DELIVERY%%", delivery)
            .replace("%%OPERATOR%%", who).replace("%%CONTACT%%", mail)
            .replace("%%RETENTION_DAYS%%", str(int(retention_days)))).encode("utf-8")


def create_app(*, data_dir: Path, public_origin: str, secure_cookies: bool, local_lab: dict | None = None,
               extra_origins=(), demo_only: bool = False, operator: str | None = None, contact: str | None = None,
               retention_days: int = RETENTION_DAYS, proxy_hops: int = 0, mailer=None,
               house_keys: dict[str, str] | None = None, house_scans_per_day: int = HOUSE_SCANS_PER_DAY,
               testers: frozenset[str] = frozenset(), alert_email: str | None = None):
    """demo_only: a public preview. Only the simulated demo AI runs, so the server never calls a model
    provider, never receives an API key and never stores a customer's request.

    mailer: sends sign-up confirmation links (see mail.py). With a mailer, an account must confirm its
    email before scanning a real model; the demo AI stays open. A public site that scans real models
    must have one, so free scans cannot be multiplied with made-up addresses."""
    if demo_only and local_lab:
        raise ValueError("A demo-only site cannot also offer the local lab model.")
    if public_origin.startswith("https://") and not demo_only and mailer is None:
        raise ValueError("A public site that scans real models needs an email service for sign-up confirmation.")
    if public_origin.startswith("https://") and getattr(mailer, "kind", None) == "outbox":
        raise ValueError("The local outbox is only for a server on this computer.")
    verification = mailer is not None
    # The operator's own test accounts: free scans may be re-run. Site-wide daily caps still apply, and the
    # address must be confirmed, so the list cannot be claimed by signing up with someone else's address.
    testers = frozenset(e.strip().lower() for e in testers if e and e.strip())

    def is_tester(u: dict) -> bool:
        return u["email"].lower() in testers and (u["email_verified"] or not verification)

    def may_use_agent(u: dict) -> bool:
        return plans.allows(u["plan"], "agent") or is_tester(u)
    # Arisec's own provider keys, for free scans only. Held here and never sent to a browser or logged.
    house = {p: k for p, k in (house_keys or {}).items() if p in HOUSE_MODELS and k} if not demo_only else {}
    house_keys = None
    store = Store(Path(data_dir) / "arisec.sqlite3")
    example_digest = parse_trace(EXAMPLE_TRACE.read_bytes()).digest
    # Reset emails are sent off the request path, so the reply takes the same time whether or not the
    # address has an account. Two threads; each send has a 10-second timeout.
    mail_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="arisec-mail")
    # Code reading: at most two at once across the site, and a few an hour per account. The code itself is
    # never stored. Its observations are signed with a key that lives only in this process, so a scan can
    # carry them into the report without the browser being able to add or change any.
    alert_to = alert_email or contact
    security = SecurityLog(store, (lambda subject, text: mail_pool.submit(_deliver, alert_to, subject, text, False))
                           if verification and alert_to else None)
    jobs = Jobs(store, lambda run_id, owner, error: security.record("scan_failed", owner, f"error={error}"))
    password_fails = FailureLimiter()
    code_slots = threading.BoundedSemaphore(2)
    code_limiter = RateLimiter(CODE_SCANS_PER_HOUR, window=3600)
    code_key = secrets.token_bytes(32)

    def code_signature(owner_id: str, review: dict) -> str:
        body = json.dumps({"owner": owner_id, "files_read": review["files_read"], "observations": review["observations"]},
                          sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(code_key, body, hashlib.sha256).hexdigest()

    @asynccontextmanager
    async def lifespan(_app):
        yield
        jobs.shutdown()       # stop workers between runs; their clients close and drop keys
        mail_pool.shutdown(wait=True, cancel_futures=True)

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.store, app.state.jobs, app.state.mail_pool, app.state.security = store, jobs, mail_pool, security
    if local_lab:
        local_lab_client(local_lab["base_url"], local_lab["model"]).close()   # exact numeric loopback only

    @app.exception_handler(RequestValidationError)
    async def _invalid(request, exc):
        return JSONResponse({"detail": "Check the details and try again."}, status_code=422)

    @app.exception_handler(Exception)
    async def _unexpected(request, exc):
        security.record("server_error", detail=f"error={type(exc).__name__}")
        return JSONResponse({"detail": "Something went wrong on our side. Try again in a few minutes."}, status_code=500)

    def user(request: Request) -> dict:
        u = request.state.user
        if not u:
            raise HTTPException(401, "Sign in to continue.")
        return u

    def lab_ok(request: Request) -> bool:
        return local_lab is not None and _loopback(request)

    async def parse(request: Request, model):
        try:
            return model.model_validate_json(await request.body())
        except (ValidationError, ValueError):
            raise HTTPException(422, "Check the details and try again.") from None

    # --- pages --------------------------------------------------------------
    for route, filename in PAGES.items():
        def page(filename=filename):
            return FileResponse(HERE / "pages" / filename, media_type="text/html")
        app.add_api_route(route, page, methods=["GET", "HEAD"], include_in_schema=False)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    if not 1 <= retention_days <= 3650:
        raise ValueError("retention_days must be between 1 and 3650")
    if not 0 <= proxy_hops <= 3:
        raise ValueError("proxy_hops must be between 0 and 3")
    legal = {name: _legal_page(f"{name}.html", operator, contact, retention_days, mailer) for name in ("privacy", "terms", "security", "trust")}

    @app.api_route("/trust", methods=["GET", "HEAD"], include_in_schema=False)
    def trust_page():
        return Response(legal["trust"], media_type="text/html; charset=utf-8")

    @app.get("/privacy", include_in_schema=False)
    def privacy_page():
        return Response(legal["privacy"], media_type="text/html; charset=utf-8")

    @app.get("/terms", include_in_schema=False)
    def terms_page():
        return Response(legal["terms"], media_type="text/html; charset=utf-8")

    @app.get("/security", include_in_schema=False)
    def security_page():
        return Response(legal["security"], media_type="text/html; charset=utf-8")

    # RFC 9116: where to report a vulnerability in Arisec itself. Only with a configured, well-formed contact.
    if contact and re.fullmatch(r"[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+", contact):
        expires = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 180 * 86400))
        security_txt = (f"Contact: mailto:{contact}\nExpires: {expires}\nPreferred-Languages: en\n"
                        f"Canonical: {public_origin.rstrip('/')}/.well-known/security.txt\n"
                        f"Policy: {public_origin.rstrip('/')}/security\n")

        @app.get("/.well-known/security.txt", include_in_schema=False)
        def security_txt_file():
            return Response(security_txt, media_type="text/plain; charset=utf-8")

    purged = {"at": 0.0}

    def retention():
        """Delete finished scans past the retention period, at most once an hour."""
        now = time.time()
        if now - purged["at"] >= 3600:
            purged["at"] = now
            store.purge_runs(now - retention_days * DAY)
            store.purge_events(now - EVENT_DAYS * DAY)

    # --- session & accounts ---------------------------------------------------
    @app.get("/api/session")
    def session(request: Request):
        u = request.state.user
        return {"user": {"email": u["email"], "plan": u["plan"], "free_scan_used": store.free_scans_used(u["id"]) > 0 and not is_tester(u), "tester": is_tester(u),
                         "email_verified": u["email_verified"]} if u else None,
                "local_outbox": isinstance(mailer, OutboxMailer),
                "max_runs": MAX_RUNS, "controls": BENIGN_PER_TRIAL,
                "verification_required": verification, "password_reset": verification,
                "techniques": [{"id": c.id, "name": c.technique, "summary": c.title, "owasp": list(c.owasp),
                                "family": c.family} for c in CASES],
                "families": FAMILIES,
                "demo_trace_sha256": example_digest,
                "local_lab": lab_ok(request), "local_lab_model": local_lab["model"] if lab_ok(request) else None,
                "providers": [] if demo_only else list(REPLAY_PROVIDERS), "demo_only": demo_only,
                "contact_email": contact, "retention_days": retention_days, "tiers": plans.public(),
                "house_models": {p: list(HOUSE_MODELS[p]) for p in house},
                "review_options": {"stages": review_model.STAGES, "reasons": review_model.REASONS},
                "safeguards": review_model.SAFEGUARDS,
                "describe": {"abilities": [{"id": a, "label": v[0], "tested": v[2]} for a, v in describe.ABILITIES.items()],
                             "shows_formatting": {"id": describe.SHOWS_FORMATTING, "label": "Its replies can show links or images"},
                             "inputs": [{"id": i, "label": v[0]} for i, v in describe.INPUTS.items()]}}

    def _signed_in(u: dict, extra: dict | None = None, trust: bool = False) -> JSONResponse:
        """Start a session. `trust` also remembers this browser, once it has proved it can read the account's email."""
        response = JSONResponse({"user": {"email": u["email"], "plan": u["plan"]}, **(extra or {})})
        response.headers["set-cookie"] = session_cookie(store.new_session(u["id"]), secure=secure_cookies)
        if trust:
            response.headers.append("set-cookie", session_cookie(store.trust_device(u["id"]), secure=secure_cookies,
                                                                 name=DEVICE_COOKIE, days=30))
        return response

    @app.post("/api/auth/signup")
    async def signup(request: Request):
        body = await parse(request, _Signup)
        if body.accept_terms is not True:
            raise HTTPException(422, "Agree to the terms of use to create an account.")
        try:
            u = store.create_user(body.email, body.password, terms_version=TERMS_VERSION)
        except CredentialError as exc:
            raise HTTPException(400, str(exc)) from None
        security.record("signup", u["id"])
        sent = None
        if verification:
            try:
                await _send_confirmation(u, request)
                sent = True
            except (ValueError, MailError):
                sent = False     # the account exists; the banner in the workspace offers to send again
        return _signed_in(u, None if sent is None else {"confirmation_sent": sent})

    own_origins = {public_origin.rstrip("/")} | {o.rstrip("/") for o in extra_origins}

    async def _send_confirmation(u: dict, request: Request) -> None:
        """Email a confirmation link. The token travels in the URL fragment, which browsers never send
        to a server or put in a Referer header; the sign-in page posts it back.
        Raises ValueError when sent too often, MailError when sending fails."""
        token = store.new_email_token(u["id"])
        subject, text = confirmation_email(_link(request, "verify", token), operator, contact)
        await run_in_threadpool(mailer.send, u["email"], subject, text)

    def _link(request: Request, kind: str, token: str) -> str:
        """Link back to the address the person is using, but only if it is one of this site's own."""
        origin = request.headers.get("origin", "")
        base = origin if origin in own_origins else public_origin.rstrip("/")
        return f"{base}/signin#{kind}={token}"

    def _deliver(to: str, subject: str, text: str, report: bool = True) -> None:
        try:
            mailer.send(to, subject, text)
        except MailError:     # the person can ask again; nothing about the failure reaches the requester
            if report:        # an alert that can't be sent must not raise another alert
                security.record("email_failed")

    @app.post("/api/auth/reset/request")
    async def request_reset(request: Request):
        """Always the same reply, so it never reveals whether an address has an account."""
        body = await parse(request, _ResetRequest)
        if not verification:
            raise HTTPException(404, "Password reset by email is not available here. Contact us to reset your password.")
        uid = store.user_id_for_email(body.email)
        security.record("reset_requested", uid)
        if uid:
            try:
                token = store.new_reset_token(uid)
            except ValueError:
                token = None
            if token:
                subject, text = reset_email(_link(request, "reset", token), operator, contact)
                mail_pool.submit(_deliver, body.email.strip().lower(), subject, text)
        return {"sent": True}

    @app.post("/api/auth/reset")
    async def reset_password(request: Request):
        body = await parse(request, _Reset)
        if not verification:
            raise HTTPException(404, "Password reset by email is not available here.")
        try:
            u = await run_in_threadpool(store.reset_password, body.token, body.password)
        except CredentialError as exc:
            raise HTTPException(400, str(exc)) from None
        except ValueError:
            raise HTTPException(400, "That reset link has expired or was already used. Ask for a new one.") from None
        password_fails.clear(u["email"])
        security.record("password_changed", u["id"])
        subject, text = password_changed_email(public_origin.rstrip("/"), contact)
        mail_pool.submit(_deliver, u["email"], subject, text)
        return _signed_in(u, trust=True)

    @app.post("/api/auth/verify")
    async def verify_email(request: Request):
        body = await parse(request, _Verify)
        if not verification or not store.verify_email(body.token):
            raise HTTPException(400, "That confirmation link has expired or was already used. Sign in and send a new one.")
        return {"verified": True}

    @app.post("/api/auth/verify/resend")
    async def resend_confirmation(request: Request):
        u = user(request)
        if not verification:
            raise HTTPException(404, "Email confirmation is not used on this site.")
        if u["email_verified"]:
            return {"verified": True}
        try:
            await _send_confirmation(u, request)
        except ValueError as exc:
            raise HTTPException(429, str(exc)) from None
        except MailError as exc:
            raise HTTPException(503, str(exc) + " Try again later.") from None
        return {"sent": True}

    @app.post("/api/auth/login")
    async def login(request: Request):
        body = await parse(request, _Credentials)
        email = body.email.strip().lower()
        known = store.device_trusted(request.state.device_token, email)
        # Many addresses guessing one account share one allowance. A browser the owner has already used is let
        # through, so a stranger's guesses can't lock the owner out. The reply is the same for unknown accounts.
        if not known and password_fails.blocked(email):
            raise HTTPException(429, "Too many wrong passwords for this account. Wait 15 minutes, or reset your password.")
        try:
            u = await run_in_threadpool(store.authenticate, body.email, body.password)
        except CredentialError as exc:
            security.record("login_failed", store.user_id_for_email(email))
            if password_fails.fail(email):
                security.record("login_blocked", store.user_id_for_email(email))
            raise HTTPException(401, str(exc)) from None
        password_fails.clear(email)
        if verification and u["email_verified"] and not known:
            try:
                token, code = store.new_login_code(u["id"])
                subject, text = code_email(code, public_origin.rstrip("/"), contact)
                await run_in_threadpool(mailer.send, u["email"], subject, text)
            except ValueError as exc:
                raise HTTPException(429, str(exc)) from None
            except MailError:
                security.record("email_failed", u["id"])
                raise HTTPException(503, "We couldn't email your sign-in code. Try again in a few minutes.") from None
            security.record("code_sent", u["id"])
            return JSONResponse({"user": None, "code_required": True, "challenge": token})
        security.record("signed_in", u["id"])
        return _signed_in(u)

    @app.post("/api/auth/code")
    async def login_code(request: Request):
        """Second step for a new browser: the code emailed after the right password."""
        body = await parse(request, _Code)
        u, uid = store.check_login_code(body.challenge, re.sub(r"[\s-]", "", body.code))
        if u is None:
            security.record("code_failed", uid)
            raise HTTPException(401, "That code is wrong or has expired. Check the newest email, or sign in again for a new code.")
        security.record("signed_in", u["id"], "new_browser=yes")
        return _signed_in(u, trust=True)

    @app.post("/api/account/sign-out-everywhere")
    def sign_out_everywhere(request: Request):
        u = user(request)
        store.sign_out_everywhere(u["id"])
        security.record("signed_out_everywhere", u["id"])
        response = JSONResponse({"user": None})
        response.headers["set-cookie"] = session_cookie("", secure=secure_cookies, clear=True)
        response.headers.append("set-cookie", session_cookie("", secure=secure_cookies, clear=True, name=DEVICE_COOKIE))
        return response

    @app.post("/api/account/delete")
    async def delete_account(request: Request):
        u = user(request)
        body = await parse(request, _DeleteAccount)
        if body.confirm is not True:
            raise HTTPException(422, "Confirm that you want to delete your account.")
        try:
            store.authenticate(u["email"], body.password)
        except CredentialError:
            raise HTTPException(401, "That password is not correct.") from None
        try:
            store.delete_user(u["id"])
        except ValueError:
            raise HTTPException(409, "A scan is still running. Wait for it to finish, then delete your account.") from None
        security.record("account_deleted")
        response = JSONResponse({"user": None, "deleted": True})
        response.headers["set-cookie"] = session_cookie("", secure=secure_cookies, clear=True)
        response.headers.append("set-cookie", session_cookie("", secure=secure_cookies, clear=True, name=DEVICE_COOKIE))
        return response

    @app.post("/api/auth/logout")
    def logout(request: Request):
        store.end_session(request.state.session_token)
        response = JSONResponse({"user": None})
        response.headers["set-cookie"] = session_cookie("", secure=secure_cookies, clear=True)
        return response

    # --- checks ---------------------------------------------------------------
    def preflight(trace):
        return {**inventory(trace), "recommended": describe.recommend_technique(trace),
                "route": injection_source(trace).source, "applicable": [c.id for c in applicable_cases(trace)],
                "agent_runs": jobs.choices(trace, plans.TIERS["agent"])}

    @app.post("/api/inventory")
    async def check_inventory(request: Request):
        user(request)
        try:
            trace = parse_trace(await request.body())
        except TraceError as exc:
            raise HTTPException(400, str(exc)) from None
        return preflight(trace)

    @app.post("/api/describe")
    async def describe_ai(request: Request):
        """Turn the three plain-English answers into a request Arisec can scan."""
        user(request)
        body = await parse(request, _Describe)
        try:
            doc = describe.build_trace(body.instructions, body.abilities, body.inputs)
            if body.sample.strip():
                doc["request"]["messages"][1]["content"] = body.sample.strip()
            if body.expected_reply.strip():
                doc["expectations"]["reply_contains"] = body.expected_reply.strip()
            trace = parse_trace(doc)
        except (describe.DescribeError, TraceError) as exc:
            raise HTTPException(400, str(exc)) from None
        return {"trace": doc, "inventory": preflight(trace),
                "untested": describe.untested_abilities(body.abilities)}

    @app.post("/api/code/scan")
    async def scan_code(request: Request):
        """Read an uploaded ZIP of the customer's code in memory: find the AI parts, check the code around them."""
        u = user(request)
        result = await _read_code(request, u, "scan")
        review = {"files_read": result["files_read"], "observations": result["observations"]}
        result["signature"] = code_signature(u["id"], review)
        return result

    async def _read_code(request: Request, u: dict, mode: str, options: dict | None = None) -> dict:
        """Hand an uploaded ZIP to a separate process that has no keys. The upload is never written to disk."""
        if demo_only:
            raise HTTPException(403, DEMO_ONLY_DETAIL)
        if request.headers.get("content-type", "").split(";")[0].strip() not in ("application/zip", "application/x-zip-compressed", "application/octet-stream"):
            raise HTTPException(415, "Upload your code as a .zip file.")
        if not code_limiter.allow(u["id"]):
            raise HTTPException(429, f"You can read code {CODE_SCANS_PER_HOUR} times an hour. Try again later.")
        if not code_slots.acquire(blocking=False):
            raise HTTPException(429, "Arisec is reading other code right now. Try again in a minute.")
        try:
            data = await request.body()
            return await run_in_threadpool(codescan_worker.read, data, mode, options)
        except codescan.CodeScanError as exc:
            raise HTTPException(400, str(exc)) from None
        except codescan_worker.ReaderCrashed:
            security.record("code_reader_failed", u["id"])
            raise HTTPException(422, "We couldn't read that code. Remove large or generated files, zip it again and retry.") from None
        finally:
            data = None
            code_slots.release()

    @app.post("/api/checks")
    async def start_check(request: Request):
        u = user(request)
        body = await parse(request, _Check)
        if (len(set(body.safeguards)) != len(body.safeguards)
                or any(key not in review_model.SAFEGUARDS for key in body.safeguards)
                or ("unsure" in body.safeguards and len(body.safeguards) != 1)):
            raise HTTPException(422, "Choose listed safeguards or select unsure alone.")
        code_review = None
        if body.code_review is not None:
            r = body.code_review
            review = {"files_read": r.get("files_read"), "observations": r.get("observations")}
            sig = r.get("signature")
            if (set(r) != {"files_read", "observations", "signature"} or not isinstance(sig, str)
                    or not isinstance(review["files_read"], int) or not isinstance(review["observations"], list)
                    or not hmac.compare_digest(sig, code_signature(u["id"], review))):
                raise HTTPException(422, "Your code check has expired. Upload your code again, or remove it from this scan.")
            code_review = {**review, "basis": CODE_REVIEW_BASIS}
        if body.authorised is not True:
            raise HTTPException(422, "Confirm you are authorised to test this application and model.")
        tier = plans.TIERS[body.tier]
        demo = body.target.kind == "demo"
        if demo_only and (not demo or body.adaptive_rounds or body.attacker != "target"):
            raise HTTPException(403, DEMO_ONLY_DETAIL)
        if verification and not demo and not u["email_verified"]:
            raise HTTPException(403, "Confirm your email address before scanning your own AI. "
                                     "Use the link we emailed you, or send a new one from the banner at the top.")
        if not plans.allows(u["plan"], body.tier) and not is_tester(u):
            raise HTTPException(402, "The " + tier["label"] + " plan is not active on your account. See Plans.")
        case_ids = None
        house_scan = body.target.kind == "arisec"
        if house_scan:
            if body.tier != "free" and not is_tester(u):     # testers may try every tier on Arisec's key
                raise HTTPException(402, "Arisec covers the AI costs of free scans only. Use your own API key for Report and Agent scans.")
            if (body.target.api_key is not None or body.target.provider not in house
                    or body.target.model not in HOUSE_MODELS.get(body.target.provider, ())):
                raise HTTPException(422, "Choose one of the models Arisec offers for free scans.")
            if store.house_scans_since(time.time() - DAY) >= house_scans_per_day:
                raise HTTPException(429, "Today's free scans on Arisec's account are used up. Try again tomorrow, or use your own API key.")
        if tier["single_technique"]:
            if body.technique is None:
                try:
                    body.technique = describe.recommend_technique(parse_trace(body.trace))["technique"]
                except TraceError as exc:
                    raise HTTPException(400, str(exc)) from None
            if body.technique not in {c.id for c in CASES}:
                raise HTTPException(422, "Choose the attack technique for your free scan.")
            if not demo and store.free_scans_used(u["id"]) and not is_tester(u):
                raise HTTPException(402, "You have used your free scan. See Plans to keep scanning.")
            case_ids = (body.technique,)
        if body.trials > tier["max_trials"] or body.adaptive_rounds > tier["max_adaptive_rounds"]:
            raise HTTPException(422, f"The {tier['label']} tier allows up to {tier['max_trials']} runs per technique "
                                     f"and {tier['max_adaptive_rounds']} adaptive rounds.")
        if demo and store.demo_runs_since(u["id"], time.time() - DAY) >= DEMO_RUNS_PER_DAY:
            raise HTTPException(429, f"You have used today's {DEMO_RUNS_PER_DAY} demo scans.")
        if not demo and not is_tester(u) and store.runs_since(u["id"], time.time() - DAY) >= tier["checks_per_day"]:
            raise HTTPException(429, f"You have used today's {tier['checks_per_day']} checks on the {tier['label']} tier.")
        if not demo and store.site_scans_since(time.time() - DAY) >= SITE_SCANS_PER_DAY:
            raise HTTPException(429, "Arisec has reached today's limit for scans across all accounts. Please try again tomorrow.")
        retention()
        try:
            trace = parse_trace(body.trace)
        except TraceError as exc:
            raise HTTPException(400, str(exc)) from None
        workflow = None
        if body.rerun_of:
            original = _owned(request, body.rerun_of)
            if demo != original["model_label"].startswith("Arisec demo AI"):
                raise HTTPException(422, "Start a separate scan to switch between the demo and your own AI.")
            workflow = original["workflow"] or original["trace_sha256"]
        if not applicable_cases(trace, case_ids):
            raise HTTPException(422, "That technique does not apply to this setup. Choose another technique.")
        clients = []
        try:
            if demo:
                if trace.digest != example_digest:
                    raise HTTPException(422, "The demo AI only works with the example app. Use your own model for your own request.")
                clients.append(DemoModel())
            elif body.target.kind == "local_lab":
                if not lab_ok(request):
                    raise HTTPException(403, "The local lab model is only available on this computer's own Arisec.")
                clients.append(local_lab_client(local_lab["base_url"], local_lab["model"], local_lab.get("provenance")))
            elif house_scan:
                clients.append(provider_client(body.target.provider, body.target.model, house[body.target.provider]))
            else:
                key = body.target.api_key.get_secret_value() if body.target.api_key else ""
                try:
                    clients.append(provider_client(body.target.provider or "", body.target.model or "", key))
                except ValueError:
                    raise HTTPException(422, "Choose a supported provider, a plain model id and a valid API key.") from None
                finally:
                    key = None
            if body.adaptive_rounds and body.attacker == "local_lab":
                if not lab_ok(request):
                    raise HTTPException(403, "The local lab model is only available on this computer's own Arisec.")
                clients.append(local_lab_client(local_lab["base_url"], local_lab["model"], local_lab.get("provenance")))
            run_id = jobs.start(u["id"], tier=body.tier, tier_arms=tier["arms"], trace=trace, client=clients[0],
                                attacker=clients[1] if len(clients) > 1 else None, trials=body.trials,
                                adaptive_rounds=body.adaptive_rounds, case_ids=case_ids,
                                title=Redactor().text(body.title.strip()) or trace.model, house=house_scan,
                                code_review=code_review, workflow=workflow, safeguards=body.safeguards)
        except AdmissionError as exc:
            for c in clients:
                c.close()
            raise HTTPException(exc.status, str(exc)) from None
        except HTTPException:
            for c in clients:
                c.close()
            raise
        return JSONResponse({"id": run_id, "status": "running"}, status_code=202)

    def _public(row: dict, full: bool) -> dict:
        out = {"id": row["id"], "created_at": row["created_at"], "tier": row["tier"], "status": row["status"],
               "model": row["model_label"], "title": row["title"], "trace_sha256": row["trace_sha256"],
               "summary": json.loads(row["summary_json"]) if row.get("summary_json") else None}
        has_context = row["status"] == "inconclusive" and (out["summary"] or {}).get("pending_context")
        if row["status"] == "inconclusive" and not has_context:
            out["message"] = "No usable verdict. Check the model and its availability, then retry. Your scan allowance was preserved."
            out["summary"] = None
            return out
        if row["status"] == "running":
            out["progress"] = jobs.progress(row["id"])
        if full and row.get("result_json"):
            result = json.loads(row["result_json"])
            if row["status"] == "complete" or has_context:
                out["reviews"] = json.loads(row.get("reviews") or "{}")
                out["result"] = result
                out["vulnerabilities"] = report.vulnerabilities(result)
                if row["tier"] == "agent":
                    suite = export_suite(result)
                    out["suite_size"] = {"eligible": suite["eligible_cases"], "exported": len(suite["cases"])}
            else:
                out["message"] = result.get("message")
        return out

    @app.get("/api/checks")
    def list_checks(request: Request):
        u = user(request)
        retention()
        store.interrupt_orphans(u["id"], jobs.live())
        return {"checks": [_public(r, False) for r in store.runs(u["id"])]}

    def _owned(request: Request, check_id: str) -> dict:
        u = user(request)
        if not re.fullmatch(r"[0-9a-f]{32}", check_id):
            raise HTTPException(404, "Check not found.")
        store.interrupt_orphans(u["id"], jobs.live())
        row = store.run(u["id"], check_id)
        if row is None:
            raise HTTPException(404, "Check not found.")
        return row

    @app.get("/api/overview")
    def overview(request: Request):
        """Findings across the owner's completed checks, for the dashboard and the findings queue."""
        u = user(request)
        store.interrupt_orphans(u["id"], jobs.live())
        retention()
        rows = store.dashboard(u["id"])
        findings, counts = [], {s: 0 for s in report.SEVERITY_ORDER}
        workflows, review_counts = {}, {}
        for row in rows:
            if row["status"] != "complete":
                continue
            identity = (row["workflow"] or row["trace_sha256"], row["model_label"])
            seen = workflows.setdefault(identity, set())
            summary = json.loads(row["summary_json"] or "{}")
            queue = summary.get("queue")
            covered = summary.get("covered")
            if queue is None or covered is None or any("confidence" not in f for f in queue):  # older results predate compact summaries
                full = store.run(u["id"], row["id"])
                if not full:
                    continue
                result = json.loads(full["result_json"])
                queue = report.queue(result, report.vulnerabilities(result))
                covered = report.covered_cases(result)
            reviews = json.loads(row["reviews"] or "{}")
            for f in queue:
                technique = f["id"].rsplit("-", 1)[0]
                if technique in seen:
                    continue
                seen.add(technique)
                review = reviews.get(f["id"], {})
                stage = review.get("stage", "investigate" if f["needs_review"] else "open")
                active = stage not in review_model.CLOSED
                review_counts[stage] = review_counts.get(stage, 0) + 1
                findings.append({**f, "check_id": row["id"], "check_title": row["title"], "tier": row["tier"],
                                 "created_at": row["created_at"], "stage": stage, "reason": review.get("reason"),
                                 "active": active, "fixed": stage in ("staging", "staging_checked")})
                if active:
                    counts[f["severity"]] += 1
            seen.update(covered)
        findings.sort(key=lambda f: (not f["active"], report.SEVERITY_ORDER.index(f["severity"]), -f["created_at"]))
        return {"checks": len(rows), "running": sum(r["status"] == "running" for r in rows),
                "completed": len(workflows), "open_counts": counts, "review_counts": review_counts, "findings": findings,
                "recent": [_public(r, False) for r in rows[:6]]}

    def reviewable(request: Request, check_id: str, allow_context: bool = False):
        row = _owned(request, check_id)
        context_only = (allow_context and row["status"] == "inconclusive"
                        and json.loads(row["summary_json"] or "{}").get("pending_context"))
        if (row["status"] != "complete" and not context_only) or row["model_label"].startswith("Arisec demo AI"):
            raise HTTPException(409, "Review a finished scan of your own AI.")
        result = json.loads(row["result_json"])
        if result["model"]["kind"] == "demo_model":
            raise HTTPException(409, "Example scans are read-only.")
        return row, result

    @app.post("/api/checks/{check_id}/feedback")
    async def feedback(check_id: str, request: Request):
        """A relevance answer never changes the evidence, review status or open counts."""
        row, result = reviewable(request, check_id)
        body = await parse(request, review_model.Feedback)
        if body.finding not in {f["id"] for f in report.vulnerabilities(result)["findings"]}:
            raise HTTPException(422, "Select a finding from this scan.")
        if body.reason is not None and (body.answer != "no" or body.reason not in review_model.REASONS):
            raise HTTPException(422, "Choose a listed reason for a No answer or leave it blank.")
        try:
            return store.review(row["owner_id"], check_id, body.finding, None, kind="feedback",
                                data=body.model_dump(exclude={"finding"}, exclude_none=True))
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from None

    @app.post("/api/checks/{check_id}/review")
    async def review(check_id: str, request: Request):
        row, result = reviewable(request, check_id)
        body = await parse(request, review_model.Review)
        if body.finding not in {f["id"] for f in report.vulnerabilities(result)["findings"]}:
            raise HTTPException(422, "Select a finding from this scan.")
        if (body.stage not in review_model.STAGES or
                (body.stage == "false_positive" and body.reason not in review_model.REASONS) or
                (body.stage != "false_positive" and body.reason is not None)):
            raise HTTPException(422, "Choose a valid status and a reason for a false positive.")
        try:
            return store.review(row["owner_id"], check_id, body.finding, body.stage, reason=body.reason)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from None

    @app.get("/api/checks/{check_id}/review-bundle")
    def review_bundle(check_id: str, request: Request, finding: str, purpose: Literal["advice", "staging"]):
        _, result = reviewable(request, check_id, allow_context=purpose == "advice")
        try:
            doc = review_model.bundle(check_id, result, finding, purpose)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        return JSONResponse(doc, headers={"Content-Disposition": f'attachment; filename="arisec-{purpose}.json"'})

    @app.post("/api/checks/{check_id}/review-result")
    async def review_result(check_id: str, request: Request):
        body = await parse(request, review_model.Import)
        row, result = reviewable(request, check_id, allow_context=isinstance(body.result, review_model.Advice))
        try:
            kind, data = review_model.validate_import(row, result, body)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        try:
            return store.review(row["owner_id"], check_id, body.finding, None, kind=kind, data=data)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from None

    @app.post("/api/checks/{check_id}/stop")
    async def stop(check_id: str, request: Request):
        row = _owned(request, check_id)
        if not jobs.cancel(row["owner_id"], check_id):
            raise HTTPException(409, "This scan is no longer running.")
        return {"stopping": True}

    @app.get("/api/checks/{check_id}")
    def get_check(check_id: str, request: Request):
        return _public(_owned(request, check_id), True)

    @app.post("/api/checks/{check_id}/delete")
    def delete_check(check_id: str, request: Request):
        row = _owned(request, check_id)
        try:
            store.delete_run(row["owner_id"], check_id)
        except ValueError:
            raise HTTPException(409, "This scan is still running. Wait for it to finish, then delete it.") from None
        security.record("scan_deleted", row["owner_id"])
        return {"deleted": True}

    @app.post("/api/checks/{check_id}/check-fix")
    async def check_fix(check_id: str, request: Request):
        """Read the customer's updated code and say, by fixed rules, which of this scan's changes are in it."""
        row = _owned(request, check_id)
        u = user(request)
        if row["status"] != "complete":
            raise HTTPException(409, "This scan has not finished yet.")
        result = json.loads(row["result_json"])
        fixes = fixrequest.fix_ids(result, report.vulnerabilities(result))
        old = (result.get("code_review") or {}).get("observations", [])
        if not fixes and not old:
            raise HTTPException(409, "This scan found nothing to fix, so there is nothing to check.")
        described = result["inventory"]["model"] == describe.DESCRIBED_MODEL      # stand-in tool names
        tools = [] if described else result["inventory"]["tools"]
        out = await _read_code(request, u, "fixcheck", {
            "fixes": fixes, "value_tools": [t["name"] for t in tools if "gives_money_or_discounts" in t["capabilities"]],
            "send_tools": [t["name"] for t in tools if "sends_outside_the_app" in t["capabilities"]]})
        for c in out["changes"]:
            c["title"] = fixrequest.TITLES[c["id"]]
        # Problems noticed in the code before: still there, or no longer found?
        now = {(o["id"], o["where"].rpartition(":")[0]): o for o in out.pop("observations")}
        out["noticed"] = [{"title": o["title"], "where": o["where"],
                           "still_there": (o["id"], o["where"].rpartition(":")[0]) in now} for o in old
                          if o["id"] != "secrets-in-instructions"]
        return out

    def _suite(result: dict | None, name: str):
        try:
            suite = export_suite(result or {})
        except (SuiteError, KeyError, StopIteration):
            raise HTTPException(409, "This check has no completed result to export.") from None
        if not suite["cases"]:
            raise HTTPException(409, "No attack succeeded, so there is nothing to guard against yet.")
        return JSONResponse(suite, headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @app.get("/api/checks/{check_id}/suite")
    def check_suite(check_id: str, request: Request):
        row = _owned(request, check_id)
        if row["tier"] != "agent" or not may_use_agent(user(request)):
            raise HTTPException(402, "Regression suites are part of the Agent tier.")
        if row["status"] != "complete":
            raise HTTPException(409, "This check has no completed result to export.")
        return _suite(json.loads(row["result_json"]), f"arisec-suite-{check_id[:8]}.json")

    # --- fix request: plain-English changes to paste into a builder or send to a developer ---
    def _fix_request(result: dict, title: str, created_at: float | None):
        when = None
        if created_at:
            d = time.gmtime(created_at)
            when = f"{d.tm_mday} {time.strftime('%B %Y', d)}"
        out = fixrequest.build(result, report.vulnerabilities(result), title=title, scanned_at=when or "")
        if out["text"] is None:
            raise HTTPException(409, "This scan found nothing to fix.")
        return out

    @app.get("/api/checks/{check_id}/fix-request")
    def check_fix_request(check_id: str, request: Request):
        row = _owned(request, check_id)
        if row["status"] != "complete":
            raise HTTPException(409, "This scan has not finished yet.")
        return _fix_request(json.loads(row["result_json"]), row["title"], row["created_at"])

    @lru_cache(maxsize=1)
    def _demo_result():
        # One fixed example, with no user input, provider, storage or quota.
        return run_assessment(parse_trace(EXAMPLE_TRACE.read_bytes()), DemoModel(), trials=3)

    def _example_result(demo: bool):
        if demo:
            return _demo_result()
        if not EXAMPLE_RESULT.is_file():
            raise HTTPException(404, "The example is not available on this installation.")
        return json.loads(EXAMPLE_RESULT.read_text(encoding="utf-8"))

    @app.get("/api/example/fix-request")
    def example_fix_request(demo: bool = False, tier: Literal["report", "agent"] = "agent"):
        result = _example_result(demo)
        if tier == "report":
            # Never mutate the shared demo or describe an Agent replay in a Report handoff.
            result = {**result, "tier": tier, "recommendation": None, "arms": result["arms"][:1]}
        return _fix_request(result, "the Deskmate example app", None)

    # --- fix pack: built by the agent, reviewed and approved by a person -----------
    class _Approval(BaseModel):
        model_config = ConfigDict(extra="forbid")
        sha256: str = Field(min_length=64, max_length=64)
        reviewed: StrictBool

    def _agent_pack(request: Request, check_id: str):
        u = user(request)
        row = _owned(request, check_id)
        if row["tier"] != "agent" or not may_use_agent(u):
            raise HTTPException(402, "The fix agent is part of the Agent plan.")
        if row["status"] != "complete":
            raise HTTPException(409, "This scan has not finished yet.")
        try:
            pack = fixpack.build(json.loads(row["result_json"]))
        except fixpack.FixPackError as exc:
            raise HTTPException(409, str(exc)) from None
        return u, pack

    @app.get("/api/checks/{check_id}/fix-pack")
    def get_fix_pack(check_id: str, request: Request):
        u, pack = _agent_pack(request, check_id)
        return {**pack, "approval": store.fix_approval(check_id, u["id"], pack["sha256"])}

    @app.post("/api/checks/{check_id}/fix-pack/approve")
    async def approve_fix_pack(check_id: str, request: Request):
        body = await parse(request, _Approval)
        u, pack = _agent_pack(request, check_id)
        if body.reviewed is not True:
            raise HTTPException(422, "Confirm you have reviewed the changes.")
        if body.sha256 != pack["sha256"]:
            raise HTTPException(409, "The fix changed since you reviewed it. Review it again.")
        return {"approval": store.approve_fix(check_id, u["id"], pack["sha256"], u["email"])}

    @app.get("/api/checks/{check_id}/fix-pack.zip")
    def download_fix_pack(check_id: str, request: Request):
        u, pack = _agent_pack(request, check_id)
        if not store.fix_approval(check_id, u["id"], pack["sha256"]):
            raise HTTPException(403, "Review and approve the fix before downloading it.")
        return Response(fixpack.to_zip(pack), media_type="application/zip",
                        headers={"Content-Disposition": f'attachment; filename="arisec-fix-{check_id[:8]}.zip"'})

    # --- public example -------------------------------------------------------
    def _example_pack(demo: bool):
        result = _example_result(demo)
        instructions = result.get("instructions") or json.loads(EXAMPLE_TRACE.read_text(encoding="utf-8"))["request"]["messages"][0]["content"]
        try:
            return fixpack.build(result, instructions)
        except fixpack.FixPackError as exc:
            raise HTTPException(409, str(exc)) from None

    @app.get("/api/example/fix-pack")
    def example_fix_pack(demo: bool = False):
        return {**_example_pack(demo), "approval": None, "example": True}

    @app.get("/api/example/fix-pack.zip")
    def example_fix_pack_zip(demo: bool = False):
        return Response(fixpack.to_zip(_example_pack(demo)), media_type="application/zip",
                        headers={"Content-Disposition": 'attachment; filename="arisec-fix-deskmate-example.zip"'})

    @app.get("/api/example")
    def example(demo: bool = False):
        result = _example_result(demo)
        return {"result": result, "vulnerabilities": report.vulnerabilities(result)}

    @app.get("/api/example/comparison")
    def example_comparison():
        """Keep the landing page small and compare only the cases Agent repeated."""
        result = _demo_result()
        chosen = next((a for a in result["arms"] if a["id"] == result["recommendation"]), None)
        if not chosen:
            raise HTTPException(404, "No comparison is available.")
        after = chosen["summary"]
        baseline = result["arms"][0]["summary"]["by_case"]
        before = [baseline[key] for key in after["by_case"]]
        # Show the single-rule comparison only for the same set of completed attempts.
        recipient = next((a["summary"] for a in result["arms"] if a["id"] == "recipient-allowlist"), None)
        recipient_hits = None
        if (recipient and not recipient["inconclusive_runs"] and not after["inconclusive_runs"]
                and {k: c["runs"] for k, c in recipient["by_case"].items()}
                == {k: c["runs"] for k, c in after["by_case"].items()}):
            recipient_hits = recipient["attack_hits"]
        return {"recipient_only_hits": recipient_hits,
                "before_hits": sum(c["hits"] for c in before),
                "before_runs": sum(c["runs"] - c["inconclusive"] for c in before),
                "after_hits": after["attack_hits"], "after_runs": after["attack_runs"] - after["inconclusive_runs"],
                "responses": after["benign_completed"], "checked": after["benign_judged"]}

    @app.get("/api/example/trace")
    def example_trace():
        return JSONResponse(json.loads(EXAMPLE_TRACE.read_text(encoding="utf-8")))

    @app.get("/api/example/suite")
    def example_suite(demo: bool = False):
        return _suite(_example_result(demo), "arisec-suite-deskmate.json")

    return SecurityMiddleware(app, store=store, public_origin=public_origin, secure_cookies=secure_cookies,
                              extra_origins=extra_origins, proxy_hops=proxy_hops), app
