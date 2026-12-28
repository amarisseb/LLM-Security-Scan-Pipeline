"""Outermost ASGI boundary: headers, body limits, rate limits, CSRF and sessions.

Order of checks for every HTTP request:
1. Per-IP rate limit (tighter for sign-in and sign-up).
2. Body size limit, enforced while streaming (no full read before the check).
3. Unsafe methods must be same-origin: the Origin header must match the
   configured public origin, and the custom `X-Arisec` header must be present
   (a cross-site form cannot set it).
4. The session cookie is resolved to a user and placed in `scope["state"]`.
   Identity is never taken from request bodies.
Every response gets the security headers, including a CSP that allows only
same-origin scripts (no inline script), styles and connections.
"""
from __future__ import annotations

import ipaddress

import re
import threading
import time
from collections import OrderedDict
from http.cookies import SimpleCookie

from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse

COOKIE = "arisec_session"
DEVICE_COOKIE = "arisec_device"       # marks a browser that has already entered an emailed sign-in code
MAX_BODY_BYTES = 300 * 1024
# Paths that take a file upload, and their own (larger) limit. Everything else keeps MAX_BODY_BYTES.
UPLOAD_LIMITS = {"/api/code/scan": 10 * 1024 * 1024}
FIX_CHECK_PATH = re.compile(r"/api/checks/[0-9a-f]{32}/check-fix")      # also takes a code upload
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
       "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")


class RateLimiter:
    def __init__(self, limit: int, window: float = 60.0, max_keys: int = 20000):
        self.limit, self.window, self.max_keys = limit, window, max_keys
        self._hits: dict[str, tuple[int, float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            if len(self._hits) >= self.max_keys:
                self._hits = {k: v for k, v in self._hits.items() if v[1] > now}
                if len(self._hits) >= self.max_keys:
                    return False
            count, end = self._hits.get(key, (0, now + self.window))
            if end <= now:
                count, end = 0, now + self.window
            self._hits[key] = (count + 1, end)
            return count < self.limit


class FailureLimiter:
    """Wrong passwords per account, whatever address they come from. In memory; the oldest entry goes first when full."""
    def __init__(self, limit: int = 10, window: float = 900.0, max_keys: int = 20000):
        self.limit, self.window, self.max_keys = limit, window, max_keys
        self._fails: OrderedDict[str, tuple[int, float]] = OrderedDict()
        self._lock = threading.Lock()

    def blocked(self, key: str) -> bool:
        with self._lock:
            count, end = self._fails.get(key, (0, 0.0))
            return count >= self.limit and end > time.monotonic()

    def fail(self, key: str) -> bool:
        """Count one failure. True when this one reaches the limit."""
        now = time.monotonic()
        with self._lock:
            count, end = self._fails.pop(key, (0, 0.0))
            if end <= now:
                count, end = 0, now + self.window
            self._fails[key] = (count + 1, end)
            while len(self._fails) > self.max_keys:
                self._fails.popitem(last=False)
            return count + 1 == self.limit

    def clear(self, key: str) -> None:
        with self._lock:
            self._fails.pop(key, None)


def client_key(scope, proxy_hops: int = 0) -> str:
    """The visitor's address for rate limiting.

    With `proxy_hops` trusted proxies in front, the visitor is the address the outermost
    proxy appended: the `proxy_hops`-th X-Forwarded-For entry counted from the right. Entries
    further left were written by the visitor and are ignored, so they cannot dodge limits.
    IPv6 visitors share a /64, since one connection usually controls that whole block.
    """
    peer = (scope.get("client") or ("unknown", 0))[0]
    if proxy_hops > 0:
        forwarded = [part.strip()
                     for name, value in scope.get("headers", []) if name.lower() == b"x-forwarded-for"
                     for part in value.decode("latin-1").split(",")]
        if len(forwarded) < proxy_hops:
            return "unproxied"   # every real request passes the proxy; share one strict bucket
        peer = forwarded[-proxy_hops]
    try:
        address = ipaddress.ip_address(peer)
    except ValueError:
        return "unknown"
    if address.version == 6:
        if address.ipv4_mapped:
            return str(address.ipv4_mapped)
        if not address.is_loopback:
            return str(ipaddress.ip_network(f"{address}/64", strict=False))
    return str(address)


class SecurityMiddleware:
    def __init__(self, app, *, store, public_origin: str, secure_cookies: bool, extra_origins=(),
                 request_limit: int = 240, auth_limit: int = 10, signups_per_hour: int = 5, proxy_hops: int = 0):
        self.app, self.store = app, store
        self.proxy_hops = proxy_hops
        self.public_origin = public_origin.rstrip("/")
        self.www_host = b"www." + self.public_origin.split("://", 1)[-1].lower().encode()
        self.origins = {public_origin.rstrip("/")} | {o.rstrip("/") for o in extra_origins}
        self.secure_cookies = secure_cookies
        self.requests, self.auth = RateLimiter(request_limit), RateLimiter(auth_limit)
        # New accounts per address per hour: each account gets a free scan, so cap how fast they can be made.
        self.signups = RateLimiter(signups_per_hour, window=3600.0)

    def _headers(self, scope, headers):
        drop = {b"content-security-policy", b"x-content-type-options", b"referrer-policy", b"x-frame-options",
                b"permissions-policy", b"cross-origin-opener-policy", b"strict-transport-security"}
        out = [(k, v) for k, v in headers if k.lower() not in drop]
        out += [(b"content-security-policy", CSP.encode()), (b"x-content-type-options", b"nosniff"),
                (b"referrer-policy", b"no-referrer"), (b"x-frame-options", b"DENY"),
                (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=()"),
                (b"cross-origin-opener-policy", b"same-origin")]
        if scope["path"].startswith("/api/") and not any(k.lower() == b"cache-control" for k, _ in out):
            out.append((b"cache-control", b"no-store"))
        elif not scope["path"].startswith("/api/"):
            # Pages and assets revalidate (ETag) so a new release is never mixed with an old script.
            out = [(k, v) for k, v in out if k.lower() != b"cache-control"] + [(b"cache-control", b"no-cache")]
        if self.secure_cookies:
            out.append((b"strict-transport-security", b"max-age=31536000; includeSubDomains"))
        return out

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def secured_send(message):
            if message["type"] == "http.response.start":
                message = {**message, "headers": self._headers(scope, message.get("headers", []))}
            await send(message)

        async def reject(status, detail):
            await JSONResponse({"detail": detail}, status_code=status)(scope, receive, secured_send)

        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        peer = client_key(scope, self.proxy_hops)
        path, method = scope.get("path", ""), scope.get("method", "GET")
        if not self.requests.allow(peer):
            await reject(429, "Too many requests. Wait a minute and try again.")
            return
        if method in ("GET", "HEAD") and headers.get(b"host", b"").lower() == self.www_host:
            # One address for the site: sessions and same-origin checks belong to the main one.
            target = self.public_origin.encode() + (scope.get("raw_path") or path.encode())
            if scope.get("query_string"):
                target += b"?" + scope["query_string"]
            await secured_send({"type": "http.response.start", "status": 308,
                                "headers": [(b"location", target), (b"content-length", b"0")]})
            await secured_send({"type": "http.response.body", "body": b""})
            return
        if path in ("/api/auth/login", "/api/auth/code", "/api/account/sign-out-everywhere", "/api/auth/signup", "/api/auth/verify", "/api/auth/verify/resend",
                    "/api/auth/reset/request", "/api/auth/reset",
                    "/api/account/delete") and not self.auth.allow(peer):
            await reject(429, "Too many sign-in attempts. Wait a minute and try again.")
            return
        limit = UPLOAD_LIMITS.get(path, MAX_BODY_BYTES) if method == "POST" else MAX_BODY_BYTES
        if method == "POST" and FIX_CHECK_PATH.fullmatch(path):
            limit = UPLOAD_LIMITS["/api/code/scan"]
        length = headers.get(b"content-length")
        if length is not None and (not length.isdigit() or int(length) > limit):
            await reject(413, "That request is too large.")
            return
        if method not in ("GET", "HEAD", "OPTIONS"):
            origin = headers.get(b"origin", b"").decode("latin-1")
            if origin not in self.origins or headers.get(b"x-arisec") != b"1":
                await reject(403, "Request blocked: it did not come from the Arisec app.")
                return
        # Counted only for same-origin requests, so blocked cross-site posts can't use up a visitor's allowance.
        if path == "/api/auth/signup" and method == "POST" and not self.signups.allow(peer):
            await reject(429, "Too many new accounts from this network. Try again in an hour.")
            return

        received = {"bytes": 0}

        async def bounded_receive():
            message = await receive()
            if message["type"] == "http.request":
                received["bytes"] += len(message.get("body", b""))
                if received["bytes"] > limit:
                    raise _TooLarge()
            return message

        token = device = None
        if b"cookie" in headers:
            cookie = SimpleCookie()
            try:
                cookie.load(headers[b"cookie"].decode("latin-1"))
                token = cookie[COOKIE].value if COOKIE in cookie else None
                device = cookie[DEVICE_COOKIE].value if DEVICE_COOKIE in cookie else None
            except Exception:
                token = device = None
        state = scope.setdefault("state", {})
        state["user"] = self.store.session_user(token)
        state["session_token"] = token
        state["device_token"] = device
        try:
            await self.app(scope, bounded_receive, secured_send)
        except _TooLarge:
            await reject(413, "That request is too large.")


class _TooLarge(HTTPException):
    """A normal refusal to the app inside, so an oversized upload never looks like a server fault."""
    def __init__(self):
        super().__init__(413, "That request is too large.")


def session_cookie(token: str, *, secure: bool, clear: bool = False, name: str = COOKIE, days: int = 7) -> str:
    parts = [f"{name}={'' if clear else token}", "Path=/", "HttpOnly", "SameSite=Strict"]
    if secure:
        parts.append("Secure")
    parts.append("Max-Age=0" if clear else f"Max-Age={days * 24 * 3600}")
    return "; ".join(parts)
