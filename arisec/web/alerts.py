"""Security events: a short log of what happened to accounts, and an email to the operator when it looks wrong.

An event is a kind, a time and (when known) an account id. Never an email address, password, internet
address, key or scan content. Events are kept for EVENT_DAYS, written to the server log for the host to
collect, and counted: when one kind passes its hourly threshold the operator gets one email an hour about it.
"""
from __future__ import annotations

import logging
import threading
import time

log = logging.getLogger("arisec.security")
EVENT_DAYS = 90
HOUR = 3600.0
# How many in an hour are worth an email. Kinds not listed are only recorded.
THRESHOLDS = {
    "login_failed": 30, "login_blocked": 3, "code_failed": 10, "reset_requested": 20, "signup": 20,
    "account_deleted": 5, "scan_failed": 5, "email_failed": 3, "server_error": 1, "code_reader_failed": 3,
}
WORDS = {
    "login_failed": "failed sign-ins", "login_blocked": "accounts blocked after repeated wrong passwords",
    "code_failed": "wrong sign-in codes (the password was right)", "reset_requested": "password reset requests",
    "signup": "new accounts", "account_deleted": "accounts deleted", "scan_failed": "scans that failed",
    "email_failed": "emails that could not be sent", "server_error": "unexpected server errors",
    "code_reader_failed": "code uploads that crashed or overran the reader",
}


class SecurityLog:
    def __init__(self, store, send=None):
        """`send(subject, text)` emails the operator; None records without emailing."""
        self.store, self._send = store, send
        self._lock = threading.Lock()
        self._alerted: dict[str, float] = {}

    def record(self, kind: str, user_id: str | None = None, detail: str = "") -> None:
        """Never raises: a full disk or a broken mail server must not stop someone signing in."""
        try:
            now = time.time()
            (log.warning if kind in THRESHOLDS and kind != "signup" else log.info)(
                "event=%s account=%s %s", kind, (user_id or "-")[:12], detail)
            count = self.store.add_event(kind, user_id, now, now - HOUR)
            limit = THRESHOLDS.get(kind)
            if limit is None or count < limit or self._send is None:
                return
            with self._lock:
                if now - self._alerted.get(kind, 0.0) < HOUR:
                    return
                self._alerted[kind] = now
            self._send(f"Arisec security alert: {WORDS[kind]}",
                       f"Arisec counted {count} {WORDS[kind]} in the last hour. The alert level is {limit}.\n\n"
                       "What to do: open the server log (fly logs --app arisec) and follow the steps in\n"
                       "docs/INCIDENT.md. You get at most one email an hour about each kind of event.\n")
        except Exception as exc:
            log.error("Security event could not be recorded: %s", type(exc).__name__)
