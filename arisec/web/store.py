"""SQLite storage: accounts, sessions and replay runs.

Passwords are stored as scrypt hashes; session tokens only as SHA-256 digests,
so a copy of the database cannot be used to sign in. Every run query is scoped
by owner. Plans can only be changed by `set_plan`, which the web layer never
calls: tiers are granted by an operator command.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path

PLANS = ("free", "report", "agent")
SESSION_SECONDS = 7 * 24 * 3600
EMAIL_TOKEN_SECONDS = 24 * 3600
EMAIL_RESEND_SECONDS = 60          # at most one confirmation email a minute per account
EMAIL_SENDS_PER_DAY = 5            # and five a day, so the form cannot be used to flood an inbox
RESET_TOKEN_SECONDS = 3600         # password reset links work for an hour
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+")
_SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1, "dklen": 32, "maxmem": 64 * 1024 * 1024}
# Spend the same work on unknown emails so login timing does not reveal accounts.
_DUMMY = hashlib.scrypt(b"arisec-dummy", salt=b"0" * 16, **_SCRYPT)


class CredentialError(ValueError):
    """Deliberately vague: never says whether the email or the password was wrong."""


def validate_credentials(email, password) -> tuple[str, str]:
    if not isinstance(email, str) or not isinstance(password, str):
        raise CredentialError("Enter an email address and a password.")
    email = email.strip().lower()
    if len(email) > 254 or not _EMAIL.fullmatch(email):
        raise CredentialError("Enter a valid email address.")
    if not 12 <= len(password) <= 256:
        raise CredentialError("Use a password of at least 12 characters.")
    return email, password


def _hash(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, **_SCRYPT)


def _token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


class Store:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with closing(self.connect()) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, salt BLOB NOT NULL, pw BLOB NOT NULL,
                    plan TEXT NOT NULL DEFAULT 'report', created_at REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS sessions (
                    token TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires_at REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS runs (
                    id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, created_at REAL NOT NULL, tier TEXT NOT NULL,
                    status TEXT NOT NULL, model_label TEXT NOT NULL, trace_sha256 TEXT NOT NULL,
                    title TEXT NOT NULL DEFAULT '', summary_json TEXT, result_json TEXT);
                CREATE INDEX IF NOT EXISTS runs_owner ON runs(owner_id, created_at);
                CREATE TABLE IF NOT EXISTS fix_approvals (
                    check_id TEXT NOT NULL, owner_id TEXT NOT NULL, pack_sha256 TEXT NOT NULL,
                    approved_by TEXT NOT NULL, approved_at REAL NOT NULL, PRIMARY KEY (check_id, pack_sha256));
                CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
                CREATE TABLE IF NOT EXISTS email_tokens (
                    token TEXT PRIMARY KEY, user_id TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL);
                CREATE INDEX IF NOT EXISTS email_tokens_user ON email_tokens(user_id, created_at);
                CREATE TABLE IF NOT EXISTS reset_tokens (
                    token TEXT PRIMARY KEY, user_id TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL);
                CREATE INDEX IF NOT EXISTS reset_tokens_user ON reset_tokens(user_id, created_at);
            """)
            columns = {r["name"] for r in db.execute("PRAGMA table_info(users)")}
            if "terms_version" not in columns:       # added after the first release: which terms were accepted, when
                db.execute("ALTER TABLE users ADD COLUMN terms_version TEXT")
                db.execute("ALTER TABLE users ADD COLUMN terms_accepted_at REAL")
            if "house" not in {r["name"] for r in db.execute("PRAGMA table_info(runs)")}:   # scans paid for by Arisec
                db.execute("ALTER TABLE runs ADD COLUMN house INTEGER NOT NULL DEFAULT 0")
            if "email_verified_at" not in columns:   # added with sign-up confirmation emails
                db.execute("ALTER TABLE users ADD COLUMN email_verified_at REAL")

    def connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA journal_mode=WAL")
        return db

    # --- accounts -------------------------------------------------------------
    def create_user(self, email: str, password: str, terms_version: str | None = None) -> dict:
        email, password = validate_credentials(email, password)
        salt = secrets.token_bytes(16)
        user = {"id": secrets.token_hex(16), "email": email, "plan": "free", "email_verified": False}
        now = time.time()
        try:
            with closing(self.connect()) as db, db:
                db.execute("INSERT INTO users (id, email, salt, pw, plan, created_at, terms_version, terms_accepted_at) "
                           "VALUES (?,?,?,?,?,?,?,?)",
                           (user["id"], email, salt, _hash(password, salt), "free", now, terms_version,
                            now if terms_version else None))
        except sqlite3.IntegrityError:
            raise CredentialError("That account could not be created.") from None
        return user

    def authenticate(self, email, password) -> dict:
        try:
            email, password = validate_credentials(email, password)
        except CredentialError:
            hmac.compare_digest(_hash("invalid-input-padding", b"0" * 16), _DUMMY)
            raise CredentialError("Email or password is incorrect.") from None
        with closing(self.connect()) as db:
            row = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if row is None:
            hmac.compare_digest(_hash(password, b"0" * 16), _DUMMY)
            raise CredentialError("Email or password is incorrect.")
        if not hmac.compare_digest(_hash(password, row["salt"]), row["pw"]):
            raise CredentialError("Email or password is incorrect.")
        return {"id": row["id"], "email": row["email"], "plan": row["plan"],
                "email_verified": row["email_verified_at"] is not None}

    def purge_runs(self, before: float) -> int:
        """Retention: delete finished scans created before `before`, with their fix approvals.
        Scans still queued or running are never touched."""
        with closing(self.connect()) as db, db:
            old = [r["id"] for r in db.execute(
                "SELECT id FROM runs WHERE created_at < ? AND status NOT IN ('queued','running')", (before,))]
            for run_id in old:
                db.execute("DELETE FROM fix_approvals WHERE check_id=?", (run_id,))
                db.execute("DELETE FROM runs WHERE id=?", (run_id,))
        return len(old)

    def site_scans_since(self, since: float) -> int:
        """Scans of real AI models across every account (demo scans excluded), for the site-wide daily cap."""
        with closing(self.connect()) as db:
            return db.execute("SELECT COUNT(*) FROM runs WHERE created_at >= ? AND model_label NOT LIKE 'Arisec demo AI%' "
                              "AND status IN ('queued','running','complete')", (since,)).fetchone()[0]

    def house_scans_since(self, since: float) -> int:
        """Scans run on Arisec's own provider keys, across every account (failed ones included: they still cost)."""
        with closing(self.connect()) as db:
            return db.execute("SELECT COUNT(*) FROM runs WHERE house=1 AND created_at >= ?", (since,)).fetchone()[0]

    def delete_user(self, user_id: str) -> None:
        """Erase an account and everything it owns: scans, results, fix approvals and sessions.
        Refused while one of its scans is still running, so no worker writes to a deleted account."""
        with closing(self.connect()) as db, db:
            if db.execute("SELECT 1 FROM runs WHERE owner_id=? AND status IN ('queued','running') LIMIT 1",
                          (user_id,)).fetchone():
                raise ValueError("a scan is still running")
            for table, column in (("fix_approvals", "owner_id"), ("runs", "owner_id"), ("sessions", "user_id"), ("email_tokens", "user_id"), ("reset_tokens", "user_id"),
                                  ("users", "id")):
                db.execute(f"DELETE FROM {table} WHERE {column}=?", (user_id,))

    def delete_user_by_email(self, email: str) -> None:
        """Operator only (tools/arisec_admin.py), for erasure requests that arrive by email."""
        with closing(self.connect()) as db:
            row = db.execute("SELECT id FROM users WHERE email=?", (email.strip().lower(),)).fetchone()
        if row is None:
            raise ValueError("no such account")
        self.delete_user(row["id"])

    def set_plan(self, email: str, plan: str) -> None:
        """Operator only (tools/arisec_admin.py). Never reachable from a request."""
        if plan not in PLANS:
            raise ValueError("unknown plan")
        with closing(self.connect()) as db, db:
            if db.execute("UPDATE users SET plan=? WHERE email=?", (plan, email.strip().lower())).rowcount != 1:
                raise ValueError("no such account")

    # --- sessions -------------------------------------------------------------
    def new_session(self, user_id: str) -> str:
        token = secrets.token_urlsafe(32)
        now = time.time()
        with closing(self.connect()) as db, db:
            db.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
            db.execute("INSERT INTO sessions VALUES (?,?,?)", (_token_digest(token), user_id, now + SESSION_SECONDS))
        return token

    def session_user(self, token: str | None) -> dict | None:
        if not token or len(token) > 100 or not re.fullmatch(r"[A-Za-z0-9_-]+", token):
            return None
        with closing(self.connect()) as db:
            row = db.execute("SELECT u.id, u.email, u.plan, u.email_verified_at IS NOT NULL AS email_verified "
                             "FROM sessions s JOIN users u ON u.id = s.user_id "
                             "WHERE s.token=? AND s.expires_at > ?", (_token_digest(token), time.time())).fetchone()
        return {**dict(row), "email_verified": bool(row["email_verified"])} if row else None

    # --- email confirmation ---------------------------------------------------
    def _new_token(self, table: str, user_id: str, lifetime: float) -> str:
        """A one-time emailed token; only its digest is stored. Raises ValueError when sent too often."""
        token = secrets.token_urlsafe(32)
        now = time.time()
        with self._lock, closing(self.connect()) as db, db:
            db.execute(f"DELETE FROM {table} WHERE expires_at < ? AND created_at < ?", (now, now - 24 * 3600))
            recent = db.execute(f"SELECT COUNT(*), MAX(created_at) FROM {table} WHERE user_id=? AND created_at >= ?",
                                (user_id, now - 24 * 3600)).fetchone()
            if recent[0] >= EMAIL_SENDS_PER_DAY:
                raise ValueError("Too many emails of this kind today. Try again tomorrow.")
            if recent[1] and now - recent[1] < EMAIL_RESEND_SECONDS:
                raise ValueError("An email was sent less than a minute ago. Check your inbox, then try again.")
            db.execute(f"INSERT INTO {table} VALUES (?,?,?,?)", (_token_digest(token), user_id, now, now + lifetime))
        return token

    @staticmethod
    def _token_shape_ok(token) -> bool:
        return isinstance(token, str) and 20 <= len(token) <= 100 and re.fullmatch(r"[A-Za-z0-9_-]+", token) is not None

    def new_email_token(self, user_id: str) -> str:
        return self._new_token("email_tokens", user_id, EMAIL_TOKEN_SECONDS)

    def verify_email(self, token: str) -> bool:
        """Confirm the account that a valid, unexpired token belongs to. Used tokens stop working."""
        if not self._token_shape_ok(token):
            return False
        now = time.time()
        with self._lock, closing(self.connect()) as db, db:
            row = db.execute("SELECT user_id FROM email_tokens WHERE token=? AND expires_at > ?",
                             (_token_digest(token), now)).fetchone()
            if row is None:
                return False
            db.execute("UPDATE users SET email_verified_at=COALESCE(email_verified_at, ?) WHERE id=?", (now, row["user_id"]))
            # Keep the rows for the daily send count, but make every outstanding link unusable.
            db.execute("UPDATE email_tokens SET expires_at=? WHERE user_id=?", (now, row["user_id"]))
        return True

    # --- password reset -------------------------------------------------------
    def user_id_for_email(self, email: str) -> str | None:
        if not isinstance(email, str):
            return None
        with closing(self.connect()) as db:
            row = db.execute("SELECT id FROM users WHERE email=?", (email.strip().lower(),)).fetchone()
        return row["id"] if row else None

    def new_reset_token(self, user_id: str) -> str:
        return self._new_token("reset_tokens", user_id, RESET_TOKEN_SECONDS)

    def reset_password(self, token: str, password: str) -> dict:
        """Set a new password with a valid reset token. Every reset link and every session of the
        account stops working, and the email counts as confirmed (the person read a message sent to it).
        Raises CredentialError for a weak password, ValueError for a bad or used token."""
        if not isinstance(password, str) or not 12 <= len(password) <= 256:
            raise CredentialError("Use a password of at least 12 characters.")
        if not self._token_shape_ok(token):
            raise ValueError("bad token")
        salt = secrets.token_bytes(16)
        hashed = _hash(password, salt)          # slow: done before taking the lock
        now = time.time()
        with self._lock, closing(self.connect()) as db, db:
            row = db.execute("SELECT user_id FROM reset_tokens WHERE token=? AND expires_at > ?",
                             (_token_digest(token), now)).fetchone()
            if row is None:
                raise ValueError("bad token")
            uid = row["user_id"]
            db.execute("UPDATE users SET salt=?, pw=?, email_verified_at=COALESCE(email_verified_at, ?) WHERE id=?",
                       (salt, hashed, now, uid))
            db.execute("UPDATE reset_tokens SET expires_at=? WHERE user_id=?", (now, uid))
            db.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
            user = db.execute("SELECT id, email, plan FROM users WHERE id=?", (uid,)).fetchone()
        return {**dict(user), "email_verified": True}

    def mark_verified(self, email: str) -> None:
        """Operator command: confirm an address by hand."""
        with closing(self.connect()) as db, db:
            if db.execute("UPDATE users SET email_verified_at=COALESCE(email_verified_at, ?) WHERE email=?",
                          (time.time(), email.strip().lower())).rowcount != 1:
                raise ValueError("no account has that email address")

    def end_session(self, token: str | None) -> None:
        if token:
            with closing(self.connect()) as db, db:
                db.execute("DELETE FROM sessions WHERE token=?", (_token_digest(token),))

    # --- runs -------------------------------------------------------------------
    def insert_run(self, run: dict) -> None:
        with closing(self.connect()) as db, db:
            db.execute("INSERT INTO runs (id, owner_id, created_at, tier, status, model_label, trace_sha256, title, house) "
                       "VALUES (:id,:owner_id,:created_at,:tier,:status,:model_label,:trace_sha256,:title,:house)",
                       {"house": 0, **run})

    def finish_run(self, run_id: str, status: str, summary: dict | None, result: dict | None) -> None:
        with closing(self.connect()) as db, db:
            db.execute("UPDATE runs SET status=?, summary_json=?, result_json=? WHERE id=? AND status='running'",
                       (status, json.dumps(summary) if summary else None, json.dumps(result) if result else None, run_id))

    def interrupt_orphans(self, owner_id: str, live: set[str]) -> None:
        with closing(self.connect()) as db, db:
            for row in db.execute("SELECT id FROM runs WHERE owner_id=? AND status='running'", (owner_id,)).fetchall():
                if row["id"] not in live:
                    db.execute("UPDATE runs SET status='interrupted', result_json=? WHERE id=? AND status='running'",
                               (json.dumps({"message": "The service restarted before this check finished."}), row["id"]))

    def run(self, owner_id: str, run_id: str) -> dict | None:
        with closing(self.connect()) as db:
            row = db.execute("SELECT * FROM runs WHERE id=? AND owner_id=?", (run_id, owner_id)).fetchone()
        return dict(row) if row else None

    def runs(self, owner_id: str, limit: int = 50) -> list[dict]:
        with closing(self.connect()) as db:
            rows = db.execute("SELECT id, created_at, tier, status, model_label, trace_sha256, title, summary_json "
                              "FROM runs WHERE owner_id=? ORDER BY created_at DESC LIMIT ?", (owner_id, limit)).fetchall()
        return [dict(r) for r in rows]

    def runs_since(self, owner_id: str, since: float) -> int:
        with closing(self.connect()) as db:
            # Failed or interrupted checks do not count against a limit.
            return db.execute("SELECT COUNT(*) FROM runs WHERE owner_id=? AND created_at >= ? AND status IN ('running','complete') "
                              "AND model_label NOT LIKE 'Arisec demo AI%'", (owner_id, since)).fetchone()[0]

    def free_scans_used(self, owner_id: str) -> int:
        """Free scans that ran or are running. A failed or interrupted scan does not use up the allowance."""
        with closing(self.connect()) as db:
            return db.execute("SELECT COUNT(*) FROM runs WHERE owner_id=? AND tier='free' AND status IN ('running','complete') "
                              "AND model_label NOT LIKE 'Arisec demo AI%'", (owner_id,)).fetchone()[0]

    def demo_runs_since(self, owner_id: str, since: float) -> int:
        with closing(self.connect()) as db:
            return db.execute("SELECT COUNT(*) FROM runs WHERE owner_id=? AND created_at >= ? AND model_label LIKE 'Arisec demo AI%'",
                              (owner_id, since)).fetchone()[0]

    def approve_fix(self, check_id: str, owner_id: str, pack_sha256: str, approved_by: str) -> dict:
        """Record who approved exactly which fix pack. Approving again keeps the first record."""
        with closing(self.connect()) as db, db:
            db.execute("INSERT OR IGNORE INTO fix_approvals VALUES (?,?,?,?,?)",
                       (check_id, owner_id, pack_sha256, approved_by, time.time()))
        return self.fix_approval(check_id, owner_id, pack_sha256)

    def fix_approval(self, check_id: str, owner_id: str, pack_sha256: str) -> dict | None:
        with closing(self.connect()) as db:
            row = db.execute("SELECT approved_by, approved_at, pack_sha256 FROM fix_approvals "
                             "WHERE check_id=? AND owner_id=? AND pack_sha256=?", (check_id, owner_id, pack_sha256)).fetchone()
        return dict(row) if row else None

    def running_count(self, owner_id: str) -> int:
        with closing(self.connect()) as db:
            return db.execute("SELECT COUNT(*) FROM runs WHERE owner_id=? AND status='running'", (owner_id,)).fetchone()[0]
