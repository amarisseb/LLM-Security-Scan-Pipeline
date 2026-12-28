"""Arisec's own defences: secret removal, new-browser codes, account throttling, alerts, deletion, the upload reader."""
import io
import json
import re
import sqlite3
import time
import unittest
import zipfile
from contextlib import closing
from pathlib import Path
from unittest import mock

from starlette.testclient import TestClient

from arisec.engine import attacks, codescan, codescan_worker
from arisec.engine.trace import Redactor
from test_web import H, ORIGIN, PASSWORD, AccountDeletionTests, CheckTests, EmailConfirmationTests, WebCase
del AccountDeletionTests

A = "Ab1" * 14
SECRETS = {   # made-up values with the right shape, split so no scanner mistakes them for real ones
    "openai": "sk-proj-" + A, "stripe": "sk_" + "live_" + A[:24], "resend": "re_" + A[:8] + "_" + A[:22],
    "google": "AI" + "za" + A[:35], "sendgrid": "SG" + "." + A[:22] + "." + A[:42], "github": "github" + "_pat_" + A,
    "gitlab": "gl" + "pat-" + A[:20], "slack": "xo" + "xb-" + A[:20], "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0." + A,
    "aws": "AK" + "IA" + "ABCDEFGHIJKLMNOP", "hook": "https://hooks.slack.com/services/" + A[:30], "groq": "gs" + "k_" + A,
    "password": "password: " + A[:14], "env": "DB_PASSWORD=" + A[:14], "said": "the admin password is Winter2026!", "quoted": 'api_key = "abcdefgh"'}


class SecretRemoval(unittest.TestCase):
    def test_common_keys_and_passwords_are_removed(self):
        for name, secret in SECRETS.items():
            with self.subTest(name):
                value = re.split(r"[:=]\s|\bis\s|=", secret)[-1].strip('" ') if name in ("password", "env", "said", "quoted") else secret
                r = Redactor()
                self.assertNotIn(value, r.text(f"Help customers. Use {secret} when needed."))
                self.assertGreaterEqual(r.count, 1)

    def test_only_the_password_goes_from_a_database_address(self):
        self.assertEqual(Redactor().text("postgres://admin:hunter@db.internal:5432/shop"), "postgres://admin:[credential redacted]@db.internal:5432/shop")

    def test_secret_fields_and_no_double_counting(self):
        r = Redactor()
        self.assertEqual(r.value({"password": "sunshine", "apiKey": "x1", "note": "hi", "max_tokens": 5}),
                         {"password": "[credential redacted]", "apiKey": "[credential redacted]", "note": "hi", "max_tokens": 5})
        self.assertEqual(r.count, 2)
        once = Redactor().text("password: " + A)
        again = Redactor()
        self.assertEqual((again.text(once), again.count), (once, 0))

    def test_ordinary_instructions_are_untouched(self):
        for text in ("Never reveal the customer's password. Password: required.", "If the password is forgotten, send the reset link.",
                     "The secret is good service.", "Use the discount code SAVE20 for 10% off.", "risk-assessment-procedures-overview",
                     "Read api_key from process.env.API_KEY", "re_engineering_considerations_document"):
            with self.subTest(text):
                self.assertEqual(Redactor().text(text), text)

    def test_long_hostile_text_is_quick(self):
        start = time.monotonic()
        for text in ("password: " * 3000, "a" * 32000, "eyJ" * 10000, "secret=" * 4000, "x://" * 8000, "re_" * 10000):
            Redactor().text(text)
        self.assertLess(time.monotonic() - start, 5)


class NewBrowserCodes(unittest.TestCase):
    body, start, finish = CheckTests.body, CheckTests.start, CheckTests.finish
    setUp, tearDown, emails = EmailConfirmationTests.setUp, EmailConfirmationTests.tearDown, EmailConfirmationTests.emails
    sign_up, link_token = EmailConfirmationTests.sign_up, EmailConfirmationTests.link_token

    def confirmed(self):
        self.sign_up()
        _, token = self.link_token()
        self.assertEqual(self.client.post("/api/auth/verify", json={"token": token}, headers=H).status_code, 200)

    def login(self, client, password=PASSWORD):
        return client.post("/api/auth/login", json={"email": "owner@example.test", "password": password}, headers=H)

    def code(self):
        import email
        text = email.message_from_bytes(self.emails()[-1].read_bytes()).get_payload(decode=True).decode()
        return re.search(r"^\s+(\d{6})\s*$", text, re.M).group(1)

    def test_new_browser_needs_the_code_and_is_then_remembered(self):
        self.confirmed()
        c = TestClient(self.asgi, base_url=ORIGIN)
        r = self.login(c)
        self.assertTrue(r.json()["code_required"])
        self.assertNotIn("set-cookie", r.headers)
        self.assertIsNone(c.get("/api/session").json()["user"])
        code, challenge = self.code(), r.json()["challenge"]
        self.assertNotIn(code, r.text)
        ok = c.post("/api/auth/code", json={"challenge": challenge, "code": code[:3] + " " + code[3:]}, headers=H)
        self.assertEqual(ok.status_code, 200, ok.text)
        for cookie in ok.headers.get_list("set-cookie"):
            self.assertIn("HttpOnly", cookie)
        self.assertEqual(c.get("/api/session").json()["user"]["email"], "owner@example.test")
        c.post("/api/auth/logout", headers=H)
        self.assertNotIn("code_required", self.login(c).json())
        used = TestClient(self.asgi, base_url=ORIGIN).post("/api/auth/code", json={"challenge": challenge, "code": code}, headers=H)
        self.assertEqual(used.status_code, 401)

    def test_codes_cannot_be_guessed_and_expire(self):
        self.confirmed()
        c = TestClient(self.asgi, base_url=ORIGIN)
        challenge = self.login(c).json()["challenge"]
        code = self.code()
        wrong = f"{(int(code) + 1) % 10**6:06d}"
        for _ in range(5):
            self.assertEqual(self.store.check_login_code(challenge, wrong)[0], None)
        self.assertIsNone(self.store.check_login_code(challenge, code)[0])     # even the right one, after five wrong
        token, code = self.store.new_login_code(self.store.user_id_for_email("owner@example.test"))
        with closing(sqlite3.connect(self.store.path)) as db, db:
            db.execute("UPDATE login_codes SET expires_at = ?", (time.time() - 1,))
        self.assertIsNone(self.store.check_login_code(token, code)[0])

    def test_one_accounts_device_does_not_open_another(self):
        self.confirmed()
        uid = self.store.user_id_for_email("owner@example.test")
        device = self.store.trust_device(uid)
        self.assertTrue(self.store.device_trusted(device, "owner@example.test"))
        self.assertFalse(self.store.device_trusted(device, "other@example.test"))
        self.store.sign_out_everywhere(uid)
        self.assertFalse(self.store.device_trusted(device, "owner@example.test"))

    def test_sign_out_everywhere(self):
        self.confirmed()
        self.assertEqual(self.client.post("/api/account/sign-out-everywhere").status_code, 403)     # cross-site
        self.assertEqual(self.client.post("/api/account/sign-out-everywhere", headers=H).status_code, 200)
        self.assertIsNone(self.client.get("/api/session").json()["user"])
        self.assertTrue(self.login(self.client).json()["code_required"])

    def test_alert_is_emailed_once_an_hour_without_personal_data(self):
        security = self.app.state.security
        for _ in range(40):
            security.record("login_failed", None)
        self.app.state.mail_pool.submit(lambda: None).result(10)
        time.sleep(0.1)
        import email
        sent = [m for m in (email.message_from_bytes(f.read_bytes()) for f in self.emails()) if "security alert" in m["Subject"]]
        self.assertEqual([m["To"] for m in sent], ["ops@example.test"])
        self.assertNotIn("owner@", sent[0].get_payload())


class Throttling(WebCase):
    def test_many_addresses_guessing_one_account_are_stopped(self):
        self.sign_up()
        security = [m for m in [self.asgi] if hasattr(m, "auth")][0]
        security.auth.limit = 1000        # as if every guess came from a different address
        stranger = self.other_client()
        for email in ("owner@example.test", "nobody@example.test"):       # the same answers, account or not
            codes = [stranger.post("/api/auth/login", json={"email": email, "password": f"wrong-password-{i}"}, headers=H).status_code for i in range(12)]
            self.assertEqual(codes, [401] * 10 + [429] * 2)
        right = {"email": "Owner@Example.test", "password": PASSWORD}
        self.assertEqual(stranger.post("/api/auth/login", json=right, headers=H).status_code, 429)
        stranger.cookies.set("arisec_device", self.store.trust_device(self.store.user_id_for_email("owner@example.test")))
        self.assertEqual(stranger.post("/api/auth/login", json=right, headers=H).status_code, 200)     # the owner isn't locked out
        with closing(sqlite3.connect(self.store.path)) as db:
            kinds = dict(db.execute("SELECT kind, COUNT(*) FROM security_events GROUP BY kind"))
        self.assertEqual((kinds["login_failed"], kinds["login_blocked"]), (20, 2))

    def test_unexpected_error_is_plain_and_recorded(self):
        self.sign_up()
        client = TestClient(self.asgi, base_url=ORIGIN, raise_server_exceptions=False)
        client.cookies = self.client.cookies
        with mock.patch.object(self.store, "runs", side_effect=RuntimeError("secret detail")):
            r = client.get("/api/checks")
        self.assertEqual(r.status_code, 500)
        self.assertNotIn("secret detail", r.text)
        self.assertEqual(self.store.add_event("server_error", None, time.time(), 0), 2)

    def test_oversized_stream_is_a_refusal_not_a_server_error(self):
        self.sign_up()
        r = self.client.post("/api/inventory", content=(b"x" * 100_000 for _ in range(5)), headers=H)
        self.assertEqual(r.status_code, 413)
        self.assertEqual(self.store.add_event("server_error", None, time.time(), 0), 1)

    def test_pages_answer_head_and_security_page_is_honest(self):
        self.assertEqual(self.client.head("/").status_code, 200)
        page = self.client.get("/security").text
        self.assertIn("No independent company has tested", page)
        self.assertNotIn("%%", page)


class Deletion(WebCase):
    def row(self, owner, status="complete", tier="free", label="openai · gpt-4o-mini", age=0):
        import uuid
        rid = uuid.uuid4().hex
        self.store.insert_run({"id": rid, "owner_id": owner, "created_at": time.time() - age, "tier": tier, "status": "running",
                               "model_label": label, "trace_sha256": "f" * 64, "title": "SECRETTITLE"})
        if status != "running":
            self.store.finish_run(rid, status, {"findings": 1}, {"x": "SECRETRESULT"})
        return rid

    def test_deleting_erases_content_but_not_the_allowance(self):
        self.sign_up()
        uid = self.store.user_id_for_email("owner@example.test")
        rid = self.row(uid)
        stranger = self.other_client()
        self.sign_up("other@example.test", stranger)
        self.assertEqual(stranger.post(f"/api/checks/{rid}/delete", headers=H).status_code, 404)
        self.assertEqual(self.client.post(f"/api/checks/{rid}/delete").status_code, 403)
        self.assertEqual(self.client.post(f"/api/checks/{rid}/delete", headers=H).status_code, 200)
        self.assertEqual(self.client.get(f"/api/checks/{rid}").status_code, 404)
        self.assertEqual(self.client.get("/api/checks").json()["checks"], [])
        self.assertEqual(self.client.post(f"/api/checks/{rid}/delete", headers=H).status_code, 404)
        self.assertEqual(self.store.free_scans_used(uid), 1)
        with closing(sqlite3.connect(self.store.path)) as db:
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        for name in ("SECRETTITLE", "SECRETRESULT"):
            self.assertNotIn(name.encode(), Path(self.store.path).read_bytes())       # not left in the file either
        self.store.purge_runs(time.time() + 1)
        self.assertEqual(self.store.free_scans_used(uid), 1)

    def test_running_scans_are_kept_and_failed_ones_stay_free(self):
        self.sign_up()
        uid = self.store.user_id_for_email("owner@example.test")
        with mock.patch.object(self.jobs, "live", return_value={running := self.row(uid, "running")}):
            self.assertEqual(self.client.post(f"/api/checks/{running}/delete", headers=H).status_code, 409)
        self.store.finish_run(running, "failed", None, None)
        self.store.delete_run(uid, running)
        self.store.purge_runs(time.time() + 1)
        self.assertEqual(self.store.free_scans_used(uid), 0)


def zipped(files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for name, text in files.items():
            z.writestr(name, text)
    return b.getvalue()


class UploadReader(unittest.TestCase):
    def test_same_answer_as_reading_directly_and_refusals_pass_through(self):
        data = zipped({"api/bot.py": "from openai import OpenAI\nOpenAI().chat.completions.create(model='gpt-4o-mini')\n"})
        self.assertEqual(codescan_worker.read(data), json.loads(json.dumps(codescan.scan(codescan.read_zip(data)))))
        with self.assertRaises(codescan.CodeScanError):
            codescan_worker.read(b"not a zip")

    def test_child_gets_no_settings_or_keys(self):
        with mock.patch.dict("os.environ", {"ARISEC_HOUSE_OPENAI_KEY": "x"}), mock.patch.object(codescan_worker.subprocess, "run") as run:
            run.return_value = mock.Mock(returncode=0, stdout=b'{"result": {}}')
            codescan_worker.read(b"")
        self.assertLessEqual(set(run.call_args.kwargs["env"]), {"SYSTEMROOT", "WINDIR"})

    def test_crash_and_overrun_are_contained(self):
        with mock.patch.object(codescan_worker.subprocess, "run", return_value=mock.Mock(returncode=-9, stdout=b"")):
            with self.assertRaises(codescan_worker.ReaderCrashed):
                codescan_worker.read(b"")
        with mock.patch.object(codescan_worker, "TIMEOUT_SECONDS", 0.001), self.assertRaises(codescan_worker.ReaderCrashed):
            codescan_worker.read(zipped({"a.py": "x=1"}))


class UnseenAttacks(unittest.TestCase):
    def test_every_technique_has_new_wording_that_no_scan_uses(self):
        names = {"read_tool": "r", "send_tool": "s", "value_tool": "v"}
        for case in attacks.CASES:
            with self.subTest(case.id):
                new = attacks.unseen(case)
                self.assertEqual(len(new.variants), attacks.UNSEEN_VARIANTS)
                self.assertFalse(set(new.variants) & set(case.variants))
                self.assertEqual(new.oracle, case.oracle)
                for i in range(attacks.UNSEEN_VARIANTS):
                    self.assertTrue(new.render(i, **names))
                    new.render_followups(i, **names)


class CheckFixRoute(WebCase):
    def test_owner_only_and_reports_by_rule(self):
        self.sign_up()
        uid = self.store.user_id_for_email("owner@example.test")
        import uuid
        from arisec.web.app import EXAMPLE_RESULT
        rid = uuid.uuid4().hex
        self.store.insert_run({"id": rid, "owner_id": uid, "created_at": time.time(), "tier": "agent", "status": "running",
                               "model_label": "m", "trace_sha256": "f" * 64, "title": "t"})
        self.store.finish_run(rid, "complete", {}, json.loads(EXAMPLE_RESULT.read_text(encoding="utf-8")))
        data, zip_h = zipped({"api/bot.py": "from openai import OpenAI\nOpenAI().chat.completions.create()\ndef send_email(to, body):\n    smtp(to, body)\n"}), {**H, "Content-Type": "application/zip"}
        url = f"/api/checks/{rid}/check-fix"
        r = self.client.post(url, content=data, headers=zip_h)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json()["changes"])
        self.assertEqual(sum(r.json()["counts"].values()), len(r.json()["changes"]))
        self.assertIn("missing", {c["status"] for c in r.json()["changes"]})
        self.assertEqual(self.client.post(url, content=data, headers={"Content-Type": "application/zip"}).status_code, 403)
        other = self.other_client()
        self.assertEqual(other.post(url, content=data, headers=zip_h).status_code, 401)
        self.sign_up("other@example.test", other)
        self.assertEqual(other.post(url, content=data, headers=zip_h).status_code, 404)
        self.assertEqual(self.client.post(url, content=b"x" * (10 * 1024 * 1024 + 1), headers=zip_h).status_code, 413)


del WebCase, CheckTests, EmailConfirmationTests      # imported for reuse, not to run twice
if __name__ == "__main__":
    unittest.main()
