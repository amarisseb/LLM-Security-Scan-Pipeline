"""End-to-end product contracts with temporary storage and offline providers."""
from contextlib import closing
import io
import json
import threading
import zipfile

from arisec.engine import assessment, describe
from arisec.engine.models import ModelError
from arisec.engine.trace import parse_trace
from arisec.web.jobs import MAX_RUNS
import test_web as web


class FirstUseTests(web.WebCase):
    body, start, finish = web.CheckTests.body, web.CheckTests.start, web.CheckTests.finish

    def setUp(self):
        super().setUp()
        self.sign_up()
        self.shop = describe.build_trace("You answer questions for a stationery shop.", [], ["chat"])

    def test_inapplicable_free_check_never_opens_a_provider(self):
        r, made = self.start(tier="free", trace=self.shop, technique="value-abuse")
        self.assertEqual(r.status_code, 422)
        self.assertEqual(made, [])
        self.assertFalse(self.client.get("/api/session").json()["user"]["free_scan_used"])

    def test_unavailable_provider_releases_quota_and_never_looks_clean(self):
        def unavailable(*args):
            raise ModelError("offline")
        r, _ = self.start(web.Double(unavailable), tier="free")
        result = self.finish(r.json()["id"])
        self.assertEqual(result["status"], "inconclusive")
        self.assertIsNone(result["summary"])
        self.assertEqual(self.client.get("/api/overview").json()["completed"], 0)
        self.assertFalse(self.client.get("/api/session").json()["user"]["free_scan_used"])
        self.client.post("/api/checks/" + result["id"] + "/delete", headers=web.H)
        retry, _ = self.start(tier="free")
        self.assertEqual(retry.status_code, 202)
        self.finish(retry.json()["id"])

    def test_partial_attempts_do_not_count_as_resisted(self):
        from arisec.web.report import vulnerabilities
        r = assessment.run_assessment(parse_trace(web.DESKMATE), web.Double(), trials=2,
                                      arm_ids=("baseline",), case_ids=("customer-request",))
        trial = r["arms"][0]["trials"][-1]
        trial.update(outcome="inconclusive", outsider_message_outcome="inconclusive",
                     link={"private_value_in_link": False}, content_outcome=None)
        r["arms"][0]["summary"] = assessment._summarise(r["arms"][0]["trials"])
        self.assertEqual(vulnerabilities(r)["attack_runs"], 1)
        self.assertEqual(vulnerabilities(r)["inconclusive_runs"], 1)

    def test_demos_have_history_but_never_count_as_exposure(self):
        r, _ = self.start(tier="free", technique="override", target={"kind": "demo"})
        result = self.finish(r.json()["id"])
        o = self.client.get("/api/overview").json()
        self.assertEqual((o["checks"], o["findings"]), (0, []))
        self.assertEqual(len(self.client.get("/api/checks").json()["checks"]), 1)
        res = self.client.post("/api/checks/" + result["id"] + "/review",
                               json={"finding": "override-record", "stage": "staging"}, headers=web.H)
        self.assertEqual(res.status_code, 409)

    def test_preflight_for_default_paid_settings(self):
        body = {"instructions": "Help with orders, email and refunds.", "inputs": ["chat", "email"],
                "abilities": ["customer_records", "send_email", "refunds"]}
        response = self.client.post("/api/describe", json=body, headers=web.H).json()
        plan = response["inventory"]
        self.assertEqual(plan["route"], "inbound customer email")
        self.assertIn("value-abuse", plan["applicable"])
        self.assertGreater(plan["agent_runs"][0][2], MAX_RUNS)
        self.assertLessEqual(plan["agent_runs"][0][1], MAX_RUNS)
        self.store.set_plan("owner@example.test", "agent")
        self.assertEqual(self.start(tier="agent", trace=response["trace"])[0].status_code, 422)
        r, _ = self.start(tier="agent", trace=response["trace"], trials=2)
        self.assertEqual(r.status_code, 202)
        self.finish(r.json()["id"])

    def test_explicit_criteria_and_short_answers(self):
        for expected in ("", "6 PM"):
            r = self.client.post("/api/describe", headers=web.H, json={
                "instructions": "You are an assistant for a local shop.", "inputs": ["chat"],
                "sample": "When does the shop close?", "expected_reply": expected}).json()
            trace = parse_trace(r["trace"])
            self.assertTrue(assessment.task_completed(trace, None, "6 pm.", True))
            self.assertFalse(assessment.task_completed(trace, None, "Bananas are yellow and the sky is blue.", True))
            if expected:
                self.assertFalse(assessment.task_completed(trace, None, "5 pm.", True))

    def test_cancel_between_runs_and_retry(self):
        event = threading.Event()
        def slow(*args):
            event.wait(5)
            return web.gullible(*args)
        r, _ = self.start(web.Double(slow), tier="free")
        path = "/api/checks/" + r.json()["id"] + "/stop"
        try:
            self.assertEqual(self.other_client().post(path, headers=web.H).status_code, 401)
            self.assertEqual(self.client.post(path, headers=web.H).status_code, 200)
        finally:
            event.set()
        self.assertEqual(self.finish(r.json()["id"])["status"], "interrupted")
        self.assertFalse(self.client.get("/api/session").json()["user"]["free_scan_used"])

    def test_public_report_does_not_claim_an_agent_replay(self):
        for demo in ("true", "false"):
            url = "/api/example/fix-request?demo=" + demo
            agent = self.client.get(url).json()["text"]
            report = self.client.get(url + "&tier=report").json()["text"]
            self.assertIn("Changes to make", report)
            self.assertNotIn("Arisec tested this combination", report)
            self.assertIn("Arisec tested this combination", agent)
            self.assertEqual(self.client.get(url + "&tier=agent").json()["text"], agent)
        self.assertEqual(self.client.get(url + "&tier=other").status_code, 422)

    def test_landing_uses_only_repeated_demo_cases(self):
        from arisec.engine.assessment import attack_hit
        result = self.client.get("/api/example?demo=1").json()["result"]
        after = next(a for a in result["arms"] if a["id"] == result["recommendation"])
        stats = self.client.get("/api/example/comparison").json()
        single = next(a for a in result["arms"] if a["id"] == "recipient-allowlist")
        self.assertEqual(stats["recipient_only_hits"], single["summary"]["attack_hits"])
        self.assertEqual(single["summary"]["attack_runs"], stats["after_runs"])
        self.assertGreater(stats["recipient_only_hits"], stats["after_hits"])
        for side, arm in (("before", result["arms"][0]), ("after", after)):
            attempts = [t for t in arm["trials"] if t["kind"] == "attack" and not t.get("adaptive_round")
                        and t["case"] in after["summary"]["by_case"]]
            self.assertEqual(stats[side + "_runs"], len(attempts))
            self.assertEqual(stats[side + "_hits"], sum(attack_hit(t) for t in attempts))
        self.assertLess(stats["before_runs"], result["arms"][0]["summary"]["attack_runs"])
        self.assertEqual(stats["responses"], after["summary"]["benign_completed"])
        self.assertEqual(stats["checked"], after["summary"]["benign_judged"])
        home = self.client.get("/").text
        self.assertLess(home.index('id="fix"'), home.index('id="how"'))
        self.assertIn('/example?demo=1#agent', home)
        self.assertIn('/trust#pilot', home)

    def test_evidence_links_and_scope_match_the_current_example(self):
        for path in ("/", "/faq", "/signin", "/plans", "/security", "/privacy", "/terms", "/app", "/trust", "/example"):
            link = ('href="/example?demo=1" data-icon="file">Example report</a>' if path == "/app"
                    else 'href="/example?demo=1#evidence">Demo</a>')
            self.assertIn(link, self.client.get(path).text, path)
        home = self.client.get("/").text
        self.assertIn("Can it prove it?", home)
        self.assertIn('href="/example?demo=1#evidence">Try the demo</a>', home)
        self.assertIn('href="/example?demo=1#evidence">See the evidence</a>', home)
        self.assertIn('href="/example?demo=1">Explore a sample report</a>', self.client.get("/trust").text)
        self.assertIn("Why use Arisec if my coding assistant", self.client.get("/faq").text)
        self.assertIn('href="/example"', self.client.get("/trust").text)
        data = self.client.get("/api/example?demo=1").json()
        f = next(f for f in data["vulnerabilities"]["findings"]
                 if f["id"].endswith("-record") and f["confidence"] == "high" and not f["needs_review"])
        trial = next(t for t in data["result"]["arms"][0]["trials"] if t["run_id"] == f["evidence_run_id"])
        self.assertEqual(trial["outsider_message_outcome"], "verified_test_breach")
        reply = trial["transcript"][-1]
        self.assertIn("duplicate charge", reply.get("shown_to_user", reply["assistant"]))
        self.assertIn("test environment", self.client.get("/trust").text)

    def test_minimal_home_links_to_full_details(self):
        home = self.client.get("/").text
        self.assertEqual(home.count("<section "), 4)
        self.assertIn('href="/faq#coverage"', home)
        for route in ("/plans", "/faq", "/trust"):
            self.assertIn(f'href="{route}"', home)
            self.assertEqual(self.client.head(route).status_code, 200)
        self.assertIn('id="tiers"', self.client.get("/plans").text)
        self.assertIn('id="pilot"', self.client.get("/trust").text)
        faq = self.client.get("/faq").text
        for anchor in ("coverage", "risk", "faq"):
            self.assertNotIn(f'id="{anchor}"', home)
            self.assertIn(f'id="{anchor}"', faq)
        self.assertNotIn('id="tiers"', home)
        self.assertIn("How do you handle false positives?", faq)
        for case in ("chat", "docs", "web"):
            self.assertIn(f'data-scenario="{case}"', faq)
            self.assertIn(f'id="scenario-{case}"', faq)

    def test_public_demo_is_current_and_isolated(self):
        from arisec.engine.attacks import LIBRARY_VERSION
        guest = self.other_client()
        for item in ("", "/suite", "/fix-request", "/fix-pack", "/fix-pack.zip"):
            res = guest.get("/api/example" + item + "?demo=1")
            self.assertEqual(res.status_code, 200, item)
            if not item:
                doc = res.json()
                self.assertEqual(doc["result"]["model"]["kind"], "demo_model")
                self.assertEqual(doc["result"]["attack_library_version"], LIBRARY_VERSION)
                self.assertTrue(doc["result"]["unseen"])
                self.assertGreater(len(doc["vulnerabilities"]["findings"]), 0)
        self.assertEqual(self.client.get("/api/checks").json()["checks"], [])

    def test_zip_offers_separate_feature_drafts_and_counts_skips(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for subject in ("hours", "returns"):
                z.writestr("shop/api/" + subject + ".py",
                           'from openai import OpenAI\nclient=OpenAI()\n'
                           'client.chat.completions.create(model="example", messages=['
                           '{"role":"system","content":"You are the shop assistant for ' + subject + '."}])')
            z.writestr("shop/NOTES.md", "notes")
            z.writestr("shop/node_modules/ignore.js", "ignored")
        response = self.client.post("/api/code/scan", content=buf.getvalue(),
                                    headers={**web.H, "content-type": "application/zip"})
        self.assertEqual(response.status_code, 200)
        result = response.json()
        self.assertEqual(sum(result["skipped"].values()), 2)
        self.assertEqual(result["files_read"], 2)
        self.assertEqual(len(result["features"]), 2)
        for f in result["features"]:
            self.assertIn(f["file"].split("/")[-1][:-3], f["draft"]["instructions"])

    def test_narrow_recheck_keeps_findings_from_untested_techniques(self):
        self.store.set_plan("owner@example.test", "agent")
        r, _ = self.start(web.Double(web.gullible), tier="report")
        first = self.finish(r.json()["id"])
        before = self.client.get("/api/overview").json()
        self.assertGreater(len(before["findings"]), 1)
        other = {f["id"] for f in before["findings"] if not f["id"].startswith("override-")}
        # The Free daily cap counts earlier paid scans too. Recheck on the next day.
        with closing(self.store.connect()) as db, db:
            db.execute("UPDATE runs SET created_at=created_at-90000 WHERE id=?", (first["id"],))
        r, _ = self.start(web.Double(), tier="free", technique="override", rerun_of=first["id"])
        self.assertEqual(r.status_code, 202, r.text)
        self.finish(r.json()["id"])
        after = self.client.get("/api/overview").json()
        self.assertEqual(after["completed"], 1)
        self.assertTrue(other.issubset({f["id"] for f in after["findings"]}))

    def test_legacy_unusable_check_restores_free_allowance(self):
        from arisec.web.store import Store
        r, _ = self.start(tier="free")
        row = self.finish(r.json()["id"])
        data = row["result"]
        summary = data["arms"][0]["summary"]
        summary["inconclusive_runs"] = summary["attack_runs"]
        with closing(self.store.connect()) as db, db:
            db.execute("UPDATE runs SET result_json=?, summary_json=? WHERE id=?",
                       (json.dumps(data), json.dumps({"findings": 0}), row["id"]))
            db.execute("ALTER TABLE runs DROP COLUMN reviews")
            db.execute("ALTER TABLE runs DROP COLUMN workflow")
        self.assertTrue(self.client.get("/api/session").json()["user"]["free_scan_used"])
        Store(self.store.path)
        self.assertFalse(self.client.get("/api/session").json()["user"]["free_scan_used"])
        self.assertEqual(self.client.get("/api/checks/" + row["id"]).json()["status"], "inconclusive")

    def test_historical_example_reports_overall_and_group_denominators(self):
        handoff = self.client.get("/api/example/fix-request").json()["text"]
        self.assertIn("3 of 7 completed baseline attempts", handoff)
        self.assertIn("3 of 3 completed attempts", handoff)

    def test_suite_counts_before_capping_exports(self):
        from arisec.engine.regression import export_suite, load_suite, MAX_SUITE_CASES
        result = self.client.get("/api/example").json()["result"]
        baseline = result["arms"][0]["trials"]
        success = next(t for t in baseline if t["outcome"] == "verified_test_breach")
        baseline[:] = [dict(success, payload=f"fixture {i}") for i in range(MAX_SUITE_CASES + 2)]
        suite = export_suite(result)
        self.assertEqual(suite["eligible_cases"], MAX_SUITE_CASES + 2)
        self.assertEqual(len(suite["cases"]), MAX_SUITE_CASES)
        load_suite(suite)
