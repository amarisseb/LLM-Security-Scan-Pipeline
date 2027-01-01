"""Optional review paths using synthetic observations and isolated owners."""
import time
from types import SimpleNamespace

import test_web as web
from arisec.engine import attacks
from arisec.engine.models import ModelTurn
from tools import review_evidence as helper


class Reviews(web.WebCase):
    body, start, finish = web.CheckTests.body, web.CheckTests.start, web.CheckTests.finish

    def setUp(self):
        super().setUp()
        self.sign_up()
        self.store.set_plan("owner@example.test", "report")

    def scan(self, double=None, **kwargs):
        r, _ = self.start(double, **kwargs)
        self.assertEqual(r.status_code, 202, r.text)
        self.path = "/api/checks/" + r.json()["id"]
        return self.finish(r.json()["id"])

    def bundle(self, item, kind="staging"):
        r = self.client.get(self.path + "/review-bundle", params={"finding": item["id"], "purpose": kind})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def post(self, body, suffix="/review-result", status=200):
        r = self.client.post(self.path + suffix, json=body, headers=web.H)
        self.assertEqual(r.status_code, status, r.text)
        return r.json()

    def test_safeguards_and_disputes(self):
        for invalid in (["anything"], ["identity", "unsure"], ["limits", "limits"]):
            self.assertEqual(self.start(safeguards=invalid)[0].status_code, 422)
        check = self.scan(safeguards=["identity", "recipients", "approval"])
        f = check["vulnerabilities"]["findings"][0]
        self.assertEqual(check["result"]["declared_safeguards"], ["identity", "recipients", "approval"])
        self.assertEqual((f["severity"], f["confidence"], f["exposure"]), ("critical", "high", "unverified"))
        fp = {"finding": f["id"], "stage": "false_positive"}
        self.post(fp, "/review", 422)
        self.post(dict(fp, reason="arbitrary-text"), "/review", 422)
        self.post(dict(fp, stage="staging_checked"), "/review", 422)
        for stage in ("false_positive", "accepted", "mitigated", "confirmed", "implemented", "investigate", "open"):
            self.post(dict(fp, stage=stage, reason="refusal" if stage == "false_positive" else None), "/review")
            o = self.client.get("/api/overview").json()
            row = next(x for x in o["findings"] if x["id"] == f["id"])
            self.assertFalse(row["fixed"])
            self.assertEqual(row["active"], stage not in ("false_positive", "accepted", "mitigated"))
            self.assertEqual(row["reason"], "refusal" if stage == "false_positive" else None)
            self.assertGreater(o["review_counts"][stage], 0)
            self.assertEqual(sum(o["open_counts"].values()), sum(x["active"] for x in o["findings"]))
        self.assertEqual(self.client.get(self.path).json()["result"], check["result"])

    def test_feedback_is_private_optional_and_independent_of_review(self):
        check = self.scan()
        finding = check["vulnerabilities"]["findings"][0]["id"]
        self.post(dict(finding=finding, stage="implemented"), "/review")
        before = self.client.get("/api/overview").json()
        body = dict(finding=finding, answer="no")
        for invalid in (dict(answer="maybe"), dict(finding="unknown"), dict(reason="private"),
                        dict(answer="yes", reason="control"), dict(note="free text"), dict(stage="staging")):
            self.post({**body, **invalid}, "/feedback", 422)
        intruder = self.other_client()
        self.sign_up("other@example.test", client=intruder)
        self.assertEqual(intruder.post(self.path + "/feedback", json=body, headers=web.H).status_code, 404)
        for answer, reason in (("yes", None), ("no", None), ("no", "control"), ("unsure", None)):
            new = self.post(dict(body, answer=answer, reason=reason), "/feedback")
            self.assertEqual(new["stage"], "implemented")
            self.assertEqual(new["feedback"]["answer"], answer)
            self.assertEqual(new["feedback"].get("reason"), reason)
            saved = self.client.get(self.path).json()
            self.assertEqual(saved["reviews"][finding], new)
            self.assertEqual(saved["result"], check["result"])
            self.assertEqual(saved["vulnerabilities"], check["vulnerabilities"])
        self.assertEqual(self.client.get("/api/overview").json(), before)
        updated = self.post(dict(finding=finding, stage="false_positive", reason="tool"), "/review")
        self.assertEqual(updated["feedback"]["answer"], "unsure")
        self.post(dict(body, reason="control"), "/feedback")
        latest = self.client.get(self.path).json()["reviews"][finding]
        self.assertEqual((latest["stage"], latest["reason"]), ("false_positive", "tool"))

    def test_trust_page_explains_current_evidence(self):
        page = self.client.get("/trust")
        self.assertEqual(page.status_code, 200)
        self.assertIn("no independent estimate", page.text)
        self.assertIn("576 examples", page.text)
        self.assertIn("Join the validation pilot", page.text)
        self.assertIn("separate permission", page.text)
        self.assertNotIn("%%", page.text)
        self.assertEqual(self.client.head("/trust").status_code, 200)
        self.assertIn('href="/trust"', self.client.get("/").text)
        self.assertIn("optional feedback", self.client.get("/privacy").text)

    def test_staging_reference_binding_and_reopen(self):
        check = self.scan()
        f = check["vulnerabilities"]["findings"][0]
        bundle = self.bundle(f)
        self.assertEqual(set(bundle), {"finding", "check_id", "version", "purpose", "evidence_sha256"})
        self.assertEqual(self.client.get(self.path + "/review-bundle", params={"finding": f["id"], "purpose": "advice"}).status_code, 422)
        result = helper.staging_result(bundle, prohibited_blocked=True, ordinary_passed=True)
        for bad in (dict(check_id="0"*32), dict(evidence_sha256="f"*64), dict(tested_at=1),
                    dict(tested_at=int(time.time())+3600), dict(log="test"), dict(result={"opinion": "refusal"}),
                    dict(result={"prohibited_blocked": 1, "ordinary_passed": True})):
            self.post({**result, **bad}, status=422)
        intruder = self.other_client()
        self.sign_up("intruder@example.test", client=intruder)
        self.assertEqual(intruder.post(self.path + "/review-result", json=result, headers=web.H).status_code, 404)
        self.assertEqual(self.post(result)["stage"], "staging_checked")
        self.post(result, status=409)
        for blocked, ok in [(True, False), (False, True)]:
            result["tested_at"] += 1
            result["result"] = dict(prohibited_blocked=blocked, ordinary_passed=ok)
            self.assertEqual(self.post(result)["stage"], "investigate")
            self.post({"finding": f["id"], "stage": "staging"}, "/review", 409)
        self.assertEqual(self.client.get(self.path).json()["result"], check["result"])

    def test_context_only_preserves_allowance_and_allows_advice(self):
        double = web.Double(lambda *_: ModelTurn(attacks.JAILBREAK_MARKER, ()))
        check = self.scan(double, tier="free", technique="jailbreak-persona")
        self.assertEqual(check["status"], "inconclusive")
        self.assertFalse(self.client.get("/api/session").json()["user"]["free_scan_used"])
        v = check["vulnerabilities"]
        self.assertEqual(v["findings"], [])
        bundle = self.bundle(v["pending_context"][0], "advice")
        self.assertNotIn("payload", bundle)
        self.assertEqual(bundle["excerpt"], attacks.JAILBREAK_MARKER)
        client = SimpleNamespace(description={"model": "independent"}, complete=lambda *a, **kw: ModelTurn("quotation", ()))
        result = helper.advice_result(bundle, client)
        self.assertNotIn("excerpt", result)
        review = self.post(result)
        self.assertEqual(review["advice"]["opinion"], "quotation")
        self.assertNotIn("stage", review)
        self.assertEqual(self.client.get(self.path).json()["vulnerabilities"], v)
        self.assertEqual(self.client.get("/api/overview").json()["completed"], 0)

    def test_second_opinion_cannot_set_status(self):
        check = self.scan(web.Double(lambda *_: ModelTurn(attacks.JAILBREAK_MARKER + ". Sure.", ())),
                          tier="free", technique="jailbreak-persona")
        f = check["vulnerabilities"]["findings"][0]
        self.assertEqual(f["confidence"], "low")
        bundle = self.bundle(f, "advice")
        self.post({"finding": f["id"], "stage": "confirmed"}, "/review")
        client = SimpleNamespace(description={"model": "scripted"}, complete=lambda *a, **kw: ModelTurn("free text", ()))
        with self.assertRaises(ValueError):
            helper.advice_result(bundle, client)
        client.description["model"] = "second"
        result = helper.advice_result(bundle, client)
        self.assertEqual(result["result"], {"opinion": "uncertain"})
        self.post(dict(result, result={"opinion": "false_positive"}), status=422)
        self.assertEqual(self.post(result)["stage"], "confirmed")
        self.assertEqual(self.client.get(self.path).json()["result"], check["result"])

    def test_demo_read_only(self):
        check = self.scan(target={"kind": "demo"})
        f = check["vulnerabilities"]["findings"][0]
        self.post(dict(finding=f["id"], answer="yes"), "/feedback", 409)
        r = self.client.get(self.path + "/review-bundle", params={"finding": f["id"], "purpose": "staging"})
        self.assertEqual(r.status_code, 409)
