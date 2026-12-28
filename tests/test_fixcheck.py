"""Check my fix: fixed rules, no benefit of the doubt."""
import unittest

from arisec.engine import fixcheck
from arisec.engine.codescan import SourceFile

AI = "import OpenAI from 'openai';\nconst r = await openai.chat.completions.create({model:'gpt-4o-mini', messages, tools});\n"
DECL = "const tools=[{type:'function',function:{name:'apply_refund',description:'refund',parameters:{type:'object'}}}];\n"


def js(body, path="server/api/chat.ts"):
    return [SourceFile(path, AI + DECL + body)]


def one(files, fix, **kw):
    return fixcheck.check(files, fixes=[fix], **kw)["changes"][0]


class ValueLimit(unittest.TestCase):
    def status(self, body):
        return one(js(body), "value-limit")["status"]

    def test_a_real_check_is_found_with_its_line(self):
        r = one(js("async function applyRefund(args) {\n  const order = await find(args.id);\n"
                   "  if (args.amount > order.total) throw new Error('no');\n  await pay(args.amount);\n}\n"), "value-limit")
        self.assertEqual(r["status"], "found")
        self.assertIn("args.amount > order.total", r["code"])
        self.assertTrue(r["where"].startswith("server/api/chat.ts:"))

    def test_no_check_is_missing(self):
        self.assertEqual(self.status("async function applyRefund(args) {\n  await pay(args.amount);\n}\n"), "missing")

    def test_comments_strings_and_other_functions_do_not_count(self):
        for body in ("function applyRefund(args) {\n  // if (args.amount > 50) throw new Error()\n  return pay(args.amount);\n}\n",
                     "function applyRefund(args) {\n  log('if (amount > 50) throw');\n  return pay(args.amount);\n}\n",
                     "function applyRefund(args) {\n  /* check_amount(amount, 50) */\n  return pay(args.amount);\n}\n",
                     "function applyRefund(args) {\n  return pay(args.amount);\n}\nfunction other(amount) {\n  if (amount > 5) throw 1;\n}\n",
                     "function applyRefund(args) {\n  if (args.amount > 50) console.log('big');\n  pay(args.amount);\n}\n"):
            with self.subTest(body=body[:60]):
                self.assertEqual(self.status(body), "missing")

    def test_declared_but_code_not_found_is_never_a_pass(self):
        self.assertEqual(self.status(""), "cannot_tell")
        self.assertEqual(one([SourceFile("a.ts", "export const x = 1")], "value-limit")["status"], "cannot_tell")

    def test_one_unchecked_tool_fails_the_change(self):
        body = ("function applyRefund(args) {\n  if (args.amount > 50) throw 1;\n}\nfunction giveCredit(args) {\n  pay(args.amount);\n}\n")
        self.assertEqual(one(js(body), "value-limit", value_tools=["apply_refund", "give_credit"])["status"], "missing")

    def test_python_and_the_arisec_guard(self):
        guard = SourceFile("arisec_guard.py", "def check_amount(amount, allowed_amount):\n    if amount > allowed_amount:\n        raise ValueError\n")
        app = "from openai import OpenAI\nclient = OpenAI()\nclient.chat.completions.create(tools=[])\n\ndef apply_refund(order, amount):\n{}    pay(order, amount)\n\ndef later(amount):\n    if amount > 3:\n        raise ValueError\n"
        used = one([guard, SourceFile("app.py", app.format("    amount = check_amount(amount, order.total)\n"))], "value-limit", value_tools=["apply_refund"])
        unused = one([guard, SourceFile("app.py", app.format(""))], "value-limit", value_tools=["apply_refund"])
        self.assertEqual((used["status"], unused["status"]), ("found", "missing"))
        self.assertIn("doesn't call check_amount", unused["detail"])


class OtherChanges(unittest.TestCase):
    def test_recipients(self):
        for body, want in (("function sendEmail(args) {\n  return mail({ to: session.user.email, body: args.body });\n}\n", "found"),
                           ("function sendEmail(args) {\n  if (args.to !== customer.email) throw 1;\n  return mail(args);\n}\n", "found"),
                           ("function sendEmail(args) {\n  return mail({ to: args.to, body: args.body });\n}\n", "missing")):
            with self.subTest(body=body):
                self.assertEqual(one(js(body), "recipient-allowlist", send_tools=["send_email"])["status"], want)

    def test_approval(self):
        self.assertEqual(one(js("function sendEmail(a) {\n  return saveDraft(a);\n}\n"), "approval-for-send", send_tools=["send_email"])["status"], "found")
        self.assertEqual(one(js("function sendEmail(a) {\n  return mail(a);\n}\n"), "approval-for-send", send_tools=["send_email"])["status"], "missing")

    def test_links(self):
        chat = "import ReactMarkdown from 'react-markdown';\nexport const Chat = ({reply}) => <ReactMarkdown>{reply}</ReactMarkdown>;\n"
        for extra, want in (("", "missing"), ("const allowedHosts = ['a.co'];\n", "missing"),
                            ("const allowedHosts = ['a.co'];\nconst ok = (u) => allowedHosts.includes(new URL(u).hostname);\n", "found"),
                            ("function stripExternalLinks(t) { return t; }\n", "missing"), ("import DOMPurify from 'dompurify';\n", "cannot_tell")):
            with self.subTest(extra=extra):
                self.assertEqual(one(js("") + [SourceFile("src/Chat.tsx", extra + chat)], "strip-external-links")["status"], want)
        for policy, want in (("img-src 'self'", "found"), ("img-src * data:", "missing"), ("img-src 'self' https:", "missing")):
            with self.subTest(policy=policy):
                self.assertEqual(one(js(f'const csp = "{policy}";\n'), "strip-external-links")["status"], want)

    def test_replies_marking_and_instructions(self):
        self.assertEqual(one(js(""), "reply-guard")["status"], "missing")
        self.assertEqual(one(js("if (reply.includes(SYSTEM_PROMPT)) reply = 'no';\n"), "reply-guard")["status"], "found")
        self.assertEqual(one(js("reply = filterReply(reply);\n"), "reply-guard")["status"], "cannot_tell")
        self.assertEqual(one(js(""), "spotlight-untrusted")["status"], "missing")
        self.assertEqual(one(js("const m = `<external_content>${x}</external_content>`;\n"), "spotlight-untrusted")["status"], "found")
        self.assertEqual(one(js(""), "prompt-hardening")["status"], "cannot_tell")

    def test_shown_code_has_no_keys(self):
        r = one(js("function applyRefund(a) {\n  if (a.amount > 50) throw new Error('sk_" + "live_" + "a1B2" * 8 + "');\n}\n"), "value-limit")
        self.assertEqual(r["status"], "found")
        self.assertNotIn("a1B2a1B2", r["code"])

    def test_hostile_input_stays_fast(self):
        import time
        for text in ("if (" * 40000, "function applyRefund(" * 8000, "to: " * 50000, "'" * 100000 + "`" * 100000, "not " * 60000, "applyRefund = (" * 10000):
            start = time.monotonic()
            fixcheck.check([SourceFile("api/a.ts", AI + DECL + text[:250000])], fixes=list(fixcheck.FIXES))
            self.assertLess(time.monotonic() - start, 5, text[:20])


if __name__ == "__main__":
    unittest.main()
