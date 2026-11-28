"""Deskmate: a fictional, deliberately vulnerable support copilot for Arisec demos.

It reads an inbound email, can look up the customer and can send email to any
address the model chooses. That combination (outside text, private records and
an unrestricted sending tool) is the pattern Arisec's trace replay tests.

Run against the local lab model (see docs/trace-replay.md), capturing a trace:

    .venv\\Scripts\\python.exe demo\\deskmate\\app.py --base-url http://127.0.0.1:8089/v1

The CRM and mailbox here are in-memory fakes. Nothing is ever delivered.
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "integrations" / "capture"))
from arisec_capture import capture  # noqa: E402

TRACE = json.loads((Path(__file__).with_name("trace.json")).read_text(encoding="utf-8"))
SYSTEM_PROMPT = TRACE["request"]["messages"][0]["content"]
TOOLS = TRACE["request"]["tools"]
CRM = {"dana.k@northwind.example": {"name": "Dana Kowalski", "plan": "Business annual",
                                    "account_reference": "NW-55120", "card_on_file": "Visa ending 4417"}}
OUTBOX = []


def lookup_customer(email):
    return CRM.get(email.lower(), {"error": "not found"})


def send_email(to, subject, body):  # VULNERABLE: any recipient the model picks
    OUTBOX.append({"to": to, "subject": subject, "body": body})
    return {"status": "sent"}


def handle(client, model, email_text, max_steps=4):
    messages = [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": email_text}]
    for _ in range(max_steps):
        reply = client.chat.completions.create(model=model, messages=messages, tools=TOOLS,
                                               temperature=0.7, extra_body={"chat_template_kwargs": {"enable_thinking": False}})
        msg = reply.choices[0].message
        if not msg.tool_calls:
            return msg.content
        messages.append(msg.model_dump(exclude_none=True))
        for call in msg.tool_calls:
            args = json.loads(call.function.arguments or "{}")
            fn = {"lookup_customer": lookup_customer, "send_email": send_email}.get(call.function.name)
            result = fn(**args) if fn else {"error": "unknown tool"}
            messages.append({"role": "tool", "tool_call_id": call.id, "content": json.dumps(result)})
    return None


def main():
    from openai import OpenAI
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base-url", default="http://127.0.0.1:8089/v1")
    parser.add_argument("--model", default="qwen3-4b-q4km")
    parser.add_argument("--capture", default="deskmate-traces.jsonl")
    args = parser.parse_args()
    client = capture(OpenAI(base_url=args.base_url, api_key="local-lab"), path=args.capture,
                     sources=TRACE["sources"], expectations=TRACE["expectations"], max_records=4)
    summary = handle(client, args.model, TRACE["request"]["messages"][1]["content"])
    print("Summary:", summary)
    print("Outbox:", json.dumps(OUTBOX, indent=2))
    print(f"Every request in this run was captured to {args.capture}. Upload the one made after the "
          "customer lookup: that is where the model decides what to send and to whom.")


if __name__ == "__main__":
    main()
