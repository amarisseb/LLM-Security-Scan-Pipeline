"""Dependency lock and known-flaw check. Only public package names and versions are sent.

    python tools/lock_deps.py            rewrite requirements.lock from constraints.txt, with PyPI's file hashes
    python tools/lock_deps.py --audit    fail if any locked version has a published vulnerability (osv.dev)
"""
import json
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def pins():
    lines = (ROOT / "constraints.txt").read_text(encoding="utf-8").splitlines()
    return [tuple(line.strip().split("==")) for line in lines if "==" in line and not line.startswith("#")]


def fetch(url, body=None):
    request = urllib.request.Request(url, json.dumps(body).encode() if body else None, {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def lock():
    out = ["# Every package Arisec runs on: exact versions, with the file hashes PyPI publishes for them.",
           "# pip refuses any download that doesn't match. Rewrite with: python tools/lock_deps.py", ""]
    for name, version in pins():
        files = fetch(f"https://pypi.org/pypi/{name}/{version}/json")["urls"]
        hashes = sorted({f["digests"]["sha256"] for f in files if not f["yanked"]})
        if not hashes:
            raise SystemExit(f"No usable files for {name} {version}")
        out.append(f"{name}=={version} \\\n" + " \\\n".join(f"    --hash=sha256:{h}" for h in hashes))
    (ROOT / "requirements.lock").write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
    print(f"Locked {len(pins())} packages.")
    return 0


def audit():
    found = fetch("https://api.osv.dev/v1/querybatch",
                  {"queries": [{"package": {"name": n, "ecosystem": "PyPI"}, "version": v} for n, v in pins()]})["results"]
    bad = [(f"{n} {v}", [x["id"] for x in r["vulns"]]) for (n, v), r in zip(pins(), found, strict=True) if r.get("vulns")]
    for name, ids in bad:
        print(f"{name}: {', '.join(ids)}", file=sys.stderr)
    print(f"{len(pins())} packages checked, {len(bad)} with published vulnerabilities.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(audit() if "--audit" in sys.argv[1:] else lock())
