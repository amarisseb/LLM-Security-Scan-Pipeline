"""Read an uploaded ZIP in a separate, short-lived process.

The upload is the least trusted thing Arisec handles, so it is never opened by the program that holds
accounts and keys. The child process gets the bytes on standard input and an empty environment (no keys),
and on Linux it first gives itself limits it cannot raise again: memory, processor time, no new files and
no new processes. It returns one JSON document. If it crashes or overruns, only that upload fails.

This is a second wall, not a separate machine: the child runs as the same system user as the server.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

TIMEOUT_SECONDS = 60
MEMORY_BYTES = 320 * 1024 * 1024
MAX_OUTPUT_BYTES = 4 * 1024 * 1024
MODES = ("scan", "fixcheck")
ROOT = Path(__file__).resolve().parents[2]


class ReaderCrashed(RuntimeError):
    """The child stopped without an answer: out of memory, out of time or a bug."""


def read(data: bytes, mode: str = "scan", options: dict | None = None) -> dict:
    """Run one job in a child process. Raises CodeScanError for a ZIP it refuses, ReaderCrashed otherwise."""
    import os
    from .codescan import CodeScanError
    if mode not in MODES:
        raise ValueError("unknown mode")
    env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR") if k in os.environ}      # Windows needs these to start
    header = json.dumps({"mode": mode, "options": options or {}}).encode("utf-8") + b"\n"
    try:
        done = subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).resolve())], input=header + data, env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=TIMEOUT_SECONDS, cwd=str(ROOT))
    except subprocess.TimeoutExpired:
        raise ReaderCrashed("timed out") from None
    if done.returncode != 0 or len(done.stdout) > MAX_OUTPUT_BYTES:
        raise ReaderCrashed("stopped early")
    try:
        out = json.loads(done.stdout)
    except ValueError:
        raise ReaderCrashed("no answer") from None
    if "error" in out:
        raise CodeScanError(out["error"])
    return out["result"]


def _limit() -> None:
    try:
        import resource
    except ImportError:
        return                    # Windows: development only
    for what, value in ((resource.RLIMIT_AS, MEMORY_BYTES), (resource.RLIMIT_CPU, TIMEOUT_SECONDS),
                        (resource.RLIMIT_FSIZE, 0), (resource.RLIMIT_CORE, 0), (resource.RLIMIT_NPROC, 0)):
        resource.setrlimit(what, (value, value))


def hide_from_other_processes() -> bool:
    """Stop other processes of the same user reading this one's memory or start-up settings (Linux only)."""
    if not sys.platform.startswith("linux"):
        return False
    import ctypes
    return ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0) == 0        # PR_SET_DUMPABLE = 0


def _main() -> None:
    sys.path.insert(0, str(ROOT))
    from arisec.engine import codescan
    from arisec.engine import fixcheck                                       # imported before file limits apply
    from arisec.engine import inventory, trace  # noqa: F401  (used lazily by the reader)
    _limit()
    header = json.loads(sys.stdin.buffer.readline())
    data = sys.stdin.buffer.read(codescan.MAX_ZIP_BYTES + 1)
    try:
        skipped = {}
        files = codescan.read_zip(data, skipped)
        result = codescan.scan(files, skipped=skipped) if header["mode"] == "scan" else fixcheck.check(files, **header["options"])
        out = {"result": result}
    except codescan.CodeScanError as exc:
        out = {"error": str(exc)}
    sys.stdout.buffer.write(json.dumps(out).encode("utf-8"))


def _self_test() -> None:
    """Run at image build, on Linux, where the limits are real."""
    import io
    import zipfile
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr("app/bot.py", "from openai import OpenAI\nOpenAI().chat.completions.create(model='gpt-4o-mini')\n")
    assert read(buffer.getvalue())["files_read"] == 1
    probe = ("import sys, os; sys.path.insert(0, sys.argv[1]); from arisec.engine.codescan_worker import _limit; _limit()\n"
             "for name, act in (('memory', lambda: bytearray(600 * 1024 * 1024)), ('process', os.fork),\n"
             "                  ('file', lambda: open('/tmp/x', 'wb', 0).write(b'x'))):\n"
             "    try: act()\n"
             "    except (MemoryError, OSError): print(name, 'refused')\n")
    import signal
    out = subprocess.run([sys.executable, "-I", "-c", probe, str(ROOT)], capture_output=True, text=True, timeout=30,
                         preexec_fn=lambda: signal.signal(signal.SIGXFSZ, signal.SIG_IGN))
    assert out.stdout.split("\n")[:3] == ["memory refused", "process refused", "file refused"], (out.stdout, out.stderr)
    assert hide_from_other_processes()
    print("Upload reader: works, and its limits hold.")


if __name__ == "__main__":
    _self_test() if "--self-test" in sys.argv[1:] else _main()
