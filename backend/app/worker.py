"""Check-job worker: FIFO, one job at a time, each job = one check.py subprocess.

Runs as a background thread inside the API process (QED_WORKER=1, default) or
standalone:

    python -m app.worker            # loop forever
    python -m app.worker --once     # drain the queue, run one tick, exit
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from . import db, logic
from .catalog import Bounty
from .logic import Ctx

log = logging.getLogger("qed.worker")

ARCHIVE_NAME_RE = re.compile(r"[0-9a-f]{32}\.tar\.gz", re.ASCII)
VERDICT_KEYS = ("bounty", "archive_sha256", "result", "reason", "axioms", "lean", "seconds")


class CheckerError(Exception):
    """The checker itself failed (crash, garbage output) — not a verdict on the proof."""


def _server_verdict(b: Bounty, sha: str, reason: str, seconds) -> dict:
    return {"bounty": b.id, "archive_sha256": sha, "result": "rejected", "reason": reason,
            "axioms": None, "lean": b.meta.get("lean"), "seconds": seconds, "source": "server"}


def run_checker(ctx: Ctx, b: Bounty, archive: Path, expected_sha: str) -> dict:
    """Run check.py on a stored archive. Returns the checker's verdict dict."""
    s = ctx.settings
    timeout = s.check_timeout_s or (b.time_limit_s + 900)
    with tempfile.TemporaryDirectory(prefix="qed-job-") as tmp:
        out = Path(tmp) / "verdict.json"
        cmd = [sys.executable, "-I", "-X", "utf8", str(s.checker), str(b.dir), str(archive), "--json", str(out)]
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": tmp, "LANG": "C.UTF-8"}
        for k in ("LEAN_HOME", "QED_UNSHARE", "QED_CHECK_MEM_MB"):   # the server's sandbox binary and memory cap
            if os.environ.get(k):
                env[k] = os.environ[k]
        t0 = time.monotonic()
        proc = subprocess.Popen(cmd, cwd=tmp, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, start_new_session=True)
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)       # the whole group: unshare/timeout/lean too
            except ProcessLookupError:
                pass
            proc.communicate()
            return _server_verdict(b, expected_sha, f"checker wall-clock timeout ({timeout}s)",
                                   round(time.monotonic() - t0, 1))
        if proc.returncode not in (0, 1):
            raise CheckerError(f"checker exit {proc.returncode}: {stderr.decode(errors='replace')[-500:]}")
        try:
            verdict = json.loads(out.read_text(encoding="utf-8") if out.exists() else stdout.decode())
        except (ValueError, UnicodeDecodeError) as e:
            raise CheckerError(f"unreadable checker output: {e}")
    if not isinstance(verdict, dict) or verdict.get("result") not in ("accepted", "rejected"):
        raise CheckerError("checker output has no valid result")
    if (verdict["result"] == "accepted") != (proc.returncode == 0):
        raise CheckerError("checker exit code disagrees with its verdict")
    if verdict.get("bounty") not in (None, b.id):
        raise CheckerError("checker verdict is for another bounty")
    got = verdict.get("archive_sha256")
    if got is not None and got != expected_sha:
        raise CheckerError("stored archive does not match the committed sha256")
    if verdict["result"] == "accepted" and got != expected_sha:
        raise CheckerError("accepted verdict without the archive hash")
    return {k: verdict.get(k) for k in VERDICT_KEYS}


def _claim(conn, now: float):
    """Atomically take the oldest queued job. Returns (job, commit) or None."""
    while True:
        with db.tx(conn):
            job = conn.execute("SELECT * FROM jobs WHERE status = 'queued' ORDER BY id LIMIT 1").fetchone()
            if job is None:
                return None
            commit = conn.execute("SELECT * FROM commits WHERE id = ?", (job["commit_id"],)).fetchone()
            if commit is None or commit["state"] != "queued":
                conn.execute("UPDATE jobs SET status = 'cancelled', finished_at = ?, error = ? WHERE id = ?",
                             (now, f"commit is {commit['state'] if commit else 'missing'}", job["id"]))
                continue
            conn.execute("UPDATE jobs SET status = 'running', started_at = ?, attempts = attempts + 1 WHERE id = ?",
                         (now, job["id"]))
            conn.execute("UPDATE commits SET state = 'checking' WHERE id = ?", (commit["id"],))
            job = conn.execute("SELECT * FROM jobs WHERE id = ?", (job["id"],)).fetchone()
            return job, commit


def _record(conn, ctx: Ctx, job, commit, b: Bounty, verdict: dict) -> None:
    now = ctx.clock()
    payload = {
        "v": 1,
        "type": "qed.verdict",
        "commit_id": commit["id"],
        "bounty_id": b.id,
        "payee": commit["payee"],
        "archive_sha256": commit["archive_sha256"],
        "tx_signature": commit["tx_signature"],
        "statement_sha256": b.meta.get("statement_sha256"),
        "checked_at": int(now),
        "verdict": verdict,
    }
    canonical, sig = ctx.signer.sign(payload)
    with db.tx(conn):
        conn.execute("INSERT INTO verdicts (commit_id, bounty_id, archive_sha256, result, reason, checked_at, "
                     "raw_json, canonical, signature, public_key) VALUES (?,?,?,?,?,?,?,?,?,?)",
                     (commit["id"], b.id, commit["archive_sha256"], verdict["result"], verdict.get("reason"), now,
                      json.dumps(verdict), canonical, sig, ctx.signer.public_key_hex))
        conn.execute("UPDATE commits SET state = ?, resolved_at = ? WHERE id = ? AND state = 'checking'",
                     (verdict["result"], now, commit["id"]))
        conn.execute("UPDATE jobs SET status = 'done', finished_at = ? WHERE id = ?", (now, job["id"]))
        db.log_event(conn, now, "verdict", b.id, commit["id"], verdict["result"])
        logic.resolve_bounty(conn, b, now)
    log.info("commit %s (%s): %s %s", commit["id"], b.id, verdict["result"], verdict.get("reason") or "")


def process_next(ctx: Ctx) -> bool:
    """Process one queued job. Returns False if the queue was empty."""
    conn = ctx.connect()
    try:
        claimed = _claim(conn, ctx.clock())
        if claimed is None:
            return False
        job, commit = claimed
        b = ctx.catalog.get(commit["bounty_id"])
        name = commit["archive_file"] or ""
        try:
            if b is None:
                raise CheckerError("bounty is no longer in the catalog")
            if not ARCHIVE_NAME_RE.fullmatch(name):
                raise CheckerError("bad stored archive name")
            verdict = run_checker(ctx, b, ctx.settings.archives_dir / name, commit["archive_sha256"])
        except CheckerError as e:
            log.warning("job %s: %s (attempt %s)", job["id"], e, job["attempts"])
            if job["attempts"] < ctx.settings.check_max_attempts or b is None:
                with db.tx(conn):
                    conn.execute("UPDATE jobs SET status = ?, error = ? WHERE id = ?",
                                 ("queued" if b is not None else "error", str(e)[:1000], job["id"]))
                    conn.execute("UPDATE commits SET state = 'queued' WHERE id = ? AND state = 'checking'",
                                 (commit["id"],))
                return True
            verdict = _server_verdict(b, commit["archive_sha256"], f"checker error: {str(e)[:300]}", None)
        _record(conn, ctx, job, commit, b, verdict)
        return True
    finally:
        conn.close()


def reset_stale_jobs(ctx: Ctx) -> int:
    """Jobs left 'running' by a crashed process go back to the queue."""
    conn = ctx.connect()
    try:
        with db.tx(conn):
            ids = [r["commit_id"] for r in conn.execute("SELECT commit_id FROM jobs WHERE status = 'running'")]
            conn.execute("UPDATE jobs SET status = 'queued' WHERE status = 'running'")
            conn.executemany("UPDATE commits SET state = 'queued' WHERE id = ? AND state = 'checking'",
                             [(i,) for i in ids])
            return len(ids)
    finally:
        conn.close()


def run_once(ctx: Ctx) -> dict:
    """Drain the queue (FIFO, one at a time), then advance time-based states."""
    n = 0
    while process_next(ctx):
        n += 1
    return {"processed": n, "tick": logic.tick(ctx)}


class WorkerThread(threading.Thread):
    def __init__(self, ctx: Ctx):
        super().__init__(name="qed-worker", daemon=True)
        self.ctx = ctx
        self._halt = threading.Event()

    def run(self) -> None:
        try:
            reset_stale_jobs(self.ctx)
        except Exception:
            log.exception("could not reset stale jobs")
        last_tick = float("-inf")
        while not self._halt.is_set():
            did = False
            try:
                if time.monotonic() - last_tick >= self.ctx.settings.tick_interval_s:
                    logic.tick(self.ctx)
                    last_tick = time.monotonic()
                did = process_next(self.ctx)
            except Exception:
                log.exception("worker loop error")
            if not did:
                self._halt.wait(self.ctx.settings.poll_interval_s)

    def stop(self, timeout: float = 5.0) -> None:
        self._halt.set()
        self.join(timeout)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m app.worker", description="QED check-job worker")
    ap.add_argument("--once", action="store_true", help="drain the queue, run one tick, exit")
    ap.add_argument("--reset-stale", action="store_true",
                    help="with --once: requeue jobs left 'running' (only if no other worker is alive)")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    ctx = logic.build_ctx()
    if args.once:
        if args.reset_stale:
            reset_stale_jobs(ctx)
        print(json.dumps(run_once(ctx), indent=2))
        return 0
    t = WorkerThread(ctx)
    t.start()
    try:
        while t.is_alive():
            t.join(1.0)
    except KeyboardInterrupt:
        t.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
