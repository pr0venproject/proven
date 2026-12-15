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


class CheckerTimeout(CheckerError):
    """The checker ran past the server's outer limit. The checker bounds its own steps well below it, so this
    means something on our side hung: no verdict, and no automatic retry (a retry could hold the queue for
    another hour); an admin retries it or records a decision."""


def _server_verdict(b: Bounty, sha: str, reason: str, seconds) -> dict:
    return {"bounty": b.id, "archive_sha256": sha, "result": "rejected", "reason": reason,
            "axioms": None, "lean": b.meta.get("lean"), "seconds": seconds, "source": "server"}


def run_checker(ctx: Ctx, b: Bounty, archive: Path, expected_sha: str) -> dict:
    """Run check.py on a stored archive. Returns the checker's verdict dict."""
    s = ctx.settings
    timeout = s.check_timeout_s or (b.time_limit_s + 1800)   # the checker itself stops by limit + 900 s
    try:
        return _run_checker(ctx, b, archive, expected_sha, timeout)
    except (OSError, subprocess.SubprocessError) as e:      # could not even start or read it: our side
        log.exception("could not run the checker")
        raise CheckerError(f"could not run the checker: {e!r}"[:500])


def _run_checker(ctx: Ctx, b: Bounty, archive: Path, expected_sha: str, timeout: float) -> dict:
    s = ctx.settings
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
            raise CheckerTimeout(f"checker wall-clock timeout ({timeout}s) after {round(time.monotonic() - t0)}s")
        if proc.returncode == 3:                          # the checker could not check (e.g. the statement did not build)
            try:
                why = json.loads(out.read_text(encoding="utf-8")).get("reason")
            except (OSError, ValueError, AttributeError):
                why = None
            raise CheckerError(f"checker could not check: {why or stderr.decode(errors='replace')[-300:]}")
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
            try:
                verdict = run_checker(ctx, b, ctx.settings.archives_dir / name, commit["archive_sha256"])
            except CheckerError:
                raise
            except Exception as e:                       # any other failure while running it: still not a verdict
                log.exception("job %s: unexpected error while running the checker", job["id"])
                raise CheckerError(f"unexpected error while running the checker: {e!r}"[:500])
        except CheckerError as e:
            # A failure of the checker is not a verdict on the proof: nothing is signed. After a few quick retries
            # the check is parked as 'stalled' (it keeps its place, the race waits for it) and retried later.
            log.warning("job %s: %s (attempt %s)", job["id"], e, job["attempts"])
            now = ctx.clock()
            stall = b is None or isinstance(e, CheckerTimeout) or job["attempts"] >= ctx.settings.check_max_attempts
            state = "stalled" if stall else "queued"
            with db.tx(conn):
                conn.execute("UPDATE jobs SET status = ?, error = ?, finished_at = ? WHERE id = ?",
                             (state, str(e)[:1000], now if stall else None, job["id"]))
                conn.execute("UPDATE commits SET state = ? WHERE id = ? AND state = 'checking'", (state, commit["id"]))
                if stall:
                    db.log_event(conn, now, "check-stalled", commit["bounty_id"], commit["id"], str(e)[:300])
            if stall:
                log.error("commit %s (%s): check stalled, %s: %s", commit["id"], commit["bounty_id"],
                          "waits for an admin" if isinstance(e, CheckerTimeout)
                          else f"retry in {int(ctx.settings.stall_retry_s)}s", e)
            return True
        try:
            _record(conn, ctx, job, commit, b, verdict)
        except Exception:
            # e.g. the database was locked or the disk full: the transaction rolled back, nothing was saved.
            # Put the job back so the check runs again; if even that fails, requeue_orphaned picks it up later.
            log.exception("job %s: could not save the verdict (attempt %s)", job["id"], job["attempts"])
            _release(conn, ctx, job, commit)
        return True
    finally:
        conn.close()


def _release(conn, ctx: Ctx, job, commit) -> None:
    """After a failed save: back to the queue for a quick retry, or, once the quick retries are used up, parked
    as 'stalled' (keeps its place, retried every stall_retry_s) so a save that keeps failing cannot hold the queue."""
    stall = job["attempts"] >= ctx.settings.check_max_attempts
    state = "stalled" if stall else "queued"
    now = ctx.clock()
    try:
        with db.tx(conn):
            if conn.execute("SELECT 1 FROM verdicts WHERE commit_id = ?", (commit["id"],)).fetchone():
                return                                   # it was saved after all
            conn.execute("UPDATE jobs SET status = ?, error = ?, finished_at = ? WHERE id = ? AND status = 'running'",
                         (state, "could not save the verdict", now if stall else None, job["id"]))
            conn.execute("UPDATE commits SET state = ? WHERE id = ? AND state = 'checking'", (state, commit["id"]))
            if stall:
                db.log_event(conn, now, "check-stalled", commit["bounty_id"], commit["id"], "could not save the verdict")
    except Exception:
        log.exception("job %s: could not release it now; requeue_orphaned will pick it up", job["id"])


def requeue_orphaned(ctx: Ctx) -> int:
    """Jobs left 'running' longer than any check can last (a verdict that could not be saved, a database
    outage) go back to the queue while the service keeps running. Call between jobs, from the one worker."""
    limit = (ctx.settings.check_timeout_s or 3600 + 1800) + 600
    conn = ctx.connect()
    try:
        now = ctx.clock()
        with db.tx(conn):
            rows = conn.execute("SELECT j.id, j.commit_id FROM jobs j WHERE j.status = 'running' AND j.started_at <= ? "
                                "AND NOT EXISTS (SELECT 1 FROM verdicts v WHERE v.commit_id = j.commit_id)",
                                (now - limit,)).fetchall()
            for r in rows:
                conn.execute("UPDATE jobs SET status = 'queued' WHERE id = ?", (r["id"],))
                conn.execute("UPDATE commits SET state = 'queued' WHERE id = ? AND state = 'checking'", (r["commit_id"],))
            if rows:
                log.warning("requeued %s job(s) stuck in 'running'", len(rows))
            return len(rows)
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


def retry_stalled(ctx: Ctx, force_commit_id: int | None = None) -> int:
    """Put stalled checks back in the queue: those parked for stall_retry_s, or one commit now (admin)."""
    conn = ctx.connect()
    try:
        now = ctx.clock()
        with db.tx(conn):
            if force_commit_id is None:
                rows = conn.execute("SELECT id, commit_id FROM jobs WHERE status = 'stalled' AND finished_at <= ? "
                                    "AND error NOT LIKE 'checker wall-clock timeout%'",   # those wait for an admin
                                    (now - ctx.settings.stall_retry_s,)).fetchall()
            else:
                rows = conn.execute("SELECT id, commit_id FROM jobs WHERE status = 'stalled' AND commit_id = ?",
                                    (force_commit_id,)).fetchall()
            for r in rows:
                conn.execute("UPDATE jobs SET status = 'queued', attempts = 0, finished_at = NULL WHERE id = ?", (r["id"],))
                conn.execute("UPDATE commits SET state = 'queued' WHERE id = ? AND state = 'stalled'", (r["commit_id"],))
            return len(rows)
    finally:
        conn.close()


def repair_queue(ctx: Ctx) -> int:
    """Every commit waiting for the checker must have a live job; give one to any that lost it.
    Call once at startup, after reset_stale_jobs, with no other worker running."""
    conn = ctx.connect()
    try:
        now = ctx.clock()
        with db.tx(conn):
            rows = conn.execute("SELECT id, bounty_id FROM commits c WHERE state IN ('queued', 'checking') AND NOT EXISTS "
                                "(SELECT 1 FROM jobs j WHERE j.commit_id = c.id AND j.status IN ('queued', 'running'))"
                                ).fetchall()
            for r in rows:
                conn.execute("UPDATE commits SET state = 'queued' WHERE id = ?", (r["id"],))
                conn.execute("INSERT INTO jobs (commit_id, status, enqueued_at) VALUES (?, 'queued', ?)", (r["id"], now))
                db.log_event(conn, now, "requeued", r["bounty_id"], r["id"], "had no live check job")
            if rows:
                log.warning("requeued %s commit(s) that had no live check job", len(rows))
            return len(rows)
    finally:
        conn.close()


def reject_stalled(ctx: Ctx, commit_id: int, reason: str) -> dict:
    """Admin decision on a check that keeps failing: record a signed rejection that says it was a decision."""
    conn = ctx.connect()
    try:
        commit = conn.execute("SELECT * FROM commits WHERE id = ?", (commit_id,)).fetchone()
        if commit is None or commit["state"] != "stalled":
            raise logic.Conflict(f"commit {commit_id} is {commit['state'] if commit else 'missing'}, not stalled")
        b = ctx.catalog.get(commit["bounty_id"])
        if b is None:
            raise logic.Conflict("the bounty is not in the catalog")
        with db.tx(conn):
            conn.execute("UPDATE commits SET state = 'checking' WHERE id = ? AND state = 'stalled'", (commit_id,))
            job = conn.execute("SELECT * FROM jobs WHERE commit_id = ? ORDER BY id DESC LIMIT 1", (commit_id,)).fetchone()
        commit = conn.execute("SELECT * FROM commits WHERE id = ?", (commit_id,)).fetchone()
        verdict = _server_verdict(b, commit["archive_sha256"], f"admin decision after checker failures: {reason[:300]}", None)
        try:
            _record(conn, ctx, job, commit, b, verdict)
        except Exception:
            with db.tx(conn):                              # not saved: it stays a stalled check
                conn.execute("UPDATE commits SET state = 'stalled' WHERE id = ? AND state = 'checking'", (commit_id,))
            raise
        return {"commit_id": commit_id, "state": "rejected"}
    finally:
        conn.close()


def run_once(ctx: Ctx) -> dict:
    """Drain the queue (FIFO, one at a time), then advance time-based states."""
    requeue_orphaned(ctx)
    retried = retry_stalled(ctx)
    n = 0
    while process_next(ctx):
        n += 1
    return {"processed": n, "retried_stalled": retried, "tick": logic.tick(ctx)}


class WorkerThread(threading.Thread):
    def __init__(self, ctx: Ctx):
        super().__init__(name="qed-worker", daemon=True)
        self.ctx = ctx
        self._halt = threading.Event()

    def run(self) -> None:
        try:
            reset_stale_jobs(self.ctx)
            repair_queue(self.ctx)
        except Exception:
            log.exception("could not reset stale jobs")
        last_tick = float("-inf")
        while not self._halt.is_set():
            did = False
            try:
                if time.monotonic() - last_tick >= self.ctx.settings.tick_interval_s:
                    requeue_orphaned(self.ctx)
                    retry_stalled(self.ctx)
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
            repair_queue(ctx)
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
