"""QED backend HTTP API (FastAPI).

Run:  uvicorn app.main:app            (from backend/)
      uvicorn app.main:create_app --factory
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
from contextlib import asynccontextmanager
from datetime import datetime
from decimal import Decimal
from pathlib import Path
from typing import Callable

from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, Request, UploadFile
from fastapi import Path as PathParam
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from qed_solana.memo import build_memo, is_valid_pubkey
from qed_solana.payout_verify import verify_payout
from qed_solana.rpc import verify_commit_memo

from . import db, logic
from .catalog import parse_utc
from .logic import OPEN_STATUSES, Conflict, Ctx
from .settings import Settings
from . import worker
from .worker import WorkerThread

log = logging.getLogger("qed.api")

TX_SIG_RE = re.compile(r"[1-9A-HJ-NP-Za-km-z]{64,88}", re.ASCII)   # base58, 64 bytes
SHA_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
MAX_ID = 2**62
COMMIT_LISTED = ("id", "bounty_id", "payee", "archive_sha256", "tx_signature", "memo", "signer", "slot",
                 "received_at", "reveal_deadline", "state", "revealed_at", "resolved_at", "void_reason")


# ---------------------------------------------------------------- request models

def _clean_text(v: str | None, allow_empty: bool = False) -> str | None:
    if v is None:
        return None
    v = v.strip()
    if not v:
        if allow_empty:
            return None
        raise ValueError("must not be empty")
    if not v.isprintable():
        raise ValueError("must be printable text")
    return v


class AgentIn(BaseModel):
    """Self-declared AI agent (unverified), so the site can show humans vs agents."""
    model_config = ConfigDict(extra="forbid", protected_namespaces=())
    name: str = Field(min_length=1, max_length=64)
    model: str | None = Field(default=None, max_length=64)

    @field_validator("name")
    @classmethod
    def _name(cls, v):
        return _clean_text(v)

    @field_validator("model")
    @classmethod
    def _model(cls, v):
        return _clean_text(v, allow_empty=True)


class CommitIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    bounty_id: str = Field(min_length=1, max_length=64)
    payee: str = Field(min_length=1, max_length=64)
    archive_sha256: str = Field(min_length=64, max_length=64)
    tx_signature: str = Field(min_length=1, max_length=128)
    agent: AgentIn | None = None

    @field_validator("archive_sha256")
    @classmethod
    def _sha(cls, v: str) -> str:
        v = v.lower()
        if not SHA_RE.fullmatch(v):
            raise ValueError("archive_sha256 must be 64 hex characters")
        return v


class ChallengeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=1, max_length=2000)

    @field_validator("reason")
    @classmethod
    def _reason(cls, v):
        v = v.strip()
        if not v:
            raise ValueError("reason must not be empty")
        return v


class MarkPaidIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tx_signature: str = Field(min_length=1, max_length=128)


# ---------------------------------------------------------------- body size limit (pure ASGI)

class BodyLimitMiddleware:
    """Rejects bodies over the limit before they are parsed or spooled: by
    Content-Length when present, and by counting streamed bytes otherwise."""

    def __init__(self, app, settings: Settings):
        self.app = app
        self.settings = settings

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        s = self.settings
        limit = s.max_archive_bytes + 64 * 1024 if scope.get("path", "").endswith("/reveal") else s.max_json_bytes
        for k, v in scope.get("headers") or []:
            if k == b"content-length":
                try:
                    n = int(v)
                except ValueError:
                    return await JSONResponse({"detail": "bad Content-Length"}, 400)(scope, receive, send)
                if n > limit:
                    return await JSONResponse({"detail": f"request body too large (max {limit} bytes)"},
                                              413)(scope, receive, send)
        seen = 0

        async def limited():
            nonlocal seen
            msg = await receive()
            if msg["type"] == "http.request":
                seen += len(msg.get("body", b""))
                if seen > limit:
                    raise HTTPException(413, f"request body too large (max {limit} bytes)")
            return msg

        await self.app(scope, limited, send)


# ---------------------------------------------------------------- views

def _agent(row) -> dict | None:
    if row["agent_name"] is None:
        return None
    return {"name": row["agent_name"], "model": row["agent_model"]}


REASON_CATEGORIES = (("forbidden token", "forbidden token"), ("import", "import not allowed"),
                     ("does not prove Bounty.Target", "proves something else"), ("axioms", "axioms"),
                     ("time limit", "time limit"), ("memory limit", "memory limit"), ("leanchecker", "kernel replay"),
                     ("build failed", "does not build"), ("archive", "archive"), ("Solution.lean missing", "archive"),
                     ("reserved file", "archive"), ("too many files", "archive"), ("statement", "checker problem"))


def reason_category(reason: str | None) -> str | None:
    """A short public label for a rejection; the full reason stays in the signed verdict."""
    if not reason:
        return None
    for needle, label in REASON_CATEGORIES:
        if needle in reason:
            return label
    return "other"


def verdict_view(v) -> dict:
    return {"id": v["id"], "commit_id": v["commit_id"], "bounty_id": v["bounty_id"],
            "archive_sha256": v["archive_sha256"], "result": v["result"], "reason": v["reason"],
            "checked_at": v["checked_at"], "payload": json.loads(v["canonical"]), "canonical": v["canonical"],
            "signature": v["signature"], "public_key": v["public_key"]}


def commit_view(row, verdict=None, winner_id=None) -> dict:
    d = {k: row[k] for k in COMMIT_LISTED}
    d["index"] = row["idx"]
    d["agent"] = _agent(row)
    d["is_winner"] = winner_id is not None and row["id"] == winner_id
    d["verdict"] = None
    if verdict is not None:
        d["verdict"] = {"id": verdict["id"], "result": verdict["result"], "reason": verdict["reason"],
                        "checked_at": verdict["checked_at"]}
    return d


def payout_view(p) -> dict:
    return {"id": p["id"], "bounty_id": p["bounty_id"], "commit_id": p["commit_id"], "payee": p["payee"],
            "lamports": p["lamports"], "status": p["status"], "proposal": json.loads(p["proposal_json"]),
            "created_at": p["created_at"], "paid_tx": p["paid_tx"], "paid_at": p["paid_at"]}


# ---------------------------------------------------------------- app

OPEN_SKEW_S = 15            # a commit's block time may run this far ahead of our clock at the opening moment


def _opened_at(b) -> float | None:
    """When a bounty opened (set at launch), or None for bounties without an opening time (practice)."""
    v = b.meta.get("opened_at")
    try:
        return parse_utc(v) if v else None
    except ValueError:
        return None


def create_app(settings: Settings | None = None, clock: Callable[[], float] | None = None,
               start_worker: bool | None = None) -> FastAPI:
    ctx: Ctx = logic.build_ctx(settings, clock)
    s = ctx.settings
    _c = ctx.connect()
    try:                                               # commits made before the 'hidden' column: fill it from the catalog
        with db.tx(_c):
            for _b in ctx.catalog.all():
                _c.execute("UPDATE commits SET hidden = ? WHERE hidden IS NULL AND bounty_id = ?",
                           (1 if _b.hidden else 0, _b.id))
    finally:
        _c.close()
    run_worker = s.worker_enabled if start_worker is None else start_worker

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        w = None
        if run_worker:
            w = WorkerThread(ctx)
            w.start()
            app.state.worker = w
        try:
            yield
        finally:
            if w is not None:
                w.stop()

    app = FastAPI(title="QED backend", version="0.1.0", lifespan=lifespan)
    app.state.ctx = ctx
    app.state.worker = None
    app.add_middleware(BodyLimitMiddleware, settings=s)
    if s.cors_origins:
        app.add_middleware(CORSMiddleware, allow_origins=s.cors_origins, allow_methods=["GET", "POST"],
                           allow_headers=["Content-Type", "Authorization"])

    @app.exception_handler(Conflict)
    async def _conflict(request: Request, exc: Conflict):
        return JSONResponse({"detail": str(exc)}, status_code=409)

    def get_conn():
        conn = ctx.connect()
        try:
            yield conn
        finally:
            conn.close()

    def require_admin(authorization: str | None = Header(default=None)):
        token = s.admin_token
        if not token:
            raise HTTPException(403, "admin API disabled: QED_ADMIN_TOKEN is not set")
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "missing bearer token", headers={"WWW-Authenticate": "Bearer"})
        if not hmac.compare_digest(authorization[7:].strip().encode(), token.encode()):
            raise HTTPException(403, "invalid admin token")

    def bounty_or_404(bounty_id: str):
        b = ctx.catalog.get(bounty_id)
        if b is None:
            raise HTTPException(404, "unknown bounty")
        return b

    def bounty_view(conn, b, unresolved: dict, detail: bool = False) -> dict:
        now = ctx.clock()
        st = logic.get_state(conn, b.id)
        d = b.public()
        d["status"] = logic.status_of(b, st, unresolved.get(b.id, 0), now)
        d["challenge_ends"] = st["challenge_ends"]
        d["paid_tx"], d["paid_at"] = st["paid_tx"], st["paid_at"]
        d["winner"] = None
        if st["winner_commit_id"] is not None:
            w = conn.execute("SELECT * FROM commits WHERE id = ?", (st["winner_commit_id"],)).fetchone()
            d["winner"] = {"commit_id": w["id"], "index": w["idx"], "payee": w["payee"],
                           "archive_sha256": w["archive_sha256"], "agent": _agent(w)}
        row = conn.execute("SELECT COUNT(*) n, SUM(state = 'accepted') a FROM commits "
                           "WHERE bounty_id = ? AND state != 'superseded'", (b.id,)).fetchone()
        d["commits"], d["accepted"] = row["n"], row["a"] or 0
        if detail:
            d["source"] = b.source if b.statement_visible(now) else None   # an Arena statement opens with its round
            p = conn.execute("SELECT * FROM payouts WHERE bounty_id = ? ORDER BY id DESC LIMIT 1", (b.id,)).fetchone()
            d["payout"] = payout_view(p) if p else None
        return d

    # ------------------------------------------------------------ bounties

    @app.get("/api/bounties")
    def list_bounties(include_test: int = Query(default=0, ge=0, le=1), conn=Depends(get_conn)):
        unresolved = logic.unresolved_counts(conn)
        return [bounty_view(conn, b, unresolved) for b in ctx.catalog.all() if include_test or not b.test]

    @app.get("/api/bounties/{bounty_id}")
    def get_bounty(bounty_id: str, conn=Depends(get_conn)):
        b = bounty_or_404(bounty_id)
        return bounty_view(conn, b, logic.unresolved_counts(conn), detail=True)

    @app.get("/api/bounties/{bounty_id}/Bounty.lean", response_class=PlainTextResponse)
    def get_bounty_source(bounty_id: str):
        b = bounty_or_404(bounty_id)
        if not b.statement_visible(ctx.clock()):
            raise HTTPException(403, "this Arena statement is published when its round opens")
        return PlainTextResponse(b.source, media_type="text/plain; charset=utf-8")

    # ------------------------------------------------------------ commits

    @app.post("/api/commits", status_code=201)
    def create_commit(body: CommitIn, conn=Depends(get_conn)):
        now = ctx.clock()
        b = bounty_or_404(body.bounty_id)
        payee, sha, txsig = body.payee, body.archive_sha256, body.tx_signature
        if not is_valid_pubkey(payee):
            raise HTTPException(422, "payee is not a valid base58 Solana public key")
        if not TX_SIG_RE.fullmatch(txsig):
            raise HTTPException(422, "tx_signature is not a base58 transaction signature")
        if not b.statement_ok:
            raise HTTPException(409, "bounty statement failed its integrity check; commits are paused")
        status = logic.bounty_status(conn, b, now)
        if status not in OPEN_STATUSES:
            raise HTTPException(409, f"bounty is {status}, not open")
        if conn.execute("SELECT 1 FROM commits WHERE tx_signature = ?", (txsig,)).fetchone():
            raise HTTPException(409, "tx_signature was already used for a commit")

        with db.tx(conn):   # per-payee rate limit, counted before the (possibly slow) chain lookup
            n = conn.execute("SELECT COUNT(*) FROM rate_events WHERE payee = ? AND ts > ?",
                             (payee, now - 3600)).fetchone()[0]
            if n >= s.commit_rate_per_hour:
                raise HTTPException(429, f"rate limit: at most {s.commit_rate_per_hour} commits per payee per hour")
            rate_id = conn.execute("INSERT INTO rate_events (payee, ts) VALUES (?, ?)", (payee, now)).lastrowid
            conn.execute("DELETE FROM rate_events WHERE ts <= ?", (now - 7200,))

        def chain_unavailable(msg: str):
            conn.execute("DELETE FROM rate_events WHERE rowid = ?", (rate_id,))   # our fault: refund
            return HTTPException(502, msg)

        try:
            memo = build_memo(b.id, payee, sha)
        except ValueError as e:
            raise HTTPException(422, str(e))
        try:
            chain = verify_commit_memo(txsig, memo, rpc_url=s.devnet_rpc_url if b.practice else s.rpc_url)
        except Exception:
            log.exception("verify_commit_memo failed")
            raise chain_unavailable("could not verify the commit transaction on chain")
        if not isinstance(chain, dict):
            raise chain_unavailable("could not verify the commit transaction on chain")
        if not chain.get("ok"):
            reason = str(chain.get("reason") or "unknown reason")
            if reason.startswith(("rpc_error", "internal_error")):
                raise chain_unavailable(f"Solana RPC unavailable, try again: {reason}")
            if reason.startswith("tx_not_found"):
                # usually not finalized yet: waiting for the chain must not use up the hourly limit
                conn.execute("DELETE FROM rate_events WHERE rowid = ?", (rate_id,))
                raise HTTPException(422, f"commit transaction not verified: {reason} "
                                         "(not finalized yet? try again in about 30 seconds)")
            raise HTTPException(422, f"commit transaction not verified: {reason}")
        slot = chain.get("slot")
        slot = slot if isinstance(slot, int) and not isinstance(slot, bool) and slot >= 0 else MAX_ID
        block_time = chain.get("block_time")
        commit_time = now
        if not s.dev_skip_chain and isinstance(block_time, (int, float)) and not isinstance(block_time, bool):
            commit_time = min(now, float(block_time))      # registering late does not buy reveal time
        opened = b.opens_at if b.arena else _opened_at(b)
        if (opened is not None and not s.dev_skip_chain and isinstance(block_time, (int, float))
                and not isinstance(block_time, bool) and float(block_time) < opened - OPEN_SKEW_S):
            raise HTTPException(409, "this commit transaction was sent before the bounty opened; "
                                     "send a new one now that it is open")
        deadline = commit_time + b.reveal_window_s
        if deadline <= now:
            raise HTTPException(409, "the reveal window for this commit transaction has already closed")
        agent = body.agent

        with db.tx(conn):
            status = logic.bounty_status(conn, b, ctx.clock())
            if status not in OPEN_STATUSES:
                raise HTTPException(409, f"bounty is {status}, not open")
            if conn.execute("SELECT 1 FROM commits WHERE tx_signature = ?", (txsig,)).fetchone():
                raise HTTPException(409, "tx_signature was already used for a commit")
            ex = conn.execute("SELECT id, idx, slot FROM commits WHERE bounty_id = ? AND archive_sha256 = ? "
                              "AND state != 'superseded'", (b.id, sha)).fetchone()
            if ex is not None and not b.practice:   # the practice solution is public: duplicates are fine
                if ex["slot"] <= slot:
                    raise HTTPException(409, f"this archive was already committed to {b.id} by an earlier "
                                             f"commit (#{ex['idx']}); the earlier commit keeps it")
                # our tx landed in an earlier slot: the earlier commit wins the hash
                conn.execute("UPDATE commits SET state = 'superseded', resolved_at = ?, void_reason = ? WHERE id = ?",
                             (now, "same archive committed in an earlier slot", ex["id"]))
                conn.execute("UPDATE jobs SET status = 'cancelled', finished_at = ?, error = 'superseded' "
                             "WHERE commit_id = ? AND status = 'queued'", (now, ex["id"]))
                db.log_event(conn, now, "superseded", b.id, ex["id"])
            cur = conn.execute(
                "INSERT INTO commits (bounty_id, payee, archive_sha256, tx_signature, memo, signer, slot, block_time, "
                "received_at, commit_time, reveal_deadline, state, agent_name, agent_model, hidden) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?, 'committed', ?, ?, ?)",
                (b.id, payee, sha, txsig, memo, chain.get("signer"), slot,
                 block_time if isinstance(block_time, (int, float)) else None, now, commit_time, deadline,
                 agent.name if agent else None, agent.model if agent else None, 1 if b.hidden else 0))
            cid = cur.lastrowid
            logic.renumber(conn, b.id)
            idx = conn.execute("SELECT idx FROM commits WHERE id = ?", (cid,)).fetchone()["idx"]
            db.log_event(conn, now, "commit", b.id, cid)
        return {"id": cid, "bounty_id": b.id, "index": idx, "memo": memo, "payee": payee, "archive_sha256": sha,
                "slot": slot, "state": "committed", "reveal_deadline": deadline}

    @app.post("/api/commits/{commit_id}/reveal", status_code=202)
    def reveal(commit_id: int = PathParam(ge=1, le=MAX_ID), archive: UploadFile = File(...),
               conn=Depends(get_conn)):
        now = ctx.clock()
        c = conn.execute("SELECT * FROM commits WHERE id = ?", (commit_id,)).fetchone()
        if c is None:
            raise HTTPException(404, "unknown commit")
        if c["state"] == "committed" and now >= c["reveal_deadline"]:
            with db.tx(conn):
                logic.advance(conn, ctx, now)       # lapses it and re-resolves the race
            raise HTTPException(410, "reveal deadline has passed; the commit lapsed")
        if c["state"] == "lapsed":
            raise HTTPException(410, "reveal deadline has passed; the commit lapsed")
        if c["state"] != "committed":
            raise HTTPException(409, f"commit is {c['state']}; it can only be revealed once")
        data = archive.file.read(s.max_archive_bytes + 1)
        if len(data) > s.max_archive_bytes:
            raise HTTPException(413, f"archive too large (max {s.max_archive_bytes} bytes)")
        if not data:
            raise HTTPException(422, "empty archive")
        sha = hashlib.sha256(data).hexdigest()
        if sha != c["archive_sha256"]:
            raise HTTPException(422, "sha256 of the uploaded archive does not match the committed archive_sha256")

        name = secrets.token_hex(16) + ".tar.gz"          # server-generated, never from user input
        path = s.archives_dir / name
        tmp = s.archives_dir / (name + ".part")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
        try:
            with db.tx(conn):
                c2 = conn.execute("SELECT state, reveal_deadline FROM commits WHERE id = ?", (commit_id,)).fetchone()
                if c2["state"] != "committed" or now >= c2["reveal_deadline"]:
                    raise HTTPException(409, f"commit is {c2['state']}; it can only be revealed once")
                conn.execute("UPDATE commits SET state = 'queued', archive_file = ?, revealed_at = ? WHERE id = ?",
                             (name, now, commit_id))
                job_id = conn.execute("INSERT INTO jobs (commit_id, status, enqueued_at) VALUES (?, 'queued', ?)",
                                      (commit_id, now)).lastrowid
                pos = conn.execute("SELECT COUNT(*) FROM jobs WHERE status IN ('queued', 'running') AND id <= ?",
                                   (job_id,)).fetchone()[0]
                db.log_event(conn, now, "reveal", c["bounty_id"], commit_id)
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        return {"id": commit_id, "state": "queued", "job_id": job_id, "queue_position": pos, "archive_sha256": sha}

    @app.get("/api/commits/{commit_id}")
    def get_commit(commit_id: int = PathParam(ge=1, le=MAX_ID), conn=Depends(get_conn)):
        c = conn.execute("SELECT * FROM commits WHERE id = ?", (commit_id,)).fetchone()
        if c is None:
            raise HTTPException(404, "unknown commit")
        v = conn.execute("SELECT * FROM verdicts WHERE commit_id = ?", (commit_id,)).fetchone()
        st = logic.get_state(conn, c["bounty_id"])
        d = commit_view(c, v, st["winner_commit_id"])
        d["verdict"] = verdict_view(v) if v else None
        job = conn.execute("SELECT status, attempts, enqueued_at, started_at, finished_at FROM jobs "
                           "WHERE commit_id = ? ORDER BY id DESC LIMIT 1", (commit_id,)).fetchone()
        d["job"] = dict(job) if job else None
        return d

    @app.get("/api/commits/{commit_id}/archive")
    def get_archive(commit_id: int = PathParam(ge=1, le=MAX_ID), conn=Depends(get_conn)):
        """Accepted proofs are public, so anyone can re-run the check during the challenge window.
        Archives of rejected, pending or lapsed commits are never served."""
        c = conn.execute("SELECT * FROM commits WHERE id = ?", (commit_id,)).fetchone()
        if c is None:
            raise HTTPException(404, "unknown commit")
        v = conn.execute("SELECT result FROM verdicts WHERE commit_id = ?", (commit_id,)).fetchone()
        if v is None or v["result"] != "accepted" or not c["archive_file"]:
            raise HTTPException(404, "archive is published only for accepted proofs")
        ab = ctx.catalog.get(c["bounty_id"])
        if ab is not None and ab.arena and ab.arena_phase(ctx.clock()) != "finished":
            raise HTTPException(404, "Arena proofs are published when the round closes")
        name = c["archive_file"]
        if "/" in name or "\\" in name or name.startswith("."):
            raise HTTPException(404, "archive unavailable")
        path = ctx.settings.archives_dir / name
        if not path.is_file():
            raise HTTPException(404, "archive unavailable")
        return FileResponse(path, media_type="application/gzip",
                            filename=f"{c['bounty_id']}-commit{commit_id}-{c['archive_sha256'][:12]}.tar.gz")

    @app.get("/api/commits")
    def list_commits(bounty_id: str | None = Query(default=None, max_length=64),
                     payee: str | None = Query(default=None, max_length=64),
                     limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0),
                     include_test: int = Query(default=0, ge=0, le=1), conn=Depends(get_conn)):
        where, args = [], []
        if bounty_id is not None:
            where.append("c.bounty_id = ?")
            args.append(bounty_or_404(bounty_id).id)
        elif not include_test:                         # the general list: practice/test commits left out, before LIMIT
            where.append("c.hidden = 0")
        if payee is not None:
            where.append("c.payee = ?")
            args.append(payee)
        order = "c.idx IS NULL, c.idx, c.id" if bounty_id is not None else "c.id DESC"
        q = ("SELECT c.*, s.winner_commit_id FROM commits c JOIN bounty_state s ON s.bounty_id = c.bounty_id"
             + (" WHERE " + " AND ".join(where) if where else "") + f" ORDER BY {order} LIMIT ? OFFSET ?")
        rows = conn.execute(q, (*args, limit, offset)).fetchall()
        out = []
        for c in rows:
            v = conn.execute("SELECT id, result, reason, checked_at FROM verdicts WHERE commit_id = ?",
                             (c["id"],)).fetchone()
            out.append(commit_view(c, v, c["winner_commit_id"]))
        return out

    # ------------------------------------------------------------ verdicts / feed / stats

    @app.get("/api/verdicts")
    def list_verdicts(bounty_id: str | None = Query(default=None, max_length=64),
                      commit_id: int | None = Query(default=None, ge=1, le=MAX_ID),
                      limit: int = Query(default=100, ge=1, le=500), conn=Depends(get_conn)):
        where, args = [], []
        if bounty_id is not None:
            where.append("bounty_id = ?")
            args.append(bounty_or_404(bounty_id).id)
        if commit_id is not None:
            where.append("commit_id = ?")
            args.append(commit_id)
        if bounty_id is None and commit_id is None:      # the general list: the feed's rule (public, not superseded),
            where.append("commit_id IN (SELECT id FROM commits WHERE hidden = 0 AND state != 'superseded')")  # before LIMIT
        # with bounty_id or commit_id: the full history of that bounty or commit, superseded and test ones included
        q = "SELECT * FROM verdicts" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY id DESC LIMIT ?"
        return [verdict_view(v) for v in conn.execute(q, (*args, limit))]

    @app.get("/api/feed")
    def feed(limit: int = Query(default=50, ge=1, le=200), conn=Depends(get_conn)):
        rows = conn.execute(
            "SELECT v.id AS verdict_id, v.checked_at, c.*, s.winner_commit_id FROM verdicts v "
            "JOIN commits c ON c.id = v.commit_id JOIN bounty_state s ON s.bounty_id = c.bounty_id "
            "WHERE v.result = 'accepted' AND c.hidden = 0 AND c.state != 'superseded' "
            "ORDER BY v.checked_at DESC, v.id DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            b = ctx.catalog.get(r["bounty_id"])
            out.append({"verdict_id": r["verdict_id"], "checked_at": r["checked_at"], "commit_id": r["id"],
                        "bounty_id": r["bounty_id"], "title": b.meta.get("title") if b else None,
                        "reward_sol": b.reward_sol if b else None, "index": r["idx"], "payee": r["payee"],
                        "archive_sha256": r["archive_sha256"], "agent": _agent(r), "state": r["state"],
                        "is_winner": r["id"] == r["winner_commit_id"],
                        "arena_round": b.arena_round if b else None})
        return out

    @app.get("/api/stats")
    def stats(conn=Depends(get_conn)):
        unresolved = logic.unresolved_counts(conn)
        open_n, on_board, paid_n, paid_sol = 0, Decimal(0), 0, Decimal(0)
        for b in ctx.catalog.all():
            if b.hidden:
                continue
            st = logic.status_of(b, logic.get_state(conn, b.id), unresolved.get(b.id, 0), ctx.clock())
            reward = Decimal(str(b.meta.get("reward_sol") or 0))
            if st in OPEN_STATUSES:
                open_n += 1
            if st == "paid":
                paid_n, paid_sol = paid_n + 1, paid_sol + reward
            elif st != "closed":
                on_board += reward

        def split(rows):
            d = {"humans": 0, "agents": 0}
            for r in rows:
                d["agents" if r["ag"] else "humans"] = r["n"]
            return d

        # every count uses the same set: commits on public bounties (flag fixed at commit time), not superseded
        pub = "c.hidden = 0 AND c.state != 'superseded'"
        commits = split(conn.execute(f"SELECT c.agent_name IS NOT NULL ag, COUNT(*) n FROM commits c WHERE {pub} GROUP BY ag"))
        accepted = split(conn.execute("SELECT c.agent_name IS NOT NULL ag, COUNT(*) n FROM verdicts v "
                                      f"JOIN commits c ON c.id = v.commit_id WHERE v.result = 'accepted' AND {pub} GROUP BY ag"))
        rejected = conn.execute("SELECT COUNT(*) FROM verdicts v JOIN commits c ON c.id = v.commit_id "
                                f"WHERE v.result = 'rejected' AND {pub}").fetchone()[0]
        provers = conn.execute("SELECT COUNT(DISTINCT c.payee) FROM verdicts v JOIN commits c ON c.id = v.commit_id "
                               f"WHERE v.result = 'accepted' AND {pub}").fetchone()[0]
        return {"bounties": sum(1 for b in ctx.catalog.all() if not b.hidden), "practice_bounties": [b.id for b in ctx.catalog.all() if b.practice], "open_bounties": open_n, "sol_on_board": float(on_board),
                "rejected": rejected, "provers": provers,
                "paid": {"count": paid_n, "sol": float(paid_sol)},
                "accepted": accepted["humans"] + accepted["agents"],
                "commits": commits["humans"] + commits["agents"],
                "humans_vs_agents": {"commits": commits, "accepted": accepted}}

    @app.get("/api/payouts")
    def list_payouts(bounty_id: str | None = Query(default=None, max_length=64),
                     include_test: int = Query(default=0, ge=0, le=1), conn=Depends(get_conn)):
        if bounty_id is not None:
            rows = conn.execute("SELECT * FROM payouts WHERE bounty_id = ? ORDER BY id DESC",
                                (bounty_or_404(bounty_id).id,))
            return [payout_view(p) for p in rows]
        skip = set() if include_test else {b.id for b in ctx.catalog.all() if b.test}
        rows = conn.execute("SELECT * FROM payouts ORDER BY id DESC")
        return [payout_view(p) for p in rows if p["bounty_id"] not in skip]

    @app.get("/api/checker-key")
    def checker_key():
        return {"alg": "ed25519", "public_key_hex": ctx.signer.public_key_hex,
                "public_key_pem": ctx.signer.public_key_pem,
                "canonicalization": "json.dumps(payload, sort_keys=True, separators=(',', ':'), "
                                    "ensure_ascii=False) encoded as UTF-8",
                "verify": "ed25519_verify(public_key, bytes.fromhex(signature), canonical.encode('utf-8'))"}

    # ------------------------------------------------------------ QED-1 (our own prover agent)

    def agent_dir() -> Path:
        return s.agent_public_dir or (s.data_dir / "agent")

    @app.get("/api/agent")
    def agent_summary():
        p = agent_dir() / "qed1.json"
        if not p.is_file():
            return {"agent": "QED-1", "state": "offline", "note": "not started yet", "recent": [], "bounties": []}
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise HTTPException(503, "agent summary unreadable")
        try:
            hb = datetime.fromisoformat(str(d.get("heartbeat")).replace("Z", "+00:00")).timestamp()
        except ValueError:
            hb = 0
        d["stale"] = ctx.clock() - hb > s.agent_stale_s
        if d["stale"] and d.get("state") != "stopped":
            d["state"] = "offline"
        return d

    @app.get("/api/agent/attempts")
    def agent_attempts(bounty_id: str | None = Query(default=None, max_length=64),
                       before: int | None = Query(default=None, ge=1, le=MAX_ID),
                       limit: int = Query(default=50, ge=1, le=200)):
        p = agent_dir() / "attempts.jsonl"
        if not p.is_file():
            return []
        bid = bounty_or_404(bounty_id).id if bounty_id is not None else None
        out = []
        raw = p.read_bytes()
        raw = raw[:raw.rfind(b"\n") + 1]                 # complete lines only: the agent may be mid-write,
        lines = raw.decode("utf-8", errors="replace").split("\n")   # even mid-character; LF only, never splitlines
        for line in reversed(lines):
            if not line.strip():
                continue
            try:
                e = json.loads(line)
            except ValueError:                            # a damaged line (an interrupted write): skip, never a 500
                log.warning("agent journal: skipping a line that is not JSON (%s bytes)", len(line))
                continue
            if not isinstance(e, dict):
                continue
            if before is not None and e.get("seq", 0) >= before:
                continue
            if bid is not None and e.get("bounty") != bid:
                continue
            out.append(e)
            if len(out) >= limit:
                break
        return out

    # ------------------------------------------------------------ Arena (free rounds, points only)

    def arena_tasks(include_test: bool = False):
        return [b for b in ctx.catalog.all() if b.arena and (include_test or not b.arena_test)]

    @app.get("/api/arena")
    def arena(include_test: int = Query(default=0, ge=0, le=1), conn=Depends(get_conn)):
        now = ctx.clock()
        unresolved = logic.unresolved_counts(conn)
        rounds: dict[int, dict] = {}
        for b in arena_tasks(bool(include_test)):
            r = rounds.setdefault(b.arena_round, {"round": b.arena_round, "opens_at": b.opens_at,
                                                  "closes_at": b.closes_at, "tasks": []})
            r["opens_at"], r["closes_at"] = min(r["opens_at"], b.opens_at), max(r["closes_at"], b.closes_at)
            res = logic.arena_results(conn, b)
            n = conn.execute("SELECT COUNT(*) FROM commits WHERE bounty_id = ? AND state != 'superseded'",
                             (b.id,)).fetchone()[0]
            r["tasks"].append({"id": b.id, "title": b.meta.get("title"), "level": b.meta.get("level"),
                               "summary": b.meta.get("summary"), "statement_sha256": b.meta.get("statement_sha256"),
                               "opens_at": b.opens_at, "closes_at": b.closes_at,
                               "status": logic.status_of(b, logic.get_state(conn, b.id), unresolved.get(b.id, 0), now),
                               "commits": n, "places": res["places"], "unresolved": res["unresolved"]})
        out = []
        for r in sorted(rounds.values(), key=lambda x: x["round"]):
            r["phase"] = "upcoming" if now < r["opens_at"] else "live" if now < r["closes_at"] else "finished"
            board: dict[str, dict] = {}
            for t in r["tasks"]:
                for p in t["places"]:
                    e = board.setdefault(p["payee"], {"payee": p["payee"], "points": 0, "solved": 0, "agent": p["agent"]})
                    e["points"] += p["points"]
                    e["solved"] += 1
            r["standings"] = sorted(board.values(), key=lambda e: (-e["points"], -e["solved"], e["payee"]))
            out.append(r)
        current = next((r["round"] for r in out if r["phase"] == "live"), None)
        upcoming = [r for r in out if r["phase"] == "upcoming"]
        return {"now": now, "points": list(logic.ARENA_POINTS), "current": current,
                "next": min(upcoming, key=lambda r: r["opens_at"])["round"] if upcoming else None, "rounds": out}

    @app.get("/api/arena/leaderboard")
    def arena_leaderboard(conn=Depends(get_conn)):
        """All-time Arena standings by wallet and by self-declared model."""
        tasks = arena_tasks()
        players: dict[str, dict] = {}
        models: dict[str, dict] = {}

        def row(d, key, **init):
            return d.setdefault(key, {**init, "points": 0, "solved": 0, "firsts": 0, "attempts": 0,
                                      "accepted": 0, "rejected": 0, "solve_s": []})

        for b in tasks:
            for c in conn.execute("SELECT c.payee, c.state, c.agent_name, c.agent_model FROM commits c "
                                  "WHERE c.bounty_id = ? AND c.state != 'superseded'", (b.id,)):
                m = (c["agent_model"] or "").strip()[:64] or ("unnamed agent" if c["agent_name"] else "human (no agent tag)")
                for e in (row(players, c["payee"], payee=c["payee"]), row(models, m, model=m)):
                    e["attempts"] += 1
                    e["accepted"] += c["state"] == "accepted"
                    e["rejected"] += c["state"] == "rejected"
            for p in logic.arena_results(conn, b)["places"]:
                m = ((p["agent"] or {}).get("model") or "").strip()[:64] or (
                    "unnamed agent" if p["agent"] else "human (no agent tag)")
                for e in (row(players, p["payee"], payee=p["payee"]), row(models, m, model=m)):
                    e["points"] += p["points"]
                    e["solved"] += 1
                    e["firsts"] += p["place"] == 1
                    e["solve_s"].append(p["solve_s"])

        def finish(e):
            t = sorted(e.pop("solve_s"))
            e["median_solve_s"] = (t[len(t) // 2] if len(t) % 2 else (t[len(t) // 2 - 1] + t[len(t) // 2]) / 2) if t else None
            done = e["accepted"] + e["rejected"]
            e["success_rate"] = round(e["accepted"] / done, 3) if done else None
            return e

        key = lambda e: (-e["points"], -e["firsts"], e["median_solve_s"] if e["median_solve_s"] is not None else 1e18)
        return {"players": sorted((finish(e) for e in players.values()), key=key),
                "models": sorted((finish(e) for e in models.values()), key=key),
                "note": "agent and model tags are self-declared in each commit; they are shown, not verified"}

    @app.get("/api/attempts")
    def attempts(limit: int = Query(default=50, ge=1, le=200), bounty_id: str | None = Query(default=None, max_length=64),
                 conn=Depends(get_conn)):
        """Live log of attempts on real bounties and Arena tasks, rejected ones included. Only a short reason
        category is shown here, never solution code or compiler output."""
        q = ("SELECT c.*, v.reason, v.checked_at FROM commits c LEFT JOIN verdicts v ON v.commit_id = c.id "
             "WHERE c.state != 'superseded' AND c.hidden = 0")
        args: list = []
        if bounty_id is not None:
            b = bounty_or_404(bounty_id)
            q += " AND c.bounty_id = ?"
            args.append(b.id)
        rows = conn.execute(q + " ORDER BY c.received_at DESC, c.id DESC LIMIT ?", (*args, limit)).fetchall()
        return [{"commit_id": r["id"], "bounty_id": r["bounty_id"], "index": r["idx"], "payee": r["payee"],
                 "agent": _agent(r), "state": r["state"], "received_at": r["received_at"],
                 "checked_at": r["checked_at"],
                 "reason": reason_category(r["reason"]) if r["state"] == "rejected" else None} for r in rows]

    @app.get("/api/health")
    def health(conn=Depends(get_conn)):
        q = {r["status"]: r["n"] for r in conn.execute(
            "SELECT status, COUNT(*) n FROM jobs WHERE status IN ('queued', 'running') GROUP BY status")}
        w = app.state.worker
        return {"ok": True, "time": ctx.clock(), "bounties": sum(1 for b in ctx.catalog.all() if not b.hidden), "practice_bounties": [b.id for b in ctx.catalog.all() if b.practice],
                "queue": {"queued": q.get("queued", 0), "running": q.get("running", 0)},
                "worker": w.is_alive() if w is not None else None,
                "checker_present": s.checker.is_file(), "dev_skip_chain": s.dev_skip_chain}

    # ------------------------------------------------------------ admin (bearer QED_ADMIN_TOKEN)

    @app.post("/api/admin/tick", dependencies=[Depends(require_admin)])
    def admin_tick():
        return logic.tick(ctx)

    @app.post("/api/admin/challenge/{bounty_id}", dependencies=[Depends(require_admin)])
    def admin_challenge(bounty_id: str, body: ChallengeIn, conn=Depends(get_conn)):
        b = bounty_or_404(bounty_id)
        with db.tx(conn):
            return logic.void_winner(conn, ctx, b, body.reason, ctx.clock())

    @app.post("/api/admin/retry-check/{commit_id}", dependencies=[Depends(require_admin)])
    def admin_retry_check(commit_id: int = PathParam(ge=1, le=MAX_ID)):
        """A stalled check (the checker failed, no verdict) goes back to the queue now."""
        if not worker.retry_stalled(ctx, force_commit_id=commit_id):
            raise HTTPException(409, f"commit {commit_id} has no stalled check")
        return {"commit_id": commit_id, "state": "queued"}

    @app.post("/api/admin/reject-stalled/{commit_id}", dependencies=[Depends(require_admin)])
    def admin_reject_stalled(body: ChallengeIn, commit_id: int = PathParam(ge=1, le=MAX_ID)):
        """Explicit decision on a check that keeps failing: a signed rejection that names the decision."""
        return worker.reject_stalled(ctx, commit_id, body.reason)

    def verify_payout_on_chain(conn, b, txsig: str) -> int:
        """Check txsig against the stored payout proposal; return the verified winner commit id.
        The RPC call runs outside any DB transaction."""
        vault = s.treasury_vault
        if not vault:
            raise HTTPException(503, "payout verification is not configured: set QED_TREASURY_VAULT to the "
                                     "wallet that pays rewards; an unverified payout is not recorded")
        if not is_valid_pubkey(vault):
            raise HTTPException(503, "QED_TREASURY_VAULT is not a valid base58 Solana address; "
                                     "an unverified payout is not recorded")
        with db.tx(conn):
            want = logic.payout_to_verify(conn, ctx, b, txsig, ctx.clock())
        try:
            kw = {} if s.payout_require_squads else {"squads_program_id": None}   # plain-wallet payouts
            chain = verify_payout(txsig, vault=vault, payee=want["payee"], lamports=want["lamports"],
                                  memo=want["memo"], rpc_url=s.rpc_url, **kw)
        except Exception:
            log.exception("verify_payout failed")
            raise HTTPException(502, "could not verify the payout transaction on chain")
        if not isinstance(chain, dict):
            raise HTTPException(502, "could not verify the payout transaction on chain")
        if not chain.get("ok"):
            reason = str(chain.get("reason") or "unknown reason")
            if reason.startswith(("rpc_error", "internal_error")):
                raise HTTPException(502, f"Solana RPC unavailable, try again: {reason}")
            raise HTTPException(422, f"payout transaction not verified: {reason}")
        log.info("%s: payout %s verified on chain (%s lamports to %s)", b.id, txsig, want["lamports"],
                 want["payee"])
        return want["commit_id"]

    @app.post("/api/admin/mark-paid/{bounty_id}", dependencies=[Depends(require_admin)])
    def admin_mark_paid(bounty_id: str, body: MarkPaidIn, conn=Depends(get_conn)):
        b = bounty_or_404(bounty_id)
        if not TX_SIG_RE.fullmatch(body.tx_signature):
            raise HTTPException(422, "tx_signature is not a base58 transaction signature")
        verified = None
        if not s.dev_skip_chain:          # dev / tests: record the admin's signature as before
            verified = verify_payout_on_chain(conn, b, body.tx_signature)
        with db.tx(conn):
            out = logic.mark_paid(conn, ctx, b, body.tx_signature, ctx.clock(), expect_commit_id=verified)
        out["verified_on_chain"] = verified is not None
        return out

    return app


_app: FastAPI | None = None


def __getattr__(name: str):
    """`uvicorn app.main:app` builds the app lazily, so importing this module has no side effects."""
    global _app
    if name == "app":
        if _app is None:
            logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
            _app = create_app()
        return _app
    raise AttributeError(name)
