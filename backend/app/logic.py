"""Race / winner / challenge / payout state machine.

Commit states
  committed  on-chain commit registered, archive not revealed yet
  queued     revealed, waiting for the checker
  checking   checker running
  stalled    the checker itself failed (no verdict on the proof): retried every few minutes, keeps its place
  accepted   checker accepted the proof
  rejected   checker rejected the proof
  lapsed     reveal deadline missed
  voided     was the winner, voided by an admin challenge
  superseded same archive committed in an earlier slot by someone else (rare; prod only)

Bounty phase (stored) -> status (API)
  race         -> "open" (nothing unresolved) or "pending-check"
  in-challenge -> "in-challenge"   winner set, challenge window running
  payable      -> "payable"        window over, payout proposal created
  paid         -> "paid"           multisig payout recorded (verified on chain against the
                                   proposal unless QED_DEV_SKIP_CHAIN=1)
"""
from __future__ import annotations

import json
import time
import logging
import sqlite3
from dataclasses import dataclass
from typing import Callable

from qed_solana.payout import build_payout_proposal

from . import db
from .catalog import Bounty, Catalog
from .settings import Settings
from .signing import Signer, load_or_create_key

log = logging.getLogger("qed.logic")

UNRESOLVED = ("committed", "queued", "checking", "stalled")
_UNRES_PH = ",".join("?" * len(UNRESOLVED))
RESOLVED_LOSERS = ("rejected", "lapsed", "voided")
OPEN_STATUSES = ("open", "pending-check")


class Conflict(Exception):
    """A request that is valid but not allowed in the current state (HTTP 409)."""


@dataclass
class Ctx:
    settings: Settings
    catalog: Catalog
    clock: Callable[[], float]
    signer: Signer

    def connect(self) -> sqlite3.Connection:
        return db.connect(self.settings.db_path)


def build_ctx(settings: Settings | None = None, clock: Callable[[], float] | None = None) -> Ctx:
    """Create data dirs, schema, catalog and checker key."""
    import time
    settings = settings or Settings.from_env()
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    settings.archives_dir.mkdir(parents=True, exist_ok=True)
    db.init(settings.db_path)
    catalog = Catalog.load(settings.bounties_dir, prelaunch_closed=settings.prelaunch_closed,
                           challenge_window_h=settings.challenge_window_h)
    ctx = Ctx(settings=settings, catalog=catalog, clock=clock or time.time,
              signer=Signer(load_or_create_key(settings.key_path)))
    conn = ctx.connect()
    try:
        with db.tx(conn):
            ensure_states(conn, catalog)
    finally:
        conn.close()
    return ctx


# ---------------------------------------------------------------- helpers

def ensure_states(conn, catalog: Catalog) -> None:
    conn.executemany("INSERT OR IGNORE INTO bounty_state (bounty_id) VALUES (?)",
                     [(b.id,) for b in catalog.all()])


def get_state(conn, bounty_id: str) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM bounty_state WHERE bounty_id = ?", (bounty_id,)).fetchone()
    if row is None:
        conn.execute("INSERT OR IGNORE INTO bounty_state (bounty_id) VALUES (?)", (bounty_id,))
        row = conn.execute("SELECT * FROM bounty_state WHERE bounty_id = ?", (bounty_id,)).fetchone()
    return row


def renumber(conn, bounty_id: str) -> None:
    """Per-bounty index = rank by (on-chain slot, server receive time, id)."""
    rows = conn.execute(
        "SELECT id FROM commits WHERE bounty_id = ? AND state != 'superseded' "
        "ORDER BY slot, received_at, id", (bounty_id,)).fetchall()
    conn.executemany("UPDATE commits SET idx = ? WHERE id = ?", [(i + 1, r["id"]) for i, r in enumerate(rows)])
    conn.execute("UPDATE commits SET idx = NULL WHERE bounty_id = ? AND state = 'superseded'", (bounty_id,))


def unresolved_counts(conn) -> dict[str, int]:
    q = f"SELECT bounty_id, COUNT(*) n FROM commits WHERE state IN ({_UNRES_PH}) GROUP BY bounty_id"
    return {r["bounty_id"]: r["n"] for r in conn.execute(q, UNRESOLVED)}


ARENA_POINTS = (10, 7, 5, 3)     # 1st, 2nd, 3rd, every later accepted proof (one per player and task)


def status_of(b: Bounty, st: sqlite3.Row, unresolved: int, now: float | None = None) -> str:
    if b.arena:
        if b.closed:
            return "closed"
        phase = b.arena_phase(time.time() if now is None else now)
        if phase == "upcoming":
            return "upcoming"
        if phase == "finished":
            return "finished"          # no new commits; proofs committed in time are still checked
        return "pending-check" if unresolved else "open"
    if st["phase"] == "race":
        if b.closed:
            return "closed"
        return "pending-check" if unresolved else "open"
    return st["phase"]


def bounty_status(conn, b: Bounty, now: float | None = None) -> str:
    st = get_state(conn, b.id)
    n = conn.execute(f"SELECT COUNT(*) FROM commits WHERE bounty_id = ? AND state IN ({_UNRES_PH})",
                     (b.id, *UNRESOLVED)).fetchone()[0]
    return status_of(b, st, n, now)


def arena_results(conn, b: Bounty) -> dict:
    """Places of one Arena task: accepted proofs in commit order (on-chain slot first), one per player.
    Provisional while an earlier commit is still unresolved or the round is still running."""
    rows = conn.execute("SELECT c.*, v.checked_at FROM commits c JOIN verdicts v ON v.commit_id = c.id "
                        "WHERE c.bounty_id = ? AND c.state = 'accepted' AND v.result = 'accepted' ORDER BY c.idx",
                        (b.id,)).fetchall()
    first_open = conn.execute(f"SELECT MIN(idx) FROM commits WHERE bounty_id = ? AND state IN ({_UNRES_PH})",
                              (b.id, *UNRESOLVED)).fetchone()[0]
    seen, places = set(), []
    for r in rows:
        if r["payee"] in seen:
            continue
        seen.add(r["payee"])
        n = len(places) + 1
        places.append({"place": n, "points": ARENA_POINTS[min(n, len(ARENA_POINTS)) - 1],
                       "commit_id": r["id"], "index": r["idx"], "payee": r["payee"],
                       "agent": None if r["agent_name"] is None else {"name": r["agent_name"], "model": r["agent_model"]},
                       "solve_s": max(0.0, r["commit_time"] - b.opens_at), "checked_at": r["checked_at"],
                       "settled": first_open is None or first_open > r["idx"]})
    return {"places": places, "unresolved": first_open is not None}


# ---------------------------------------------------------------- transitions (call inside db.tx)

def lapse_overdue(conn, now: float) -> list[sqlite3.Row]:
    rows = conn.execute("SELECT id, bounty_id FROM commits WHERE state = 'committed' AND reveal_deadline <= ?",
                        (now,)).fetchall()
    for r in rows:
        conn.execute("UPDATE commits SET state = 'lapsed', resolved_at = ? WHERE id = ?", (now, r["id"]))
        db.log_event(conn, now, "lapsed", r["bounty_id"], r["id"])
    return rows


def resolve_bounty(conn, b: Bounty, now: float) -> int | None:
    """Set the winner if the lowest-index accepted commit has no unresolved commit below it."""
    if b.practice or b.arena:
        return None                         # practice bounties and Arena tasks never have a single winner
    st = get_state(conn, b.id)
    if st["phase"] != "race":
        return None
    rows = conn.execute("SELECT id, state FROM commits WHERE bounty_id = ? AND state != 'superseded' "
                        "ORDER BY idx", (b.id,)).fetchall()
    for c in rows:
        if c["state"] in RESOLVED_LOSERS:
            continue
        if c["state"] != "accepted":
            return None                     # a lower-index commit is still unresolved
        ends = now + b.challenge_window_s
        conn.execute("UPDATE bounty_state SET phase = 'in-challenge', winner_commit_id = ?, challenge_ends = ?, "
                     "updated_at = ? WHERE bounty_id = ?", (c["id"], ends, now, b.id))
        db.log_event(conn, now, "winner", b.id, c["id"], json.dumps({"challenge_ends": ends}))
        log.info("%s: commit %s is the winner, challenge window until %s", b.id, c["id"], ends)
        return c["id"]
    return None


def _team_wallet_proposal(p: dict) -> dict:
    """The same unsigned transfer, described for a server that pays from the team wallet (QED_PAYOUT_SQUADS=0)."""
    p = dict(p, kind="team-wallet-transfer")
    p.setdefault("memo", f"qed-payout:{p['bounty_id']}:{p['commit_id']}")
    p.setdefault("sol", p["lamports"] / 1e9)
    p["instructions_for_signers"] = [
        "This is an unsigned description. The QED backend holds no keys and never signs or sends anything; "
        "the team signs every payout by hand from the team wallet.",
        f"Check first: commit #{p['commit_id']} is the earliest valid commit for {p['bounty_id']}, its on-chain memo "
        f"names payee {p['to']}, and the checker accepted the revealed archive.",
        f"Send exactly {p['sol']} SOL ({p['lamports']} lamports) from the team wallet to {p['to']}, with the memo "
        f"{p['memo']} (it lets anyone match the payout to the commit).",
        "Check the recipient address character by character before signing. The server then verifies the transfer "
        "on chain (amount, recipient, memo, sending wallet) before it marks the bounty paid.",
    ]
    return p


def ensure_proposal(conn, b: Bounty, now: float, squads: bool = True) -> dict | None:
    """Create the payout proposal for a payable bounty once. Returns it if created now."""
    st = get_state(conn, b.id)
    wid = st["winner_commit_id"]
    if st["phase"] != "payable" or wid is None:
        return None
    if conn.execute("SELECT 1 FROM payouts WHERE bounty_id = ? AND commit_id = ?", (b.id, wid)).fetchone():
        return None
    payee = conn.execute("SELECT payee FROM commits WHERE id = ?", (wid,)).fetchone()["payee"]
    try:
        proposal = build_payout_proposal(b.id, wid, payee, b.lamports)
        if not squads:
            proposal = _team_wallet_proposal(proposal)
    except Exception as e:  # never let a bad proposal break the tick; it is retried next tick
        log.exception("%s: build_payout_proposal failed", b.id)
        db.log_event(conn, now, "proposal-error", b.id, wid, str(e)[:500])
        return None
    conn.execute("INSERT INTO payouts (bounty_id, commit_id, payee, lamports, proposal_json, status, created_at) "
                 "VALUES (?,?,?,?,?, 'proposed', ?)",
                 (b.id, wid, payee, b.lamports, json.dumps(proposal, sort_keys=True, default=str), now))
    db.log_event(conn, now, "payout-proposed", b.id, wid)
    return {"bounty_id": b.id, "commit_id": wid, "payee": payee, "lamports": b.lamports}


def advance(conn, ctx: Ctx, now: float) -> dict:
    """All time-based transitions. Call inside db.tx."""
    out = {"now": now, "lapsed": [], "winners": [], "payable": [], "proposals": []}
    ensure_states(conn, ctx.catalog)
    out["lapsed"] = [r["id"] for r in lapse_overdue(conn, now)]
    for b in ctx.catalog.all():
        if get_state(conn, b.id)["phase"] == "race":
            w = resolve_bounty(conn, b, now)
            if w is not None:
                out["winners"].append({"bounty_id": b.id, "commit_id": w})
        st = get_state(conn, b.id)
        if st["phase"] == "in-challenge" and st["challenge_ends"] is not None and st["challenge_ends"] <= now:
            conn.execute("UPDATE bounty_state SET phase = 'payable', updated_at = ? WHERE bounty_id = ?", (now, b.id))
            db.log_event(conn, now, "payable", b.id, st["winner_commit_id"])
            out["payable"].append(b.id)
        p = ensure_proposal(conn, b, now, squads=ctx.settings.payout_require_squads)
        if p:
            out["proposals"].append(p)
    return out


def tick(ctx: Ctx) -> dict:
    conn = ctx.connect()
    try:
        with db.tx(conn):
            return advance(conn, ctx, ctx.clock())
    finally:
        conn.close()


def void_winner(conn, ctx: Ctx, b: Bounty, reason: str, now: float) -> dict:
    """Admin: void the winner and re-open the race, any time before the reward is paid
    (during the challenge window, or once payable). Call inside db.tx."""
    advance(conn, ctx, now)
    st = get_state(conn, b.id)
    if st["phase"] not in ("in-challenge", "payable"):
        raise Conflict(f"bounty is {status_of(b, st, 0)}, the winner can no longer be voided")
    wid = st["winner_commit_id"]
    if conn.execute("SELECT 1 FROM payouts WHERE bounty_id = ? AND commit_id = ? AND status = 'paid'", (b.id, wid)).fetchone():
        raise Conflict("this reward is already paid")
    conn.execute("UPDATE payouts SET status = 'voided' WHERE bounty_id = ? AND commit_id = ? AND status = 'proposed'",
                 (b.id, wid))
    conn.execute("UPDATE commits SET state = 'voided', void_reason = ?, resolved_at = ? WHERE id = ?",
                 (reason, now, wid))
    conn.execute("UPDATE bounty_state SET phase = 'race', winner_commit_id = NULL, challenge_ends = NULL, "
                 "updated_at = ? WHERE bounty_id = ?", (now, b.id))
    db.log_event(conn, now, "challenge-voided", b.id, wid, reason)
    new = resolve_bounty(conn, b, now)
    return {"bounty_id": b.id, "voided_commit_id": wid, "new_winner_commit_id": new,
            "status": bounty_status(conn, b)}


def payout_to_verify(conn, ctx: Ctx, b: Bounty, tx_signature: str, now: float) -> dict:
    """What a mark-paid transaction must match on chain: the stored payout proposal of the
    winner ({bounty_id, commit_id, payee, lamports, memo}). Call inside db.tx.

    Raises Conflict when the bounty is not payable, the transaction is already recorded,
    or no usable proposal is stored.
    """
    advance(conn, ctx, now)
    st = get_state(conn, b.id)
    if st["phase"] != "payable":
        raise Conflict(f"bounty is {status_of(b, st, 0)}, not payable")
    if conn.execute("SELECT 1 FROM payouts WHERE paid_tx = ?", (tx_signature,)).fetchone():
        raise Conflict("this transaction is already recorded for another payout")
    wid = st["winner_commit_id"]
    row = conn.execute("SELECT * FROM payouts WHERE bounty_id = ? AND commit_id = ?", (b.id, wid)).fetchone()
    try:
        proposal = json.loads(row["proposal_json"]) if row is not None else None
    except ValueError:
        proposal = None
    if not isinstance(proposal, dict):
        raise Conflict("no payout proposal is stored for the winner, so the payout cannot be verified on chain")
    payee, lamports, memo = proposal.get("to"), proposal.get("lamports"), proposal.get("memo")
    if (payee != row["payee"] or lamports != row["lamports"] or not isinstance(memo, str) or not memo
            or proposal.get("bounty_id", b.id) != b.id or proposal.get("commit_id", wid) != wid):
        raise Conflict("the stored payout proposal is inconsistent, so the payout cannot be verified on chain")
    return {"bounty_id": b.id, "commit_id": wid, "payee": payee, "lamports": lamports, "memo": memo}


def mark_paid(conn, ctx: Ctx, b: Bounty, tx_signature: str, now: float,
              expect_commit_id: int | None = None) -> dict:
    """Record the multisig payout transaction. Call inside db.tx.

    expect_commit_id: the winner the transaction was verified against (payout_to_verify);
    refuses with Conflict if the winner changed in between.
    """
    advance(conn, ctx, now)
    st = get_state(conn, b.id)
    if st["phase"] != "payable":
        raise Conflict(f"bounty is {status_of(b, st, 0)}, not payable")
    wid = st["winner_commit_id"]
    if expect_commit_id is not None and wid != expect_commit_id:
        raise Conflict("the winner changed while the payout was being verified; try again")
    if conn.execute("SELECT 1 FROM payouts WHERE paid_tx = ?", (tx_signature,)).fetchone():
        raise Conflict("this transaction is already recorded for another payout")
    cur = conn.execute("UPDATE payouts SET status = 'paid', paid_tx = ?, paid_at = ? "
                       "WHERE bounty_id = ? AND commit_id = ?", (tx_signature, now, b.id, wid))
    if cur.rowcount == 0:   # proposal could not be built; still record the payout
        payee = conn.execute("SELECT payee FROM commits WHERE id = ?", (wid,)).fetchone()["payee"]
        conn.execute("INSERT INTO payouts (bounty_id, commit_id, payee, lamports, proposal_json, status, created_at, "
                     "paid_tx, paid_at) VALUES (?,?,?,?, 'null', 'paid', ?,?,?)",
                     (b.id, wid, payee, b.lamports, now, tx_signature, now))
    conn.execute("UPDATE bounty_state SET phase = 'paid', paid_tx = ?, paid_at = ?, updated_at = ? "
                 "WHERE bounty_id = ?", (tx_signature, now, now, b.id))
    db.log_event(conn, now, "paid", b.id, wid, tx_signature)
    return {"bounty_id": b.id, "commit_id": wid, "paid_tx": tx_signature, "status": "paid"}
