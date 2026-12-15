"""End-to-end flows with the real checker (check.py + Lean), ~1-2 s per check."""
from __future__ import annotations

import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
import pytest

from app.signing import canonical_json


def test_happy_path_ref004(qed):
    data = qed.ref(4)
    payee = qed.pubkey()
    t0 = qed.clock.now
    r = qed.commit(data, payee=payee, agent={"name": "prover-bot", "model": "test-model-1"})
    assert r["index"] == 1 and r["state"] == "committed"
    assert r["memo"] == f"qed:QED-004:{payee}:{qed.sha(data)}"
    assert r["reveal_deadline"] == t0 + 2 * 3600
    assert qed.bounty()["status"] == "pending-check"

    rv = qed.reveal(r["id"], data)
    assert rv["state"] == "queued" and rv["queue_position"] == 1
    assert qed.get_commit(r["id"])["state"] == "queued"

    out = qed.work()
    assert out["processed"] == 1
    c = qed.get_commit(r["id"])
    assert c["state"] == "accepted", c["verdict"]
    assert c["verdict"]["result"] == "accepted"
    assert c["verdict"]["payload"]["verdict"]["axioms"] is not None
    assert c["is_winner"] and c["agent"] == {"name": "prover-bot", "model": "test-model-1"}

    b = qed.bounty()
    assert b["status"] == "in-challenge"
    assert b["winner"]["commit_id"] == r["id"] and b["winner"]["payee"] == payee
    assert b["challenge_ends"] == qed.clock.now + 48 * 3600
    # the race is closed while a winner is in challenge
    qed.commit(qed.ref(4, "\n-- late\n"), expect=409)

    qed.clock.advance(hours=47)
    qed.tick()
    assert qed.bounty()["status"] == "in-challenge"
    assert qed.c.get("/api/payouts?bounty_id=QED-004").json() == []

    qed.clock.advance(hours=1, seconds=1)
    t = qed.tick()
    assert t["payable"] == ["QED-004"] and len(t["proposals"]) == 1
    b = qed.bounty()
    assert b["status"] == "payable"
    p = b["payout"]
    assert p["status"] == "proposed" and p["lamports"] == 200_000_000 and p["payee"] == payee
    assert p["proposal"]["lamports"] == 200_000_000 and p["proposal"]["signed"] is False
    assert qed.c.get("/api/payouts").json()[0]["commit_id"] == r["id"]
    assert qed.tick()["proposals"] == []          # idempotent

    paid_tx = qed.txsig()
    m = qed.c.post("/api/admin/mark-paid/QED-004", json={"tx_signature": paid_tx}, headers=qed.admin)
    assert m.status_code == 200, m.text
    b = qed.bounty()
    assert b["status"] == "paid" and b["paid_tx"] == paid_tx and b["payout"]["status"] == "paid"
    again = qed.c.post("/api/admin/mark-paid/QED-004", json={"tx_signature": qed.txsig()}, headers=qed.admin)
    assert again.status_code == 409

    st = qed.c.get("/api/stats").json()
    assert st["paid"] == {"count": 1, "sol": 0.2}
    assert st["accepted"] == 1 and st["open_bounties"] == 4
    assert abs(st["sol_on_board"] - 0.4) < 1e-9   # four S bounties at 0.1 SOL left
    assert st["humans_vs_agents"]["accepted"] == {"humans": 0, "agents": 1}
    feed = qed.c.get("/api/feed").json()
    assert feed[0]["commit_id"] == r["id"] and feed[0]["is_winner"] and feed[0]["agent"]["name"] == "prover-bot"


def test_late_reveal_lapses(qed):
    data = qed.ref(4)
    r = qed.commit(data)
    qed.clock.advance(hours=2, seconds=1)
    qed.reveal(r["id"], data, expect=410)
    assert qed.get_commit(r["id"])["state"] == "lapsed"
    assert qed.bounty()["status"] == "open"
    qed.reveal(r["id"], data, expect=410)


def test_tick_lapses_unrevealed_commit(qed):
    r = qed.commit(qed.ref(4))
    qed.clock.advance(hours=1, seconds=59 * 60)
    assert qed.tick()["lapsed"] == []
    qed.clock.advance(seconds=61)
    assert qed.tick()["lapsed"] == [r["id"]]
    assert qed.get_commit(r["id"])["state"] == "lapsed"


def test_lower_pending_commit_blocks_higher_accepted(qed):
    hidden = qed.ref(4, "\n-- never revealed\n")
    a = qed.commit(hidden)                     # index 1, never revealed
    good = qed.ref(4)
    b = qed.commit(good)                       # index 2, valid proof
    assert (a["index"], b["index"]) == (1, 2)
    qed.reveal(b["id"], good)
    qed.work()
    assert qed.get_commit(b["id"])["state"] == "accepted"
    bounty = qed.bounty()
    assert bounty["status"] == "pending-check" and bounty["winner"] is None

    qed.clock.advance(hours=1)
    qed.tick()
    assert qed.bounty()["winner"] is None       # still inside A's reveal window

    qed.clock.advance(hours=1, seconds=1)
    t = qed.tick()
    assert t["lapsed"] == [a["id"]]
    assert t["winners"] == [{"bounty_id": "QED-004", "commit_id": b["id"]}]
    bounty = qed.bounty()
    assert bounty["status"] == "in-challenge" and bounty["winner"]["commit_id"] == b["id"]
    assert bounty["winner"]["index"] == 2


def test_rejected_proof_does_not_win(qed):
    data = qed.sorry()
    r = qed.commit(data)
    qed.reveal(r["id"], data)
    qed.work()
    c = qed.get_commit(r["id"])
    assert c["state"] == "rejected"
    assert "sorry" in c["verdict"]["reason"]
    b = qed.bounty()
    assert b["status"] == "open" and b["winner"] is None
    assert qed.c.get("/api/feed").json() == []
    v = qed.c.get("/api/verdicts?bounty_id=QED-004").json()
    assert len(v) == 1 and v[0]["result"] == "rejected"


def test_checker_key_verifies_verdict_signature(qed):
    data = qed.sorry()
    r = qed.commit(data)
    qed.reveal(r["id"], data)
    qed.work()
    key = qed.c.get("/api/checker-key").json()
    assert key["alg"] == "ed25519"
    v = qed.c.get("/api/verdicts", params={"bounty_id": "QED-004"}).json()[0]
    assert v["public_key"] == key["public_key_hex"]
    pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key["public_key_hex"]))
    msg = canonical_json(v["payload"])
    assert msg == v["canonical"].encode("utf-8")     # sorted keys, no spaces
    assert v["canonical"].startswith('{"archive_sha256":')
    pk.verify(bytes.fromhex(v["signature"]), msg)          # raises if invalid
    assert v["payload"]["commit_id"] == r["id"] and v["payload"]["archive_sha256"] == qed.sha(data)
    tampered = dict(v["payload"], payee=qed.pubkey())
    with pytest.raises(InvalidSignature):
        pk.verify(bytes.fromhex(v["signature"]), canonical_json(tampered))
    # key persisted with owner-only permissions
    kp = qed.ctx.settings.key_path
    assert kp.exists() and (kp.stat().st_mode & 0o077) == 0


def test_challenge_voids_winner_and_next_index_wins(qed):
    first, second = qed.ref(4), qed.ref(4, "\n-- second prover\n")
    a = qed.commit(first)
    b = qed.commit(second)
    qed.reveal(a["id"], first)
    qed.reveal(b["id"], second)
    assert qed.work()["processed"] == 2
    assert qed.bounty()["winner"]["commit_id"] == a["id"]

    body = {"reason": "statement exploit reported"}
    assert qed.c.post("/api/admin/challenge/QED-004", json=body).status_code == 401
    qed.clock.advance(hours=10)
    r = qed.c.post("/api/admin/challenge/QED-004", json=body, headers=qed.admin)
    assert r.status_code == 200, r.text
    assert r.json()["voided_commit_id"] == a["id"] and r.json()["new_winner_commit_id"] == b["id"]
    ca = qed.get_commit(a["id"])
    assert ca["state"] == "voided" and ca["void_reason"] == "statement exploit reported"
    bounty = qed.bounty()
    assert bounty["status"] == "in-challenge" and bounty["winner"]["commit_id"] == b["id"]
    assert bounty["challenge_ends"] == qed.clock.now + 48 * 3600      # fresh window

    qed.clock.advance(hours=48, seconds=1)
    qed.tick()
    assert qed.bounty()["status"] == "payable"
    # a payable winner can still be voided until the reward is paid; once paid, never
    assert qed.c.post("/api/admin/mark-paid/QED-004", json={"tx_signature": qed.txsig()}, headers=qed.admin).status_code == 200
    late = qed.c.post("/api/admin/challenge/QED-004", json=body, headers=qed.admin)
    assert late.status_code == 409
    assert qed.bounty()["status"] == "paid"


def test_worker_cli_once(qed, capsys):
    from app import worker
    data = qed.ref(4)
    r = qed.commit(data)
    qed.reveal(r["id"], data)
    assert worker.main(["--once"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["processed"] == 1
    assert qed.get_commit(r["id"])["state"] == "accepted"
