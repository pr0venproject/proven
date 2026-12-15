"""A hidden paid test bounty: real commits and a real (tiny) payout, kept out of every public list."""
import json
import os
import shutil
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SRC = REPO / "bounties" / "000-practice-transfer"          # the statement; its proof is public
SOLUTION = REPO / "practice" / "Solution.lean"


def _paid_test(reward=0.001, bid="QED-099"):
    d = Path(os.environ["QED_BOUNTIES_DIR"]) / f"{bid[4:]}-payout-test"
    shutil.copytree(SRC, d)
    j = json.loads((d / "bounty.json").read_text())
    j.update(id=bid, slug=d.name, title="Payout test", level="S", reward_sol=reward, status="open", test=True)
    j.pop("practice", None)
    j["rules"]["challenge_window_h"] = 0
    (d / "bounty.json").write_text(json.dumps(j))


def test_paid_test_bounty_pays_but_stays_out_of_public_views(make_harness, monkeypatch):
    monkeypatch.setenv("QED_CHALLENGE_WINDOW_H", "0")
    _paid_test()
    qed = make_harness(prelaunch_closed=True)               # works on the pre-launch server
    assert qed.bounty("QED-099")["status"] == "open"         # reachable by its id
    assert "QED-099" not in {b["id"] for b in qed.c.get("/api/bounties").json()}
    assert "QED-099" in {b["id"] for b in qed.c.get("/api/bounties?include_test=1").json()}

    data = qed.archive(SOLUTION.read_text() + "\n-- payout test\n")
    c = qed.commit(data, bounty="QED-099")
    qed.reveal(c["id"], data)
    qed.work()
    qed.tick()
    b = qed.bounty("QED-099")
    assert b["status"] == "payable" and b["payout"]["lamports"] == 1_000_000
    assert b["payout"]["commit_id"] == c["id"] and b["payout"]["status"] == "proposed"

    st = qed.c.get("/api/stats").json()
    assert st["commits"] == 0 and st["accepted"] == 0 and st["paid"]["count"] == 0
    assert all(e.get("bounty_id") != "QED-099" for e in qed.c.get("/api/feed").json())
    assert qed.c.get("/api/payouts").json() == []
    assert [p["bounty_id"] for p in qed.c.get("/api/payouts?include_test=1").json()] == ["QED-099"]

    r = qed.c.post("/api/admin/mark-paid/QED-099", json={"tx_signature": qed.txsig()}, headers=qed.admin)
    assert r.status_code == 200, r.text
    assert qed.bounty("QED-099")["status"] == "paid"
    assert qed.c.get("/api/stats").json()["paid"]["count"] == 0     # still not in the public numbers


def test_a_hidden_test_bounty_cannot_carry_a_real_reward(make_harness):
    _paid_test(reward=0.5)
    qed = make_harness()
    assert qed.c.get("/api/bounties/QED-099").status_code == 404     # the catalog refuses it


def test_team_wallet_proposal_text():
    from app.logic import _team_wallet_proposal
    p = _team_wallet_proposal({"bounty_id": "QED-099", "commit_id": 3, "to": "56R2kJ2VsXM4gZYLiJzAdP7wCAgL7PU89K9LszkvaxHC",
                               "lamports": 1000000, "sol": 0.001, "memo": "qed-payout:QED-099:3",
                               "kind": "squads-transfer-proposal", "instructions_for_signers": ["Squads ..."]})
    text = " ".join(p["instructions_for_signers"])
    assert p["kind"] == "team-wallet-transfer" and "team wallet" in text
    assert "Squads" not in text and "multisig" not in text
    assert "qed-payout:QED-099:3" in text and "1000000 lamports" in text


def test_team_wallet_server_writes_a_team_wallet_proposal(make_harness, monkeypatch):
    """A server that pays from the team wallet (QED_PAYOUT_SQUADS=0) publishes team-wallet instructions."""
    monkeypatch.setenv("QED_CHALLENGE_WINDOW_H", "0")
    _paid_test()
    qed = make_harness(payout_require_squads=False)
    data = qed.archive(SOLUTION.read_text() + "\n-- team wallet\n")
    c = qed.commit(data, bounty="QED-099")
    qed.reveal(c["id"], data)
    qed.work()
    qed.tick()
    p = qed.c.get("/api/payouts?bounty_id=QED-099").json()[0]["proposal"]
    text = " ".join(p["instructions_for_signers"])
    assert p["kind"] == "team-wallet-transfer" and "team wallet" in text and "multisig" not in text
    assert f"qed-payout:QED-099:{c['id']}" in text
