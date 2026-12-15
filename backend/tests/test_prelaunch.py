from pathlib import Path
"""QED_PRELAUNCH_CLOSED=1: on a public server before launch, "pre-launch" bounties take no commits;
the practice bounty still works (it is verified on devnet)."""


def test_prelaunch_closed(make_harness, monkeypatch):
    monkeypatch.setenv("QED_PRELAUNCH_CLOSED", "1")
    h = make_harness()
    ids = [b["id"] for b in h.c.get("/api/bounties").json()]
    assert ids == ["QED-000"]                                   # nothing about the real bounties
    assert h.c.get("/api/bounties/QED-004").status_code == 404
    assert h.c.get("/api/bounties/QED-004/Bounty.lean").status_code == 404
    assert h.c.get("/api/stats").json()["bounties"] == 0
    r = h.c.post("/api/commits", json={"bounty_id": "QED-004", "payee": h.pubkey(), "archive_sha256": "a" * 64,
                                       "tx_signature": h.txsig()})
    assert r.status_code == 404, r.text
    assert h.bounty("QED-000")["status"] == "open"
    good = h.archive(open(Path(__file__).resolve().parents[2] / "practice" / "Solution.lean").read())
    c = h.commit(good, bounty="QED-000")
    assert c["id"] >= 1


def test_default_keeps_prelaunch_open(qed):
    assert qed.bounty("QED-004")["status"] == "open"
