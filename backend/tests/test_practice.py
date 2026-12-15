"""QED-000 practice bounty: devnet RPC, no winner, duplicates allowed, kept out of feed and stats."""
from pathlib import Path

PRACTICE = Path(__file__).resolve().parents[2] / "practice" / "Solution.lean"


def test_practice_flow(qed, monkeypatch):
    import app.main as m
    seen = []
    real = m.verify_commit_memo

    def spy(sig, memo, rpc_url=None, **kw):
        seen.append(rpc_url)
        return real(sig, memo, rpc_url=rpc_url, **kw)
    monkeypatch.setattr(m, "verify_commit_memo", spy)

    data = qed.archive(PRACTICE.read_text())
    a = qed.commit(data, bounty="QED-000")
    b = qed.commit(data, bounty="QED-000")          # same public solution: allowed on practice
    assert seen and all(u == qed.ctx.settings.devnet_rpc_url for u in seen)
    for c in (a, b):
        qed.reveal(c["id"], data)
        qed.work()
        assert qed.get_commit(c["id"])["verdict"]["result"] == "accepted"
    bounty = qed.bounty("QED-000")
    assert bounty["status"] in ("open", "pending-check")      # never in-challenge / payable
    qed.tick()
    assert qed.bounty("QED-000")["status"] in ("open", "pending-check")
    feed = qed.c.get("/api/feed").json()
    assert all(e["bounty_id"] != "QED-000" for e in feed)
    st = qed.c.get("/api/stats").json()
    assert st["accepted"] == 0 or st["humans_vs_agents"]["accepted"] == {"humans": 0, "agents": 0}
    assert "QED-000" in st["practice_bounties"]
    assert qed.c.get(f"/api/commits/{a['id']}/archive").status_code == 200


def test_real_bounty_still_refuses_duplicate_archive(qed):
    data = qed.ref(4)
    qed.commit(data)
    qed.commit(data, expect=409)
