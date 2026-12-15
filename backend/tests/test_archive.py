"""Accepted proofs are downloadable so anyone can re-check them; nothing else is."""
import hashlib


def test_archive_only_for_accepted(qed):
    env = qed
    good = env.ref(4)
    cid = env.commit(good)["id"]
    env.reveal(cid, good)
    env.work()
    r = env.c.get(f"/api/commits/{cid}/archive")
    assert r.status_code == 200, r.text
    assert hashlib.sha256(r.content).hexdigest() == env.sha(good)
    bad = env.sorry()
    bid = env.commit(bad, bounty="QED-001")["id"]
    assert env.c.get(f"/api/commits/{bid}/archive").status_code == 404   # not revealed yet
    env.reveal(bid, bad)
    env.work()
    assert env.c.get(f"/api/commits/{bid}/archive").status_code == 404   # rejected
    assert env.c.get("/api/commits/999999/archive").status_code == 404
