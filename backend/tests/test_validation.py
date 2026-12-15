"""Input validation, abuse limits, admin auth, ordering — no real checker needed."""
from __future__ import annotations

import os
import sys
import textwrap

import pytest


def test_reveal_sha_mismatch(qed):
    data = qed.ref(4)
    r = qed.commit(data)
    other = qed.ref(4, "\n-- different bytes\n")
    resp = qed.reveal(r["id"], other, expect=422)
    assert "sha256" in resp["detail"]
    assert qed.get_commit(r["id"])["state"] == "committed"     # can still reveal the right file
    qed.reveal(r["id"], data)
    qed.reveal(r["id"], data, expect=409)                      # only once


def test_copied_commit_rejected(qed):
    data = qed.ref(4)
    first = qed.commit(data, payee=qed.pubkey())
    resp = qed.commit(data, payee=qed.pubkey(), expect=409)   # same archive, other payee, later
    assert "earlier commit" in resp["detail"]
    commits = qed.c.get("/api/commits", params={"bounty_id": "QED-004"}).json()
    assert [c["id"] for c in commits] == [first["id"]]
    # the same archive on a different bounty is a different race
    qed.commit(data, bounty="QED-001")


def test_duplicate_tx_signature(qed):
    tx = qed.txsig()
    qed.commit(qed.ref(4), tx=tx)
    resp = qed.commit(qed.ref(4, "\n-- other\n"), tx=tx, expect=409)
    assert "tx_signature" in resp["detail"]
    qed.commit(qed.ref(1), bounty="QED-001", tx=tx, expect=409)


def test_invalid_inputs(qed):
    sha = qed.sha(b"x")
    assert qed.commit(sha=sha, payee="not-a-pubkey", expect=422)["detail"].startswith("payee")
    qed.commit(sha=sha, payee="0OIl" * 8, expect=422)               # non-base58 alphabet
    qed.commit(sha=sha, payee=qed.pubkey()[:-6], expect=422)        # wrong length
    qed.commit(sha="g" * 64, expect=422)
    qed.commit(sha=sha[:63], expect=422)
    qed.commit(sha=sha, tx="abc", expect=422)
    qed.commit(sha=sha, bounty="QED-999", expect=404)
    qed.commit(sha=sha, bounty="../../etc/passwd", expect=404)
    qed.commit(sha=sha, agent={"name": "", "model": "m"}, expect=422)
    qed.commit(sha=sha, agent={"name": "bot\x00", "model": "m"}, expect=422)
    qed.commit(sha=sha, agent={"name": "x" * 65}, expect=422)
    r = qed.c.post("/api/commits", json={"bounty_id": "QED-004", "payee": qed.pubkey(), "archive_sha256": sha,
                                         "tx_signature": qed.txsig(), "extra": 1})
    assert r.status_code == 422
    assert qed.c.get("/api/commits/0").status_code == 422
    assert qed.c.get("/api/commits/999").status_code == 404
    assert qed.c.post("/api/commits/999/reveal", files={"archive": ("a", b"x")}).status_code == 404
    assert qed.c.get("/api/bounties/nope").status_code == 404
    # uppercase sha is normalised
    up = qed.commit(sha=qed.sha(b"y").upper())
    assert up["archive_sha256"] == qed.sha(b"y")


def test_bounty_endpoints(qed):
    lst = qed.c.get("/api/bounties").json()
    assert [b["id"] for b in lst] == ["QED-000", "QED-001", "QED-002", "QED-003", "QED-004", "QED-005"]
    assert all("source" not in b and b["status"] == "open" for b in lst)
    d = qed.bounty("QED-004")
    assert "theorem" in d["source"] or "def Target" in d["source"]
    assert qed.bounty("004-fixture")["id"] == "QED-004"
    r = qed.c.get("/api/bounties/QED-004/Bounty.lean")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")
    assert r.text == d["source"]
    h = qed.c.get("/api/health").json()
    assert h["ok"] and h["bounties"] == 5 and h["checker_present"]


def test_oversize_upload(qed):
    limit = qed.ctx.settings.max_archive_bytes
    big = os.urandom(limit + 1)                       # passes the stream limit, caught by the handler
    r = qed.commit(big)
    assert qed.reveal(r["id"], big, expect=413)["detail"].startswith("archive too large")
    huge = os.urandom(limit + 200_000)                # rejected by Content-Length before parsing
    r2 = qed.commit(huge)
    qed.reveal(r2["id"], huge, expect=413)
    assert qed.get_commit(r["id"])["state"] == "committed"
    assert list(qed.ctx.settings.archives_dir.iterdir()) == []
    # JSON bodies are small
    r3 = qed.c.post("/api/commits", content=b"{" + b" " * 70_000 + b"}",
                    headers={"Content-Type": "application/json"})
    assert r3.status_code == 413


def test_admin_endpoints_require_token(qed):
    for path, body in [("/api/admin/tick", None), ("/api/admin/challenge/QED-004", {"reason": "x"}),
                       ("/api/admin/mark-paid/QED-004", {"tx_signature": qed.txsig()})]:
        assert qed.c.post(path, json=body).status_code == 401
        assert qed.c.post(path, json=body, headers={"Authorization": "Bearer wrong"}).status_code == 403
        assert qed.c.post(path, json=body, headers={"Authorization": "Basic abc"}).status_code == 401
    assert qed.c.post("/api/admin/tick", headers=qed.admin).status_code == 200
    # valid token but wrong state -> 409
    assert qed.c.post("/api/admin/challenge/QED-004", json={"reason": "x"}, headers=qed.admin).status_code == 409
    assert qed.c.post("/api/admin/mark-paid/QED-004", json={"tx_signature": qed.txsig()},
                      headers=qed.admin).status_code == 409
    qed.ctx.settings.admin_token = None               # unset token disables the admin API
    assert qed.c.post("/api/admin/tick", headers=qed.admin).status_code == 403


def test_rate_limit_per_payee(make_harness):
    qed = make_harness(commit_rate_per_hour=3)
    payee = qed.pubkey()
    for i in range(3):
        qed.commit(sha=qed.sha(bytes([i])), payee=payee)
    assert qed.commit(sha=qed.sha(b"z"), payee=payee, expect=429)["detail"].startswith("rate limit")
    qed.commit(sha=qed.sha(b"z"), payee=qed.pubkey())              # other payee unaffected
    qed.clock.advance(hours=1, seconds=1)
    qed.commit(sha=qed.sha(b"z2"), payee=payee)


def test_waiting_for_finalization_does_not_use_up_the_rate_limit(make_harness, monkeypatch):
    import app.main as main
    qed = make_harness(commit_rate_per_hour=3)
    payee = qed.pubkey()
    monkeypatch.setattr(main, "verify_commit_memo", lambda *a, **k: {
        "ok": False, "reason": "tx_not_found: not at finalized yet", "signer": None, "slot": None, "block_time": None})
    for _ in range(5):                                   # polling before the transaction is finalized
        r = qed.commit(sha=qed.sha(b"p"), payee=payee, expect=422)
        assert "not finalized yet" in r["detail"]
    monkeypatch.setattr(main, "verify_commit_memo", lambda *a, **k: {
        "ok": False, "reason": "memo_mismatch: wrong text", "signer": None, "slot": None, "block_time": None})
    for _ in range(3):                                   # real mistakes still count
        qed.commit(sha=qed.sha(b"p"), payee=payee, expect=422)
    assert qed.commit(sha=qed.sha(b"p"), payee=payee, expect=429)["detail"].startswith("rate limit")


def test_earlier_slot_wins_index_and_archive(qed, monkeypatch):
    """Index follows on-chain slot; a squatter who copies a memo's sha and registers first loses it."""
    import app.main as main
    slots: dict[str, int] = {}
    monkeypatch.setattr(main, "verify_commit_memo", lambda sig, memo, rpc_url=None, transport=None: {
        "ok": True, "reason": None, "signer": None, "slot": slots[sig], "block_time": None})

    def commit(sha, slot, **kw):
        tx = qed.txsig()
        slots[tx] = slot
        return qed.commit(sha=sha, tx=tx, **kw)

    h = qed.sha(b"original proof")
    squatter = commit(h, 200)
    original = commit(h, 100)                      # registered later, but landed earlier on chain
    assert qed.get_commit(squatter["id"])["state"] == "superseded"
    assert qed.get_commit(original["id"])["index"] == 1
    commit(h, 150, expect=409)                      # the earliest slot keeps the hash
    early = commit(qed.sha(b"other"), 50)           # lower slot arriving later takes index 1
    assert early["index"] == 1
    assert qed.get_commit(original["id"])["index"] == 2


def test_chain_verification_failure(qed, monkeypatch):
    import app.main as main
    monkeypatch.setattr(main, "verify_commit_memo", lambda *a, **k: {
        "ok": False, "reason": "memo_mismatch: x", "signer": None, "slot": None, "block_time": None})
    assert "memo_mismatch" in qed.commit(sha=qed.sha(b"a"), expect=422)["detail"]
    monkeypatch.setattr(main, "verify_commit_memo", lambda *a, **k: {
        "ok": False, "reason": "rpc_error: timeout", "signer": None, "slot": None, "block_time": None})
    qed.commit(sha=qed.sha(b"a"), expect=502)


def _fake_checker(tmp_path, body: str):
    p = tmp_path / "fake_check.py"
    p.write_text(textwrap.dedent(body))
    return p


def test_outer_timeout_is_a_stall_that_waits_for_an_admin(make_harness, tmp_path):
    """The checker bounds its own steps; hitting the server's outer limit means our side hung: no verdict,
    no automatic retry (it could hold the queue for an hour each time), the commit keeps its place."""
    slow = tmp_path / "slow"
    slow.write_text("1")
    chk = _fake_checker(tmp_path, f"""
        import hashlib, json, os, sys, time
        if os.path.exists({str(slow)!r}):
            time.sleep(30)
        raw = open(sys.argv[2], 'rb').read()
        json.dump({{"bounty": None, "archive_sha256": hashlib.sha256(raw).hexdigest(), "result": "accepted",
                   "reason": None, "axioms": [], "seconds": 0.1}}, open(sys.argv[sys.argv.index('--json') + 1], 'w'))
    """)
    qed = make_harness(checker=chk, check_timeout_s=1)
    data = qed.archive("-- whatever\n")
    r = qed.commit(data)
    qed.reveal(r["id"], data)
    assert qed.work()["processed"] == 1                   # one try, straight to stalled
    c = qed.get_commit(r["id"])
    assert c["state"] == "stalled" and c["verdict"] is None
    assert qed.c.get(f"/api/verdicts?commit_id={r['id']}").json() == []
    qed.clock.advance(seconds=3600)
    assert qed.work()["retried_stalled"] == 0             # not retried by itself
    slow.unlink()
    assert qed.c.post(f"/api/admin/retry-check/{r['id']}", headers=qed.admin).status_code == 200
    qed.work()
    assert qed.get_commit(r["id"])["state"] == "accepted"
    assert len(qed.c.get(f"/api/verdicts?commit_id={r['id']}").json()) == 1


def test_checker_that_cannot_start_is_retried_not_stuck(make_harness, tmp_path, monkeypatch):
    import subprocess
    from app import worker
    qed = make_harness(checker=_accepting_checker(tmp_path))
    a, b = qed.archive("-- a\n"), qed.archive("-- b\n")
    r1 = qed.commit(a)
    qed.reveal(r1["id"], a)
    real = subprocess.Popen
    fails = {"n": 1}

    def flaky(*args, **kw):
        if fails["n"] > 0:
            fails["n"] -= 1
            raise OSError(12, "Cannot allocate memory")
        return real(*args, **kw)
    monkeypatch.setattr(worker.subprocess, "Popen", flaky)
    assert worker.process_next(qed.ctx) is True           # the failure is handled, not raised
    c = qed.get_commit(r1["id"])
    assert c["state"] == "queued" and c["verdict"] is None    # back in the queue, not stuck in 'checking'
    qed.work()                                            # recovered without restarting anything
    assert qed.get_commit(r1["id"])["state"] == "accepted"
    assert len(qed.c.get(f"/api/verdicts?commit_id={r1['id']}").json()) == 1
    fails["n"] = 3                                        # three failures in a row: parked, nothing signed
    r2 = qed.commit(b, bounty="QED-005")
    qed.reveal(r2["id"], b)
    qed.work()
    assert qed.get_commit(r2["id"])["state"] == "stalled"
    assert qed.c.get(f"/api/verdicts?commit_id={r2['id']}").json() == []


def _flaky_checker(tmp_path, ok_flag):
    """Crashes until ok_flag exists, then accepts whatever it is given."""
    return _fake_checker(tmp_path, f"""
        import hashlib, json, os, sys
        if not os.path.exists({str(ok_flag)!r}):
            sys.exit(5)
        raw = open(sys.argv[2], 'rb').read()
        v = {{"bounty": "QED-004", "archive_sha256": hashlib.sha256(raw).hexdigest(), "result": "accepted",
             "reason": None, "axioms": [], "lean": "4.34.0", "seconds": 0.0}}
        json.dump(v, open(sys.argv[sys.argv.index('--json') + 1], 'w'))
        sys.exit(0)
    """)


def test_checker_crash_is_never_a_signed_rejection(make_harness, tmp_path):
    ok = tmp_path / "checker-fixed"
    qed = make_harness(checker=_flaky_checker(tmp_path, ok))
    early, late = qed.archive("-- early\n"), qed.archive("-- late\n")
    r1, r2 = qed.commit(early), qed.commit(late)
    qed.reveal(r1["id"], early)
    assert qed.work()["processed"] == 3                  # three quick tries, then parked
    c = qed.get_commit(r1["id"])
    assert c["state"] == "stalled" and c["verdict"] is None
    assert qed.c.get("/api/verdicts").json() == []      # nothing signed
    ok.write_text("1")                                    # the checker works again; a later proof is accepted
    qed.reveal(r2["id"], late)
    qed.work()
    assert qed.get_commit(r2["id"])["state"] == "accepted"
    assert qed.bounty()["status"] == "pending-check"     # the race waits for the stalled earlier commit
    qed.clock.advance(seconds=601)
    assert qed.work()["retried_stalled"] == 1
    assert qed.get_commit(r1["id"])["state"] == "accepted"
    assert qed.bounty()["winner"]["commit_id"] == r1["id"]  # it kept its place


def test_checker_could_not_check_exit_3(make_harness, tmp_path):
    chk = _fake_checker(tmp_path, """
        import json, sys
        v = {"bounty": "QED-004", "archive_sha256": None, "result": "error",
             "reason": "statement failed to build (checker problem, not yours)", "axioms": None}
        json.dump(v, open(sys.argv[sys.argv.index('--json') + 1], 'w'))
        sys.exit(3)
    """)
    qed = make_harness(checker=chk)
    data = qed.archive("-- whatever\n")
    r = qed.commit(data)
    qed.reveal(r["id"], data)
    qed.work()
    c = qed.get_commit(r["id"])
    assert c["state"] == "stalled" and c["verdict"] is None
    conn = qed.ctx.connect()                              # the reason stays in the server's own records
    err = conn.execute("SELECT error FROM jobs WHERE commit_id = ?", (r["id"],)).fetchone()[0]
    conn.close()
    assert "statement failed to build" in err


def test_admin_retry_and_explicit_reject_of_a_stalled_check(make_harness, tmp_path):
    ok = tmp_path / "checker-fixed"
    qed = make_harness(checker=_flaky_checker(tmp_path, ok))
    a, b = qed.archive("-- a\n"), qed.archive("-- b\n")
    r1, r2 = qed.commit(a), qed.commit(b)
    qed.reveal(r1["id"], a)
    qed.reveal(r2["id"], b)
    qed.work()
    assert {qed.get_commit(r1["id"])["state"], qed.get_commit(r2["id"])["state"]} == {"stalled"}
    assert qed.c.post(f"/api/admin/retry-check/{r1['id']}").status_code in (401, 403)
    r = qed.c.post(f"/api/admin/reject-stalled/{r1['id']}", json={"reason": "archive kills the builder"}, headers=qed.admin)
    assert r.status_code == 200, r.text
    c = qed.get_commit(r1["id"])
    assert c["state"] == "rejected" and c["verdict"]["reason"].startswith("admin decision after checker failures")
    ok.write_text("1")
    assert qed.c.post(f"/api/admin/retry-check/{r2['id']}", headers=qed.admin).status_code == 200
    assert qed.c.post(f"/api/admin/retry-check/{r2['id']}", headers=qed.admin).status_code == 409
    qed.work()
    assert qed.bounty()["winner"]["commit_id"] == r2["id"]


def test_lost_job_is_requeued_at_startup(make_harness, tmp_path):
    from app import db
    from app.worker import repair_queue
    ok = tmp_path / "checker-fixed"
    ok.write_text("1")
    qed = make_harness(checker=_flaky_checker(tmp_path, ok))
    data = qed.archive("-- lost\n")
    r = qed.commit(data)
    qed.reveal(r["id"], data)
    conn = qed.ctx.connect()
    with db.tx(conn):                                     # an old bug could leave a queued commit with a dead job
        conn.execute("UPDATE jobs SET status = 'error' WHERE commit_id = ?", (r["id"],))
    conn.close()
    assert qed.work()["processed"] == 0
    assert repair_queue(qed.ctx) == 1
    qed.work()
    assert qed.get_commit(r["id"])["state"] == "accepted"


def test_bounty_missing_from_catalog_parks_the_check(make_harness, tmp_path):
    ok = tmp_path / "checker-fixed"
    ok.write_text("1")
    qed = make_harness(checker=_flaky_checker(tmp_path, ok))
    data = qed.archive("-- gone\n")
    r = qed.commit(data)
    qed.reveal(r["id"], data)
    real = qed.ctx.catalog.get
    qed.ctx.catalog.get = lambda bid: None if bid == "QED-004" else real(bid)
    qed.work()
    qed.ctx.catalog.get = real
    assert qed.get_commit(r["id"])["state"] == "stalled"  # not lost: parked, retried later
    qed.clock.advance(seconds=601)
    qed.work()
    assert qed.get_commit(r["id"])["state"] == "accepted"


def test_fifo_queue(make_harness, tmp_path):
    log = tmp_path / "order.txt"
    chk = _fake_checker(tmp_path, f"""
        import hashlib, json, sys
        raw = open(sys.argv[2], 'rb').read()
        open({str(log)!r}, 'a').write(hashlib.sha256(raw).hexdigest() + '\\n')
        v = {{"bounty": "QED-004", "archive_sha256": hashlib.sha256(raw).hexdigest(), "result": "rejected",
             "reason": "fake", "axioms": None, "lean": "4.34.0", "seconds": 0.0}}
        json.dump(v, open(sys.argv[sys.argv.index('--json') + 1], 'w'))
        sys.exit(1)
    """)
    qed = make_harness(checker=chk)
    datas = [qed.archive(f"-- {i}\n") for i in range(3)]
    ids = [qed.commit(d)["id"] for d in datas]
    for i in (2, 0, 1):                               # reveal order defines queue order
        qed.reveal(ids[i], datas[i])
    qed.work()
    assert log.read_text().split() == [qed.sha(datas[i]) for i in (2, 0, 1)]


def _accepting_checker(tmp_path):
    return _fake_checker(tmp_path, """
        import hashlib, json, sys
        raw = open(sys.argv[2], 'rb').read()
        v = {"bounty": None, "archive_sha256": hashlib.sha256(raw).hexdigest(), "result": "accepted",
             "reason": None, "axioms": [], "lean": "4.34.0", "seconds": 0.0}
        json.dump(v, open(sys.argv[sys.argv.index('--json') + 1], 'w'))
        sys.exit(0)
    """)


def test_feed_stats_and_verdicts_share_one_rule(make_harness, tmp_path):
    from app import db
    qed = make_harness(checker=_accepting_checker(tmp_path))
    pub = qed.archive("-- public\n")
    r1 = qed.commit(pub)
    qed.reveal(r1["id"], pub)
    qed.work()
    qed.clock.advance(seconds=5)
    prac = qed.archive("-- practice\n")                  # a fresher accepted proof on a hidden (practice) bounty
    r2 = qed.commit(prac, bounty="QED-000")
    qed.reveal(r2["id"], prac)
    qed.work()
    feed = qed.c.get("/api/feed?limit=1").json()
    assert [f["commit_id"] for f in feed] == [r1["id"]]  # hidden rows are filtered before LIMIT
    assert [v["commit_id"] for v in qed.c.get("/api/verdicts?limit=1").json()] == [r1["id"]]
    assert len(qed.c.get("/api/verdicts?bounty_id=QED-000").json()) == 1
    st = qed.c.get("/api/stats").json()
    assert (st["commits"], st["accepted"], st["provers"]) == (1, 1, 1)
    real = qed.ctx.catalog.get                            # the practice folder disappears: old numbers stay the same
    qed.ctx.catalog.get = lambda bid: None if bid == "QED-000" else real(bid)
    assert qed.c.get("/api/stats").json()["commits"] == 1
    assert [f["commit_id"] for f in qed.c.get("/api/feed").json()] == [r1["id"]]
    qed.ctx.catalog.get = real
    conn = qed.ctx.connect()
    with db.tx(conn):
        conn.execute("UPDATE commits SET state = 'superseded' WHERE id = ?", (r1["id"],))
    conn.close()
    st = qed.c.get("/api/stats").json()
    assert (st["commits"], st["accepted"], st["provers"]) == (0, 0, 0)   # every count moves together
    assert qed.c.get("/api/feed").json() == [] and qed.c.get("/api/verdicts?limit=1").json() == []
    assert len(qed.c.get(f"/api/verdicts?commit_id={r1['id']}").json()) == 1   # history stays reachable
    assert len(qed.c.get("/api/verdicts?bounty_id=QED-004").json()) == 1


def test_superseded_verdict_does_not_push_out_a_current_one(make_harness, tmp_path):
    from app import db
    qed = make_harness(checker=_accepting_checker(tmp_path))
    old, new = qed.archive("-- current\n"), qed.archive("-- replaced later\n")
    r1, r2 = qed.commit(old), qed.commit(new)
    qed.reveal(r1["id"], old)
    qed.work()
    qed.clock.advance(seconds=5)
    qed.reveal(r2["id"], new)                             # checked later, so its verdict is the newest
    qed.work()
    conn = qed.ctx.connect()
    with db.tx(conn):
        conn.execute("UPDATE commits SET state = 'superseded' WHERE id = ?", (r2["id"],))
    conn.close()
    assert [v["commit_id"] for v in qed.c.get("/api/verdicts?limit=1").json()] == [r1["id"]]
    assert [f["commit_id"] for f in qed.c.get("/api/feed?limit=1").json()] == [r1["id"]]


def test_old_database_gets_the_hidden_column(tmp_path, monkeypatch, env, clock):
    import sqlite3
    from app import db
    path = tmp_path / "data" / "qed.sqlite3"            # where Settings.db_path points in the test env
    path.parent.mkdir(parents=True, exist_ok=True)
    old = db.SCHEMA.replace(",\n    -- 1 for practice/test bounties, fixed when the commit is made: public numbers never depend on later catalog edits\n    hidden          INTEGER", "")
    assert "hidden" not in old.split("CREATE TABLE IF NOT EXISTS commits")[1].split(");")[0]
    c = sqlite3.connect(path)
    c.executescript(old)
    c.execute("INSERT INTO commits (bounty_id, payee, archive_sha256, tx_signature, memo, slot, received_at, commit_time, "
              "reveal_deadline, state) VALUES ('QED-000', 'p', 's', 't', 'm', 1, 0, 0, 0, 'accepted')")
    c.commit(); c.close()
    from fastapi.testclient import TestClient
    from app.main import create_app
    from app.settings import Settings
    s = Settings.from_env()
    assert s.db_path == path
    with TestClient(create_app(settings=s, clock=clock)):
        pass
    c = sqlite3.connect(path)
    assert c.execute("SELECT hidden FROM commits").fetchone()[0] == 1   # practice: filled from the catalog
    c.close()


def test_commits_list_leaves_out_hidden_bounties_before_limit(make_harness, tmp_path):
    qed = make_harness(checker=_accepting_checker(tmp_path))
    pub = qed.commit(qed.archive("-- public\n"))
    qed.clock.advance(seconds=5)
    prac = qed.commit(qed.archive("-- practice\n"), bounty="QED-000")      # newer, on a hidden bounty
    assert [c["id"] for c in qed.c.get("/api/commits?limit=1").json()] == [pub["id"]]
    assert {c["id"] for c in qed.c.get("/api/commits?include_test=1").json()} == {pub["id"], prac["id"]}
    assert [c["id"] for c in qed.c.get("/api/commits?bounty_id=QED-000").json()] == [prac["id"]]


def test_a_verdict_that_could_not_be_saved_is_checked_again(make_harness, tmp_path, monkeypatch):
    import sqlite3
    from app import worker
    qed = make_harness(checker=_accepting_checker(tmp_path))
    data = qed.archive("-- save me\n")
    r = qed.commit(data)
    qed.reveal(r["id"], data)
    real = worker._record
    fails = {"n": 1}

    def flaky(*a, **k):
        if fails["n"]:
            fails["n"] -= 1
            raise sqlite3.OperationalError("database is locked")
        return real(*a, **k)
    monkeypatch.setattr(worker, "_record", flaky)
    assert worker.process_next(qed.ctx) is True
    c = qed.get_commit(r["id"])
    assert c["state"] == "queued" and c["verdict"] is None          # back in the queue, not stuck in 'checking'
    qed.work()                                                       # no restart needed
    assert qed.get_commit(r["id"])["state"] == "accepted"
    assert len(qed.c.get(f"/api/verdicts?commit_id={r['id']}").json()) == 1


def test_job_stuck_in_running_is_recovered_without_a_restart(make_harness, tmp_path):
    from app import db
    qed = make_harness(checker=_accepting_checker(tmp_path))
    data = qed.archive("-- stuck\n")
    r = qed.commit(data)
    qed.reveal(r["id"], data)
    conn = qed.ctx.connect()
    with db.tx(conn):                                     # what a failed save during a database outage leaves
        conn.execute("UPDATE jobs SET status = 'running', started_at = ? WHERE commit_id = ?", (qed.clock(), r["id"]))
        conn.execute("UPDATE commits SET state = 'checking' WHERE id = ?", (r["id"],))
    conn.close()
    assert qed.work()["processed"] == 0                   # too early: a check may still be running
    qed.clock.advance(seconds=6001)
    qed.work()
    assert qed.get_commit(r["id"])["state"] == "accepted"


def test_a_save_that_keeps_failing_does_not_hold_the_queue(make_harness, tmp_path, monkeypatch):
    import sqlite3
    from app import worker
    qed = make_harness(checker=_accepting_checker(tmp_path))
    a, b = qed.archive("-- a\n"), qed.archive("-- b\n")
    r1, r2 = qed.commit(a), qed.commit(b, bounty="QED-005")
    qed.reveal(r1["id"], a)
    qed.reveal(r2["id"], b)
    real = worker._record
    broken = {"on": True}

    def flaky(conn, ctx, job, commit, b_, verdict):
        if broken["on"] and commit["id"] == r1["id"]:
            raise sqlite3.OperationalError("disk I/O error")
        return real(conn, ctx, job, commit, b_, verdict)
    monkeypatch.setattr(worker, "_record", flaky)
    out = qed.work()                                      # finishes: no endless retry of the first job
    assert out["processed"] <= 4
    assert qed.get_commit(r2["id"])["state"] == "accepted"     # the other job got its turn
    c = qed.get_commit(r1["id"])
    assert c["state"] == "stalled" and c["job"]["attempts"] == 3 and c["verdict"] is None
    broken["on"] = False                                  # the database is fine again
    qed.clock.advance(seconds=601)
    qed.work()
    assert qed.get_commit(r1["id"])["state"] == "accepted"
    assert len(qed.c.get(f"/api/verdicts?commit_id={r1['id']}").json()) == 1


def test_agent_history_survives_line_separators_and_a_half_written_line(make_harness, tmp_path):
    qed = make_harness()
    d = qed.ctx.settings.agent_public_dir or (qed.ctx.settings.data_dir / "agent")
    d.mkdir(parents=True, exist_ok=True)
    import json as _j
    e1 = _j.dumps({"seq": 1, "type": "attempt", "bounty": "QED-004", "plan": "a\u2028b"}, ensure_ascii=False)
    e2 = _j.dumps({"seq": 2, "type": "attempt", "bounty": "QED-004", "plan": "c"})
    (d / "attempts.jsonl").write_text(e1 + "\n" + e2 + "\n" + '{"seq": 3, "ty', encoding="utf-8")
    r = qed.c.get("/api/agent/attempts")
    assert r.status_code == 200, r.text
    assert [e["seq"] for e in r.json()] == [2, 1] and r.json()[1]["plan"] == "a\u2028b"


def test_agent_history_skips_a_damaged_line_and_a_half_written_character(make_harness):
    qed = make_harness()
    d = qed.ctx.settings.agent_public_dir or (qed.ctx.settings.data_dir / "agent")
    d.mkdir(parents=True, exist_ok=True)
    import json as _j
    good1 = _j.dumps({"seq": 1, "type": "attempt", "bounty": "QED-004", "plan": "доказательство"}, ensure_ascii=False)
    glued = '{"seq": 2, "ty' + _j.dumps({"seq": 3, "type": "attempt", "bounty": "QED-004"})   # fragment + next line
    tail = '{"seq": 4, "plan": "ж'.encode("utf-8")[:-1]                                     # cut inside a character
    (d / "attempts.jsonl").write_bytes((good1 + "\n" + glued + "\n").encode("utf-8") + tail)
    r = qed.c.get("/api/agent/attempts")
    assert r.status_code == 200, r.text
    assert [e["seq"] for e in r.json()] == [1] and r.json()[0]["plan"] == "доказательство"
