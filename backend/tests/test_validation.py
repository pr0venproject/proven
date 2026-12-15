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


def test_checker_timeout_is_rejected(make_harness, tmp_path):
    chk = _fake_checker(tmp_path, "import time; time.sleep(30)\n")
    qed = make_harness(checker=chk, check_timeout_s=1)
    data = qed.archive("-- whatever\n")
    r = qed.commit(data)
    qed.reveal(r["id"], data)
    qed.work()
    c = qed.get_commit(r["id"])
    assert c["state"] == "rejected" and "timeout" in c["verdict"]["reason"]


def test_checker_crash_retries_then_rejects(make_harness, tmp_path):
    chk = _fake_checker(tmp_path, "import sys; sys.exit(3)\n")
    qed = make_harness(checker=chk)
    data = qed.archive("-- whatever\n")
    r = qed.commit(data)
    qed.reveal(r["id"], data)
    assert qed.work()["processed"] == 3
    c = qed.get_commit(r["id"])
    assert c["state"] == "rejected" and c["verdict"]["reason"].startswith("checker error")
    assert c["job"]["attempts"] == 3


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
