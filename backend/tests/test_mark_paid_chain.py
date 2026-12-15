"""POST /api/admin/mark-paid verifies the payout transaction on chain (QED_TREASURY_VAULT).

The bounty is driven to `payable` through the API with a fake accepting checker; then chain
checks are switched on and app.main.verify_payout runs the real verifier against a fake RPC.
"""
from __future__ import annotations

import textwrap
from types import SimpleNamespace

import pytest

from qed_solana._jsonrpc import RpcError
from qed_solana.payout_verify import verify_payout as real_verify_payout
from qed_solana.tests.fixtures import (MEMO_V2, SYSTEM, FakeRpc, key, memo_ix, null_response,
                                       rand_pubkey, squads_payout_tx, transfer_ix, tx_response)

ACCEPT_CHECKER = """
import hashlib, json, sys
raw = open(sys.argv[2], 'rb').read()
v = {"bounty": "QED-004", "archive_sha256": hashlib.sha256(raw).hexdigest(), "result": "accepted",
     "reason": None, "axioms": [], "lean": "4.34.0", "seconds": 0.0}
json.dump(v, open(sys.argv[sys.argv.index('--json') + 1], 'w'))
sys.exit(0)
"""


@pytest.fixture
def payable(make_harness, tmp_path, monkeypatch):
    chk = tmp_path / "accept_check.py"
    chk.write_text(textwrap.dedent(ACCEPT_CHECKER))
    qed = make_harness(checker=chk)
    data = qed.archive("-- winning proof\n")
    payee = qed.pubkey()
    c = qed.commit(data, payee=payee)
    qed.reveal(c["id"], data)
    qed.work()
    qed.clock.advance(hours=48, seconds=1)
    qed.tick()
    b = qed.bounty()
    assert b["status"] == "payable" and b["payout"]["status"] == "proposed"
    proposal = b["payout"]["proposal"]
    assert proposal["to"] == payee and proposal["lamports"] == 200_000_000
    assert proposal["memo"] == f"qed-payout:QED-004:{c['id']}"
    # production mode from here on: chain checks on, treasury vault configured
    vault = rand_pubkey()
    monkeypatch.delenv("QED_DEV_SKIP_CHAIN")
    qed.ctx.settings.dev_skip_chain = False
    qed.ctx.settings.treasury_vault = vault
    return SimpleNamespace(qed=qed, payee=payee, commit_id=c["id"], proposal=proposal, vault=vault,
                           lamports=proposal["lamports"], memo=proposal["memo"])


@pytest.fixture
def chain(monkeypatch):
    """Route app.main.verify_payout through the real verifier with a fake RPC transport."""
    import app.main as main
    st = SimpleNamespace(txs={}, calls=[])

    def get_tx(params):
        r = st.txs.get(params[0], null_response())
        if isinstance(r, BaseException):
            raise r
        return r

    st.fake = FakeRpc({"getTransaction": get_tx})

    def routed(sig, **kw):
        st.calls.append((sig, kw))
        return real_verify_payout(sig, transport=st.fake, backoff=0, **kw)

    monkeypatch.setattr(main, "verify_payout", routed)
    return st


def mark(p, sig):
    return p.qed.c.post("/api/admin/mark-paid/QED-004", json={"tx_signature": sig}, headers=p.qed.admin)


def good_tx(p, sig, **overrides):
    args = dict(member=rand_pubkey(), vault=p.vault, payee=p.payee, lamports=p.lamports, memo=p.memo)
    args.update(overrides)
    return squads_payout_tx(sig, args["member"], args["vault"], args["payee"], args["lamports"],
                            args["memo"])


def assert_unpaid(p):
    b = p.qed.bounty()
    assert b["status"] == "payable" and b["paid_tx"] is None and b["paid_at"] is None
    assert b["payout"]["status"] == "proposed" and b["payout"]["paid_tx"] is None
    conn = p.qed.ctx.connect()
    try:
        assert conn.execute("SELECT COUNT(*) FROM events WHERE kind = 'paid'").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM payouts WHERE paid_tx IS NOT NULL").fetchone()[0] == 0
    finally:
        conn.close()


# ------------------------------------------------------------ verified -> recorded

def test_verified_payout_is_recorded(payable, chain):
    p = payable
    sig = p.qed.txsig()
    chain.txs[sig] = good_tx(p, sig)
    r = mark(p, sig)
    assert r.status_code == 200, r.text
    assert r.json() == {"bounty_id": "QED-004", "commit_id": p.commit_id, "paid_tx": sig,
                        "status": "paid", "verified_on_chain": True}
    # verified against the stored proposal and the configured vault
    [(called_sig, kw)] = chain.calls
    assert called_sig == sig
    assert kw == {"vault": p.vault, "payee": p.proposal["to"], "lamports": p.proposal["lamports"],
                  "memo": p.proposal["memo"], "rpc_url": p.qed.ctx.settings.rpc_url}
    assert chain.fake.calls[0][1]["params"][1]["commitment"] == "finalized"
    b = p.qed.bounty()
    assert b["status"] == "paid" and b["paid_tx"] == sig and b["payout"]["status"] == "paid"
    assert b["payout"]["paid_tx"] == sig
    # already paid: refused before any RPC call
    again = p.qed.txsig()
    chain.txs[again] = good_tx(p, again)
    assert mark(p, again).status_code == 409
    assert len(chain.calls) == 1
    assert p.qed.c.get("/api/stats").json()["paid"] == {"count": 1, "sol": 0.2}


def _wrong_amount_more(p, sig):
    return good_tx(p, sig, lamports=p.lamports + 1), "amount_mismatch"


def _wrong_amount_less(p, sig):
    return good_tx(p, sig, lamports=p.lamports - 1), "amount_mismatch"


def _wrong_recipient(p, sig):
    return good_tx(p, sig, payee=rand_pubkey()), "payee_not_in_tx"


def _missing_memo(p, sig):
    tx = good_tx(p, sig)
    meta = tx["result"]["meta"]
    meta["innerInstructions"][0]["instructions"] = meta["innerInstructions"][0]["instructions"][:1]
    meta["logMessages"] = [ln for ln in meta["logMessages"] if "Memo" not in ln]
    return tx, "memo_not_found"


def _memo_other_bounty(p, sig):
    return good_tx(p, sig, memo=f"qed-payout:QED-003:{p.commit_id}"), "memo_mismatch"


def _memo_other_commit(p, sig):
    return good_tx(p, sig, memo=f"qed-payout:QED-004:{p.commit_id + 1}"), "memo_mismatch"


def _failed_tx(p, sig):
    tx = good_tx(p, sig)
    tx["result"]["meta"]["err"] = {"InstructionError": [0, {"Custom": 6008}]}
    return tx, "tx_failed"


def _not_found(p, sig):
    return null_response(), "tx_not_found"


def _other_vault(p, sig):
    return good_tx(p, sig, vault=rand_pubkey()), "vault_not_in_tx"


def _no_squads(p, sig):
    tx = tx_response(signature=sig, signer=p.vault,
                     instructions=[transfer_ix(p.vault, p.payee, p.lamports), memo_ix(p.memo)],
                     extra_keys=[key(p.payee, writable=True), key(SYSTEM), key(MEMO_V2)],
                     pre=[50_000_000_000, 0, 1, 1],
                     post=[50_000_000_000 - p.lamports - 5000, p.lamports, 1, 1])
    return tx, "squads_not_invoked"


@pytest.mark.parametrize("make_tx", [_wrong_amount_more, _wrong_amount_less, _wrong_recipient,
                                     _missing_memo, _memo_other_bounty, _memo_other_commit,
                                     _failed_tx, _not_found, _other_vault, _no_squads],
                         ids=lambda f: f.__name__.lstrip("_"))
def test_unverified_payout_is_refused(payable, chain, make_tx):
    p = payable
    sig = p.qed.txsig()
    tx, code = make_tx(p, sig)
    chain.txs[sig] = tx
    r = mark(p, sig)
    assert r.status_code == 422, r.text
    assert r.json()["detail"].startswith(f"payout transaction not verified: {code}:")
    assert len(chain.calls) == 1
    assert_unpaid(p)


def test_typo_then_correct_signature(payable, chain):
    p = payable
    typo = p.qed.txsig()                      # unknown on chain
    r = mark(p, typo)
    assert r.status_code == 422 and "tx_not_found" in r.json()["detail"]
    assert_unpaid(p)
    sig = p.qed.txsig()
    chain.txs[sig] = good_tx(p, sig)
    r = mark(p, sig)
    assert r.status_code == 200, r.text
    assert p.qed.bounty()["paid_tx"] == sig


def test_malformed_signature_is_422_before_rpc(payable, chain):
    r = mark(payable, "not-a-signature")
    assert r.status_code == 422 and chain.calls == []
    assert_unpaid(payable)


# ------------------------------------------------------------ RPC / configuration problems

def test_rpc_down_returns_502(payable, chain):
    p = payable
    sig = p.qed.txsig()
    chain.txs[sig] = RpcError("HTTP 503", status=503, transient=True)
    r = mark(p, sig)
    assert r.status_code == 502, r.text
    assert "rpc_error" in r.json()["detail"]
    assert len(chain.fake.calls) == 3          # retried, then gave up
    assert_unpaid(p)


def test_verifier_crash_returns_502(payable, monkeypatch):
    import app.main as main

    def boom(*a, **k):
        raise RuntimeError("bug")

    monkeypatch.setattr(main, "verify_payout", boom)
    r = mark(payable, payable.qed.txsig())
    assert r.status_code == 502, r.text
    assert_unpaid(payable)
    monkeypatch.setattr(main, "verify_payout", lambda *a, **k: {
        "ok": False, "reason": "internal_error: KeyError"})
    assert mark(payable, payable.qed.txsig()).status_code == 502
    monkeypatch.setattr(main, "verify_payout", lambda *a, **k: None)
    assert mark(payable, payable.qed.txsig()).status_code == 502
    assert_unpaid(payable)


@pytest.mark.parametrize("vault", [None, ""])
def test_vault_unset_returns_503(payable, chain, vault):
    payable.qed.ctx.settings.treasury_vault = vault
    r = mark(payable, payable.qed.txsig())
    assert r.status_code == 503, r.text
    assert "set QED_TREASURY_VAULT" in r.json()["detail"]
    assert chain.calls == []
    assert_unpaid(payable)


def test_vault_invalid_returns_503(payable, chain):
    payable.qed.ctx.settings.treasury_vault = "not-a-base58-address"
    r = mark(payable, payable.qed.txsig())
    assert r.status_code == 503 and "QED_TREASURY_VAULT" in r.json()["detail"]
    assert chain.calls == []
    assert_unpaid(payable)


def test_not_payable_is_409_without_rpc(payable, chain):
    r = payable.qed.c.post("/api/admin/mark-paid/QED-001", json={"tx_signature": payable.qed.txsig()},
                           headers=payable.qed.admin)
    assert r.status_code == 409 and "not payable" in r.json()["detail"]
    assert chain.calls == []


def test_missing_proposal_is_409_without_rpc(payable, chain):
    conn = payable.qed.ctx.connect()
    try:
        conn.execute("UPDATE payouts SET proposal_json = 'null'")
    finally:
        conn.close()
    r = mark(payable, payable.qed.txsig())
    assert r.status_code == 409 and "proposal" in r.json()["detail"]
    assert chain.calls == []


def test_tampered_proposal_is_409_without_rpc(payable, chain):
    import json
    conn = payable.qed.ctx.connect()
    try:
        prop = dict(payable.proposal, to=rand_pubkey())        # disagrees with the payouts row
        conn.execute("UPDATE payouts SET proposal_json = ?", (json.dumps(prop),))
    finally:
        conn.close()
    r = mark(payable, payable.qed.txsig())
    assert r.status_code == 409 and "inconsistent" in r.json()["detail"]
    assert chain.calls == []


# ------------------------------------------------------------ dev mode keeps the old behaviour

@pytest.mark.parametrize("vault", [None, "set"])
def test_dev_skip_keeps_old_behaviour(payable, monkeypatch, vault):
    import app.main as main
    p = payable
    monkeypatch.setenv("QED_DEV_SKIP_CHAIN", "1")
    p.qed.ctx.settings.dev_skip_chain = True
    p.qed.ctx.settings.treasury_vault = p.vault if vault else None

    def boom(*a, **k):
        raise AssertionError("verify_payout must not run in dev-skip mode")

    monkeypatch.setattr(main, "verify_payout", boom)
    sig = p.qed.txsig()
    r = mark(p, sig)
    assert r.status_code == 200, r.text
    assert r.json() == {"bounty_id": "QED-004", "commit_id": p.commit_id, "paid_tx": sig,
                        "status": "paid", "verified_on_chain": False}
    assert p.qed.bounty()["paid_tx"] == sig


def test_settings_read_treasury_vault(monkeypatch):
    from app.settings import Settings
    monkeypatch.delenv("QED_TREASURY_VAULT", raising=False)
    assert Settings.from_env().treasury_vault is None and Settings().treasury_vault is None
    monkeypatch.setenv("QED_TREASURY_VAULT", "   ")
    assert Settings.from_env().treasury_vault is None
    addr = rand_pubkey()
    monkeypatch.setenv("QED_TREASURY_VAULT", f" {addr}\n")
    assert Settings.from_env().treasury_vault == addr


# ------------------------------------------------------------ plain-wallet payouts (QED_PAYOUT_SQUADS=0)

def test_plain_wallet_payout_is_recorded(payable, chain):
    """The fee wallet pays directly (transfer + memo, no Squads): accepted once Squads is not required."""
    p = payable
    p.qed.ctx.settings.payout_require_squads = False
    sig = p.qed.txsig()
    tx, _ = _no_squads(p, sig)
    chain.txs[sig] = tx
    r = mark(p, sig)
    assert r.status_code == 200, r.text
    assert r.json()["verified_on_chain"] is True
    [(_, kw)] = chain.calls
    assert kw["squads_program_id"] is None
    assert p.qed.bounty()["status"] == "paid"


@pytest.mark.parametrize("make_tx", [_wrong_amount_more, _wrong_amount_less, _wrong_recipient, _missing_memo,
                                     _memo_other_commit, _failed_tx, _other_vault],
                         ids=lambda f: f.__name__.lstrip("_"))
def test_plain_wallet_mode_still_checks_everything_else(payable, chain, make_tx):
    p = payable
    p.qed.ctx.settings.payout_require_squads = False
    sig = p.qed.txsig()
    tx, code = make_tx(p, sig)
    chain.txs[sig] = tx
    r = mark(p, sig)
    assert r.status_code == 422, r.text
    assert code in r.json()["detail"]
    assert_unpaid(p)


def test_settings_read_payout_squads(monkeypatch):
    from app.settings import Settings
    assert Settings.from_env().payout_require_squads is True
    monkeypatch.setenv("QED_PAYOUT_SQUADS", "0")
    assert Settings.from_env().payout_require_squads is False
