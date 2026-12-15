import json

import pytest

from qed_solana import treasury
from qed_solana._jsonrpc import RpcError
from qed_solana.treasury import index_treasury, memo_kind, transparency_report

from .fixtures import (MEMO_V2, SQUADS_V4, SYSTEM, FakeRpc, key, memo_ix, null_response,
                       rand_pubkey, rand_signature, sig_info, transfer_ix, tx_response)

VAULT = rand_pubkey()


def deposit(sig, donor, lamports, memo=None):
    ixs = [transfer_ix(donor, VAULT, lamports)]
    extra = [key(VAULT, writable=True), key(SYSTEM)]
    if memo:
        ixs.append(memo_ix(memo))
        extra.append(key(MEMO_V2))
    return tx_response(signature=sig, signer=donor, instructions=ixs, extra_keys=extra,
                       pre=[10_000_000_000, 50_000_000_000, 1] + ([1] if memo else []),
                       post=[10_000_000_000 - lamports - 5000, 50_000_000_000 + lamports, 1]
                            + ([1] if memo else []),
                       slot=300, block_time=1765500000)


def squads_payout(sig, member, payee, lamports, memo):
    """vault_transaction_execute: the transfer and the memo run as CPIs from the Squads program."""
    multisig, txacct = rand_pubkey(), rand_pubkey()
    return tx_response(
        signature=sig, signer=member,
        instructions=[{"accounts": [multisig, txacct, member, VAULT, payee, SYSTEM, MEMO_V2],
                       "data": "8dpcsCzjSwYB", "programId": SQUADS_V4, "stackHeight": None}],
        inner=[{"index": 0, "instructions": [transfer_ix(VAULT, payee, lamports, 2),
                                             memo_ix(memo, stack_height=2)]}],
        extra_keys=[key(multisig), key(txacct, writable=True), key(VAULT, writable=True),
                    key(payee, writable=True), key(SYSTEM), key(MEMO_V2), key(SQUADS_V4)],
        pre=[2_000_000_000, 1, 1, 50_000_000_000, 0, 1, 1, 1],
        post=[2_000_000_000 - 5000, 1, 1, 50_000_000_000 - lamports, lamports, 1, 1, 1],
        slot=400, block_time=1765600000)


@pytest.fixture
def chain():
    donor, member, payee, stranger = (rand_pubkey() for _ in range(4))
    s = {n: rand_signature() for n in ["dep", "pay", "fail", "noop", "leak", "dep2"]}
    txs = {
        s["dep"]: deposit(s["dep"], donor, 3_000_000_000, memo="qed-funding:creator-fees"),
        s["dep2"]: deposit(s["dep2"], donor, 500_000_000),
        s["pay"]: squads_payout(s["pay"], member, payee, 3_000_000_000, "qed-payout:QED-004:7"),
        # touches the vault (readonly) without moving lamports, e.g. a proposal vote
        s["noop"]: tx_response(signature=s["noop"], signer=member,
                               instructions=[{"accounts": [VAULT], "data": "x",
                                              "programId": SQUADS_V4, "stackHeight": None}],
                               extra_keys=[key(VAULT), key(SQUADS_V4)],
                               pre=[1_000_000, 7, 1], post=[995_000, 7, 1]),
        # outflow without a payout memo: must show up as untagged
        s["leak"]: squads_payout(s["leak"], member, stranger, 1_000_000, "hello"),
    }
    # newest first, as the RPC returns them
    siglist = [sig_info(s["leak"], slot=500), sig_info(s["noop"], slot=450),
               sig_info(s["pay"], slot=400, memo="[20] qed-payout:QED-004:7"),
               sig_info(s["fail"], slot=350, err={"InstructionError": [0, "Custom"]}),
               sig_info(s["dep"], slot=300), sig_info(s["dep2"], slot=250)]

    def get_tx(params):
        return {"jsonrpc": "2.0", "result": txs[params[0]]["result"], "id": 1}

    def get_sigs(params):
        addr, opts = params
        assert addr == VAULT
        start = 0
        if "before" in opts:
            start = [x["signature"] for x in siglist].index(opts["before"]) + 1
        return {"jsonrpc": "2.0", "result": siglist[start:start + opts["limit"]], "id": 1}

    fake = FakeRpc({"getSignaturesForAddress": get_sigs, "getTransaction": get_tx})
    return fake, s, dict(donor=donor, member=member, payee=payee, stranger=stranger)


def test_index_classifies_movements(chain, monkeypatch):
    fake, s, who = chain
    monkeypatch.setattr(treasury, "PAGE_SIZE", 4)  # force pagination
    events = index_treasury(VAULT, transport=fake, rpc_url="https://rpc.test")
    by_sig = {e["signature"]: e for e in events}
    assert [e["signature"] for e in events] == [s["leak"], s["pay"], s["dep"], s["dep2"]]
    for e in events:
        assert set(e) == {"signature", "slot", "block_time", "direction", "lamports",
                          "counterparty", "memo"}
    assert by_sig[s["pay"]] == {"signature": s["pay"], "slot": 400, "block_time": 1765600000,
                                "direction": "out", "lamports": 3_000_000_000,
                                "counterparty": who["payee"], "memo": "qed-payout:QED-004:7"}
    assert by_sig[s["dep"]]["direction"] == "in"
    assert by_sig[s["dep"]]["counterparty"] == who["donor"]
    assert by_sig[s["dep"]]["memo"] == "qed-funding:creator-fees"
    assert by_sig[s["dep2"]]["memo"] is None
    assert by_sig[s["leak"]]["counterparty"] == who["stranger"]
    # failed tx is never fetched; pagination used `before`
    fetched = [p["params"][0] for _, p in fake.calls if p["method"] == "getTransaction"]
    assert s["fail"] not in fetched
    sig_calls = [p for _, p in fake.calls if p["method"] == "getSignaturesForAddress"]
    assert len(sig_calls) == 2 and "before" in sig_calls[1]["params"][1]
    assert sig_calls[0]["params"][1]["commitment"] == "finalized"


def test_limit_caps_signatures(chain):
    fake, s, _ = chain
    events = index_treasury(VAULT, transport=fake, limit=3)
    assert [e["signature"] for e in events] == [s["leak"], s["pay"]]


def test_counterparty_fallback_from_balances():
    sig, donor = rand_signature(), rand_pubkey()
    # unparsed instruction (some program moved lamports): fall back to balance deltas
    resp = tx_response(signature=sig, signer=donor,
                       instructions=[{"accounts": [donor, VAULT], "data": "abc",
                                      "programId": SQUADS_V4, "stackHeight": None}],
                       extra_keys=[key(VAULT, writable=True), key(SQUADS_V4)],
                       pre=[5_000_000, 0, 1], post=[3_995_000, 1_000_000, 1])
    fake = FakeRpc({"getSignaturesForAddress": {"jsonrpc": "2.0", "id": 1,
                                                "result": [sig_info(sig)]},
                    "getTransaction": resp})
    [ev] = index_treasury(VAULT, transport=fake)
    assert ev["direction"] == "in" and ev["lamports"] == 1_000_000 and ev["counterparty"] == donor


def test_siglist_memo_fallback_and_null_tx():
    sig, sig2, donor = rand_signature(), rand_signature(), rand_pubkey()
    resp = deposit(sig, donor, 42)
    fake = FakeRpc({
        "getSignaturesForAddress": {"jsonrpc": "2.0", "id": 1, "result": [
            sig_info(sig, memo="[21] qed-payout:QED-001:12; [2] hi"), sig_info(sig2)]},
        "getTransaction": lambda p: resp if p[0] == sig else null_response()})
    [ev] = index_treasury(VAULT, transport=fake)
    assert ev["memo"] == "qed-payout:QED-001:12"
    assert treasury._memos_from_siglist("[5] a; bc; [1] x") == ["a; bc", "x"]
    assert treasury._memos_from_siglist("garbage") == ["garbage"]


def test_index_raises_on_rpc_failure():
    fake = FakeRpc({"getSignaturesForAddress": [RpcError("HTTP 503", status=503,
                                                         transient=True)] * 3})
    with pytest.raises(RpcError):
        index_treasury(VAULT, transport=fake, backoff=0)
    assert len(fake.calls) == 3


def test_index_validates_address():
    with pytest.raises(ValueError):
        index_treasury("not-an-address", transport=FakeRpc({}))
    assert index_treasury(VAULT, transport=FakeRpc({}), limit=0) == []


def test_memo_kind():
    assert memo_kind("qed-payout:QED-004:7") == "payout"
    assert memo_kind("qed-funding:creator-fees") == "funding"
    assert memo_kind("gm") == "other"
    assert memo_kind(None) == "untagged" and memo_kind("") == "untagged"


def test_transparency_report(chain):
    fake, s, who = chain
    events = index_treasury(VAULT, transport=fake)
    rep = transparency_report(events)
    json.dumps(rep)  # serialisable
    assert rep["total_in_lamports"] == 3_500_000_000
    assert rep["total_out_lamports"] == 3_001_000_000
    assert rep["net_lamports"] == 499_000_000
    assert rep["total_in_sol"] == 3.5
    assert rep["count_in"] == 2 and rep["count_out"] == 2
    assert rep["by_kind"]["payout"] == {"count": 1, "in_lamports": 0,
                                        "out_lamports": 3_000_000_000}
    assert rep["by_kind"]["funding"]["in_lamports"] == 3_000_000_000
    assert rep["by_kind"]["untagged"]["count"] == 1
    assert rep["by_kind"]["other"]["out_lamports"] == 1_000_000
    assert rep["payouts"] == [{"bounty_id": "QED-004", "commit_id": 7, "payee": who["payee"],
                               "lamports": 3_000_000_000, "sol": 3.0, "signature": s["pay"],
                               "block_time": 1765600000}]
    assert rep["outflows_without_payout_memo"] == [s["leak"]]
    assert rep["last_activity"] == 1765600000
    assert rep["last_updated"].endswith("Z")


def test_transparency_report_empty():
    rep = transparency_report([])
    assert rep["total_in_lamports"] == 0 and rep["payouts"] == [] and rep["last_activity"] is None
