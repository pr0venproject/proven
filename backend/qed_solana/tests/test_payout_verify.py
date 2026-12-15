import struct
from types import SimpleNamespace

import pytest

from qed_solana import SQUADS_V4_PROGRAM_ID, verify_payout as exported_verify_payout
from qed_solana._jsonrpc import RpcError
from qed_solana.memo import b58encode
from qed_solana.payout import build_payout_proposal, payout_memo
from qed_solana.payout_verify import balance_deltas, verify_payout
from qed_solana.rpc import account_keys

from .fixtures import (MEMO_V1, MEMO_V2, SQUADS_V4, SYSTEM, FakeRpc, key, memo_ix, null_response,
                       rand_pubkey, rand_signature, rpc_error, squads_payout_tx, transfer_ix,
                       tx_response)

LAMPORTS = 3_000_000_000
MEMO = payout_memo("QED-004", 7)
RESULT_KEYS = {"ok", "reason", "slot", "block_time", "payee_delta", "vault_delta"}


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv("QED_DEV_SKIP_CHAIN", raising=False)
    monkeypatch.delenv("QED_RPC_URL", raising=False)


@pytest.fixture
def c():
    return SimpleNamespace(sig=rand_signature(), member=rand_pubkey(), vault=rand_pubkey(),
                           payee=rand_pubkey())


def payout(c, lamports=LAMPORTS, memo=MEMO, payee=None, **kw):
    return squads_payout_tx(c.sig, c.member, c.vault, payee or c.payee, lamports, memo, **kw)


def check(c, resp, **kw):
    fake = resp if isinstance(resp, FakeRpc) else FakeRpc({"getTransaction": resp})
    args = dict(vault=c.vault, payee=c.payee, lamports=LAMPORTS, memo=MEMO, transport=fake,
                backoff=0)
    args.update(kw)
    res = verify_payout(c.sig, **args)
    assert set(res) == RESULT_KEYS
    return res


def code(res):
    assert res["ok"] is False and isinstance(res["reason"], str), res
    return res["reason"].split(":", 1)[0]


def set_delta(resp, account, delta):
    r = resp["result"]
    i = account_keys(r).index(account)
    r["meta"]["postBalances"][i] = r["meta"]["preBalances"][i] + delta


def add_account(resp, pubkey, pre=1_000_000, post=None, **keyopts):
    r = resp["result"]
    r["transaction"]["message"]["accountKeys"].append(key(pubkey, **keyopts))
    r["meta"]["preBalances"].append(pre)
    r["meta"]["postBalances"].append(pre if post is None else post)


def strip_memos(resp):
    meta = resp["result"]["meta"]
    for group in meta["innerInstructions"]:
        group["instructions"] = [ix for ix in group["instructions"]
                                 if ix.get("programId") not in (MEMO_V1, MEMO_V2)]
    meta["logMessages"] = [ln for ln in meta["logMessages"] if "Memo" not in ln]


# ------------------------------------------------------------ happy paths

def test_program_id_constant():
    assert SQUADS_V4_PROGRAM_ID == SQUADS_V4 == "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf"
    assert exported_verify_payout is verify_payout


def test_correct_payout(c):
    fake = FakeRpc({"getTransaction": payout(c)})
    res = check(c, fake)
    assert res == {"ok": True, "reason": None, "slot": 331234567, "block_time": 1765590000,
                   "payee_delta": LAMPORTS, "vault_delta": -LAMPORTS}
    url, payload = fake.calls[0]
    assert url == "https://api.mainnet-beta.solana.com"
    assert payload["method"] == "getTransaction"
    assert payload["params"] == [c.sig, {"encoding": "jsonParsed",
                                         "maxSupportedTransactionVersion": 0,
                                         "commitment": "finalized"}]
    assert len(fake.calls) == 1


def test_rpc_url_parameter_and_env(c, monkeypatch):
    fake = FakeRpc({"getTransaction": [payout(c), payout(c)]})
    monkeypatch.setenv("QED_RPC_URL", "https://rpc.example.test/")
    assert check(c, fake)["ok"]
    assert check(c, fake, rpc_url="https://explicit.test")["ok"]
    assert [u for u, _ in fake.calls] == ["https://rpc.example.test/", "https://explicit.test"]


def test_proposal_fields_round_trip(c):
    p = build_payout_proposal("QED-002", 41, c.payee, 1_500_000_000)
    resp = squads_payout_tx(c.sig, c.member, c.vault, p["to"], p["lamports"], p["memo"])
    res = check(c, resp, payee=p["to"], lamports=p["lamports"], memo=p["memo"])
    assert res["ok"], res


def test_memo_only_in_inner_instructions(c):
    resp = payout(c)
    r = resp["result"]
    r["meta"]["logMessages"] = []           # no log fallback: the inner instruction must be found
    top = r["transaction"]["message"]["instructions"]
    assert [ix["programId"] for ix in top] == [SQUADS_V4]
    assert check(c, resp)["ok"]


def test_unparsed_inner_memo_data(c):
    """jsonParsed falls back to raw {accounts, data(base58)} for an instruction it cannot parse."""
    resp = payout(c)
    r = resp["result"]
    r["meta"]["logMessages"] = []
    r["meta"]["innerInstructions"][0]["instructions"][1] = {
        "accounts": [c.vault], "data": b58encode(MEMO.encode()), "programId": MEMO_V2,
        "stackHeight": 2}
    assert check(c, resp)["ok"]


def test_memo_log_fallback(c):
    resp = payout(c)
    inner = resp["result"]["meta"]["innerInstructions"][0]["instructions"]
    inner[1] = {"accounts": [c.vault], "programId": MEMO_V2, "stackHeight": 2}   # unknown shape
    assert check(c, resp)["ok"]


def test_top_level_memo_is_accepted(c):
    resp = payout(c)
    strip_memos(resp)
    r = resp["result"]
    r["transaction"]["message"]["instructions"].append(memo_ix(MEMO))
    assert check(c, resp)["ok"]


def test_legacy_memo_program(c):
    assert check(c, payout(c, memo_program=MEMO_V1))["ok"]


def test_vault_may_lose_more_than_lamports(c):
    resp = payout(c)
    set_delta(resp, c.vault, -LAMPORTS - 2_039_280)       # e.g. also paid rent for something
    res = check(c, resp)
    assert res["ok"] and res["vault_delta"] == -LAMPORTS - 2_039_280


# ------------------------------------------------------------ lookup tables

def _lookup_table_payout(c, lamports=LAMPORTS, encoding="jsonParsed"):
    """v0 transaction whose vault and payee come from an address lookup table."""
    multisig, proposal, txacct, alt = (rand_pubkey() for _ in range(4))
    static = [(c.member, True, True), (multisig, False, False), (proposal, False, True),
              (txacct, False, False), (SYSTEM, False, False), (MEMO_V2, False, False),
              (SQUADS_V4, False, False)]
    loaded = [c.vault, c.payee]
    pre = [2_000_000_000, 3_500_000, 1_200_000, 4_100_000, 1, 521_498_880, 1_141_440,
           50_000_000_000, 0]
    post = list(pre)
    post[0] -= 5000
    post[7] -= lamports
    post[8] += lamports
    resp = tx_response(signature=c.sig, signer=c.member, instructions=[], pre=pre, post=post)
    r = resp["result"]
    msg, meta = r["transaction"]["message"], r["meta"]
    msg["addressTableLookups"] = [{"accountKey": alt, "readonlyIndexes": [],
                                   "writableIndexes": [12, 40]}]
    meta["loadedAddresses"] = {"writable": loaded, "readonly": []}
    if encoding == "jsonParsed":
        msg["accountKeys"] = ([key(k, signer=s, writable=w) for k, s, w in static]
                              + [key(k, writable=True, source="lookupTable") for k in loaded])
        msg["instructions"] = [{"accounts": [multisig, proposal, txacct, c.member, c.vault, c.payee,
                                             SYSTEM, MEMO_V2],
                                "data": "8dpcsCzjSwYB", "programId": SQUADS_V4, "stackHeight": None}]
        meta["innerInstructions"] = [{"index": 0, "instructions": [
            transfer_ix(c.vault, c.payee, lamports, 2), memo_ix(MEMO, stack_height=2)]}]
    else:   # "json": string keys (static only), programIdIndex, base58 data
        msg["accountKeys"] = [k for k, _, _ in static]
        msg["header"] = {"numReadonlySignedAccounts": 0, "numReadonlyUnsignedAccounts": 4,
                         "numRequiredSignatures": 1}
        msg["instructions"] = [{"programIdIndex": 6, "accounts": [1, 2, 3, 0, 7, 8, 4, 5],
                                "data": "8dpcsCzjSwYB", "stackHeight": None}]
        meta["innerInstructions"] = [{"index": 0, "instructions": [
            {"programIdIndex": 4, "accounts": [7, 8],
             "data": b58encode(struct.pack("<IQ", 2, lamports)), "stackHeight": 2},
            {"programIdIndex": 5, "accounts": [7], "data": b58encode(MEMO.encode()),
             "stackHeight": 2}]}]
    return resp


@pytest.mark.parametrize("encoding", ["jsonParsed", "json"])
def test_lookup_table_accounts(c, encoding):
    resp = _lookup_table_payout(c, encoding=encoding)
    assert len(account_keys(resp["result"])) == 9          # loaded addresses counted once
    res = check(c, resp)
    assert res["ok"], res
    assert res["payee_delta"] == LAMPORTS and res["vault_delta"] == -LAMPORTS


@pytest.mark.parametrize("encoding", ["jsonParsed", "json"])
def test_lookup_table_wrong_amount(c, encoding):
    res = check(c, _lookup_table_payout(c, lamports=LAMPORTS - 1, encoding=encoding))
    assert code(res) == "amount_mismatch" and res["payee_delta"] == LAMPORTS - 1


def test_lookup_table_addresses_are_needed_to_map_balances(c):
    resp = _lookup_table_payout(c, encoding="json")
    del resp["result"]["meta"]["loadedAddresses"]
    assert code(check(c, resp)) == "malformed_tx"


# ------------------------------------------------------------ rejections

@pytest.mark.parametrize("paid", [LAMPORTS + 1, LAMPORTS - 1, 2 * LAMPORTS, LAMPORTS // 1000])
def test_wrong_amount(c, paid):
    res = check(c, payout(c, lamports=paid))
    assert code(res) == "amount_mismatch"
    assert res["payee_delta"] == paid and f"expected +{LAMPORTS}" in res["reason"]


def test_wrong_recipient(c):
    res = check(c, payout(c, payee=rand_pubkey()))
    assert code(res) == "payee_not_in_tx" and res["payee_delta"] is None


def test_payee_present_but_not_paid(c):
    resp = payout(c, payee=rand_pubkey())
    add_account(resp, c.payee, pre=7_000_000)               # touched read-only, balance unchanged
    res = check(c, resp)
    assert code(res) == "amount_mismatch" and res["payee_delta"] == 0


def test_missing_memo(c):
    resp = payout(c)
    strip_memos(resp)
    assert code(check(c, resp)) == "memo_not_found"


@pytest.mark.parametrize("other", ["qed-payout:QED-003:7", "qed-payout:QED-004:8",
                                   "qed-payout:QED-004:77", MEMO + " ", " " + MEMO,
                                   MEMO + "\n", "QED-PAYOUT:QED-004:7"])
def test_memo_for_another_bounty_or_commit(c, other):
    res = check(c, payout(c, memo=other))
    assert code(res) == "memo_mismatch" and repr(MEMO) in res["reason"]


def test_memo_from_non_memo_program_is_ignored(c):
    resp = payout(c)
    strip_memos(resp)
    fake_prog = rand_pubkey()
    resp["result"]["meta"]["innerInstructions"][0]["instructions"].append(
        {"parsed": MEMO, "program": "spl-memo", "programId": fake_prog, "stackHeight": 2})
    add_account(resp, fake_prog, pre=1)
    assert code(check(c, resp)) == "memo_not_found"


def test_failed_transaction(c):
    resp = payout(c, err={"InstructionError": [0, {"Custom": 6008}]})
    res = check(c, resp)
    assert code(res) == "tx_failed" and res["slot"] == 331234567


def test_not_found_or_not_finalized(c):
    fake = FakeRpc({"getTransaction": null_response()})
    res = check(c, fake)
    assert code(res) == "tx_not_found" and "finalized" in res["reason"]
    assert res == {"ok": False, "reason": res["reason"], "slot": None, "block_time": None,
                   "payee_delta": None, "vault_delta": None}
    assert fake.calls[0][1]["params"][1]["commitment"] == "finalized"


def test_signature_mismatch(c):
    resp = squads_payout_tx(rand_signature(), c.member, c.vault, c.payee, LAMPORTS, MEMO)
    assert code(check(c, resp)) == "signature_mismatch"


def test_vault_not_in_tx(c):
    other_vault = rand_pubkey()
    resp = squads_payout_tx(c.sig, c.member, other_vault, c.payee, LAMPORTS, MEMO)
    assert code(check(c, resp)) == "vault_not_in_tx"


def test_vault_not_debited(c):
    """The payee got the money, but not from the treasury vault."""
    resp = payout(c)
    set_delta(resp, c.vault, 0)
    set_delta(resp, c.member, -LAMPORTS - 5000)
    res = check(c, resp)
    assert code(res) == "vault_not_debited" and res["vault_delta"] == 0
    set_delta(resp, c.vault, -LAMPORTS + 1)
    assert code(check(c, resp)) == "vault_not_debited"


def _plain_wallet_payout(c):
    """Same transfer and memo, but signed directly by `vault` as an ordinary wallet."""
    return tx_response(signature=c.sig, signer=c.vault,
                       instructions=[transfer_ix(c.vault, c.payee, LAMPORTS), memo_ix(MEMO)],
                       extra_keys=[key(c.payee, writable=True), key(SYSTEM), key(MEMO_V2)],
                       pre=[50_000_000_000, 0, 1, 1],
                       post=[50_000_000_000 - LAMPORTS - 5000, LAMPORTS, 1, 1])


def test_squads_program_missing(c):
    res = check(c, _plain_wallet_payout(c))
    assert code(res) == "squads_not_invoked" and SQUADS_V4 in res["reason"]
    # the check can be switched off explicitly
    assert check(c, _plain_wallet_payout(c), squads_program_id=None)["ok"]
    assert check(c, _plain_wallet_payout(c), squads_program_id="")["ok"]


def test_squads_listed_as_account_but_not_invoked(c):
    resp = _plain_wallet_payout(c)
    add_account(resp, SQUADS_V4, pre=1_141_440)
    assert code(check(c, resp)) == "squads_not_invoked"


def test_squads_invoked_by_cpi_counts(c):
    """A wrapper program that calls Squads: the Squads instruction is an inner instruction."""
    resp = payout(c)
    r = resp["result"]
    wrapper = rand_pubkey()
    top = r["transaction"]["message"]["instructions"]
    squads_ix = dict(top[0], stackHeight=2)
    top[0] = {"accounts": [], "data": "1", "programId": wrapper, "stackHeight": None}
    r["meta"]["innerInstructions"][0]["instructions"].insert(0, squads_ix)
    add_account(resp, wrapper, pre=1)
    assert check(c, resp)["ok"]


def test_balances_misaligned(c):
    resp = payout(c)
    resp["result"]["meta"]["postBalances"].pop()
    assert code(check(c, resp)) == "malformed_tx"
    resp = payout(c)
    resp["result"]["meta"]["preBalances"][4] = "50000000000"
    assert code(check(c, resp)) == "malformed_tx"
    resp = payout(c)
    resp["result"]["transaction"]["message"]["accountKeys"][1]["pubkey"] = c.payee  # duplicate
    assert code(check(c, resp)) == "malformed_tx"


def test_balance_deltas_helper(c):
    d = balance_deltas(payout(c)["result"])
    assert d[c.payee] == LAMPORTS and d[c.vault] == -LAMPORTS and d[c.member] == -5000
    assert balance_deltas({}) is None and balance_deltas("x") is None


@pytest.mark.parametrize("field,value,expected", [
    ("vault", "not-a-key", "invalid_vault"), ("vault", None, "invalid_vault"),
    ("payee", "0OIl" * 8, "invalid_payee"), ("payee", "", "invalid_payee"),
    ("lamports", 0, "invalid_amount"), ("lamports", -1, "invalid_amount"),
    ("lamports", True, "invalid_amount"), ("lamports", 3.0, "invalid_amount"),
    ("lamports", "3000000000", "invalid_amount"),
    ("memo", "", "invalid_memo"), ("memo", None, "invalid_memo"),
])
def test_invalid_inputs_make_no_call(c, field, value, expected):
    fake = FakeRpc({})
    assert code(check(c, fake, **{field: value})) == expected
    assert fake.calls == []


def test_payee_equal_to_vault_is_refused(c):
    fake = FakeRpc({})
    assert code(check(c, fake, payee=c.vault)) == "invalid_payee"
    assert fake.calls == []


def test_invalid_signature_makes_no_call(c):
    fake = FakeRpc({})
    for bad in ["", "abc", rand_pubkey(), None]:
        res = verify_payout(bad, vault=c.vault, payee=c.payee, lamports=LAMPORTS, memo=MEMO,
                            transport=fake)
        assert code(res) == "invalid_signature"
    assert fake.calls == []


# ------------------------------------------------------------ RPC failures

def test_retries_transient_errors_then_succeeds(c):
    fake = FakeRpc({"getTransaction": [RpcError("HTTP 429", status=429, transient=True),
                                       rpc_error(-32005, "Node is behind by 42 slots"),
                                       payout(c)]})
    assert check(c, fake)["ok"] and len(fake.calls) == 3


def test_rpc_down_gives_rpc_error(c):
    url = "https://mainnet.helius-rpc.test/?api-key=SECRET123"
    fake = FakeRpc({"getTransaction": [ConnectionResetError(f"reset by {url}")] * 3})
    res = check(c, fake, rpc_url=url, retries=2)
    assert code(res) == "rpc_error" and "SECRET123" not in res["reason"]
    assert len(fake.calls) == 3


def test_non_transient_rpc_error(c):
    fake = FakeRpc({"getTransaction": [rpc_error(-32602, "Invalid param: WrongSize")]})
    res = check(c, fake)
    assert code(res) == "rpc_error" and "-32602" in res["reason"] and len(fake.calls) == 1


@pytest.mark.parametrize("payload", [[], "x", {"jsonrpc": "2.0", "id": 1},
                                     {"jsonrpc": "2.0", "result": {"slot": 1}, "id": 1},
                                     {"jsonrpc": "2.0", "result": "tx", "id": 1}])
def test_malformed_responses_never_raise(c, payload):
    res = check(c, FakeRpc({"getTransaction": payload}))
    assert res["ok"] is False and res["reason"]


def test_dev_skip_env_is_ignored(c, monkeypatch):
    """The caller decides whether to verify; the function itself always checks the chain."""
    monkeypatch.setenv("QED_DEV_SKIP_CHAIN", "1")
    fake = FakeRpc({"getTransaction": null_response()})
    assert code(check(c, fake)) == "tx_not_found" and len(fake.calls) == 1
