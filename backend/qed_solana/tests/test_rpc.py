import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from qed_solana import rpc
from qed_solana._jsonrpc import RpcError, urllib_transport
from qed_solana.memo import b58encode, build_memo
from qed_solana.rpc import verify_commit_memo

from .fixtures import (MEMO_V1, MEMO_V2, MEMO_V4, SQUADS_V4, SYSTEM, FakeRpc, key, memo_ix, memo_logs,
                       memo_tx, null_response, rand_pubkey, rand_signature, rpc_error,
                       transfer_ix, tx_response)

SHA = hashlib.sha256(b"archive").hexdigest()


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv("QED_DEV_SKIP_CHAIN", raising=False)
    monkeypatch.delenv("QED_RPC_URL", raising=False)


@pytest.fixture
def case():
    sig, signer, payee = rand_signature(), rand_pubkey(), rand_pubkey()
    return sig, signer, build_memo("QED-004", payee, SHA)


def verify(sig, memo, fake, **kw):
    return verify_commit_memo(sig, memo, transport=fake, backoff=0, **kw)


def assert_keys(res):
    assert set(res) == {"ok", "reason", "signer", "slot", "block_time"}


# ------------------------------------------------------------ happy paths

def test_success_top_level_memo(case):
    sig, signer, memo = case
    fake = FakeRpc({"getTransaction": memo_tx(sig, signer, memo)})
    res = verify(sig, memo, fake)
    assert_keys(res)
    assert res == {"ok": True, "reason": None, "signer": signer, "slot": 331234567,
                   "block_time": 1765590000}
    url, payload = fake.calls[0]
    assert url == "https://api.mainnet-beta.solana.com"
    assert payload["method"] == "getTransaction"
    assert payload["params"] == [sig, {"encoding": "jsonParsed",
                                       "maxSupportedTransactionVersion": 0,
                                       "commitment": "finalized"}]


def test_commitment_and_rpc_url_parameters(case, monkeypatch):
    sig, signer, memo = case
    monkeypatch.setenv("QED_RPC_URL", "https://rpc.example.test/")
    fake = FakeRpc({"getTransaction": memo_tx(sig, signer, memo)})
    assert verify(sig, memo, fake, commitment="confirmed")["ok"]
    assert fake.calls[0][0] == "https://rpc.example.test/"
    assert fake.calls[0][1]["params"][1]["commitment"] == "confirmed"
    verify_commit_memo(sig, memo, rpc_url="https://explicit.test", transport=fake)
    assert fake.calls[1][0] == "https://explicit.test"


def test_bad_commitment_makes_no_call(case):
    sig, _, memo = case
    fake = FakeRpc({})
    res = verify(sig, memo, fake, commitment="processed")
    assert not res["ok"] and res["reason"].startswith("bad_commitment")
    assert fake.calls == []


def test_memo_in_inner_instructions(case):
    sig, signer, memo = case
    vault = rand_pubkey()
    resp = tx_response(
        signature=sig, signer=signer,
        instructions=[{"accounts": [signer, vault], "data": "3Bxs4h24hBtQy9rw",
                       "programId": SQUADS_V4, "stackHeight": None}],
        inner=[{"index": 0, "instructions": [memo_ix(memo, stack_height=2)]}],
        extra_keys=[key(vault, writable=True), key(SQUADS_V4), key(MEMO_V2)])
    res = verify(sig, memo, FakeRpc({"getTransaction": resp}))
    assert res["ok"], res


def test_legacy_memo_program(case):
    sig, signer, memo = case
    res = verify(sig, memo, FakeRpc({"getTransaction": memo_tx(sig, signer, memo, MEMO_V1)}))
    assert res["ok"], res


def test_memo_v4_program(case):
    # newer Solana CLI releases send --with-memo through p-memo (Memo v4); recorded shape of a real
    # mainnet commit: a self-transfer plus the memo instruction, parsed by the RPC as "spl-memo"
    sig, signer, memo = case
    res = verify(sig, memo, FakeRpc({"getTransaction": memo_tx(sig, signer, memo, MEMO_V4)}))
    assert res["ok"], res


def test_memo_v4_unparsed_data(case):
    sig, signer, memo = case
    ix = {"accounts": [], "data": b58encode(memo.encode()), "programId": MEMO_V4, "stackHeight": 1}
    resp = tx_response(signature=sig, signer=signer, instructions=[ix], extra_keys=[key(MEMO_V4)])
    assert verify(sig, memo, FakeRpc({"getTransaction": resp}))["ok"]


def test_unparsed_memo_data_base58(case):
    sig, signer, memo = case
    ix = {"accounts": [], "data": b58encode(memo.encode()), "programId": MEMO_V2,
          "stackHeight": None}
    resp = tx_response(signature=sig, signer=signer, instructions=[ix],
                       extra_keys=[key(MEMO_V2)])
    assert verify(sig, memo, FakeRpc({"getTransaction": resp}))["ok"]


def test_log_message_fallback(case):
    sig, signer, memo = case
    # instruction shape unknown to us, but the memo program logged the text
    ix = {"accounts": [], "programId": MEMO_V2, "stackHeight": None}
    resp = tx_response(signature=sig, signer=signer, instructions=[ix],
                       logs=memo_logs(memo, signer=signer), extra_keys=[key(MEMO_V2)])
    assert verify(sig, memo, FakeRpc({"getTransaction": resp}))["ok"]


def test_fake_memo_log_from_other_program_is_ignored(case):
    sig, signer, memo = case
    other = rand_pubkey()
    logs = [f"Program {other} invoke [1]",
            f'Program log: Memo (len {len(memo)}): "{memo}"',
            f"Program {other} success"]
    resp = tx_response(signature=sig, signer=signer,
                       instructions=[{"accounts": [], "data": "", "programId": other,
                                      "stackHeight": None}],
                       logs=logs, extra_keys=[key(other)])
    res = verify(sig, memo, FakeRpc({"getTransaction": resp}))
    assert not res["ok"] and res["reason"].startswith("memo_not_found")


def test_log_unescape_rust_debug():
    text = 'he said "hi"\\ok\n'
    logs = memo_logs(text)
    logs[1] = f'Program log: Memo (len {len(text)}): "he said \\"hi\\"\\\\ok\\n"'
    assert rpc._memos_from_logs(logs) == [text]
    logs[1] = 'Program log: Memo (len 4): "\\u{1f600}"'  # 4 utf-8 bytes
    assert rpc._memos_from_logs(logs) == ["\U0001F600"]
    logs[1] = 'Program log: Memo (len 9): "\\u{1f600}"'  # length mismatch -> ignored
    assert rpc._memos_from_logs(logs) == []


def test_json_encoding_shape_is_understood(case):
    """Non-parsed "json" encoding: string account keys + programIdIndex + base58 data."""
    sig, signer, memo = case
    resp = tx_response(signature=sig, signer=signer, instructions=[], extra_keys=[key(MEMO_V2)])
    msg = resp["result"]["transaction"]["message"]
    msg["accountKeys"] = [signer, MEMO_V2]
    msg["header"] = {"numReadonlySignedAccounts": 0, "numReadonlyUnsignedAccounts": 1,
                     "numRequiredSignatures": 1}
    msg["instructions"] = [{"accounts": [], "data": b58encode(memo.encode()),
                            "programIdIndex": 1, "stackHeight": None}]
    res = verify(sig, memo, FakeRpc({"getTransaction": resp}))
    assert res["ok"] and res["signer"] == signer


# ------------------------------------------------------------ rejections

def test_failed_transaction(case):
    sig, signer, memo = case
    resp = memo_tx(sig, signer, memo, err={"InstructionError": [1, {"Custom": 1}]})
    res = verify(sig, memo, FakeRpc({"getTransaction": resp}))
    assert_keys(res)
    assert not res["ok"] and res["reason"].startswith("tx_failed")
    assert res["signer"] == signer and res["slot"] == 331234567


def test_missing_memo(case):
    sig, signer, memo = case
    dst = rand_pubkey()
    resp = tx_response(signature=sig, signer=signer,
                       instructions=[transfer_ix(signer, dst, 1000)],
                       extra_keys=[key(dst, writable=True), key(SYSTEM)])
    res = verify(sig, memo, FakeRpc({"getTransaction": resp}))
    assert not res["ok"] and res["reason"].startswith("memo_not_found")


def test_wrong_memo(case):
    sig, signer, memo = case
    other = build_memo("QED-004", rand_pubkey(), SHA)  # same archive, someone else's payee
    res = verify(sig, memo, FakeRpc({"getTransaction": memo_tx(sig, signer, other)}))
    assert not res["ok"] and res["reason"].startswith("memo_mismatch")


def test_memo_must_match_exactly(case):
    sig, signer, memo = case
    res = verify(sig, memo, FakeRpc({"getTransaction": memo_tx(sig, signer, memo + " ")}))
    assert not res["ok"]


def test_memo_from_non_memo_program_is_ignored(case):
    sig, signer, memo = case
    other = rand_pubkey()
    ix = {"parsed": memo, "program": "spl-memo", "programId": other, "stackHeight": None}
    resp = tx_response(signature=sig, signer=signer, instructions=[ix], extra_keys=[key(other)])
    assert not verify(sig, memo, FakeRpc({"getTransaction": resp}))["ok"]


def test_null_result(case):
    sig, _, memo = case
    res = verify(sig, memo, FakeRpc({"getTransaction": null_response()}))
    assert_keys(res)
    assert res == {"ok": False, "reason": res["reason"], "signer": None, "slot": None,
                   "block_time": None}
    assert res["reason"].startswith("tx_not_found")


def test_signature_mismatch(case):
    sig, signer, memo = case
    resp = memo_tx(rand_signature(), signer, memo)
    res = verify(sig, memo, FakeRpc({"getTransaction": resp}))
    assert res["reason"].startswith("signature_mismatch")


def test_invalid_signature_makes_no_call(case):
    _, _, memo = case
    fake = FakeRpc({})
    for bad in ["", "abc", rand_pubkey(), None]:
        res = verify(bad, memo, fake)
        assert not res["ok"] and res["reason"].startswith("invalid_signature")
    assert fake.calls == []


@pytest.mark.parametrize("payload", [[], "x", {"jsonrpc": "2.0", "id": 1},
                                     {"jsonrpc": "2.0", "result": {"slot": 1}, "id": 1}])
def test_malformed_responses_never_raise(case, payload):
    sig, _, memo = case
    res = verify(sig, memo, FakeRpc({"getTransaction": payload}))
    assert not res["ok"] and res["reason"]


# ------------------------------------------------------------ transport errors / retries

def test_retries_transient_http_errors_then_succeeds(case):
    sig, signer, memo = case
    fake = FakeRpc({"getTransaction": [RpcError("HTTP 429", status=429, transient=True),
                                       RpcError("HTTP 502", status=502, transient=True),
                                       memo_tx(sig, signer, memo)]})
    assert verify(sig, memo, fake)["ok"]
    assert len(fake.calls) == 3


def test_gives_up_after_retries(case):
    sig, _, memo = case
    fake = FakeRpc({"getTransaction": [RpcError("HTTP 503", status=503, transient=True)] * 5})
    res = verify(sig, memo, fake, retries=2)
    assert not res["ok"] and res["reason"].startswith("rpc_error") and "503" in res["reason"]
    assert len(fake.calls) == 3


def test_non_transient_error_is_not_retried(case):
    sig, _, memo = case
    fake = FakeRpc({"getTransaction": [RpcError("HTTP 401", status=401), null_response()]})
    res = verify(sig, memo, fake)
    assert res["reason"].startswith("rpc_error") and len(fake.calls) == 1


def test_jsonrpc_errors(case):
    sig, signer, memo = case
    fake = FakeRpc({"getTransaction": [rpc_error(-32005, "Node is behind by 42 slots"),
                                       memo_tx(sig, signer, memo)]})
    assert verify(sig, memo, fake)["ok"] and len(fake.calls) == 2
    fake = FakeRpc({"getTransaction": [rpc_error(-32602, "Invalid param: WrongSize")]})
    res = verify(sig, memo, fake)
    assert res["reason"].startswith("rpc_error") and "-32602" in res["reason"]
    assert len(fake.calls) == 1


def test_arbitrary_transport_exceptions_are_retried_and_redacted(case):
    sig, _, memo = case
    url = "https://mainnet.helius-rpc.test/?api-key=SECRET123"
    fake = FakeRpc({"getTransaction": [ConnectionResetError(f"reset by {url}")] * 3})
    res = verify_commit_memo(sig, memo, rpc_url=url, transport=fake, backoff=0)
    assert not res["ok"] and res["reason"].startswith("rpc_error")
    assert "SECRET123" not in res["reason"]
    assert len(fake.calls) == 3


def test_dev_skip_env(case, monkeypatch):
    sig, _, memo = case
    monkeypatch.setenv("QED_DEV_SKIP_CHAIN", "1")

    def boom(url, payload):
        raise AssertionError("network used in dev-skip mode")

    res = verify_commit_memo(sig, memo, transport=boom)
    assert res["ok"] is True and res["reason"] is None and res["signer"] is None
    assert res["slot"] == 0 and isinstance(res["block_time"], int) and res["block_time"] > 0


# ------------------------------------------------------------ default urllib transport

class _Handler(BaseHTTPRequestHandler):
    responses: list = []
    seen: list = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        type(self).seen.append(body)
        status, payload = type(self).responses.pop(0)
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


@pytest.fixture
def local_rpc():
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    _Handler.responses, _Handler.seen = [], []
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_port}/", _Handler
    srv.shutdown()


def test_default_transport_over_http(case, local_rpc):
    sig, signer, memo = case
    url, handler = local_rpc
    handler.responses = [(429, {"error": "slow down"}), (200, memo_tx(sig, signer, memo))]
    res = verify_commit_memo(sig, memo, rpc_url=url, backoff=0)
    assert res["ok"], res
    assert len(handler.seen) == 2 and handler.seen[1]["method"] == "getTransaction"


def test_urllib_transport_classifies_http_errors(local_rpc):
    url, handler = local_rpc
    handler.responses = [(503, {}), (400, {})]
    with pytest.raises(RpcError) as e:
        urllib_transport(url, {"jsonrpc": "2.0", "id": 1, "method": "getHealth"})
    assert e.value.transient and e.value.status == 503
    with pytest.raises(RpcError) as e:
        urllib_transport(url, {"jsonrpc": "2.0", "id": 1, "method": "getHealth"})
    assert not e.value.transient and e.value.status == 400


def test_unreachable_rpc_returns_reason(case):
    sig, _, memo = case
    res = verify_commit_memo(sig, memo, rpc_url="http://127.0.0.1:9/", retries=1, backoff=0,
                             timeout=2)
    assert not res["ok"] and res["reason"].startswith("rpc_error")


def test_redact_hides_bare_api_key():
    from qed_solana._jsonrpc import _redact
    key = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
    url = f"https://rpc.example.com/?api-key={key}"
    out = _redact(f"failed for {url}; key {key}; host rpc.example.com", url)
    assert key not in out and "<rpc_url>" in out and "<redacted>" in out
    path_url = "https://rpc.example.com/v1/abcdefabcdefabcdef1234"
    assert "abcdefabcdefabcdef1234" not in _redact("x abcdefabcdefabcdef1234 y", path_url)
