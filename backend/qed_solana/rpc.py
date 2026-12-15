"""Verify an on-chain commit memo (read-only JSON-RPC; never signs or sends).

verify_commit_memo() returns {"ok", "reason", "signer", "slot", "block_time"}.
`reason` is None when ok, otherwise "<code>: <detail>" with code one of

    bad_commitment      commitment must be "confirmed" or "finalized"
    invalid_signature   not a base58 64-byte signature
    invalid_memo        expected_memo empty / not a string
    rpc_error           RPC unreachable or returned an error (after retries)
    tx_not_found        getTransaction returned null (not yet at this commitment, wrong cluster, or bogus)
    malformed_tx        response does not look like a transaction
    signature_mismatch  the returned transaction does not carry this signature
    tx_failed           meta.err is not null
    memo_not_found      no SPL Memo instruction in the transaction
    memo_mismatch       memo instruction(s) present but none equals expected_memo
    internal_error      unexpected bug (never raised to the caller)
"""
from __future__ import annotations

import json
import logging
import os
import re
import time

from ._jsonrpc import DEFAULT_TIMEOUT, RpcError, call, urllib_transport
from .memo import b58decode, is_valid_signature

__all__ = ["verify_commit_memo", "extract_memos", "first_signer", "account_keys",
           "MEMO_PROGRAM_ID", "LEGACY_MEMO_PROGRAM_ID", "MEMO_V4_PROGRAM_ID", "MEMO_PROGRAM_IDS", "RpcError"]

log = logging.getLogger("qed_solana")

MEMO_PROGRAM_ID = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"
LEGACY_MEMO_PROGRAM_ID = "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo"
# Memo v4 (p-memo, the Pinocchio rebuild of SPL Memo): what newer Solana CLI releases use for --with-memo
MEMO_V4_PROGRAM_ID = "Memo4c2pN8afCj432Lb7RMVKi9PbQnnW7ewFFaV3oAH"
MEMO_PROGRAM_IDS = frozenset({MEMO_PROGRAM_ID, LEGACY_MEMO_PROGRAM_ID, MEMO_V4_PROGRAM_ID})
COMMITMENTS = ("confirmed", "finalized")

_INVOKE_RE = re.compile(r"^Program (\w+) invoke \[\d+\]$")
_EXIT_RE = re.compile(r"^Program (\w+) (?:success|failed\b.*)$", re.S)
_MEMO_LOG_RE = re.compile(r'^Program log: Memo \(len (\d+)\): "(.*)"$', re.S)
_RUST_ESC_RE = re.compile(r"\\(u\{[0-9a-fA-F]{1,6}\}|.)", re.S)
_RUST_ESC = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "'": "'", "0": "\0"}


# ---------------------------------------------------------------- tx helpers

def _message(tx: dict) -> dict:
    t = tx.get("transaction") if isinstance(tx, dict) else None
    m = t.get("message") if isinstance(t, dict) else None
    return m if isinstance(m, dict) else {}


def _meta(tx: dict) -> dict:
    m = tx.get("meta") if isinstance(tx, dict) else None
    return m if isinstance(m, dict) else {}


def account_keys(tx: dict) -> list[str]:
    """All account keys in balance-index order (static keys, then lookup-table keys)."""
    raw = _message(tx).get("accountKeys") or []
    keys = [k.get("pubkey") if isinstance(k, dict) else k for k in raw
            if isinstance(k, (dict, str))]
    if raw and all(isinstance(k, str) for k in raw):
        # "json" encoding: loaded addresses are listed separately in meta.
        loaded = _meta(tx).get("loadedAddresses") or {}
        keys += list(loaded.get("writable") or []) + list(loaded.get("readonly") or [])
    return keys


def first_signer(tx: dict) -> str | None:
    for k in _message(tx).get("accountKeys") or []:
        if isinstance(k, dict):
            if k.get("signer"):
                return k.get("pubkey")
        elif isinstance(k, str):
            return k  # non-parsed encoding: the first key (fee payer) is always a signer
    return None


def _all_instructions(tx: dict):
    yield from _message(tx).get("instructions") or []
    for group in _meta(tx).get("innerInstructions") or []:
        if isinstance(group, dict):
            yield from group.get("instructions") or []


def _program_id(ix: dict, keys: list[str]) -> str | None:
    pid = ix.get("programId")
    if pid is None and isinstance(ix.get("programIdIndex"), int):
        i = ix["programIdIndex"]
        pid = keys[i] if 0 <= i < len(keys) else None
    return pid


def _memo_from_ix(ix: dict) -> str | None:
    parsed = ix.get("parsed")
    if isinstance(parsed, str):  # jsonParsed: {"program": "spl-memo", "parsed": "<text>"}
        return parsed
    data = ix.get("data")  # unparsed fallback: base58 of the raw memo bytes
    if isinstance(data, str):
        raw = b58decode(data) if data else b""
        if raw is not None:
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError:
                return None
    return None


def _unescape_rust_debug(s: str) -> str | None:
    bad = False

    def sub(m):
        nonlocal bad
        e = m.group(1)
        if e.startswith("u{"):
            try:
                return chr(int(e[2:-1], 16))
            except (ValueError, OverflowError):
                bad = True
                return ""
        if e in _RUST_ESC:
            return _RUST_ESC[e]
        bad = True
        return ""

    out = _RUST_ESC_RE.sub(sub, s)
    return None if bad else out


def _memos_from_logs(logs) -> list[str]:
    """'Program log: Memo (len N): "<text>"' lines emitted while a memo program is executing."""
    out, stack = [], []
    for line in logs or []:
        if not isinstance(line, str):
            continue
        m = _INVOKE_RE.match(line)
        if m:
            stack.append(m.group(1))
            continue
        m = _EXIT_RE.match(line)
        if m:
            if stack and stack[-1] == m.group(1):
                stack.pop()
            continue
        m = _MEMO_LOG_RE.match(line)
        if m and stack and stack[-1] in MEMO_PROGRAM_IDS:
            text = _unescape_rust_debug(m.group(2))
            if text is not None and len(text.encode("utf-8")) == int(m.group(1)):
                out.append(text)
    return out


def extract_memos(tx: dict) -> list[str]:
    """Memo texts of every SPL Memo instruction (top-level and inner), plus log-line fallback."""
    keys = account_keys(tx)
    memos = []
    for ix in _all_instructions(tx):
        if isinstance(ix, dict) and _program_id(ix, keys) in MEMO_PROGRAM_IDS:
            text = _memo_from_ix(ix)
            if text is not None:
                memos.append(text)
    for text in _memos_from_logs(_meta(tx).get("logMessages")):
        if text not in memos:
            memos.append(text)
    return memos


# ---------------------------------------------------------------- verify

def _result(ok, reason=None, signer=None, slot=None, block_time=None) -> dict:
    return {"ok": ok, "reason": reason, "signer": signer, "slot": slot, "block_time": block_time}


def _int_or_none(v):
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def verify_commit_memo(signature: str, expected_memo: str, rpc_url: str | None = None,
                       transport=None, commitment: str = "finalized", *, retries: int = 2,
                       backoff: float = 0.5, timeout: float = DEFAULT_TIMEOUT) -> dict:
    """Check that `signature` is a successful transaction carrying an SPL Memo == expected_memo.

    Never raises: failures come back as {"ok": False, "reason": "<code>: <detail>", ...}.
    transport: callable(url, payload_dict) -> response_dict; default is urllib with `timeout`.
    """
    if os.environ.get("QED_DEV_SKIP_CHAIN") == "1":
        log.warning("QED_DEV_SKIP_CHAIN=1: commit memo NOT verified on chain (dev only)")
        return _result(True, None, None, 0, int(time.time()))
    try:
        return _verify(signature, expected_memo, rpc_url, transport, commitment,
                       retries, backoff, timeout)
    except Exception as e:  # pragma: no cover - defensive: the caller must never see a raise
        log.exception("verify_commit_memo crashed")
        return _result(False, f"internal_error: {type(e).__name__}")


def _verify(signature, expected_memo, rpc_url, transport, commitment, retries, backoff, timeout):
    if commitment not in COMMITMENTS:
        return _result(False, f"bad_commitment: {commitment!r} (use 'confirmed' or 'finalized')")
    if not is_valid_signature(signature):
        return _result(False, "invalid_signature: expected a base58 transaction signature")
    if not isinstance(expected_memo, str) or not expected_memo:
        return _result(False, "invalid_memo: expected memo must be a non-empty string")

    send = transport or (lambda url, payload: urllib_transport(url, payload, timeout))
    params = [signature, {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0,
                          "commitment": commitment}]
    try:
        tx = call("getTransaction", params, rpc_url=rpc_url, transport=send,
                  retries=retries, backoff=backoff)
    except RpcError as e:
        return _result(False, f"rpc_error: {e}")

    if tx is None:
        return _result(False, f"tx_not_found: no transaction at commitment '{commitment}' "
                              "(not yet finalized, wrong cluster, or unknown signature)")
    if not isinstance(tx, dict) or not isinstance(tx.get("meta"), dict) or not _message(tx):
        return _result(False, "malformed_tx: response is not a transaction with meta")

    slot = _int_or_none(tx.get("slot"))
    block_time = _int_or_none(tx.get("blockTime"))
    signer = first_signer(tx)
    sigs = (tx.get("transaction") or {}).get("signatures")
    if isinstance(sigs, list) and sigs and signature not in sigs:
        return _result(False, "signature_mismatch: RPC returned a different transaction",
                       signer, slot, block_time)
    err = tx["meta"].get("err")
    if err is not None:
        return _result(False, f"tx_failed: {json.dumps(err)[:200]}", signer, slot, block_time)

    memos = extract_memos(tx)
    if expected_memo in memos:
        return _result(True, None, signer, slot, block_time)
    if memos:
        shown = "; ".join(repr(m[:140]) for m in memos[:3])
        return _result(False, f"memo_mismatch: found {shown}", signer, slot, block_time)
    return _result(False, "memo_not_found: no SPL Memo instruction in transaction",
                   signer, slot, block_time)
