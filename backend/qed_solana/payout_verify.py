"""Verify an on-chain treasury payout (read-only JSON-RPC; never signs or sends).

verify_payout() checks that a transaction is the multisig payout described by a payout
proposal (qed_solana.payout.build_payout_proposal): a finalized, successful transaction
that invoked the Squads v4 program, carries the SPL Memo `qed-payout:<bounty_id>:<commit_id>`
(top-level or as an inner instruction of the Squads vault transaction), increased the
payee's SOL balance by exactly `lamports` and decreased the vault's by at least `lamports`.
Balances come from meta.preBalances/postBalances, so the check is exact for transfers made
by CPI and accounts loaded from address lookup tables.

Returns {"ok", "reason", "slot", "block_time", "payee_delta", "vault_delta"}; the deltas are
the net lamport changes of payee and vault (None when not known). `reason` is None when ok,
otherwise "<code>: <detail>" with code one of

    invalid_signature   not a base58 64-byte signature
    invalid_vault       vault is not a base58 address
    invalid_payee       payee is not a base58 address, or equals the vault
    invalid_amount      lamports is not a positive integer
    invalid_memo        memo empty / not a string
    rpc_error           RPC unreachable or returned an error (after retries)
    tx_not_found        getTransaction returned null at 'finalized' (not finalized yet,
                        wrong cluster, or unknown signature)
    malformed_tx        response does not look like a transaction, or its balances do not
                        line up with its account keys
    signature_mismatch  the returned transaction does not carry this signature
    tx_failed           meta.err is not null
    memo_not_found      no SPL Memo instruction in the transaction
    memo_mismatch       memo instruction(s) present but none equals the payout memo
    payee_not_in_tx     payee is not an account of the transaction (it paid someone else)
    amount_mismatch     payee balance did not increase by exactly `lamports`
    vault_not_in_tx     vault is not an account of the transaction
    vault_not_debited   vault balance decreased by less than `lamports`
    squads_not_invoked  no instruction (top-level or inner) of the Squads v4 program
    internal_error      unexpected bug (never raised to the caller)

Unlike verify_commit_memo, verify_payout ignores QED_DEV_SKIP_CHAIN: it always verifies,
and the caller decides whether to call it (the API skips the call in dev mode).
"""
from __future__ import annotations

import json
import logging

from ._jsonrpc import DEFAULT_TIMEOUT, RpcError, call, urllib_transport
from .memo import is_valid_pubkey, is_valid_signature
from .rpc import (_all_instructions, _int_or_none, _message, _program_id, account_keys,
                  extract_memos)

__all__ = ["verify_payout", "SQUADS_V4_PROGRAM_ID", "RpcError"]

log = logging.getLogger("qed_solana")

# Squads Multisig v4 program, same address on mainnet-beta and devnet. Sources:
#   https://github.com/Squads-Protocol/v4 (README, "Program (Smart contract) Addresses")
#   declare_id! in programs/squads_multisig_program/src/lib.rs, as published in the
#   squads-multisig-program crate: https://docs.rs/crate/squads-multisig-program/latest/source/src/lib.rs
SQUADS_V4_PROGRAM_ID = "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf"
COMMITMENT = "finalized"


def _result(ok, reason=None, slot=None, block_time=None, payee_delta=None,
            vault_delta=None) -> dict:
    return {"ok": ok, "reason": reason, "slot": slot, "block_time": block_time,
            "payee_delta": payee_delta, "vault_delta": vault_delta}


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def balance_deltas(tx: dict) -> dict[str, int] | None:
    """{account: postBalance - preBalance} for every account key (static and lookup-table).

    None when the balances do not line up one-to-one with unique account keys.
    """
    meta = tx.get("meta") if isinstance(tx, dict) else None
    if not isinstance(meta, dict):
        return None
    keys = account_keys(tx)
    pre, post = meta.get("preBalances"), meta.get("postBalances")
    if not (isinstance(pre, list) and isinstance(post, list)
            and len(keys) == len(pre) == len(post)):
        return None
    if not all(isinstance(k, str) and k for k in keys) or len(set(keys)) != len(keys):
        return None
    if not all(_is_int(b) for b in pre + post):
        return None
    return {k: b - a for k, a, b in zip(keys, pre, post)}


def invoked_programs(tx: dict) -> set[str]:
    """Program ids of every instruction, top-level and inner (both encodings)."""
    keys = account_keys(tx)
    out = set()
    for ix in _all_instructions(tx):
        if isinstance(ix, dict):
            pid = _program_id(ix, keys)
            if isinstance(pid, str):
                out.add(pid)
    return out


def verify_payout(signature: str, *, vault: str, payee: str, lamports: int, memo: str,
                  rpc_url: str | None = None, transport=None,
                  squads_program_id: str | None = SQUADS_V4_PROGRAM_ID, retries: int = 2,
                  backoff: float = 0.5, timeout: float = DEFAULT_TIMEOUT) -> dict:
    """Check that `signature` is the vault -> payee payout of exactly `lamports` with `memo`.

    Never raises: failures come back as {"ok": False, "reason": "<code>: <detail>", ...}.
    transport: callable(url, payload_dict) -> response_dict; default is urllib with `timeout`.
    squads_program_id: the program that must have been invoked; None or "" skips that check.
    """
    try:
        return _verify(signature, vault, payee, lamports, memo, rpc_url, transport,
                       squads_program_id, retries, backoff, timeout)
    except Exception as e:  # pragma: no cover - defensive: the caller must never see a raise
        log.exception("verify_payout crashed")
        return _result(False, f"internal_error: {type(e).__name__}")


def _verify(signature, vault, payee, lamports, memo, rpc_url, transport, squads_program_id,
            retries, backoff, timeout):
    if not is_valid_signature(signature):
        return _result(False, "invalid_signature: expected a base58 transaction signature")
    if not is_valid_pubkey(vault):
        return _result(False, "invalid_vault: expected a base58 Solana address")
    if not is_valid_pubkey(payee):
        return _result(False, "invalid_payee: expected a base58 Solana address")
    if payee == vault:
        return _result(False, "invalid_payee: payee is the vault itself")
    if not _is_int(lamports) or lamports <= 0:
        return _result(False, "invalid_amount: expected a positive integer of lamports")
    if not isinstance(memo, str) or not memo:
        return _result(False, "invalid_memo: expected memo must be a non-empty string")

    send = transport or (lambda url, payload: urllib_transport(url, payload, timeout))
    params = [signature, {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0,
                          "commitment": COMMITMENT}]
    try:
        tx = call("getTransaction", params, rpc_url=rpc_url, transport=send,
                  retries=retries, backoff=backoff)
    except RpcError as e:
        return _result(False, f"rpc_error: {e}")

    if tx is None:
        return _result(False, f"tx_not_found: no transaction at commitment '{COMMITMENT}' "
                              "(not yet finalized, wrong cluster, or unknown signature)")
    if not isinstance(tx, dict) or not isinstance(tx.get("meta"), dict) or not _message(tx):
        return _result(False, "malformed_tx: response is not a transaction with meta")

    slot = _int_or_none(tx.get("slot"))
    block_time = _int_or_none(tx.get("blockTime"))
    sigs = (tx.get("transaction") or {}).get("signatures")
    if isinstance(sigs, list) and sigs and signature not in sigs:
        return _result(False, "signature_mismatch: RPC returned a different transaction",
                       slot, block_time)
    err = tx["meta"].get("err")
    if err is not None:
        return _result(False, f"tx_failed: {json.dumps(err)[:200]}", slot, block_time)

    deltas = balance_deltas(tx)
    if deltas is None:
        return _result(False, "malformed_tx: pre/post balances do not line up with the "
                              "account keys", slot, block_time)
    payee_delta, vault_delta = deltas.get(payee), deltas.get(vault)

    def fail(reason):
        return _result(False, reason, slot, block_time, payee_delta, vault_delta)

    memos = extract_memos(tx)
    if memo not in memos:
        if memos:
            shown = "; ".join(repr(m[:140]) for m in memos[:3])
            return fail(f"memo_mismatch: expected {memo!r}, found {shown}")
        return fail(f"memo_not_found: no SPL Memo instruction in transaction "
                    f"(expected {memo!r})")

    if payee_delta is None:
        return fail(f"payee_not_in_tx: {payee} is not an account of this transaction")
    if payee_delta != lamports:
        return fail(f"amount_mismatch: payee balance changed by {payee_delta:+d} lamports, "
                    f"expected +{lamports}")
    if vault_delta is None:
        return fail(f"vault_not_in_tx: {vault} is not an account of this transaction")
    if -vault_delta < lamports:
        return fail(f"vault_not_debited: vault balance changed by {vault_delta:+d} lamports, "
                    f"expected at most -{lamports}")

    if squads_program_id and squads_program_id not in invoked_programs(tx):
        return fail(f"squads_not_invoked: no instruction of the Squads v4 program "
                    f"{squads_program_id}")
    return _result(True, None, slot, block_time, payee_delta, vault_delta)
