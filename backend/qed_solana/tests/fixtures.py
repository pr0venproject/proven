"""Recorded-shape Solana JSON-RPC responses for tests.

Shapes follow real mainnet responses of
  getTransaction(sig, {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0})
  getSignaturesForAddress(addr, {"limit": N})
with keys/signatures replaced by random throwaway values (no real accounts, no private keys).
"""
from __future__ import annotations

import copy
import os

from qed_solana.memo import b58encode

MEMO_V2 = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"
MEMO_V1 = "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo"
MEMO_V4 = "Memo4c2pN8afCj432Lb7RMVKi9PbQnnW7ewFFaV3oAH"
SYSTEM = "11111111111111111111111111111111"
COMPUTE_BUDGET = "ComputeBudget111111111111111111111111111111"
SQUADS_V4 = "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf"


def rand_pubkey() -> str:
    return b58encode(os.urandom(32))


def rand_signature() -> str:
    return b58encode(os.urandom(64))


def key(pubkey, signer=False, writable=False, source="transaction"):
    return {"pubkey": pubkey, "signer": signer, "source": source, "writable": writable}


def memo_ix(text, program=MEMO_V2, stack_height=None):
    return {"parsed": text, "program": "spl-memo", "programId": program,
            "stackHeight": stack_height}


def transfer_ix(src, dst, lamports, stack_height=None):
    return {"parsed": {"info": {"destination": dst, "lamports": lamports, "source": src},
                       "type": "transfer"},
            "program": "system", "programId": SYSTEM, "stackHeight": stack_height}


def compute_budget_ix():
    return {"accounts": [], "data": "3gJqkocMWaMm", "programId": COMPUTE_BUDGET,
            "stackHeight": None}


def memo_logs(text, program=MEMO_V2, signer=None):
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    lines = [f"Program {program} invoke [1]"]
    if signer:
        lines.append(f"Program log: Signed by {signer}")
    lines += [f'Program log: Memo (len {len(text.encode())}): "{escaped}"',
              f"Program {program} consumed 26571 of 199850 compute units",
              f"Program {program} success"]
    return lines


def tx_response(*, signature, signer, instructions, inner=None, logs=None, err=None,
                extra_keys=None, pre=None, post=None, slot=331234567, block_time=1765590000,
                version=0):
    """A full JSON-RPC getTransaction response (jsonParsed)."""
    keys = [key(signer, signer=True, writable=True)] + (extra_keys or [])
    n = len(keys)
    pre = pre if pre is not None else [995000000] + [1] * (n - 1)
    post = post if post is not None else [pre[0] - 5000] + pre[1:]
    status = {"Ok": None} if err is None else {"Err": err}
    return {
        "jsonrpc": "2.0",
        "result": {
            "blockTime": block_time,
            "meta": {
                "computeUnitsConsumed": 26871,
                "err": err,
                "fee": 5000,
                "innerInstructions": inner or [],
                "logMessages": logs if logs is not None else [],
                "postBalances": post,
                "postTokenBalances": [],
                "preBalances": pre,
                "preTokenBalances": [],
                "rewards": [],
                "status": status,
            },
            "slot": slot,
            "transaction": {
                "message": {
                    "accountKeys": keys,
                    "addressTableLookups": [],
                    "instructions": instructions,
                    "recentBlockhash": "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin",
                },
                "signatures": [signature],
            },
            "version": version,
        },
        "id": 1,
    }


def memo_tx(signature, signer, text, program=MEMO_V2, **kw):
    """A plain 'send a memo' transaction as wallets build it (compute budget + memo)."""
    return tx_response(
        signature=signature, signer=signer,
        instructions=[compute_budget_ix(), memo_ix(text, program)],
        logs=["Program ComputeBudget111111111111111111111111111111 invoke [1]",
              "Program ComputeBudget111111111111111111111111111111 success"]
             + memo_logs(text, program, signer),
        extra_keys=[key(COMPUTE_BUDGET), key(program)], **kw)


def squads_payout_tx(signature, member, vault, payee, lamports, memo, *, memo_program=MEMO_V2,
                     vault_balance=50_000_000_000, **kw):
    """vault_transaction_execute as Squads v4 lands it: one top-level Squads instruction; the
    SOL transfer from the vault and the payout memo run as its inner instructions (CPI)."""
    multisig, proposal, txacct = rand_pubkey(), rand_pubkey(), rand_pubkey()
    escaped = memo.replace("\\", "\\\\").replace('"', '\\"')
    logs = [f"Program {SQUADS_V4} invoke [1]",
            "Program log: Instruction: VaultTransactionExecute",
            f"Program {SYSTEM} invoke [2]",
            f"Program {SYSTEM} success",
            f"Program {memo_program} invoke [2]",
            f"Program log: Signed by {vault}",
            f'Program log: Memo (len {len(memo.encode())}): "{escaped}"',
            f"Program {memo_program} consumed 7171 of 171230 compute units",
            f"Program {memo_program} success",
            f"Program {SQUADS_V4} consumed 41502 of 200000 compute units",
            f"Program {SQUADS_V4} success"]
    return tx_response(
        signature=signature, signer=member,
        instructions=[{"accounts": [multisig, proposal, txacct, member, vault, payee, SYSTEM,
                                    memo_program],
                       "data": "8dpcsCzjSwYB", "programId": SQUADS_V4, "stackHeight": None}],
        inner=[{"index": 0, "instructions": [transfer_ix(vault, payee, lamports, 2),
                                             memo_ix(memo, memo_program, 2)]}],
        logs=logs,
        extra_keys=[key(multisig), key(proposal, writable=True), key(txacct), key(vault, writable=True),
                    key(payee, writable=True), key(SYSTEM), key(memo_program), key(SQUADS_V4)],
        pre=[2_000_000_000, 3_500_000, 1_200_000, 4_100_000, vault_balance, 0, 1, 521_498_880,
             1_141_440],
        post=[2_000_000_000 - 5000, 3_500_000, 1_200_000, 4_100_000, vault_balance - lamports,
              lamports, 1, 521_498_880, 1_141_440],
        **kw)


def null_response():
    return {"jsonrpc": "2.0", "result": None, "id": 1}


def rpc_error(code, message):
    return {"jsonrpc": "2.0", "error": {"code": code, "message": message}, "id": 1}


def sig_info(signature, slot=331234567, block_time=1765590000, err=None, memo=None):
    """One entry of a getSignaturesForAddress result."""
    return {"blockTime": block_time, "confirmationStatus": "finalized", "err": err,
            "memo": memo, "signature": signature, "slot": slot}


def deepcopy(x):
    return copy.deepcopy(x)


class FakeRpc:
    """Injectable transport: callable(url, payload) -> response dict.

    `routes` maps method -> handler(params) | response | list of responses/exceptions (consumed in order).
    """

    def __init__(self, routes=None):
        self.routes = routes or {}
        self.calls = []

    def __call__(self, url, payload):
        self.calls.append((url, copy.deepcopy(payload)))
        r = self.routes[payload["method"]]
        if callable(r) and not isinstance(r, (dict, list)):
            r = r(payload["params"])
        if isinstance(r, list):
            r = r.pop(0)
        if isinstance(r, BaseException):
            raise r
        return copy.deepcopy(r)
