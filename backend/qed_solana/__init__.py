"""Solana helpers for QED: commit memos, read-only commit verification, treasury
index, unsigned payout proposals and read-only payout verification. Nothing in this
package signs or sends transactions or holds private keys."""
from .memo import build_memo, is_valid_pubkey, is_valid_signature, parse_memo
from .payout import build_payout_proposal
from .payout_verify import SQUADS_V4_PROGRAM_ID, verify_payout
from .rpc import verify_commit_memo
from .treasury import index_treasury, transparency_report
from ._jsonrpc import RpcError

__all__ = [
    "build_memo",
    "parse_memo",
    "is_valid_pubkey",
    "is_valid_signature",
    "verify_commit_memo",
    "index_treasury",
    "transparency_report",
    "build_payout_proposal",
    "verify_payout",
    "SQUADS_V4_PROGRAM_ID",
    "RpcError",
]
