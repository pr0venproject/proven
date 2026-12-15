"""Unsigned payout proposals for the human Squads multisig.

build_payout_proposal() only describes a transfer. It holds no keys and never
signs, serializes or sends a transaction: the signers create and approve the
proposal themselves in the Squads app, each with their own wallet.
"""
from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal

from .memo import BOUNTY_ID_RE, is_valid_pubkey
from .treasury import LAMPORTS_PER_SOL, PAYOUT_PREFIX

__all__ = ["build_payout_proposal", "payout_memo", "format_sol"]


def format_sol(lamports: int) -> str:
    """Exact decimal SOL string: 3000000000 -> '3', 1 -> '0.000000001'."""
    d = (Decimal(lamports) / LAMPORTS_PER_SOL).normalize()
    return format(d, "f")


def payout_memo(bounty_id: str, commit_id: int) -> str:
    return f"{PAYOUT_PREFIX}{bounty_id}:{commit_id}"


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def build_payout_proposal(bounty_id: str, commit_id: int, payee: str, lamports: int) -> dict:
    """Describe (never sign or send) a vault SOL transfer for a human to create in Squads.

    Raises ValueError on invalid input.
    """
    if not isinstance(bounty_id, str) or not BOUNTY_ID_RE.fullmatch(bounty_id):
        raise ValueError(f"bad bounty id {bounty_id!r}: expected QED-NNN")
    if not _is_int(commit_id) or commit_id < 1:
        raise ValueError(f"bad commit id {commit_id!r}: expected a positive integer")
    if not is_valid_pubkey(payee):
        raise ValueError(f"bad payee {payee!r}: expected a base58 Solana address")
    if not _is_int(lamports) or lamports <= 0:
        raise ValueError(f"bad amount {lamports!r}: expected a positive integer of lamports")

    memo = payout_memo(bounty_id, commit_id)
    sol = format_sol(lamports)
    return {
        "kind": "squads-transfer-proposal",
        "to": payee,
        "lamports": lamports,
        "sol": lamports / LAMPORTS_PER_SOL,
        "memo": memo,
        "bounty_id": bounty_id,
        "commit_id": commit_id,
        "signed": False,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "instructions_for_signers": [
            "This is an unsigned description. The QED backend holds no keys and never signs "
            "or sends anything; only the multisig members can move treasury funds.",
            f"Independently check before proposing: commit #{commit_id} is the earliest valid "
            f"commit for {bounty_id}, its on-chain memo names payee {payee}, the checker "
            "accepted the revealed archive, and the challenge window is over.",
            "Open the QED treasury multisig in the Squads app with your own signer wallet and "
            f"create a SOL transfer from the vault to {payee} for exactly {sol} SOL "
            f"({lamports} lamports).",
            f"Add the memo exactly as written: {memo} (it lets the public transparency index "
            "match the payout to the commit).",
            "Verify the recipient address character by character in your wallet before "
            "approving. The transfer executes only once the multisig threshold has approved.",
        ],
    }
