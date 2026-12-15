"""Commit memo format for QED bounties.

A commit is an on-chain SPL Memo whose text is exactly

    qed:<bounty_id>:<payee>:<archive_sha256>

    bounty_id       QED-NNN (three ASCII digits)
    payee           base58 Solana address that receives the reward
    archive_sha256  sha256 of the solution .tar.gz, 64 lowercase hex chars

Pure functions, no I/O.
"""
from __future__ import annotations

import re

__all__ = [
    "MEMO_PREFIX",
    "build_memo",
    "parse_memo",
    "is_valid_pubkey",
    "is_valid_signature",
    "b58encode",
    "b58decode",
]

MEMO_PREFIX = "qed"
B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {c: i for i, c in enumerate(B58_ALPHABET)}

# re.ASCII: \d would otherwise match non-ASCII digits such as "٠".
BOUNTY_ID_RE = re.compile(r"QED-[0-9]{3}", re.ASCII)
SHA256_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)


def b58encode(data: bytes) -> str:
    """Bitcoin-alphabet base58 (what Solana uses for addresses and signatures)."""
    n = int.from_bytes(data, "big")
    out = []
    while n:
        n, r = divmod(n, 58)
        out.append(B58_ALPHABET[r])
    pad = len(data) - len(data.lstrip(b"\0"))
    return "1" * pad + "".join(reversed(out))


def b58decode(s: str) -> bytes | None:
    """Decode base58; None if `s` is not a str or has a character outside the alphabet."""
    if not isinstance(s, str) or not s:
        return None
    n = 0
    for c in s:
        v = _B58_INDEX.get(c)
        if v is None:
            return None
        n = n * 58 + v
    pad = len(s) - len(s.lstrip("1"))
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\0" * pad + body


def _decodes_to(s: str, size: int, max_len: int) -> bool:
    if not isinstance(s, str) or not 1 <= len(s) <= max_len:
        return False
    raw = b58decode(s)
    return raw is not None and len(raw) == size


def is_valid_pubkey(s: str) -> bool:
    """True if `s` is base58 decoding to exactly 32 bytes (on-curve or not: PDAs are valid payees)."""
    return _decodes_to(s, 32, 44)


def is_valid_signature(s: str) -> bool:
    """True if `s` is base58 decoding to exactly 64 bytes (a transaction signature)."""
    return _decodes_to(s, 64, 88)


def build_memo(bounty_id: str, payee: str, archive_sha256: str) -> str:
    """Return the exact memo text `qed:<bounty_id>:<payee>:<sha256 lowercase>`.

    Raises ValueError on malformed input, so a built memo always passes parse_memo.
    """
    if not isinstance(bounty_id, str) or not BOUNTY_ID_RE.fullmatch(bounty_id):
        raise ValueError(f"bad bounty id {bounty_id!r}: expected QED-NNN")
    if not is_valid_pubkey(payee):
        raise ValueError(f"bad payee {payee!r}: expected a base58 Solana address")
    sha = archive_sha256.lower() if isinstance(archive_sha256, str) else ""
    if not SHA256_RE.fullmatch(sha):
        raise ValueError("bad archive sha256: expected 64 hex characters")
    return f"{MEMO_PREFIX}:{bounty_id}:{payee}:{sha}"


def parse_memo(s: str) -> dict | None:
    """Parse a commit memo. Returns {"bounty_id","payee","archive_sha256"} or None if malformed.

    Strict: exactly four ':'-separated parts, prefix "qed", bounty id QED-NNN,
    a valid base58 pubkey, and a lowercase 64-char hex sha256. No surrounding whitespace.
    """
    if not isinstance(s, str):
        return None
    parts = s.split(":")
    if len(parts) != 4:
        return None
    prefix, bounty_id, payee, sha = parts
    if prefix != MEMO_PREFIX:
        return None
    if not BOUNTY_ID_RE.fullmatch(bounty_id):
        return None
    if not is_valid_pubkey(payee):
        return None
    if not SHA256_RE.fullmatch(sha):
        return None
    return {"bounty_id": bounty_id, "payee": payee, "archive_sha256": sha}
