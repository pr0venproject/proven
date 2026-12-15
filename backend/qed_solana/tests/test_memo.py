import hashlib
import os

import pytest

from qed_solana.memo import (b58decode, b58encode, build_memo, is_valid_pubkey,
                             is_valid_signature, parse_memo)

from .fixtures import rand_pubkey

SHA = hashlib.sha256(b"solution").hexdigest()


# ------------------------------------------------------------ pubkeys

@pytest.mark.parametrize("n", range(200))
def test_random_32_byte_keys_are_valid(n):
    raw = os.urandom(32)
    if n % 10 == 0:
        raw = b"\0" * (n % 4) + raw[n % 4:]  # leading zero bytes -> leading '1's
    s = b58encode(raw)
    assert 32 <= len(s) <= 44
    assert b58decode(s) == raw
    assert is_valid_pubkey(s)


@pytest.mark.parametrize("s", [
    "11111111111111111111111111111111",              # system program: 32 zero bytes
    "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr",
    "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo",
    "So11111111111111111111111111111111111111112",
])
def test_known_program_ids_are_valid(s):
    assert is_valid_pubkey(s)


@pytest.mark.parametrize("s", [
    "", None, 123, b"abc",
    b58encode(os.urandom(31)), b58encode(b"\x01" + os.urandom(32)),  # 31 / 33 bytes
    b58encode(os.urandom(64)),                                       # a signature, not a key
    "1111111111111111111111111111111",                               # 31 zero bytes
    "111111111111111111111111111111111",                             # 33 zero bytes
    "0" + rand_pubkey()[1:], "O" + rand_pubkey()[1:],                # chars outside alphabet
    "I" + rand_pubkey()[1:], "l" + rand_pubkey()[1:],
    rand_pubkey() + " ", " " + rand_pubkey(), rand_pubkey() + "\n",
])
def test_invalid_pubkeys(s):
    assert not is_valid_pubkey(s)


def test_signature_validation():
    assert is_valid_signature(b58encode(os.urandom(64)))
    assert not is_valid_signature(rand_pubkey())
    assert not is_valid_signature("not-a-signature")


# ------------------------------------------------------------ build / parse

def test_build_memo_exact_format():
    payee = rand_pubkey()
    assert build_memo("QED-004", payee, SHA) == f"qed:QED-004:{payee}:{SHA}"


def test_build_memo_lowercases_sha():
    payee = rand_pubkey()
    assert build_memo("QED-001", payee, SHA.upper()).endswith(":" + SHA)


@pytest.mark.parametrize("bounty", ["QED-04", "QED-0040", "qed-004", "QED004", "QED-٠٠٤",
                                    "QED-004 ", "", None])
def test_build_memo_rejects_bad_bounty(bounty):
    with pytest.raises(ValueError):
        build_memo(bounty, rand_pubkey(), SHA)


@pytest.mark.parametrize("payee", ["", "abc", "0" * 44, b58encode(os.urandom(33)), None])
def test_build_memo_rejects_bad_payee(payee):
    with pytest.raises(ValueError):
        build_memo("QED-004", payee, SHA)


@pytest.mark.parametrize("sha", [SHA[:-1], SHA + "0", "g" * 64, "", None, " " + SHA[1:]])
def test_build_memo_rejects_bad_sha(sha):
    with pytest.raises(ValueError):
        build_memo("QED-004", rand_pubkey(), sha)


def test_parse_roundtrip():
    payee = rand_pubkey()
    memo = build_memo("QED-123", payee, SHA)
    assert parse_memo(memo) == {"bounty_id": "QED-123", "payee": payee, "archive_sha256": SHA}


def _bad_memos():
    p = rand_pubkey()
    return [
        f"qed:QED-004:{p}",                         # 3 parts
        f"qed:QED-004:{p}:{SHA}:extra",             # 5 parts
        f"QED:QED-004:{p}:{SHA}",                   # wrong prefix case
        f"qedx:QED-004:{p}:{SHA}",
        f"qed:QED-04:{p}:{SHA}",
        f"qed:QED-1234:{p}:{SHA}",
        f"qed:qed-004:{p}:{SHA}",
        f"qed:QED-004:{p}:{SHA.upper()}",           # sha must be lowercase
        f"qed:QED-004:{p}:{SHA[:63]}",
        f"qed:QED-004:{p[:-2]}:{SHA}",              # truncated pubkey
        f"qed:QED-004:0{p[1:]}:{SHA}",              # '0' is not base58
        f"qed:QED-004:{p}:{SHA}\n",                 # trailing newline
        f" qed:QED-004:{p}:{SHA}",
        f"qed:QED-004::{SHA}",
        "", None, 42,
    ]


@pytest.mark.parametrize("memo", _bad_memos())
def test_parse_rejects_malformed(memo):
    assert parse_memo(memo) is None
