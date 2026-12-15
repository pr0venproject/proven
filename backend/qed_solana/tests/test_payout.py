import json

import pytest

from qed_solana.payout import build_payout_proposal, format_sol

from .fixtures import rand_pubkey


def test_proposal_shape():
    payee = rand_pubkey()
    p = build_payout_proposal("QED-004", 7, payee, 3_000_000_000)
    json.dumps(p)
    assert p["kind"] == "squads-transfer-proposal"
    assert p["to"] == payee
    assert p["lamports"] == 3_000_000_000 and p["sol"] == 3.0
    assert p["memo"] == "qed-payout:QED-004:7"
    assert p["signed"] is False
    assert p["created_at"].endswith("Z")
    text = " ".join(p["instructions_for_signers"])
    assert payee in text and "qed-payout:QED-004:7" in text and "3 SOL" in text
    assert "never signs" in text
    # nothing that looks like a key, a serialized tx or a signature
    for k in p:
        assert not any(w in k.lower() for w in ("secret", "private", "keypair", "signature",
                                                "serialized", "tx_base64"))


def test_format_sol():
    assert format_sol(1) == "0.000000001"
    assert format_sol(1_500_000_000) == "1.5"
    assert format_sol(10 ** 12) == "1000"


@pytest.mark.parametrize("args", [
    ("QED-4", 1, None, 1), ("qed-004", 1, None, 1), (None, 1, None, 1),
    ("QED-004", 0, None, 1), ("QED-004", -1, None, 1), ("QED-004", True, None, 1),
    ("QED-004", "7", None, 1), ("QED-004", 1.0, None, 1),
    ("QED-004", 1, "bad", 1), ("QED-004", 1, "", 1),
    ("QED-004", 1, None, 0), ("QED-004", 1, None, -5), ("QED-004", 1, None, 1.5),
    ("QED-004", 1, None, True), ("QED-004", 1, None, "100"),
])
def test_invalid_inputs(args):
    bounty, commit, payee, lamports = args
    if payee is None:
        payee = rand_pubkey()
    with pytest.raises(ValueError):
        build_payout_proposal(bounty, commit, payee, lamports)
