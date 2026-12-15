# qed_solana

Solana helpers for PROVEN. This package **signs nothing and sends nothing**, never asks for or stores a private key, and only reads from RPC (`getTransaction`, `getSignaturesForAddress`).

| Module | What it does |
|---|---|
| `memo.py` | `build_memo`, `parse_memo`, `is_valid_pubkey` (base58 → exactly 32 bytes) |
| `rpc.py` | `verify_commit_memo`: the commit transaction exists on chain and carries the expected memo |
| `treasury.py` | `index_treasury`, `transparency_report`: SOL in and out of the treasury |
| `payout.py` | `build_payout_proposal`: an unsigned description of a payout |
| `payout_verify.py` | `verify_payout`: the payout transaction exists on chain and matches the proposal |

## Memo format

```
qed:<bounty_id>:<payee>:<archive_sha256>
```

- `bounty_id`: `QED-` and three digits;
- `payee`: the address that receives the reward (any valid address);
- `archive_sha256`: sha256 of `solution.tar.gz`, 64 lowercase hex (build it deterministically with `qed pack`).

Exactly four parts, no spaces. `parse_memo` returns `None` on anything else.

## Who was first

The commit fixes the order: commits are ranked by the Solana slot of their memo transaction, then by the time the server received them. The archive itself stays private until the reveal, so nobody can copy a proof and commit it ahead of its author.
