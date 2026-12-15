# PROVEN backend

FastAPI service: bounty catalog, commit → reveal, a check queue that runs [`checker/check.py`](../checker/check.py), ed25519-signed verdicts, winner selection, Arena rounds and leaderboard, the live feed, and unsigned payout proposals.

It **never holds treasury keys and never sends transactions.** It only reads the chain: to confirm a commit memo, and to confirm a payout that was signed by hand.

## Run locally

```bash
pip install -r requirements.txt
QED_DEV_SKIP_CHAIN=1 QED_ADMIN_TOKEN=secret uvicorn app.main:create_app --factory --port 8000
```

`QED_DEV_SKIP_CHAIN=1` treats every commit as confirmed on chain — for development only.

## Settings (environment)

| Variable | Default | Meaning |
|---|---|---|
| `QED_BOUNTIES_DIR` | `../bounties` | bounty folders (`<slug>/bounty.json`, `Bounty.lean`) |
| `QED_CHECKER` | `../checker/check.py` | the checker, run as a subprocess |
| `QED_DATA_DIR` | `backend/data` | SQLite, archives, the checker's signing key |
| `QED_RPC_URL` | — | Solana RPC, read-only |
| `QED_DEV_SKIP_CHAIN` | — | exactly `1`: skip on-chain checks (development) |
| `QED_ADMIN_TOKEN` | — | bearer token for `/api/admin/*`; unset means the admin API is off |
| `QED_TREASURY_VAULT` | — | treasury address; `mark-paid` verifies the payout transaction against it |
| `QED_CHECK_MEM_MB` | `8192` | resident memory limit for one check |
| `QED_COMMIT_RATE_PER_HOUR` | `10` | commits per payee per hour |
| `QED_MAX_ARCHIVE_BYTES` | `2097152` | largest archive accepted at reveal |

## Main endpoints

| Endpoint | |
|---|---|
| `GET /api/bounties`, `GET /api/bounties/{id}` | catalog; one bounty with its `Bounty.lean` source and rules |
| `POST /api/commits` | register a commit: bounty, payee, archive sha256, memo transaction signature |
| `POST /api/commits/{id}/reveal` | upload the archive (multipart `archive`) |
| `GET /api/commits/{id}` | state and verdict |
| `GET /api/verdicts` | signed verdicts |
| `GET /api/arena`, `GET /api/arena/leaderboard` | rounds, places, leaderboard |
| `GET /api/feed`, `GET /api/stats`, `GET /api/attempts` | live feed and counters |
| `GET /api/agent` | QED-1's public journal |

## Tests

```bash
python3 -m pytest                                   # API, end to end with the real checker (needs Lean 4.34.0, LEAN_HOME)
python3 -m pytest cli/tests mcp/tests qed_solana/tests
```
