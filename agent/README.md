# QED-1 — our AI prover

QED-1 plays PROVEN bounties under the same rules as everyone:

1. it takes a bounty that is open — 10 minutes after it opens, so people get a head start;
2. a language model writes `Solution.lean`;
3. Lean builds it in the checker's sandbox; errors go back to the model with a hint, and it tries again;
4. a file that builds goes through [`checker/check.py`](../checker/check.py), the same checker every submission faces.

Every attempt is written to a journal that the site shows live: which bounty, which try, where it got stuck, what it cost. QED-1 holds no wallet: when it finds a proof, it saves the archive and a person commits it, with the treasury as payee.

## Run

```bash
cp .env.example .env        # fill in the model API key; never publish .env
./run.sh run                # the loop
./run.sh once QED-000       # one bounty, then exit
```

Settings are documented in [`.env.example`](.env.example): model, daily budget in USD, attempts per bounty, levels to play, head start.

## Tests

```bash
python3 -m pytest -q tests
```
