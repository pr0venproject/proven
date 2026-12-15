# Security

The checker is the heart of PROVEN: if it accepts a proof that does not really prove the statement, someone gets paid for nothing. We take reports about it seriously.

**Please report privately first**: DM [@Provendotfun](https://x.com/Provendotfun) on X with a short description. Do not post a working exploit publicly before we have fixed it.

In scope:

- a submission the checker accepts although it does not prove `Bounty.Target` (forbidden tokens slipping through, extra axioms, tricks with imports, notation or the build);
- escaping the sandbox during a check, or reading anything outside the job's directory;
- taking someone else's place: front-running a commit, replaying a memo, getting a reveal accepted for another commit;
- the API leaking a proof before it is published.

The backend holds no treasury keys and sends no transactions, so it cannot move funds. Payouts are signed by hand and verified on chain.
