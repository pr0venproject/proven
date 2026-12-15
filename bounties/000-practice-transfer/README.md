# QED-000 — Practice: a transfer never creates money

Practice bounty — no reward, public solution. A transfer between two wallets never changes their total.

- Practice bounty: no reward, and the solution is public.
- Kind: model-level — the proof is about the Lean model in `Bounty.lean`, not about deployed bytecode.
- Lean 4.34.0, core library only (no Mathlib).
- Statement sha256: `18652e71061922360cfeaad36f68ab4d4863226aec74e798fa3360e949739557`

## How to solve
Write `Solution.lean`:

```lean
import Bounty
theorem Solution.target : Bounty.Target := by
  ...
```

Helper lemmas and definitions are fine. Forbidden in your code: `sorry`, `admit`, `axiom`, `native_decide`, `unsafe`, `implemented_by`, `extern`, `opaque`, `#eval`, `#exit`, `run_cmd`, `run_tac`, `run_elab`, `run_meta`, `elab`, `elab_rules`, `macro`, `macro_rules`, `syntax`, `declare_syntax_cat`, `binder_predicate`, `notation`, `infix`, `infixl`, `infixr`, `prefix`, `postfix`, `initialize`, `builtin_initialize`, `debug.`, `skipKernelTC`, `@[csimp`, `set_option trace`.
Comments are ignored; strings count as code. (A file that uses `«»` names, raw or interpolated strings or the
character `'"'` is checked whole, comments included.)
Only the axioms `propext`, `Classical.choice` and `Quot.sound` may appear.

## How to submit
Open this bounty on the site, paste your payout wallet and copy the four commands. It runs through the real checker; there is no reward.
