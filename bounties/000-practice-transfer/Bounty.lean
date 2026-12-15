/-
  QED-000 — practice: a transfer never creates money
  PRACTICE BOUNTY · NO REWARD · THE SOLUTION IS PUBLIC
  Two wallets, Alice and Bob. `transfer w amt` moves `amt` from Alice to Bob
  if Alice has enough; otherwise nothing happens.
  Prove that a transfer never changes the total: Alice + Bob stays the same.
-/
namespace Bounty

structure Wallets where
  alice : Nat
  bob   : Nat

def transfer (w : Wallets) (amt : Nat) : Wallets :=
  if amt ≤ w.alice then { alice := w.alice - amt, bob := w.bob + amt } else w

def Target : Prop :=
  ∀ (w : Wallets) (amt : Nat),
    (transfer w amt).alice + (transfer w amt).bob = w.alice + w.bob

end Bounty
