import Bounty
open Bounty

theorem Solution.target : ∀ w : Wallets, w.alice + w.bob = w.bob + w.alice := by
  intro w
  omega
