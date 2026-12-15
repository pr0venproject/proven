import Bounty
open Bounty

theorem Solution.target : Bounty.Target := by
  intro w amt
  unfold transfer
  split
  · simp only
    omega
  · rfl
