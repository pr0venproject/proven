import Bounty
open Bounty

theorem Solution.target : Bounty.Target := by
  intro w amt
  unfold transfer
  omega
