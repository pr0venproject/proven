import Bounty
open Bounty

theorem traced : Bounty.Target := by
  trace_state
  intro w amt
  trace_state
  unfold transfer
  trace_state
  split
  · trace_state
    simp only
    trace_state
    omega
  · trace_state
    rfl
