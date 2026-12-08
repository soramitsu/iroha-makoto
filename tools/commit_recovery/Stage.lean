import Std

namespace Makoto.CommitRecovery

/-- Rust Core::restore_round sets the stage to at least one when a retained lock
    contains a set-B seat. Set B is the complement of set A in the round. -/
def restoredStage (inSetA : Nat → Bool) (signers : List Nat) (previous : Nat) : Nat :=
  if signers.any (fun seat => !(inSetA seat)) then max previous 1 else previous

/-- The candidate accepts a lock only when the local seat is included. For any
    topology and prior stage, that is sufficient for Rust's try_commit stage
    gate. Other recovery predicates (record, lock, timeout and execution) are
    verified separately. -/
theorem localSignerMeetsStage (inSetA : Nat → Bool) (signers : List Nat)
    (seat previous : Nat) (included : seat ∈ signers) :
    inSetA seat = true ∨ 1 ≤ restoredStage inSetA signers previous := by
  by_cases active : inSetA seat = true
  · exact Or.inl active
  · right
    have standby : inSetA seat = false := Bool.eq_false_iff.mpr active
    have seen : signers.any (fun index => !(inSetA index)) = true :=
      List.any_eq_true.mpr ⟨seat, included, by simp [standby]⟩
    simp [restoredStage, seen]
    exact Nat.le_max_right _ _

end Makoto.CommitRecovery
