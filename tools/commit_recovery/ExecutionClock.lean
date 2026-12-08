import Std

namespace ExecutionClock

/-- A witness in the native worker comes from this key's verified successful
    Prepare, or from a verified quorum for one original Core subject. -/
inductive Authority (Result : Type) where
  | cold
  | retained (expected : Result)
  | certified (expected : Result)

def permitted (created drift : Nat) (clock : Option Nat) : Bool :=
  match clock with
  | none => false
  | some now => decide (created ≤ now + drift)

def accepted [DecidableEq R] (floor created drift : Nat) (clock : Option Nat)
    (evidence : Authority R) (result : R) : Bool :=
  decide (floor ≤ created) &&
    match evidence with
    | .cold => permitted created drift clock
    | .retained r | .certified r => decide (r = result)

theorem firstNeedsClock [DecidableEq R] (result : R) (floor created drift : Nat)
    (clock : Option Nat) (h : accepted floor created drift clock .cold result = true) :
    floor ≤ created ∧ ∃ now, clock = some now ∧ created ≤ now + drift := by
  cases clock <;> simp_all [accepted, permitted]

theorem exactBoundary [DecidableEq R] (result : R) (floor now drift : Nat)
    (h : floor ≤ now + drift) :
    accepted floor (now + drift) drift (some now) .cold result = true := by
  simp [accepted, permitted, h]

theorem deterministicFloorFirst [DecidableEq R] (result : R) (floor created drift : Nat)
    (clock : Option Nat) (evidence : Authority R) (h : created < floor) :
    accepted floor created drift clock evidence result = false := by
  simp [accepted, Nat.not_le.mpr h]

theorem certifiedReplaysOnlyOriginal [DecidableEq R] (expected actual : R)
    (floor created drift : Nat) (clock : Option Nat) (h : floor ≤ created) :
    accepted floor created drift clock (.certified expected) actual = true ↔ expected = actual := by
  simp [accepted, h]

theorem retainedReplaysOnlyOriginal [DecidableEq R] (expected actual : R)
    (floor created drift : Nat) (clock : Option Nat) (h : floor ≤ created) :
    accepted floor created drift clock (.retained expected) actual = true ↔ expected = actual := by
  simp [accepted, h]

end ExecutionClock
