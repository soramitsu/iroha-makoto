import Std

namespace Makoto.HeightAdvance

/-- Per-key durable generations. The prior cert is the exact retained certificate,
    including the particular signer set and aggregate signature chosen for the slot. -/
inductive Record (V C S : Type) where
  | installed (height : Nat)
  | reserved (height : Nat) (value : V) (parent : C)
  | signed (height : Nat) (value : V) (parent : C) (share : S)
  | locked (height : Nat) (value : V) (parent : C) (share : S) (lock : C)

def Record.height : Record V C S → Nat
  | .installed h | .reserved h .. | .signed h .. | .locked h .. => h

def Record.slot : Record V C S → Option (V × C)
  | .installed _ => none
  | .reserved _ v c | .signed _ v c _ | .locked _ v c _ _ => some (v, c)

/-- The admission premise belongs to the trusted immutable worker cut and the
    verified installed record. A first signing result only survives after capture. -/
inductive Step (admitted : Record V C S → Nat → V → C → Prop) :
    Record V C S → Record V C S → Prop where
  | interrupt (r) : Step admitted r r
  | advance (r h v c) (_ : r.height < h) (_ : admitted r h v c) :
      Step admitted r (.reserved h v c)
  | capture (h v c s) : Step admitted (.reserved h v c) (.signed h v c s)
  | lock (h v c s q) : Step admitted (.signed h v c s) (.locked h v c s q)

inductive Trace (admitted : Record V C S → Nat → V → C → Prop) :
    Record V C S → Record V C S → Prop where
  | same (r) : Trace admitted r r
  | next {r m z} : Step admitted r m → Trace admitted m z → Trace admitted r z

theorem heightMonotone {a : Record V C S → Nat → V → C → Prop} {r z}
    (run : Trace a r z) : r.height ≤ z.height := by
  induction run with
  | same => exact Nat.le_refl _
  | next step _ ih =>
    apply Nat.le_trans _ ih
    cases step with
    | interrupt => exact Nat.le_refl _
    | advance _ _ _ _ earlier _ => exact Nat.le_of_lt earlier
    | capture => exact Nat.le_refl _
    | lock => exact Nat.le_refl _

theorem sameHeightRetainsSlot {a : Record V C S → Nat → V → C → Prop} {r z}
    (run : Trace a r z) (height : r.height = z.height) : z.slot = r.slot := by
  induction run with
  | same => rfl
  | @next r m z step later ih =>
    have bound := heightMonotone later
    cases step with
    | interrupt => exact ih height
    | advance _ _ _ _ earlier _ =>
      rw [← height] at bound
      exact False.elim ((Nat.not_le_of_gt earlier) bound)
    | capture => exact ih height
    | lock => exact ih height

/-- Observable participation in the authenticated ordered history for one fixed
    public key, after resolving its seat in the committee of each cut. -/
structure Observed where
  height : Nat
  authored : Bool
  committed : Bool

def observedFloor : List Observed → Nat
  | [] => 0
  | x :: xs =>
    if x.authored || x.committed then max x.height (observedFloor xs) else observedFloor xs

theorem floorBound (xs : List Observed) (recorded : Nat) :
    observedFloor xs ≤ recorded ↔
      ∀ x ∈ xs, (x.authored = true ∨ x.committed = true) → x.height ≤ recorded := by
  induction xs with
  | nil => simp [observedFloor]
  | cons x xs ih =>
    cases ha : x.authored <;> cases hc : x.committed <;>
      simp [observedFloor, ha, hc, ih, Nat.max_le]

end Makoto.HeightAdvance
