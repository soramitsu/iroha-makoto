import Std

namespace IdleDeadline

/-- The replayed opening has an authenticated scheduled payload retry interval and
    the local idle Core's stage-zero delays. A retained timeout uses the first
    rebroadcast deadline. Durations and host readings are nonnegative milliseconds. -/
structure Policy where
  retry : Nat
  build : Nat
  base : Nat
  rebroadcast : Nat

def interval (p : Policy) (retained : Bool) : Nat :=
  if retained then p.rebroadcast else min (2^64 - 1) (p.retry + p.build + p.base)

/-- Generation identifies the complete current height and its installed WAL state.
    The caller rechecks the archive and those original bytes under the local signing guard. -/
structure Timer (Generation : Type) where
  generation : Generation
  entered : Nat
  retained : Bool

def ready {Gen : Type} (p : Policy) (t : Timer Gen) (observed : Nat) : Prop :=
  t.entered ≤ observed ∧ interval p t.retained ≤ observed - t.entered

def releases {Gen : Type} (p : Policy) (t : Timer Gen) (current : Gen) (openHeight : Bool)
    (observed : Nat) : Prop :=
  ready p t observed ∧ t.generation = current ∧ openHeight = true

theorem elapsedBoundary {Gen : Type} (p : Policy) (t : Timer Gen) (now : Nat) :
    ready p t now ↔ t.entered + interval p t.retained ≤ now := by
  unfold ready
  omega

theorem restartDelays {Gen : Type} (p : Policy) (t : Timer Gen) (restart now : Nat)
    (h : restart > t.entered) (expired : now = t.entered + interval p t.retained) :
    ¬ ready p {t with entered := restart} now := by
  rw [elapsedBoundary]
  simp only at *
  omega

theorem unchangedAtEquality {Gen : Type} (p : Policy) (t : Timer Gen) :
    releases p t t.generation true (t.entered + interval p t.retained) := by
  exact ⟨(elapsedBoundary _ _ _).2 (Nat.le_refl _), rfl, rfl⟩

theorem newHeightOrRecord {Gen : Type} (p : Policy) (t : Timer Gen) (g : Gen)
    (openHeight : Bool) (now : Nat) (changed : t.generation ≠ g ∨ openHeight = false) :
    ¬ releases p t g openHeight now := by
  rintro ⟨_, same, openNow⟩
  rcases changed with stale | closed
  · exact stale same
  · simp_all

end IdleDeadline
