import Std

namespace Makoto.CommitLock

/-- The state of a single active H2/view-zero seat after its successful Prepare.
    The checkpoint keeps the exact signed Prepare and adds one authenticated lock. -/
inductive Record (Value Evidence : Type) where
  | prepared (value : Value)
  | locked (value : Value) (certificate : Evidence)

variable {Value Evidence : Type}

/-- Viewed at the atomic publication boundary, interruption either keeps the
    current generation or observes a completely installed new one. Emission
    occurs only after synchronizing the directory containing the new generation. -/
inductive Step (valid : Evidence → Value → Prop) :
    Record Value Evidence → Option Value → Record Value Evidence → Prop where
  | interrupted (s) : Step valid s none s
  | install (v qc) (_ : valid qc v) : Step valid (.prepared v) none (.locked v qc)
  | commit (v qc) (_ : valid qc v) : Step valid (.locked v qc) (some v) (.locked v qc)

inductive Trace (valid : Evidence → Value → Prop) :
    Record Value Evidence → List Value → Record Value Evidence → Prop where
  | empty (s) : Trace valid s [] s
  | silent : Step valid a none b → Trace valid b vs c → Trace valid a vs c
  | sent : Step valid a (some v) b → Trace valid b vs c → Trace valid a (v :: vs) c

/-- Neither a second certificate nor a restart can replace an already installed
    lock. Every emitted Commit, through any sequence of retries, retains its value. -/
theorem retained {valid : Evidence → Value → Prop} {s e values v qc}
    (h : Trace valid s values e) (opened : s = .locked v qc) :
    e = .locked v qc ∧ ∀ x ∈ values, x = v := by
  induction h with
  | empty => exact ⟨opened, by simp⟩
  | silent step _ ih =>
    subst_vars
    cases step
    exact ih rfl
  | sent step _ ih =>
    subst_vars
    cases step
    obtain ⟨last, others⟩ := ih rfl
    exact ⟨last, by simpa using others⟩

/-- The first release and all later releases share one originally authenticated lock. -/
theorem committed {valid : Evidence → Value → Prop} {s next final v values}
    (emitted : Step valid s (some v) next) (later : Trace valid next values final) :
    ∃ qc, valid qc v ∧ final = .locked v qc ∧ ∀ x ∈ values, x = v := by
  cases emitted with
  | commit _ qc proof => exact ⟨qc, proof, retained later rfl⟩

end Makoto.CommitLock
