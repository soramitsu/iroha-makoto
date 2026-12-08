import Std

namespace Makoto.FirstPrepare

/-- The current canonical file of one installed slot. Each publish atomically chooses
    one entire generation. A crash can leave the old generation (the identity step)
    or the new one. The stage filename never grants signing authority. -/
inductive Record (Value Signature : Type) where
  | fresh
  | reserved (value : Value)
  | signed (value : Value) (signature : Signature)
  deriving DecidableEq

variable {Value Signature : Type}

/-- Return a vote only after an authenticated signed generation is durable. The
    fresh signer must have its worker's current admission. Once signed, an identical
    replay reads the original signature without an additional signing request. -/
inductive Step {Value Signature : Type} : Record Value Signature → Option (Value × Signature) → Record Value Signature → Prop where
  | interrupted (s) : Step s none s
  | reserve (v) : Step .fresh none (.reserved v)
  | capture (v sig) (admitted : Bool) (_ : admitted = true) :
      Step (.reserved v) none (.signed v sig)
  | release (v sig) : Step (.signed v sig) (some (v, sig)) (.signed v sig)

inductive Trace {Value Signature : Type} : Record Value Signature → List (Value × Signature) → Record Value Signature → Prop where
  | empty (s) : Trace s [] s
  | silent : Step a none b → Trace b outputs c → Trace a outputs c
  | sent : Step a (some vote) b → Trace b outputs c → Trace a (vote :: outputs) c

/-- A durable successful vote survives any sequence of retries or process restarts.
    Every emitted pair is the same value and original signature. -/
theorem signedTrace {s e : Record Value Signature} {outputs} (h : Trace s outputs e)
    {v sig} (start : s = .signed v sig) :
    e = .signed v sig ∧ ∀ x ∈ outputs, x = (v, sig) := by
  induction h with
  | empty => exact ⟨start, by simp⟩
  | silent step _ ih =>
    subst_vars
    cases step
    exact ih rfl
  | sent step _ ih =>
    subst_vars
    cases step
    obtain ⟨last, rest⟩ := ih rfl
    exact ⟨last, by simpa using rest⟩

/-- Once a vote is released, it is already durable and every subsequent release
    at that slot agrees in both components, independent of where a crash falls. -/
theorem releaseAgreesAcrossRestarts {a b e : Record Value Signature} {vote outputs}
    (release : Step a (some vote) b) (later : Trace b outputs e) :
    e = .signed vote.1 vote.2 ∧ ∀ x ∈ outputs, x = vote := by
  cases release
  exact signedTrace later rfl

/-- The physical unsigned reservation cannot change to a different value. -/
theorem reservationBinds {s e : Record Value Signature} {outputs} (h : Trace s outputs e)
    {v} (start : s = .reserved v) :
    e = .reserved v ∨ ∃ sig, e = .signed v sig := by
  induction h with
  | empty => exact Or.inl start
  | silent step tail ih =>
    subst_vars
    cases step with
    | interrupted => exact ih rfl
    | capture => exact Or.inr ⟨_, (signedTrace tail rfl).1⟩
  | sent step _ _ =>
    subst_vars
    cases step

end Makoto.FirstPrepare
