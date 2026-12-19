import Std

namespace FirstTimeout

/-- A generation records the evidence retained by the physical signer. -/
inductive Generation (Value : Type) where
  | genesis
  | timed
  | reserved (localTimeout : Bool) (value : Value)
  | signed (localTimeout : Bool) (value : Value)
  | locked (localTimeout : Bool) (value : Value)

inductive Release (Value : Type) where
  | timeout
  | prepare (value : Value)
  | commit (value : Value)

/-- Observed reports are distinct, authenticated other seats. The TC predicate
    binds the preceding round, exact worker value and election. -/
inductive Step {Value : Type} (reports faults quorum : Nat) (reported : Bool)
    (verified fresh pqc : Value → Prop) :
    Generation Value → Option (Release Value) → Generation Value → Prop where
  | reserveTimeout : faults < reports → reports < quorum →
      Step reports faults quorum reported verified fresh pqc .genesis none .timed
  | sendTimeout : Step reports faults quorum reported verified fresh pqc .timed (some .timeout) .timed
  | enterAfter : verified v → Step reports faults quorum reported verified fresh pqc
      .timed none (.reserved true v)
  | enterWithout : reported = false → verified v → Step reports faults quorum reported verified fresh pqc
      .genesis none (.reserved false v)
  | sign : fresh v → Step reports faults quorum reported verified fresh pqc
      (.reserved t v) none (.signed t v)
  | prepare : Step reports faults quorum reported verified fresh pqc
      (.signed t v) (some (.prepare v)) (.signed t v)
  | lock : pqc v → Step reports faults quorum reported verified fresh pqc
      (.signed t v) none (.locked t v)
  | commit : Step reports faults quorum reported verified fresh pqc
      (.locked t v) (some (.commit v)) (.locked t v)
  | restart : Step reports faults quorum reported verified fresh pqc s none s

theorem releaseRequiresInstalled {V : Type} {r f q : Nat} {reported : Bool}
    {checked fresh pqc : V → Prop} {s t event}
    (h : Step r f q reported checked fresh pqc s (some event) t) :
    t = s ∧ match event with
      | .timeout => s = .timed
      | .prepare v => ∃ retainedBit, s = .signed retainedBit v
      | .commit v => ∃ retainedBit, s = .locked retainedBit v := by
  cases h <;> simp

def retained {V : Type} (s : Generation V) : Bool :=
  match s with
  | .genesis => false
  | .timed => true
  | .reserved b _ | .signed b _ | .locked b _ => b

theorem timeoutSurvivesStep {V : Type} {r f q : Nat} {report : Bool}
    {check fresh qc : V → Prop} {s t event}
    (h : Step r f q report check fresh qc s event t) (hs : retained s = true) :
    retained t = true := by
  cases h <;> simp_all [retained]

theorem cannotForgetOwnReport {V : Type} {r f q : Nat} {check fresh qc : V → Prop}
    {s : Generation V} {v : V} (h : Step r f q true check fresh qc s none (.reserved false v)) :
    s = .reserved false v := by
  cases h <;> simp_all

theorem timeoutNeedsEnoughReports {V : Type} {r f q : Nat} {report : Bool}
    {check fresh qc : V → Prop} (h : Step r f q report check fresh qc .genesis none .timed) :
    f + 1 ≤ r ∧ r < q := by
  cases h
  omega

/-- A fresh selection contains the complete preceding certificate and the header hash.
    Different certificate encodings can legitimately authorize the same block hash. -/
def selection {V : Type} (s : Generation V) : Option (Bool × V) :=
  match s with
  | .genesis | .timed => none
  | .reserved b v | .signed b v | .locked b v => some (b, v)

theorem keepsSelection {V : Type} {r f q : Nat} {report : Bool}
    {check fresh qc : V → Prop} {s t event selectionValue}
    (h : Step r f q report check fresh qc s event t)
    (hs : selection s = some selectionValue) : selection t = some selectionValue := by
  cases h <;> simp_all [selection]

inductive Reach {V : Type} (step : Generation V → Option (Release V) → Generation V → Prop) :
    Generation V → Generation V → Prop where
  | start s : Reach step s s
  | advance : Reach step s m → step m e t → Reach step s t

theorem fallbackReservationCannotChange {Certificate Block : Type} {r f q : Nat} {report : Bool}
    {check fresh qc : Certificate × Block → Prop} {s : Generation (Certificate × Block)}
    {tc : Certificate} {block : Block} {ownTimeout : Bool}
    (h : Reach (Step r f q report check fresh qc) (.reserved ownTimeout (tc, block)) s) :
    selection s = some (ownTimeout, (tc, block)) := by
  generalize hs : Generation.reserved ownTimeout (tc, block) = opening at h
  induction h with
  | start => cases hs; rfl
  | advance _ step ih => exact keepsSelection step ih

end FirstTimeout
