import Std

namespace Makoto.Proposal

/-- A durable identity covers the original payload and its authenticated header.
    Rows contain the manifest and the ordered availability shares for this value. -/
inductive Slot (Value Rows Signature : Type) where
  | installed
  | original (value : Value)
  | reserved (value : Value)
  | retained (value : Value) (rows : Rows)
  | signed (value : Value) (rows : Rows) (signature : Signature)

variable {Value Rows Signature : Type}

inductive Step (eligible : Value → Prop) (current : Value → Prop)
    (available : Rows → Value → Prop) :
    Slot Value Rows Signature → Option (Value × Rows × Signature) → Slot Value Rows Signature → Prop where
  | crash (slot) : Step eligible current available slot none slot
  | body (v) (h : eligible v) : Step eligible current available .installed none (.original v)
  | reserve (v) : Step eligible current available (.original v) none (.reserved v)
  | rows (v r) (h : available r v) :
      Step eligible current available (.reserved v) none (.retained v r)
  | capture (v r sig) (h : current v) :
      Step eligible current available (.retained v r) none (.signed v r sig)
  | publish (v r sig) :
      Step eligible current available (.signed v r sig) (some (v,r,sig)) (.signed v r sig)

inductive Trace (eligible current : Value → Prop) (available : Rows → Value → Prop) :
    Slot Value Rows Signature → List (Value × Rows × Signature) → Slot Value Rows Signature → Prop where
  | empty (s) : Trace eligible current available s [] s
  | silent : Step eligible current available a none b → Trace eligible current available b xs c →
      Trace eligible current available a xs c
  | sent : Step eligible current available a (some x) b → Trace eligible current available b xs c →
      Trace eligible current available a (x :: xs) c

theorem persisted {e c : Value → Prop} {a : Rows → Value → Prop} {s t outputs v r sig}
    (h : @Trace Value Rows Signature e c a s outputs t) (start : s = .signed v r sig) :
    t = .signed v r sig ∧ ∀ x ∈ outputs, x = (v,r,sig) := by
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

theorem releaseNeedsFullStore {e c : Value → Prop} {a : Rows → Value → Prop} {s t x}
    (h : @Step Value Rows Signature e c a s (some x) t) :
    s = .signed x.1 x.2.1 x.2.2 ∧ t = s := by
  cases h
  exact ⟨rfl,rfl⟩

theorem reservationKeepsOriginal {e c : Value → Prop} {a : Rows → Value → Prop} {s t outputs v}
    (h : @Trace Value Rows Signature e c a s outputs t)
    (start : s = .reserved v ∨ (∃ r, s = .retained v r) ∨ (∃ r sig, s = .signed v r sig)) :
    (t = .reserved v ∨ (∃ r, t = .retained v r) ∨ (∃ r sig, t = .signed v r sig))
    ∧ ∀ x ∈ outputs, x.1 = v := by
  induction h with
  | empty => exact ⟨start, by simp⟩
  | silent step tail ih =>
    apply ih
    rcases start with h | ⟨r,h⟩ | ⟨r,sig,h⟩ <;> subst_vars <;> cases step
    · exact Or.inl rfl
    · exact Or.inr (Or.inl ⟨_,rfl⟩)
    · exact Or.inr (Or.inl ⟨_,rfl⟩)
    · exact Or.inr (Or.inr ⟨_,_,rfl⟩)
    · exact Or.inr (Or.inr ⟨_,_,rfl⟩)
  | sent step tail ih =>
    cases step
    rcases start with h | ⟨r,h⟩ | ⟨r,sig,h⟩ <;> cases h
    obtain ⟨last, rest⟩ := persisted tail rfl
    exact ⟨Or.inr (Or.inr ⟨_,_,last⟩), by
      intro x hx
      rcases List.mem_cons.mp hx with eq | mem
      · cases eq; rfl
      · rw [rest _ mem]⟩

end Makoto.Proposal
