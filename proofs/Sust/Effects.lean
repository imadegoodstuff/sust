import Sust.Fold
import Sust.Protocol

namespace Sust

/-- Even a self-transfer needs permission and funds. A distinct destination
    is credited exactly once and every unrelated token account is unchanged. -/
theorem token_exact {e r : Env} {a b n : Nat} (h : moveTokens e a b n = .ok r) :
    e.permits a b = true ∧ n ≤ (e.tokens a).val ∧
    r.balance = e.balance ∧ r.paid = e.paid ∧
    (a = b → r = e) ∧
    (a ≠ b → (r.tokens a).val + n = (e.tokens a).val ∧
      (r.tokens b).val = (e.tokens b).val + n) ∧
    ∀ c, c ≠ a → c ≠ b → r.tokens c = e.tokens c := by
  unfold moveTokens at h
  split at h
  · rename_i hok
    simp at hok
    refine ⟨hok.1, hok.2, ?_⟩
    split at h
    · rename_i heq
      cases h
      exact ⟨rfl, rfl, fun _ => rfl, fun ne => False.elim (ne heq), fun _ _ _ => rfl⟩
    · rename_i hne
      split at h
      · cases h
        refine ⟨rfl, rfl, fun eq => False.elim (hne eq), fun _ => ?_, ?_⟩
        · simp [Ne.symm hne, Nat.sub_add_cancel hok.2]
        · intro c hca hcb
          simp only [if_neg hca, if_neg hcb]
      · cases h
  · cases h

def Payments (e r : Env) : Prop :=
  ∃ added : List (Nat × Nat), r.paid = added ++ e.paid ∧
    r.balance + (added.map Prod.snd).sum = e.balance

theorem Payments.refl (e : Env) : Payments e e := ⟨[], rfl, by simp⟩

theorem Payments.trans {e m r : Env} (a : Payments e m) (b : Payments m r) :
    Payments e r := by
  obtain ⟨xs, hx, bx⟩ := a
  obtain ⟨ys, hy, bys⟩ := b
  exact ⟨ys ++ xs, by simp [hy, hx], by simp [← Nat.add_assoc, bys, bx]⟩

/-- Compositional SOL conservation, including sequences and conditionals. -/
theorem exec_payments (s : Stmt) {e r : Env} (h : exec e s = .ok r) :
    Payments e r := by
  induction s generalizing e r with
  | skip => simp [exec] at h; subst r; exact .refl _
  | seq a b ia ib =>
    simp only [exec] at h
    split at h
    · rename_i m hm; exact (ia hm).trans (ib h)
    · cases h
  | ite c a b ia ib =>
    simp only [exec] at h
    split at h
    · exact ia h
    · exact ib h
    · cases h
    · cases h
  | let_ | set | require =>
    simp only [exec] at h
    split at h <;> cases h
    exact ⟨[], rfl, by simp⟩
  | transfer to amount =>
    obtain ⟨a, n, hp, hn, hb⟩ := transfer_exact e r to amount h
    exact ⟨[(a,n)], hp, by simp [hb, Nat.sub_add_cancel hn]⟩
  | transferToken =>
    simp only [exec] at h
    split at h <;> try contradiction
    obtain ⟨_, _, hb, hp, _⟩ := token_exact h
    exact ⟨[], hp, by simp [hb]⟩

namespace Protocol

variable {Sig Call : Type}

/-- Signer facts come from the transaction environment. -/
structure Access where
  authoritySigned : Bool
  hybrid : Bool
  coSigned : Bool

def Access.allowed (g : Access) : Bool :=
  g.authoritySigned && (!g.hybrid || g.coSigned)

/-- Atomic execution: a refusal or body error exposes neither staged nonce
    changes nor a partially updated environment. The caller supplies the
    body and environment decoded from the call. -/
def transact (P : Params Sig Call) (s : State Sig Call) (a : Nat) (c : Call)
    (g : Access) (body : Stmt) (e : Env) : State Sig Call × Env :=
  let next := stepExecute P s a c
  if g.allowed ∧ s.nonce < U64_MAX ∧ next.nonce ≠ s.nonce then
    match exec e body with
    | .ok r => (next, r)
    | .error _ => (s, e)
  else (s, e)

theorem transact_rollback (P : Params Sig Call) (s : State Sig Call) (a : Nat)
    (c : Call) (g : Access) (body : Stmt) (e : Env)
    (h : g.allowed = false ∨ U64_MAX ≤ s.nonce ∨
      (stepExecute P s a c).nonce = s.nonce ∨ ∃ err, exec e body = .error err) :
    transact P s a c g body e = (s, e) := by
  unfold transact
  dsimp only
  split
  · rename_i ok
    rcases h with h | h | h | ⟨err, he⟩
    · simp [h] at ok
    · exact False.elim (Nat.not_lt.mpr h ok.2.1)
    · exact False.elim (ok.2.2 h)
    · simp [he]
  · rfl

/-- A state change requires the *stored* signature, not just existence of a
    possible signature. Consumption and nonce increment occur together. -/
theorem transact_commit {P : Params Sig Call} {s t : State Sig Call} {a : Nat}
    {c : Call} {g : Access} {body : Stmt} {e r : Env} (inv : Inv P s)
    (h : transact P s a c g body e = (t, r)) (changed : (t, r) ≠ (s, e)) :
    g.authoritySigned = true ∧ (g.hybrid = true → g.coSigned = true) ∧
    (∃ ss sig, s.sessions a = some ss ∧ ss.status = .verified ∧ ss.sig = some sig ∧
      ss.nonce = s.nonce ∧ ss.callHash = P.hash c ∧ P.valid s.nonce (P.hash c) sig = true) ∧
    t.nonce = s.nonce + 1 ∧ t.nonce ≤ U64_MAX ∧ t.sessions a = none ∧
    t.log = (s.nonce, c) :: s.log ∧ Inv P t ∧ exec e body = .ok r ∧ Payments e r := by
  unfold transact at h
  dsimp only at h
  split at h
  · rename_i ok
    obtain ⟨access, bound, advanced⟩ := ok
    simp [Access.allowed] at access
    split at h
    · rename_i result ran
      cases h
      have nextInv := inv_execute P s a c inv
      unfold stepExecute at advanced nextInv ⊢
      split at advanced <;> try contradiction
      rename_i ss hs
      split at advanced <;> try contradiction
      rename_i pass
      obtain ⟨hv, hn, hh⟩ := pass
      obtain ⟨sig, stored, valid⟩ := inv.verified a ss hs hv
      simp only [hs, hv, hn, hh, and_self, if_true] at nextInv ⊢
      refine ⟨access.1, fun hybrid => by simpa [hybrid] using access.2,
        ⟨ss, sig, rfl, hv, stored, hn, rfl, by simpa [hn] using valid⟩,
        trivial, Nat.succ_le_of_lt bound, by simp [upd], trivial, nextInv, ran,
        exec_payments body ran⟩
    · exact False.elim (changed h.symm)
  · exact False.elim (changed h.symm)

end Protocol
end Sust
