import Sust.V2

namespace Sust.V2

variable {p : Policy} {s t : State} {tx : Tx} {c : Call}

theorem inv_execute (inv : Inv p s) (h : execute p s tx c = some t) : Inv p t := by
  obtain ⟨x, ok⟩ := authorized inv h
  obtain ⟨hn, hv, _⟩ := execute_exact inv h
  refine ⟨?_, ?_, ?_⟩
  · rw [ok.result]
    exact (inv_put (r := c.role) inv none (by simp)).trusted
  · intro q
    rw [ok.result]
    cases c with
    | contract _ =>
      intro found
      obtain ⟨start, n, exp, sig, lo, hi, due, cap, fresh, lt, good⟩ := inv.scheduled q found
      exact ⟨start, n, exp, sig, lo, hi, due, cap, fresh, Nat.lt_succ_of_lt lt, good⟩
    | rotate | cancel => intro found; cases found
    | initiate k =>
      intro found
      change some (Pending.mk k (tx.slot + p.delaySlots)) = some q at found
      cases found
      obtain ⟨sig, _, good⟩ := ok.signature
      have allowed := ok.allowed
      simp only [eligible, Bool.and_eq_true, decide_eq_true_eq] at allowed
      obtain ⟨_, lo, hi, cap⟩ := allowed
      exact ⟨tx.slot, s.vault.nonce, x.domain.expiresAt, sig, lo, hi, rfl, cap, ok.fresh,
        Nat.lt_succ_self _, good⟩
  · have := inv.bounds.1
    have := ok.room
    split at hv <;> omega

inductive Action where
  | start (expiry : Nat) (c : Call)
  | upload (role : Role) (sig : Nat)
  | check (role : Role)
  | execute (c : Call)
  | close (role : Role) (recipient : Nat)
  | finalize

def attempt (p : Policy) (s : State) (tx : Tx) : Action → Option State
  | .start expiry c => openSession p s tx expiry c
  | .upload r sig => write s tx r sig
  | .check r => verify p s tx r
  | .execute c => execute p s tx c
  | .close r dest => close s tx r dest
  | .finalize => finalize s tx

def step (p : Policy) (s : State) (a : Tx × Action) : State :=
  (attempt p s a.1 a.2).getD s

def run (p : Policy) (s : State) (actions : List (Tx × Action)) : State :=
  actions.foldl (step p) s

def Progress (p : Policy) (s t : State) : Prop :=
  Inv p t ∧ s.vault.nonce ≤ t.vault.nonce ∧ s.vault.keyVersion ≤ t.vault.keyVersion

theorem progress_put {r : Role} (inv : Inv p s) (a : Option Session)
    (ok : ∀ x, a = some x → Trusted p x) : Progress p s (put s r a) :=
  ⟨inv_put inv a ok, Nat.le_refl _, Nat.le_refl _⟩

theorem progress_attempt {a : Action} (inv : Inv p s) (h : attempt p s tx a = some t) :
    Progress p s t := by
  cases a with
  | start =>
    simp only [attempt, openSession] at h
    split at h <;> try contradiction
    cases h
    apply progress_put inv
    intro x eq
    cases eq
    exact ⟨rfl, fun _ eq => by cases eq⟩
  | upload =>
    simp only [attempt, write] at h
    split at h <;> try contradiction
    rename_i x found
    split at h <;> try contradiction
    cases h
    apply progress_put inv
    intro y eq
    cases eq
    exact ⟨(inv.trusted _ _ found).1, fun _ eq => by cases eq⟩
  | check =>
    simp only [attempt, verify] at h
    split at h <;> try contradiction
    rename_i x found
    split at h <;> try contradiction
    rename_i sig phase
    split at h <;> try contradiction
    cases h
    apply progress_put inv
    intro y eq
    cases eq
    refine ⟨(inv.trusted _ _ found).1, fun n ph => ?_⟩
    by_cases valid : p.valid x.signerKey x.domain sig = true
    · simp [valid] at ph
      subst n
      exact valid
    · simp [valid] at ph
  | close r dest =>
    simp only [attempt, close] at h
    split at h <;> try contradiction
    split at h <;> try contradiction
    cases h
    exact ⟨⟨(inv_put (r := r) inv none (by simp)).trusted, inv.scheduled, inv.bounds⟩,
      Nat.le_refl _, Nat.le_refl _⟩
  | execute c =>
    obtain ⟨hn, hv, _⟩ := execute_exact (c := c) (tx := tx) inv h
    exact ⟨inv_execute (c := c) (tx := tx) inv h, hn ▸ Nat.le_succ _, hv ▸ Nat.le_add_right ..⟩
  | finalize =>
    obtain ⟨q, _, _, hn, _, rfl⟩ := finalize_iff.mp (show finalize s tx = some t from h)
    exact ⟨⟨inv.trusted, (fun _ eq => by cases eq),
      ⟨Nat.succ_le_succ inv.bounds.1, Nat.succ_le_of_lt hn⟩⟩, Nat.le_succ _, Nat.le_succ _⟩

theorem progress_run (inv : Inv p s) (actions : List (Tx × Action)) :
    Progress p s (run p s actions) := by
  induction actions generalizing s with
  | nil => exact ⟨inv, Nat.le_refl _, Nat.le_refl _⟩
  | cons a actions ih =>
    have one : Progress p s (step p s a) := by
      unfold step
      cases h : attempt p s a.1 a.2 with
      | none => exact ⟨inv, Nat.le_refl _, Nat.le_refl _⟩
      | some t => exact progress_attempt inv h
    obtain ⟨preserved, hn, hv⟩ := ih one.1
    exact ⟨preserved, Nat.le_trans one.2.1 hn, Nat.le_trans one.2.2 hv⟩

theorem reachable (p : Policy) (k : Nat) (actions : List (Tx × Action)) :
    Inv p (run p (init k) actions) :=
  (progress_run (inv_init p k) actions).1

/-- No later successful call can use the same structural message, even after
    arbitrary failed requests, other-role activity, or key changes. -/
theorem no_replay {u : State} {tx' : Tx} {c' : Call} (inv : Inv p s)
    (first : execute p s tx c = some t) (rest : List (Tx × Action))
    (later : execute p (run p t rest) tx' c' = some u) :
    ∃ x y, s.sessions c.role = some x ∧ (run p t rest).sessions c'.role = some y ∧
      x.domain.nonce < y.domain.nonce ∧ x.domain.fields ≠ y.domain.fields := by
  obtain ⟨x, a⟩ := authorized inv first
  obtain ⟨next, mono, _⟩ := progress_run (inv_execute inv first) rest
  obtain ⟨y, b⟩ := authorized next later
  have lt : x.domain.nonce < y.domain.nonce := by
    rw [a.bound, b.bound]
    change s.vault.nonce < (run p t rest).vault.nonce
    rw [(execute_exact inv first).1] at mono
    exact mono
  exact ⟨x, y, a.found, b.found, lt, fun eq =>
    Nat.ne_of_lt lt (congrArg Domain.nonce (fields_bind.mp eq))⟩

theorem cancel_clears (inv : Inv p s) (h : execute p s tx .cancel = some t) :
    s.vault.pending.isSome = true ∧ t.vault.pending = none ∧
    t.vault.operatorKey = s.vault.operatorKey ∧ ∀ tx', finalize t tx' = none := by
  obtain ⟨x, a⟩ := authorized inv h
  rw [a.result]
  exact ⟨a.allowed, rfl, rfl, fun _ => rfl⟩

end Sust.V2
