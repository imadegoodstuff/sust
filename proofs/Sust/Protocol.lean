/-
  The call protocol of the Sust runtime (`runtime/src/lib.rs`), as a state
  machine, and the proof of what `guarded` promises.

  The model
    One vault. Anyone may be an authority and send any instruction in any
    order, as often as they like; an instruction the runtime refuses leaves
    everything unchanged (the transaction is rolled back).
      open     a session for a call hash, fixed to the vault's current nonce
      write    the signature (the eight Write transactions, as one step)
      verify   the signature is checked against the session's nonce and call hash
      execute  present a call; runs only if the session is verified, for the
               current nonce, and the call hashes to the session's call hash
      close    abandon a session in any state

  What is assumed, not proved
    `valid nonce callHash sig` stands for "sig is an SLH-DSA signature by the
    vault's key over the message built from this program, this vault, this
    nonce and this call hash". That the on-chain verifier computes it is
    tested, not proved (difftest/, ACVP). That nobody without the key can
    produce such a signature is the security of SLH-DSA. That two calls do
    not share a hash is the collision resistance of SHA-256.

  Main results, for every sequence of instructions from the empty state
    `authorized`   for every logged call, `valid` accepts a signature for
                   the call hash and the logged nonce
    `no_replay`    no nonce ran twice
    `every_nonce`  the vault's nonce is the number of calls that ran
-/
import Sust.Lang

namespace Sust.Protocol

inductive Status where
  | filling | verifying | verified | failed
  deriving DecidableEq, Repr

structure Session (Sig : Type) where
  status : Status
  nonce : Nat
  callHash : Nat
  sig : Option Sig

/-- `log` lists the calls that ran with the nonce they ran at, newest first. -/
structure State (Sig Call : Type) where
  nonce : Nat
  sessions : Nat → Option (Session Sig)
  log : List (Nat × Call)

inductive Action (Sig Call : Type) where
  | start (auth : Nat) (callHash : Nat)
  | write (auth : Nat) (sig : Sig)
  | verify (auth : Nat)
  | execute (auth : Nat) (call : Call)
  | close (auth : Nat)

/-- The two things the protocol takes from outside. -/
structure Params (Sig Call : Type) where
  hash : Call → Nat
  valid : Nat → Nat → Sig → Bool

variable {Sig Call : Type}

def init : State Sig Call := { nonce := 0, sessions := fun _ => none, log := [] }

def stepStart (s : State Sig Call) (a h : Nat) : State Sig Call :=
  match s.sessions a with
  | some _ => s
  | none => { s with sessions := upd s.sessions a (some ⟨.filling, s.nonce, h, none⟩) }

def stepWrite (s : State Sig Call) (a : Nat) (sig : Sig) : State Sig Call :=
  match s.sessions a with
  | some ss =>
    if ss.status = .filling then
      { s with sessions := upd s.sessions a (some ⟨.verifying, ss.nonce, ss.callHash, some sig⟩) }
    else s
  | none => s

def stepVerify (P : Params Sig Call) (s : State Sig Call) (a : Nat) : State Sig Call :=
  match s.sessions a with
  | some ss =>
    if ss.status = .verifying then
      match ss.sig with
      | some sig =>
        let status := if P.valid ss.nonce ss.callHash sig then Status.verified else Status.failed
        { s with sessions := upd s.sessions a (some ⟨status, ss.nonce, ss.callHash, ss.sig⟩) }
      | none => s
    else s
  | none => s

def stepExecute (P : Params Sig Call) (s : State Sig Call) (a : Nat) (call : Call) : State Sig Call :=
  match s.sessions a with
  | some ss =>
    if ss.status = .verified ∧ ss.nonce = s.nonce ∧ P.hash call = ss.callHash then
      { nonce := s.nonce + 1, sessions := upd s.sessions a none, log := (s.nonce, call) :: s.log }
    else s
  | none => s

def stepClose (s : State Sig Call) (a : Nat) : State Sig Call :=
  { s with sessions := upd s.sessions a none }

def step (P : Params Sig Call) (s : State Sig Call) : Action Sig Call → State Sig Call
  | .start a h => stepStart s a h
  | .write a sig => stepWrite s a sig
  | .verify a => stepVerify P s a
  | .execute a call => stepExecute P s a call
  | .close a => stepClose s a

def run (P : Params Sig Call) (s : State Sig Call) : List (Action Sig Call) → State Sig Call
  | [] => s
  | a :: rest => run P (step P s a) rest

/-- What holds in every reachable state. -/
structure Inv (P : Params Sig Call) (s : State Sig Call) : Prop where
  verified : ∀ a ss, s.sessions a = some ss → ss.status = .verified →
    ∃ sig, ss.sig = some sig ∧ P.valid ss.nonce ss.callHash sig = true
  log_lt : ∀ e, e ∈ s.log → e.1 < s.nonce
  log_nodup : (s.log.map Prod.fst).Nodup
  log_signed : ∀ e, e ∈ s.log → ∃ sig, P.valid e.1 (P.hash e.2) sig = true
  log_len : s.log.length = s.nonce

theorem inv_init (P : Params Sig Call) : Inv P (init : State Sig Call) :=
  ⟨fun a ss h => by simp [init] at h, fun e h => by simp [init] at h, by simp [init],
   fun e h => by simp [init] at h, rfl⟩

/-- Replacing one session keeps the invariant if the new session keeps its part. -/
theorem inv_sessions (P : Params Sig Call) (s : State Sig Call) (inv : Inv P s) (a : Nat)
    (new : Option (Session Sig))
    (hnew : ∀ ss, new = some ss → ss.status = .verified →
      ∃ sig, ss.sig = some sig ∧ P.valid ss.nonce ss.callHash sig = true) :
    Inv P { s with sessions := upd s.sessions a new } := by
  refine ⟨fun b ss h hv => ?_, inv.log_lt, inv.log_nodup, inv.log_signed, inv.log_len⟩
  by_cases hb : b = a
  · simp [upd, hb] at h
    exact hnew ss h hv
  · simp [upd, hb] at h
    exact inv.verified b ss h hv

theorem inv_start (P : Params Sig Call) (s : State Sig Call) (a h : Nat) (inv : Inv P s) :
    Inv P (stepStart s a h) := by
  unfold stepStart
  split
  · exact inv
  · exact inv_sessions P s inv a _ (fun ss h hv => by cases h; cases hv)

theorem inv_write (P : Params Sig Call) (s : State Sig Call) (a : Nat) (sig : Sig) (inv : Inv P s) :
    Inv P (stepWrite s a sig) := by
  unfold stepWrite
  split
  · split
    · exact inv_sessions P s inv a _ (fun ss h hv => by cases h; cases hv)
    · exact inv
  · exact inv

theorem inv_verify (P : Params Sig Call) (s : State Sig Call) (a : Nat) (inv : Inv P s) :
    Inv P (stepVerify P s a) := by
  unfold stepVerify
  split
  · rename_i ss hs
    split
    · split
      · rename_i sig hsig
        refine inv_sessions P s inv a _ (fun ss' h hv => ?_)
        cases h
        by_cases hval : P.valid ss.nonce ss.callHash sig = true
        · exact ⟨sig, hsig, hval⟩
        · simp [hval] at hv
      · exact inv
    · exact inv
  · exact inv

theorem inv_execute (P : Params Sig Call) (s : State Sig Call) (a : Nat) (call : Call) (inv : Inv P s) :
    Inv P (stepExecute P s a call) := by
  unfold stepExecute
  split
  · rename_i ss hs
    split
    · rename_i hc
      obtain ⟨hver, hn, hh⟩ := hc
      obtain ⟨sig, _, hsig⟩ := inv.verified a ss hs hver
      refine ⟨fun b ss' h hv => ?_, fun e he => ?_, ?_, fun e he => ?_, ?_⟩
      · by_cases hb : b = a
        · simp [upd, hb] at h
        · simp [upd, hb] at h
          exact inv.verified b ss' h hv
      · simp only [List.mem_cons] at he
        rcases he with he | he
        · subst he; exact Nat.lt_succ_self _
        · exact Nat.lt_succ_of_lt (inv.log_lt e he)
      · simp only [List.map_cons, List.nodup_cons]
        refine ⟨fun hmem => ?_, inv.log_nodup⟩
        obtain ⟨e, he, heq⟩ := List.mem_map.mp hmem
        have := inv.log_lt e he
        omega
      · simp only [List.mem_cons] at he
        rcases he with he | he
        · subst he
          refine ⟨sig, ?_⟩
          show P.valid s.nonce (P.hash call) sig = true
          rw [hh, ← hn]
          exact hsig
        · exact inv.log_signed e he
      · simp [inv.log_len]
    · exact inv
  · exact inv

theorem inv_step (P : Params Sig Call) (s : State Sig Call) (act : Action Sig Call) (inv : Inv P s) :
    Inv P (step P s act) := by
  cases act with
  | start a h => exact inv_start P s a h inv
  | write a sig => exact inv_write P s a sig inv
  | verify a => exact inv_verify P s a inv
  | execute a call => exact inv_execute P s a call inv
  | close a => exact inv_sessions P s inv a none (fun ss h => by cases h)

theorem inv_run (P : Params Sig Call) : ∀ (acts : List (Action Sig Call)) (s : State Sig Call),
    Inv P s → Inv P (run P s acts) := by
  intro acts
  induction acts with
  | nil => intro s h; exact h
  | cons a rest ih => intro s h; exact ih (step P s a) (inv_step P s a h)

/-- The predicate holds for the hash and nonce; no injectivity of `hash` is assumed. -/
theorem authorized (P : Params Sig Call) (acts : List (Action Sig Call)) (n : Nat) (call : Call)
    (h : (n, call) ∈ (run P init acts).log) : ∃ sig, P.valid n (P.hash call) sig = true :=
  (inv_run P acts init (inv_init P)).log_signed (n, call) h

/-- No nonce ran twice: a signature, being for one nonce, runs at most one call. -/
theorem no_replay (P : Params Sig Call) (acts : List (Action Sig Call)) :
    ((run P init acts).log.map Prod.fst).Nodup :=
  (inv_run P acts init (inv_init P)).log_nodup

/-- The vault's nonce counts the calls that ran. -/
theorem every_nonce (P : Params Sig Call) (acts : List (Action Sig Call)) :
    (run P init acts).log.length = (run P init acts).nonce :=
  (inv_run P acts init (inv_init P)).log_len

/-- Without any valid signature nothing ever runs, whatever is sent. -/
theorem nothing_without_signature (P : Params Sig Call) (acts : List (Action Sig Call))
    (h : ∀ n c sig, P.valid n c sig = false) : (run P init acts).log = [] := by
  cases hl : (run P init acts).log with
  | nil => rfl
  | cons e rest =>
    have hmem : (e.1, e.2) ∈ (run P init acts).log := by rw [hl]; simp
    obtain ⟨sig, hs⟩ := authorized P acts e.1 e.2 hmem
    rw [h] at hs
    cases hs

end Sust.Protocol
