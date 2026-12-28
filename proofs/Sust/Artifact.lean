import Sust.Effects

/-! The inputs below are independently extracted from IDL and generated Rust
    by scripts/verify-artifact.py. No Rust or JSON parser is trusted by Lean
    to construct proofs: the extracted data are the statement of the proof. -/
namespace Sust.Artifact

abbrev Slot := Nat × Ty
abbrev Param := String × Ty

def width : Ty → Nat
  | .address => 32
  | .u64 => 8
  | .bool => 1

def packed (limit : Nat) (off : Nat) : List Slot → Bool
  | [] => off == limit
  | (pos, ty) :: rest => pos == off && packed limit (off + width ty) rest

theorem packed_safe {limit off : Nat} {fields : List Slot}
    (h : packed limit off fields = true) :
    (∀ f ∈ fields, off ≤ f.1 ∧ f.1 + width f.2 ≤ limit) ∧
    fields.Pairwise (fun a b => a.1 + width a.2 ≤ b.1) ∧ off ≤ limit := by
  induction fields generalizing off with
  | nil => simp [packed] at h; simp [h]
  | cons f rest ih =>
    rcases f with ⟨pos, ty⟩
    simp [packed] at h
    obtain ⟨rfl, h⟩ := h
    obtain ⟨bounds, pairs, last⟩ := ih h
    refine ⟨?_, List.pairwise_cons.mpr ⟨fun f hf => (bounds f hf).1, pairs⟩,
      Nat.le_trans (Nat.le_add_right ..) last⟩
    intro f hf
    rcases List.mem_cons.mp hf with rfl | hf
    · exact ⟨Nat.le_refl _, last⟩
    · exact ⟨Nat.le_trans (Nat.le_add_right ..) (bounds f hf).1, (bounds f hf).2⟩

/-- Ordered account checks between argument decoding and the function call. -/
inductive AccountCheck where
  | signer (arg : String)
  | treasury (arg : String)
  | pda (arg seed : String)
  | token (arg : String) (mint owner : Option String)
  | token2022 (arg mint : String) (decimals : Nat) (owner : Option String)
  | associatedToken (arg mint owner : String)
  | associatedToken2022 (arg mint : String) (decimals : Nat) (owner : String)
  deriving DecidableEq

structure Signature where
  selector : Nat
  name : String
  params : List Param
  checks : List AccountCheck
  deriving DecidableEq

def AccountCheck.target : AccountCheck → String
  | .signer a | .treasury a | .pda a _ | .token a _ _ | .token2022 a _ _ _
  | .associatedToken a _ _ | .associatedToken2022 a _ _ _ => a

/-- A named mint fixes the token program, and for Token-2022 also the precision. -/
def AccountCheck.mintSpec : AccountCheck → Option (String × Option Nat)
  | .token _ (some m) _ | .associatedToken _ m _ => some (m, none)
  | .token2022 _ m d _ | .associatedToken2022 _ m d _ => some (m, some d)
  | _ => none

def Signature.address (s : Signature) (a : String) : Bool :=
  decide ((a, Ty.address) ∈ s.params)

def Signature.plain (s : Signature) (a : String) : Bool :=
  s.address a && !(s.checks.any fun c => c.target == a)

def Signature.owner (s : Signature) (a : String) : Bool :=
  s.address a && s.checks.all fun c => c.target != a || match c with
    | .signer _ | .treasury _ | .pda _ _ => true
    | _ => false

def Signature.metadataOK (s : Signature) : AccountCheck → Bool
  | .signer _ | .treasury _ => true
  | .pda _ seed => s.plain seed || decide (.signer seed ∈ s.checks)
  | .token _ none o => o.isNone
  | .token _ (some m) o => s.plain m && o.all s.owner
  | .token2022 _ m d o => s.plain m && decide (d ≤ 255) && o.all s.owner
  | .associatedToken _ m o => s.plain m && s.owner o
  | .associatedToken2022 _ m d o => s.plain m && decide (d ≤ 255) && s.owner o

def AccountCheck.compatible (a b : AccountCheck) : Bool :=
  match a.mintSpec, b.mintSpec with
  | some (m, d), some (n, e) => m != n || d == e
  | _, _ => true

def Signature.accountsOK (s : Signature) : Bool :=
  decide ((s.params.map Prod.fst).Nodup ∧ (s.checks.map AccountCheck.target).Nodup) &&
  s.checks.all fun c => s.address c.target && s.metadataOK c && s.checks.all c.compatible

structure Interface where
  len : Nat
  fields : List Slot
  functions : List Signature

structure Arm where
  sig : Signature
  accesses : List Slot
  body : Stmt

structure Emission where
  len : Nat
  arms : List Arm

def context (i : Interface) (f : Arm) : Ctx where
  vars n := (f.sig.params[n]?).map Prod.snd
  state n := i.fields.lookup n

def bodyOK (i : Interface) (f : Arm) : Bool :=
  f.sig.accountsOK &&
  (f.accesses.all fun a => decide (a ∈ i.fields)) &&
  (check (context i f) f.body).isSome

def accepts (i : Interface) (o : Emission) : Bool :=
  packed i.len 0 i.fields &&
  decide (i.len = o.len ∧ i.len ≤ 10164 ∧
    i.functions = o.arms.map Arm.sig ∧
    i.functions.map Signature.selector = List.range i.functions.length ∧
    0 < i.functions.length ∧ i.functions.length ≤ 256) &&
  o.arms.all (bodyOK i)

/-- The semantic conclusion for a concrete extracted pair. -/
structure Certified (i : Interface) (o : Emission) : Prop where
  size : i.len = o.len ∧ i.len ≤ 10164
  disjoint : i.fields.Pairwise (fun a b => a.1 + width a.2 ≤ b.1)
  dispatch : i.functions = o.arms.map Arm.sig
  selectors : (i.functions.map Signature.selector).Nodup
  selectorRange : ∀ f ∈ o.arms, f.sig.selector < 256
  accounts : ∀ f ∈ o.arms, f.sig.accountsOK = true
  accesses : ∀ f ∈ o.arms, ∀ a ∈ f.accesses, a ∈ i.fields ∧ a.1 + width a.2 ≤ o.len
  safe : ∀ f ∈ o.arms, ∀ e, EnvOk (context i f) e →
    exec e f.body ≠ .error .stuck ∧ exec e (optimizeStmt f.body) = exec e f.body ∧
    ∀ r, exec e f.body = .ok r → EnvOk (context i f) r ∧ Payments e r

/-- Constructive proof with the same logical dependencies as `exec_sound`. -/
theorem unique_range (n : Nat) : (List.range n).Nodup := by
  induction n with
  | zero => simp
  | succ n ih =>
    rw [List.range_succ]
    refine List.pairwise_append.mpr ⟨ih, by simp, ?_⟩
    intro a ha b hb
    simp at hb
    subst b
    exact Nat.ne_of_lt (List.mem_range.mp ha)

theorem certify {i : Interface} {o : Emission} (h : accepts i o = true) : Certified i o := by
  simp only [accepts, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true,
    bodyOK, Option.isSome_iff_exists] at h
  obtain ⟨⟨layout, len, cap, dispatch, sels, _, maxFns⟩, bodies⟩ := h
  obtain ⟨bounds, pairs, _⟩ := packed_safe layout
  refine ⟨⟨len, cap⟩, pairs, dispatch, by rw [sels]; exact unique_range _, ?_,
    fun f hf => (bodies f hf).1.1, ?_, ?_⟩
  · intro f hf
    have mem : f.sig.selector ∈ i.functions.map Signature.selector := by
      rw [dispatch]
      exact List.mem_map_of_mem (List.mem_map_of_mem hf)
    rw [sels] at mem
    exact Nat.lt_of_lt_of_le (List.mem_range.mp mem) maxFns
  · intro f hf a ha
    have mem := (bodies f hf).1.2 a ha
    exact ⟨mem, len ▸ (bounds a mem).2⟩
  · intro f hf e ok
    obtain ⟨Γ, checked⟩ := (bodies f hf).2
    have sound := exec_sound _ _ _ _ checked ok
    refine ⟨?_, optimize_correct _ _, ?_⟩
    · intro err
      rw [err] at sound
      exact sound rfl
    · intro r ran
      rw [ran] at sound
      obtain ⟨state, vars⟩ := check_mono _ _ _ checked
      exact ⟨EnvOk.weaken sound state vars, exec_payments f.body ran⟩

/-- Ordinary and associated accounts naming the same mint cannot disagree
    about the program or decimals, even when no transfer joins them. -/
theorem Certified.mint_agreement {i : Interface} {o : Emission} (cert : Certified i o)
    {f : Arm} (hf : f ∈ o.arms) {a b : AccountCheck}
    (ha : a ∈ f.sig.checks) (hb : b ∈ f.sig.checks)
    {m : String} {d e : Option Nat}
    (ma : a.mintSpec = some (m, d)) (mb : b.mintSpec = some (m, e)) : d = e := by
  have ok := cert.accounts f hf
  simp only [Signature.accountsOK, Bool.and_eq_true, List.all_eq_true] at ok
  have pair := (ok.2 a ha).2 b hb
  simpa [AccountCheck.compatible, ma, mb] using pair

end Sust.Artifact
