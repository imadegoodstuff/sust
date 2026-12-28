import Sust.Effects

/-! Single-vault V2 model. Numbers stand for opaque identities, hashes and
signatures. `valid` is an input, not a claim about any implementation.
The clock and transaction signers are supplied by the environment. -/
namespace Sust.V2

inductive Role where
  | operator | recovery
  deriving DecidableEq

inductive Call where
  | contract (payload : Nat)
  | rotate (nextKey : Nat)
  | cancel
  | initiate (nextKey : Nat)
  deriving DecidableEq

def Call.purpose : Call → Nat
  | .contract _ => 0
  | .rotate _ => 1
  | .cancel => 2
  | .initiate _ => 3

def Call.role : Call → Role
  | .initiate _ => .recovery
  | _ => .operator

structure Domain where
  genesis : Nat
  program : Nat
  vault : Nat
  protocol : Nat
  algorithm : Nat
  keyVersion : Nat
  nonce : Nat
  expiresAt : Nat
  purpose : Nat
  callHash : Nat
  deriving DecidableEq

/-- Ordered structural fields, not a byte serializer or a digest. -/
def Domain.fields (d : Domain) : List Nat :=
  [d.genesis, d.program, d.vault, d.protocol, d.algorithm, d.keyVersion,
   d.nonce, d.expiresAt, d.purpose, d.callHash]

theorem fields_bind {a b : Domain} : a.fields = b.fields ↔ a = b := by
  cases a; cases b; simp [Domain.fields]

structure Policy where
  genesis : Nat
  program : Nat
  vault : Nat
  hybrid : Bool
  -- A key id denotes a complete validated configuration, including its signers.
  authority : Nat → Nat
  coSigner : Nat → Nat
  recoveryKey : Nat
  delaySlots : Nat
  hash : Call → Nat
  valid : Nat → Domain → Nat → Bool

structure Tx where
  slot : Nat
  signed : Nat → Bool

structure Pending where
  nextKey : Nat
  pendingSlot : Nat
  deriving DecidableEq

structure Vault where
  nonce : Nat
  keyVersion : Nat
  operatorKey : Nat
  pending : Option Pending

def key (p : Policy) (v : Vault) : Role → Nat
  | .operator => v.operatorKey
  | .recovery => p.recoveryKey

def algorithm (p : Policy) (c : Call) : Nat :=
  if c.role = .recovery then 3 else if p.hybrid then 2 else 1

def message (p : Policy) (v : Vault) (expiry : Nat) (c : Call) : Domain :=
  ⟨p.genesis, p.program, p.vault, 2, algorithm p c, v.keyVersion, v.nonce,
   expiry, c.purpose, p.hash c⟩

theorem message_binding (d : Domain) (p : Policy) (v : Vault) (expiry : Nat) (c : Call) :
    d.fields = (message p v expiry c).fields ↔
    d.genesis = p.genesis ∧ d.program = p.program ∧ d.vault = p.vault ∧
    d.protocol = 2 ∧ d.algorithm = algorithm p c ∧ d.keyVersion = v.keyVersion ∧
    d.nonce = v.nonce ∧ d.expiresAt = expiry ∧ d.purpose = c.purpose ∧
    d.callHash = p.hash c := by
  simp [Domain.fields, message]

inductive Phase where
  | filling | written (sig : Nat) | verified (sig : Nat) | failed
  deriving DecidableEq

structure Session where
  authority : Nat
  signerKey : Nat
  domain : Domain
  phase : Phase
  deriving DecidableEq

structure State where
  vault : Vault
  sessions : Role → Option Session
  refunds : List Nat

def init (operatorKey : Nat) : State :=
  ⟨⟨0, 0, operatorKey, none⟩, fun _ => none, []⟩

def put (s : State) (r : Role) (x : Option Session) : State :=
  { s with sessions := fun q => if q = r then x else s.sessions q }

def consume (s : State) (r : Role) (ss : Session) (v : Vault) : State :=
  { put s r none with vault := v, refunds := ss.authority :: s.refunds }

def openSession (p : Policy) (s : State) (tx : Tx) (expiry : Nat) (c : Call) :
    Option State :=
  if s.sessions c.role = none ∧ tx.signed (p.authority (key p s.vault c.role)) = true ∧
      tx.slot < expiry ∧ expiry ≤ tx.slot + 1200 ∧ expiry ≤ U64_MAX then
    some (put s c.role (some ⟨p.authority (key p s.vault c.role), key p s.vault c.role,
      message p s.vault expiry c, .filling⟩))
  else none

def write (s : State) (tx : Tx) (r : Role) (sig : Nat) : Option State :=
  match s.sessions r with
  | some ss =>
    if tx.signed ss.authority ∧ tx.slot < ss.domain.expiresAt ∧ ss.phase = .filling then
      some (put s r (some { ss with phase := .written sig }))
    else none
  | none => none

def verify (p : Policy) (s : State) (tx : Tx) (r : Role) : Option State :=
  match s.sessions r with
  | some ss =>
    match ss.phase with
    | .written sig =>
      if tx.signed ss.authority ∧ tx.slot < ss.domain.expiresAt ∧
          ss.domain.keyVersion = s.vault.keyVersion ∧ ss.domain.nonce = s.vault.nonce ∧
          ss.signerKey = key p s.vault r then
        let result := if p.valid ss.signerKey ss.domain sig then Phase.verified sig else .failed
        some (put s r (some { ss with phase := result }))
      else none
    | _ => none
  | none => none

/-- The recipient is a transaction input, not the cleanup caller. -/
def close (s : State) (tx : Tx) (r : Role) (recipient : Nat) : Option State :=
  match s.sessions r with
  | some ss =>
    if recipient = ss.authority ∧ (tx.signed ss.authority = true ∨ ss.domain.expiresAt ≤ tx.slot)
    then some (consume s r ss s.vault) else none
  | none => none

def eligible (p : Policy) (v : Vault) (slot : Nat) : Call → Bool
  | .contract _ => true
  | .rotate _ => v.pending.isNone && decide (v.keyVersion < U64_MAX)
  | .cancel => v.pending.isSome
  | .initiate _ => v.pending.isNone &&
      decide (150 ≤ p.delaySlots ∧ p.delaySlots ≤ 10000000 ∧ slot + p.delaySlots ≤ U64_MAX)

def rotate (v : Vault) (nextKey : Nat) : Vault :=
  ⟨v.nonce + 1, v.keyVersion + 1, nextKey, none⟩

def applyCall (p : Policy) (v : Vault) (slot : Nat) : Call → Vault
  | .contract _ => { v with nonce := v.nonce + 1 }
  | .rotate k => rotate v k
  | .cancel => { v with nonce := v.nonce + 1, pending := none }
  | .initiate k => { v with nonce := v.nonce + 1, pending := some ⟨k, slot + p.delaySlots⟩ }

def Phase.ready : Phase → Bool
  | .verified _ => true
  | _ => false

def execute (p : Policy) (s : State) (tx : Tx) (c : Call) : Option State :=
  match s.sessions c.role with
  | some ss =>
    if tx.signed ss.authority = true ∧ ss.phase.ready = true ∧
        (c.role = .operator → p.hybrid = true → tx.signed (p.coSigner s.vault.operatorKey) = true) ∧
        tx.slot < ss.domain.expiresAt ∧ ss.signerKey = key p s.vault c.role ∧
        ss.domain.fields = (message p s.vault ss.domain.expiresAt c).fields ∧
        s.vault.nonce < U64_MAX ∧ eligible p s.vault tx.slot c = true then
      some (consume s c.role ss (applyCall p s.vault tx.slot c))
    else none
  | none => none

def finalize (s : State) (tx : Tx) : Option State :=
  match s.vault.pending with
  | some q =>
    if q.pendingSlot ≤ tx.slot ∧ s.vault.nonce < U64_MAX ∧ s.vault.keyVersion < U64_MAX
    then some { s with vault := rotate s.vault q.nextKey } else none
  | none => none

variable {p : Policy} {s t : State} {tx : Tx} {c : Call} {expiry recipient : Nat}
  {r : Role} {ss : Session}

theorem open_exact (h : openSession p s tx expiry c = some t) :
    s.sessions c.role = none ∧ tx.signed (p.authority (key p s.vault c.role)) = true ∧
    tx.slot < expiry ∧ expiry ≤ tx.slot + 1200 ∧ expiry ≤ U64_MAX ∧
    t.sessions c.role = some ⟨p.authority (key p s.vault c.role), key p s.vault c.role,
      message p s.vault expiry c, .filling⟩ ∧
    ∀ other, other ≠ c.role → t.sessions other = s.sessions other := by
  unfold openSession at h
  split at h <;> try contradiction
  rename_i ok
  cases h
  exact ⟨ok.1, ok.2.1, ok.2.2.1, ok.2.2.2.1, ok.2.2.2.2,
    by simp [put], fun _ ne => by simp [put, ne]⟩

theorem single_session (busy : s.sessions c.role = some ss) :
    openSession p s tx expiry c = none := by
  simp [openSession, busy]

theorem close_exact (h : close s tx r recipient = some t) :
    ∃ x, s.sessions r = some x ∧ recipient = x.authority ∧
      (tx.signed x.authority = true ∨ x.domain.expiresAt ≤ tx.slot) ∧
      t.refunds = recipient :: s.refunds ∧ t.sessions r = none ∧ t.vault = s.vault := by
  unfold close at h
  split at h <;> try contradiction
  rename_i x hx
  split at h <;> try contradiction
  rename_i ok
  cases h
  exact ⟨x, hx, ok.1, ok.2, by rw [ok.1]; rfl, by simp [consume, put], rfl⟩

theorem cleanup_expired (found : s.sessions r = some ss)
    (expired : ss.domain.expiresAt ≤ tx.slot) :
    close s tx r ss.authority = some (consume s r ss s.vault) := by
  simp [close, found, expired]

theorem finalize_iff : finalize s tx = some t ↔
    ∃ q, s.vault.pending = some q ∧ q.pendingSlot ≤ tx.slot ∧
      s.vault.nonce < U64_MAX ∧ s.vault.keyVersion < U64_MAX ∧
      t = { s with vault := rotate s.vault q.nextKey } := by
  cases h : s.vault.pending with
  | none => simp [finalize, h]
  | some q =>
    simp only [finalize, h]
    split
    · rename_i ok; simp [ok.1, ok.2.1, ok.2.2, eq_comm]
    · rename_i bad
      constructor
      · intro h'; contradiction
      · rintro ⟨q', eq, due, hn, hv, _⟩
        cases eq
        exact False.elim (bad ⟨due, hn, hv⟩)

/-- Provenance survives arbitrary intervening calls; finalization does not
    require a new signature or a still-live upload session. -/
def Scheduled (p : Policy) (v : Vault) (q : Pending) : Prop :=
  ∃ start n exp sig, 150 ≤ p.delaySlots ∧ p.delaySlots ≤ 10000000 ∧
    q.pendingSlot = start + p.delaySlots ∧ q.pendingSlot ≤ U64_MAX ∧
    start < exp ∧ n < v.nonce ∧
    p.valid p.recoveryKey (message p { v with nonce := n } exp (.initiate q.nextKey)) sig = true

def Trusted (p : Policy) (x : Session) : Prop :=
  x.authority = p.authority x.signerKey ∧
  ∀ sig, x.phase = .verified sig → p.valid x.signerKey x.domain sig = true

structure Inv (p : Policy) (s : State) : Prop where
  trusted : ∀ r x, s.sessions r = some x → Trusted p x
  scheduled : ∀ q, s.vault.pending = some q → Scheduled p s.vault q
  bounds : s.vault.keyVersion ≤ s.vault.nonce ∧ s.vault.nonce ≤ U64_MAX

theorem inv_init (p : Policy) (k : Nat) : Inv p (init k) :=
  ⟨by simp [init], by simp [init], by simp [init]⟩

theorem inv_put (inv : Inv p s) (x : Option Session)
    (ok : ∀ a, x = some a → Trusted p a) : Inv p (put s r x) := by
  refine ⟨fun q a ha => ?_, inv.scheduled, inv.bounds⟩
  by_cases eq : q = r
  · subst q; exact ok a (by simpa [put] using ha)
  · exact inv.trusted q a (by simpa [put, eq] using ha)

structure Authorized (p : Policy) (s t : State) (tx : Tx) (c : Call) (x : Session) : Prop where
  found : s.sessions c.role = some x
  authority : x.authority = p.authority (key p s.vault c.role)
  signed : tx.signed x.authority = true
  hybrid : c.role = .operator → p.hybrid = true → tx.signed (p.coSigner s.vault.operatorKey) = true
  fresh : tx.slot < x.domain.expiresAt
  bound : x.domain = message p s.vault x.domain.expiresAt c
  signature : ∃ sig, x.phase = .verified sig ∧
    p.valid (key p s.vault c.role) (message p s.vault x.domain.expiresAt c) sig = true
  room : s.vault.nonce < U64_MAX
  allowed : eligible p s.vault tx.slot c = true
  result : t = consume s c.role x (applyCall p s.vault tx.slot c)

theorem authorized (inv : Inv p s) (h : execute p s tx c = some t) :
    ∃ x, Authorized p s t tx c x := by
  unfold execute at h
  split at h <;> try contradiction
  rename_i x hx
  split at h <;> try contradiction
  rename_i ok
  obtain ⟨signed, ready, hybrid, fresh, hk, fields, room, allowed⟩ := ok
  obtain ⟨auth, valid⟩ := inv.trusted _ _ hx
  rw [hk] at auth
  have bound := fields_bind.mp fields
  refine ⟨x, hx, auth, signed, hybrid, fresh, bound, ?_, room, allowed, (Option.some.inj h).symm⟩
  cases ph : x.phase <;> simp [ph, Phase.ready] at ready
  rename_i sig
  have checked := valid sig ph
  rw [hk, bound] at checked
  exact ⟨sig, rfl, checked⟩

theorem execute_exact (inv : Inv p s) (h : execute p s tx c = some t) :
    t.vault.nonce = s.vault.nonce + 1 ∧
    t.vault.keyVersion = s.vault.keyVersion + (if c.purpose = 1 then 1 else 0) ∧
    t.sessions c.role = none ∧ t.refunds = p.authority (key p s.vault c.role) :: s.refunds ∧
    ∀ q, q ≠ c.role → t.sessions q = s.sessions q := by
  obtain ⟨x, ok⟩ := authorized inv h
  rw [ok.result]
  cases c <;> simp [consume, put, applyCall, rotate, Call.purpose, ok.authority] <;>
    exact fun _ ne eq => False.elim (ne eq)

theorem finalize_authorized (inv : Inv p s) (h : finalize s tx = some t) :
    ∃ q, Scheduled p s.vault q ∧ q.pendingSlot ≤ tx.slot ∧
      t.vault.operatorKey = q.nextKey ∧ t.vault.pending = none ∧
      t.vault.nonce = s.vault.nonce + 1 ∧ t.vault.keyVersion = s.vault.keyVersion + 1 := by
  obtain ⟨q, found, due, _, _, rfl⟩ := finalize_iff.mp h
  exact ⟨q, inv.scheduled q found, due, rfl, rfl, rfl, rfl⟩

end Sust.V2
