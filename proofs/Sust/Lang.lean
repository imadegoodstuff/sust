/-
  The Sust language: syntax, type checker and meaning, and the proof that a
  program the checker accepts cannot go wrong.

  This is a model of the language, written to follow `sustc/src/check.rs`
  (the checker) and `sustc/src/gen.rs` + `runtime/src/lib.rs` (what the
  generated code does). It is not extracted from that Rust code.

  Main results
    `eval_sound`   a well-typed expression evaluates to a value of its type,
                   with every u64 in range, or stops with Overflow or
                   DivideByZero. Nothing else can happen.
    `exec_sound`   a well-typed statement runs to an environment that is
                   again well typed (so the vault's state keeps its layout),
                   or stops with Overflow, DivideByZero, a failed `require`
                   or a failed SOL or token transfer.
-/

namespace Sust

/-- The largest u64. -/
def U64_MAX : Nat := 18446744073709551615

inductive Ty where
  | u64 | bool | address
  deriving DecidableEq, Repr

/-- Values. An address is 32 bytes; only equality is ever used, so a number stands for it. -/
inductive Val where
  | u64 (n : Nat)
  | bool (b : Bool)
  | address (a : Nat)
  deriving DecidableEq, Repr

inductive BinOp where
  | add | sub | mul | div | rem
  | eq | ne | lt | le | gt | ge
  | and | or
  deriving DecidableEq, Repr

/-- Expressions. Names are numbers: `var x` is a parameter or a `let`, `state f` is `self.f`. -/
inductive Expr where
  | int (n : Nat)
  | bool (b : Bool)
  | var (x : Nat)
  | state (f : Nat)
  | now
  | balance
  | tokenBalance (account : Expr)
  | not (e : Expr)
  | bin (op : BinOp) (a b : Expr)
  deriving Repr

/-- Statements. A block is a `seq` of statements. -/
inductive Stmt where
  | skip
  | seq (a b : Stmt)
  | let_ (x : Nat) (e : Expr)
  | set (f : Nat) (e : Expr)
  | require (e : Expr) (code : Nat)
  | ite (c : Expr) (t f : Stmt)
  | transfer (to amount : Expr)
  | transferToken (src dst amount : Expr)
  deriving Repr

/-- Ways a call can stop. `stuck` is the one that must never happen: a type
    error or an unknown name at run time. -/
inductive Err where
  | overflow
  | divideByZero
  | require (code : Nat)
  | transfer
  | stuck
  deriving DecidableEq, Repr

/-- Abstract readable token accounts; account presence and CPI details are not modeled. -/
abbrev Ledger := Nat → Fin (U64_MAX + 1)

/-- `paid` lists SOL payments, newest first. `permits` abstracts token authorization,
    mint and account checks, not the balance checks performed in `moveTokens`. -/
structure Env where
  vars : Nat → Option Val
  state : Nat → Option Val
  now : Nat
  balance : Nat
  paid : List (Nat × Nat)
  tokens : Ledger := fun _ => ⟨0, Nat.zero_lt_succ _⟩
  permits : Nat → Nat → Bool := fun _ _ => false

def moveTokens (env : Env) (src dst n : Nat) : Except Err Env :=
  if env.permits src dst && decide (n ≤ (env.tokens src).val) then
    if src = dst then .ok env
    else if h : (env.tokens dst).val + n ≤ U64_MAX then
      let debit : Fin (U64_MAX + 1) :=
        ⟨(env.tokens src).val - n, Nat.lt_of_le_of_lt (Nat.sub_le ..) (env.tokens src).isLt⟩
      let credit : Fin (U64_MAX + 1) := ⟨(env.tokens dst).val + n, Nat.lt_succ_of_le h⟩
      .ok { env with tokens := fun a =>
        if a = src then debit else if a = dst then credit else env.tokens a }
    else .error .transfer
  else .error .transfer

/-- `f` with the value at `a` replaced. -/
def upd {α : Type} (f : Nat → Option α) (a : Nat) (v : Option α) : Nat → Option α :=
  fun b => if b = a then v else f b

/-! ## Meaning -/

/-- Operators on two u64. Arithmetic is checked, as `sust_runtime::add` etc. -/
def arith (op : BinOp) (x y : Nat) : Except Err Val :=
  match op with
  | .add => if x + y ≤ U64_MAX then .ok (.u64 (x + y)) else .error .overflow
  | .sub => if y ≤ x then .ok (.u64 (x - y)) else .error .overflow
  | .mul => if x * y ≤ U64_MAX then .ok (.u64 (x * y)) else .error .overflow
  | .div => if y = 0 then .error .divideByZero else .ok (.u64 (x / y))
  | .rem => if y = 0 then .error .divideByZero else .ok (.u64 (x % y))
  | .eq => .ok (.bool (decide (x = y)))
  | .ne => .ok (.bool (decide (x ≠ y)))
  | .lt => .ok (.bool (decide (x < y)))
  | .le => .ok (.bool (decide (x ≤ y)))
  | .gt => .ok (.bool (decide (x > y)))
  | .ge => .ok (.bool (decide (x ≥ y)))
  | .and => .error .stuck
  | .or => .error .stuck

/-- Operators on two bool. -/
def logic (op : BinOp) (x y : Bool) : Except Err Val :=
  match op with
  | .eq => .ok (.bool (x == y))
  | .ne => .ok (.bool (x != y))
  | .and => .ok (.bool (x && y))
  | .or => .ok (.bool (x || y))
  | _ => .error .stuck

/-- Operators on two addresses. -/
def addrOp (op : BinOp) (x y : Nat) : Except Err Val :=
  match op with
  | .eq => .ok (.bool (decide (x = y)))
  | .ne => .ok (.bool (decide (x ≠ y)))
  | _ => .error .stuck

def applyBin (op : BinOp) : Val → Val → Except Err Val
  | .u64 x, .u64 y => arith op x y
  | .bool x, .bool y => logic op x y
  | .address x, .address y => addrOp op x y
  | _, _ => .error .stuck

/-- Evaluation. Operands go left to right; `&&` and `||` stop early. -/
def eval (env : Env) : Expr → Except Err Val
  | .int n => .ok (.u64 n)
  | .bool b => .ok (.bool b)
  | .var x =>
    match env.vars x with
    | some v => .ok v
    | none => .error .stuck
  | .state f =>
    match env.state f with
    | some v => .ok v
    | none => .error .stuck
  | .now => .ok (.u64 env.now)
  | .balance => .ok (.u64 env.balance)
  | .tokenBalance e =>
    match eval env e with
    | .ok (.address a) => .ok (.u64 (env.tokens a).val)
    | .ok _ => .error .stuck
    | .error x => .error x
  | .not e =>
    match eval env e with
    | .ok (.bool b) => .ok (.bool (!b))
    | .ok _ => .error .stuck
    | .error x => .error x
  | .bin op a b =>
    match eval env a with
    | .error x => .error x
    | .ok va =>
      if op = .and ∧ va = .bool false then .ok (.bool false)
      else if op = .or ∧ va = .bool true then .ok (.bool true)
      else
        match eval env b with
        | .error x => .error x
        | .ok vb => applyBin op va vb

/-- Running a statement. -/
def exec (env : Env) : Stmt → Except Err Env
  | .skip => .ok env
  | .seq a b =>
    match exec env a with
    | .ok env' => exec env' b
    | .error x => .error x
  | .let_ x e =>
    match eval env e with
    | .ok v => .ok { env with vars := upd env.vars x (some v) }
    | .error x => .error x
  | .set f e =>
    match eval env e with
    | .ok v => .ok { env with state := upd env.state f (some v) }
    | .error x => .error x
  | .require e code =>
    match eval env e with
    | .ok (.bool true) => .ok env
    | .ok (.bool false) => .error (.require code)
    | .ok _ => .error .stuck
    | .error x => .error x
  | .ite c t f =>
    match eval env c with
    | .ok (.bool true) => exec env t
    | .ok (.bool false) => exec env f
    | .ok _ => .error .stuck
    | .error x => .error x
  | .transfer to amount =>
    match eval env to with
    | .error x => .error x
    | .ok (.address a) =>
      match eval env amount with
      | .error x => .error x
      | .ok (.u64 n) =>
        -- The System program refuses to pay more than the treasury holds.
        -- (It has further reasons to refuse, e.g. rent; all are `transfer`.)
        if n ≤ env.balance then
          .ok { env with balance := env.balance - n, paid := (a, n) :: env.paid }
        else .error .transfer
      | .ok _ => .error .stuck
    | .ok _ => .error .stuck

  | .transferToken src dst n =>
    match eval env src, eval env dst, eval env n with
    | .error x, _, _ => .error x
    | .ok (.address _), .error x, _ => .error x
    | .ok (.address _), .ok (.address _), .error x => .error x
    | .ok (.address a), .ok (.address b), .ok (.u64 k) => moveTokens env a b k
    | _, _, _ => .error .stuck

/-! ## The type checker -/

/-- What the checker knows: the type of each name and of each state field. -/
structure Ctx where
  vars : Nat → Option Ty
  state : Nat → Option Ty

def binTy (op : BinOp) (ta tb : Ty) : Option Ty :=
  match op with
  | .add | .sub | .mul | .div | .rem => if ta = .u64 ∧ tb = .u64 then some .u64 else none
  | .lt | .le | .gt | .ge => if ta = .u64 ∧ tb = .u64 then some .bool else none
  | .eq | .ne => if ta = tb then some .bool else none
  | .and | .or => if ta = .bool ∧ tb = .bool then some .bool else none

def typeOf (Γ : Ctx) : Expr → Option Ty
  | .int n => if n ≤ U64_MAX then some .u64 else none
  | .bool _ => some .bool
  | .var x => Γ.vars x
  | .state f => Γ.state f
  | .now => some .u64
  | .balance => some .u64
  | .tokenBalance e => if typeOf Γ e = some .address then some .u64 else none
  | .not e =>
    match typeOf Γ e with
    | some .bool => some .bool
    | _ => none
  | .bin op a b =>
    match typeOf Γ a, typeOf Γ b with
    | some ta, some tb => binTy op ta tb
    | _, _ => none

/-- Checks a statement; the result is the context after it. A `let` may not
    reuse a name, and the names of an `if` branch end with the branch. -/
def check (Γ : Ctx) : Stmt → Option Ctx
  | .skip => some Γ
  | .seq a b =>
    match check Γ a with
    | some Γ' => check Γ' b
    | none => none
  | .let_ x e =>
    match Γ.vars x, typeOf Γ e with
    | none, some t => some { Γ with vars := upd Γ.vars x (some t) }
    | _, _ => none
  | .set f e =>
    match Γ.state f, typeOf Γ e with
    | some t, some t' => if t = t' then some Γ else none
    | _, _ => none
  | .require e _ => if typeOf Γ e = some .bool then some Γ else none
  | .ite c t f =>
    if typeOf Γ c = some .bool then
      match check Γ t, check Γ f with
      | some _, some _ => some Γ
      | _, _ => none
    else none
  | .transfer to amount =>
    if typeOf Γ to = some .address ∧ typeOf Γ amount = some .u64 then some Γ else none
  | .transferToken src dst n =>
    if typeOf Γ src = some .address ∧ typeOf Γ dst = some .address ∧ typeOf Γ n = some .u64
    then some Γ else none

/-! ## Soundness -/

/-- A value has a type; a u64 is in range. -/
def Val.hasTy : Val → Ty → Prop
  | .u64 n, .u64 => n ≤ U64_MAX
  | .bool _, .bool => True
  | .address _, .address => True
  | _, _ => False

/-- The environment holds a value of the right type for every name and field
    the checker knows, and the clock and the balance are u64. -/
structure EnvOk (Γ : Ctx) (env : Env) : Prop where
  vars : ∀ x t, Γ.vars x = some t → ∃ v, env.vars x = some v ∧ v.hasTy t
  state : ∀ f t, Γ.state f = some t → ∃ v, env.state f = some v ∧ v.hasTy t
  now : env.now ≤ U64_MAX
  balance : env.balance ≤ U64_MAX

/-- The only ways an expression may end. -/
def Sound (r : Except Err Val) (t : Ty) : Prop :=
  match r with
  | .ok v => v.hasTy t
  | .error e => e = .overflow ∨ e = .divideByZero

theorem arith_sound (op : BinOp) (x y : Nat) (t : Ty)
    (hx : x ≤ U64_MAX) (_hy : y ≤ U64_MAX) (h : binTy op .u64 .u64 = some t) :
    Sound (arith op x y) t := by
  have hdiv : x / y ≤ U64_MAX := Nat.le_trans (Nat.div_le_self x y) hx
  have hmod : x % y ≤ U64_MAX := Nat.le_trans (Nat.mod_le x y) hx
  cases op <;> simp [binTy] at h <;> subst h <;> simp only [arith] <;>
    first
      | (split <;> simp [Sound, Val.hasTy] <;> omega)
      | simp [Sound, Val.hasTy]

theorem applyBin_sound (op : BinOp) (va vb : Val) (ta tb t : Ty)
    (ha : va.hasTy ta) (hb : vb.hasTy tb) (h : binTy op ta tb = some t) :
    Sound (applyBin op va vb) t := by
  cases va <;> cases ta <;> simp [Val.hasTy] at ha <;>
    cases vb <;> cases tb <;> simp [Val.hasTy] at hb
  · exact arith_sound op _ _ t ha hb h
  all_goals
    cases op <;> simp [binTy] at h <;> subst h <;>
      simp [applyBin, logic, addrOp, Sound, Val.hasTy]

theorem eval_sound {Γ : Ctx} {env : Env} (ok : EnvOk Γ env) :
    ∀ (e : Expr) (t : Ty), typeOf Γ e = some t → Sound (eval env e) t := by
  intro e
  induction e with
  | int n =>
    intro t h
    simp only [typeOf] at h
    split at h
    · cases h; simpa [eval, Sound, Val.hasTy]
    · cases h
  | bool b => intro t h; simp only [typeOf] at h; cases h; simp [eval, Sound, Val.hasTy]
  | var x =>
    intro t h
    obtain ⟨v, hv, hty⟩ := ok.vars x t h
    simpa [eval, hv, Sound] using hty
  | state f =>
    intro t h
    obtain ⟨v, hv, hty⟩ := ok.state f t h
    simpa [eval, hv, Sound] using hty
  | now => intro t h; simp only [typeOf] at h; cases h; simpa [eval, Sound, Val.hasTy] using ok.now
  | balance =>
    intro t h; simp only [typeOf] at h; cases h; simpa [eval, Sound, Val.hasTy] using ok.balance
  | tokenBalance e ih =>
    intro t h
    simp [typeOf] at h
    obtain ⟨he, rfl⟩ := h
    have se := ih .address he
    simp only [eval]
    cases hr : eval env e with
    | error x => simpa [hr, Sound] using se
    | ok v =>
      rw [hr] at se
      cases v <;> simp [Sound, Val.hasTy] at se ⊢
      exact Nat.le_of_lt_succ (Fin.isLt _)
  | not e ih =>
    intro t h
    simp only [typeOf] at h
    split at h
    · rename_i he
      cases h
      have := ih .bool he
      simp only [eval]
      cases hr : eval env e with
      | error x => simpa [hr, Sound] using this
      | ok v =>
        rw [hr] at this
        cases v <;> simp [Sound, Val.hasTy] at this ⊢
    · cases h
  | bin op a b iha ihb =>
    intro t h
    simp only [typeOf] at h
    split at h
    · rename_i ta tb hta htb
      have sa := iha ta hta
      have sb := ihb tb htb
      simp only [eval]
      cases hra : eval env a with
      | error x => simpa [hra, Sound] using sa
      | ok va =>
        rw [hra] at sa
        simp only
        split
        · -- `false && _`
          rename_i hc
          obtain ⟨hop, hva⟩ := hc
          subst hop
          cases ta <;> cases tb <;> simp [binTy] at h
          subst h
          simp [Sound, Val.hasTy]
        · split
          · -- `true || _`
            rename_i hc
            obtain ⟨hop, hva⟩ := hc
            subst hop
            cases ta <;> cases tb <;> simp [binTy] at h
            subst h
            simp [Sound, Val.hasTy]
          · cases hrb : eval env b with
            | error x => simpa [hrb, Sound] using sb
            | ok vb =>
              rw [hrb] at sb
              exact applyBin_sound op va vb ta tb t sa sb h
    · cases h

/-- The checker only ever adds names, and never touches the state's types. -/
theorem check_mono : ∀ (s : Stmt) (Γ Γ' : Ctx), check Γ s = some Γ' →
    Γ'.state = Γ.state ∧ ∀ x t, Γ.vars x = some t → Γ'.vars x = some t := by
  intro s
  induction s with
  | skip => intro Γ Γ' h; simp only [check] at h; cases h; exact ⟨rfl, fun _ _ h => h⟩
  | seq a b iha ihb =>
    intro Γ Γ' h
    simp only [check] at h
    split at h
    · rename_i Γ₁ h₁
      obtain ⟨s₁, v₁⟩ := iha Γ Γ₁ h₁
      obtain ⟨s₂, v₂⟩ := ihb Γ₁ Γ' h
      exact ⟨s₂.trans s₁, fun x t hx => v₂ x t (v₁ x t hx)⟩
    · cases h
  | let_ x e =>
    intro Γ Γ' h
    simp only [check] at h
    split at h
    · rename_i t hnone _
      cases h
      refine ⟨rfl, fun y ty hy => ?_⟩
      have : y ≠ x := by
        intro hxy; subst hxy; rw [hnone] at hy; cases hy
      simp [upd, this, hy]
    · cases h
  | set f e =>
    intro Γ Γ' h
    simp only [check] at h
    split at h
    · split at h
      · cases h; exact ⟨rfl, fun _ _ h => h⟩
      · cases h
    · cases h
  | require e code =>
    intro Γ Γ' h
    simp only [check] at h
    split at h
    · cases h; exact ⟨rfl, fun _ _ h => h⟩
    · cases h
  | ite c t f _ _ =>
    intro Γ Γ' h
    simp only [check] at h
    split at h
    · split at h
      · cases h; exact ⟨rfl, fun _ _ h => h⟩
      · cases h
    · cases h
  | transfer | transferToken =>
    intro Γ Γ' h
    simp only [check] at h
    split at h
    · cases h; exact ⟨rfl, fun _ _ h => h⟩
    · cases h

/-- An environment that is good for a context is good for any smaller one. -/
theorem EnvOk.weaken {Γ Γ' : Ctx} {env : Env} (ok : EnvOk Γ' env)
    (hs : Γ'.state = Γ.state) (hv : ∀ x t, Γ.vars x = some t → Γ'.vars x = some t) :
    EnvOk Γ env :=
  ⟨fun x t h => ok.vars x t (hv x t h), fun f t h => ok.state f t (hs ▸ h), ok.now, ok.balance⟩

/-- The only ways a statement may end. -/
def SoundS (Γ' : Ctx) (r : Except Err Env) : Prop :=
  match r with
  | .ok env' => EnvOk Γ' env'
  | .error e => e ≠ .stuck

theorem sound_ne_stuck {r : Except Err Val} {t : Ty} {x : Err}
    (h : Sound r t) (hr : r = .error x) : x ≠ .stuck := by
  subst hr
  simp only [Sound] at h
  rcases h with h | h <;> subst h <;> simp

/-- A statement the checker accepts cannot go wrong, and leaves a well-typed
    environment behind. -/
theorem exec_sound : ∀ (s : Stmt) (Γ Γ' : Ctx) (env : Env),
    check Γ s = some Γ' → EnvOk Γ env → SoundS Γ' (exec env s) := by
  intro s
  induction s with
  | skip =>
    intro Γ Γ' env h ok
    simp only [check] at h; cases h
    simpa [exec, SoundS] using ok
  | seq a b iha ihb =>
    intro Γ Γ' env h ok
    simp only [check] at h
    split at h
    · rename_i Γ₁ h₁
      have sa := iha Γ Γ₁ env h₁ ok
      simp only [exec]
      cases hr : exec env a with
      | error x => rw [hr] at sa; simpa [SoundS] using sa
      | ok env₁ =>
        rw [hr] at sa
        exact ihb Γ₁ Γ' env₁ h sa
    · cases h
  | let_ x e =>
    intro Γ Γ' env h ok
    simp only [check] at h
    split at h
    · rename_i t hnone hty
      cases h
      have se := eval_sound ok e t hty
      simp only [exec]
      cases hr : eval env e with
      | error err => simpa [SoundS] using sound_ne_stuck se hr
      | ok v =>
        rw [hr] at se
        refine ⟨fun y ty hy => ?_, ok.state, ok.now, ok.balance⟩
        by_cases hxy : y = x
        · subst hxy
          simp [upd] at hy ⊢
          subst hy
          exact se
        · simp [upd, hxy] at hy ⊢
          exact ok.vars y ty hy
    · cases h
  | set f e =>
    intro Γ Γ' env h ok
    simp only [check] at h
    split at h
    · rename_i t t' hf hty
      split at h
      · rename_i htt
        cases h
        subst htt
        have se := eval_sound ok e t hty
        simp only [exec]
        cases hr : eval env e with
        | error err => simpa [SoundS] using sound_ne_stuck se hr
        | ok v =>
          rw [hr] at se
          refine ⟨ok.vars, fun g ty hg => ?_, ok.now, ok.balance⟩
          by_cases hgf : g = f
          · subst hgf
            rw [hf] at hg
            cases hg
            simpa [upd] using se
          · simp [upd, hgf]
            exact ok.state g ty hg
      · cases h
    · cases h
  | require e code =>
    intro Γ Γ' env h ok
    simp only [check] at h
    split at h
    · rename_i hty
      cases h
      have se := eval_sound ok e .bool hty
      simp only [exec]
      cases hr : eval env e with
      | error err => simpa [SoundS] using sound_ne_stuck se hr
      | ok v =>
        rw [hr] at se
        cases v with
        | bool b => cases b <;> simp [SoundS, ok]
        | u64 n => simp [Sound, Val.hasTy] at se
        | address a => simp [Sound, Val.hasTy] at se
    · cases h
  | ite c t f iht ihf =>
    intro Γ Γ' env h ok
    simp only [check] at h
    split at h
    · rename_i hty
      split at h
      · rename_i Γt Γf ht hf
        cases h
        have sc := eval_sound ok c .bool hty
        simp only [exec]
        cases hr : eval env c with
        | error err => simpa [SoundS] using sound_ne_stuck sc hr
        | ok v =>
          rw [hr] at sc
          cases v with
          | u64 n => simp [Sound, Val.hasTy] at sc
          | address a => simp [Sound, Val.hasTy] at sc
          | bool b =>
            cases b
            · -- the `else` branch; its names end here
              have s := ihf Γ Γf env hf ok
              obtain ⟨ms, mv⟩ := check_mono f Γ Γf hf
              simp only
              cases hx : exec env f with
              | error x => rw [hx] at s; simpa [SoundS] using s
              | ok env' => rw [hx] at s; exact EnvOk.weaken s ms mv
            · have s := iht Γ Γt env ht ok
              obtain ⟨ms, mv⟩ := check_mono t Γ Γt ht
              simp only
              cases hx : exec env t with
              | error x => rw [hx] at s; simpa [SoundS] using s
              | ok env' => rw [hx] at s; exact EnvOk.weaken s ms mv
      · cases h
    · cases h
  | transfer to amount =>
    intro Γ Γ' env h ok
    simp only [check] at h
    split at h
    · rename_i hty
      obtain ⟨hto, hamt⟩ := hty
      cases h
      have st := eval_sound ok to .address hto
      have sa := eval_sound ok amount .u64 hamt
      simp only [exec]
      cases hr : eval env to with
      | error err => simpa [SoundS] using sound_ne_stuck st hr
      | ok v =>
        rw [hr] at st
        cases v with
        | u64 n => simp [Sound, Val.hasTy] at st
        | bool b => simp [Sound, Val.hasTy] at st
        | address a =>
          simp only
          cases hr2 : eval env amount with
          | error err => simpa [SoundS] using sound_ne_stuck sa hr2
          | ok w =>
            rw [hr2] at sa
            cases w with
            | bool b => simp [Sound, Val.hasTy] at sa
            | address a => simp [Sound, Val.hasTy] at sa
            | u64 n =>
              simp only
              split
              · refine ⟨ok.vars, ok.state, ok.now, ?_⟩
                have := ok.balance
                show env.balance - n ≤ U64_MAX
                omega
              · simp [SoundS]
    · cases h
  | transferToken src dst n =>
    intro Γ Γ' env h ok
    simp [check] at h
    obtain ⟨⟨hs, hd, hn⟩, rfl⟩ := h
    have ss := eval_sound ok src .address hs
    have sd := eval_sound ok dst .address hd
    have sn := eval_sound ok n .u64 hn
    simp only [exec]
    cases h₁ : eval env src with
    | error x => exact sound_ne_stuck ss h₁
    | ok v =>
      rw [h₁] at ss
      cases v <;> simp [Sound, Val.hasTy] at ss
      cases h₂ : eval env dst with
      | error x => exact sound_ne_stuck sd h₂
      | ok v =>
        rw [h₂] at sd
        cases v <;> simp [Sound, Val.hasTy] at sd
        cases h₃ : eval env n with
        | error x => exact sound_ne_stuck sn h₃
        | ok v =>
          rw [h₃] at sn
          cases v <;> simp [Sound, Val.hasTy] at sn
          simp only [moveTokens]
          split
          · split
            · exact ok
            · split
              · exact ⟨ok.vars, ok.state, ok.now, ok.balance⟩
              · simp [SoundS]
          · simp [SoundS]

/-- A transfer never pays more than the treasury held, and the balance the
    program sees goes down by exactly what was paid. -/
theorem transfer_exact (env env' : Env) (to amount : Expr)
    (h : exec env (.transfer to amount) = .ok env') :
    ∃ a n, env'.paid = (a, n) :: env.paid ∧ n ≤ env.balance ∧ env'.balance = env.balance - n := by
  simp only [exec] at h
  split at h
  · cases h
  · split at h
    · cases h
    · split at h
      · cases h; rename_i a _ _ n _ hle; exact ⟨a, n, rfl, hle, rfl⟩
      · cases h
    · cases h
  · cases h

end Sust
