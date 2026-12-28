/-
  Model of constant folding (`check.rs`: `fold_int`, the bool case next
  to it, and `!` of a known bool). The separate arithmetic lemma covers
  the power-of-two lowering in `gen.rs`, not all backend optimizations.

  Main result
    `fold_correct`   if folding succeeds, the folded expression has the same
                     meaning as the original in every environment: the same
                     value, or the same error.

  Folding fails (the compiler reports an error) when an operation on two
  known values would stop the call, or when something is divided by a
  literal zero.
-/
import Sust.Lang

namespace Sust

/-- For a successful unsigned numerator, the backend's shift and mask
    agree with checked arithmetic. The extractor restricts k to 0..63. -/
theorem power_two_lowering (x k : Nat) :
    arith .div x (2 ^ k) = .ok (.u64 (x >>> k)) ∧
    arith .rem x (2 ^ k) = .ok (.u64 (x &&& (2 ^ k - 1))) := by
  simp [arith, Nat.shiftRight_eq_div_pow, Nat.and_two_pow_sub_one_eq_mod]

/-- The value of a literal. -/
def lit? : Expr → Option Val
  | .int n => some (.u64 n)
  | .bool b => some (.bool b)
  | _ => none

/-- The literal for a value. There are no address literals. -/
def ofVal : Val → Option Expr
  | .u64 n => some (.int n)
  | .bool b => some (.bool b)
  | .address _ => none

/-- Fold one operator whose operands are already folded. `none` is a compile error. -/
def foldBin (op : BinOp) (a b : Expr) : Option Expr :=
  match lit? a, lit? b with
  | some va, some vb =>
    match applyBin op va vb with
    | .ok v => ofVal v
    | .error _ => none
  | _, _ =>
    if (op = .div ∨ op = .rem) ∧ lit? b = some (.u64 0) then none
    else some (.bin op a b)

def fold : Expr → Option Expr
  | .tokenBalance e => (fold e).map .tokenBalance
  | .not e =>
    match fold e with
    | some e' =>
      match lit? e' with
      | some (.bool b) => some (.bool (!b))
      | _ => some (.not e')
    | none => none
  | .bin op a b =>
    match fold a, fold b with
    | some a', some b' => foldBin op a' b'
    | _, _ => none
  | .int n => some (.int n)
  | .bool b => some (.bool b)
  | .var x => some (.var x)
  | .state f => some (.state f)
  | .now => some .now
  | .balance => some .balance

theorem eval_lit {e : Expr} {v : Val} (h : lit? e = some v) (env : Env) : eval env e = .ok v := by
  cases e <;> simp [lit?] at h <;> subst h <;> simp [eval]

theorem eval_ofVal {e : Expr} {v : Val} (h : ofVal v = some e) (env : Env) : eval env e = .ok v := by
  cases v <;> simp [ofVal] at h <;> subst h <;> simp [eval]

/-- The meaning of `a op b` depends only on the meanings of `a` and `b`. -/
theorem eval_bin_congr (env : Env) (op : BinOp) {a a' b b' : Expr}
    (ha : eval env a' = eval env a) (hb : eval env b' = eval env b) :
    eval env (.bin op a' b') = eval env (.bin op a b) := by
  simp only [eval, ha, hb]

theorem eval_not_congr (env : Env) {e e' : Expr} (h : eval env e' = eval env e) :
    eval env (.not e') = eval env (.not e) := by
  simp only [eval, h]

theorem foldBin_correct (op : BinOp) (a b e' : Expr) (h : foldBin op a b = some e') (env : Env) :
    eval env e' = eval env (.bin op a b) := by
  unfold foldBin at h
  split at h
  · rename_i va vb ha hb
    have ea := eval_lit ha env
    have eb := eval_lit hb env
    split at h
    · rename_i v hv
      rw [eval_ofVal h env]
      simp only [eval, ea, eb]
      by_cases h1 : op = .and ∧ va = .bool false
      · obtain ⟨hop, hva⟩ := h1
        subst hop; subst hva
        cases vb <;> simp [applyBin, logic] at hv
        subst hv
        simp
      · by_cases h2 : op = .or ∧ va = .bool true
        · obtain ⟨hop, hva⟩ := h2
          subst hop; subst hva
          cases vb <;> simp [applyBin, logic] at hv
          subst hv
          simp
        · simp [h1, h2, hv]
    · cases h
  · split at h
    · cases h
    · cases h; rfl

/-- Folding does not change what an expression means. -/
theorem fold_correct : ∀ (e e' : Expr), fold e = some e' → ∀ env : Env, eval env e' = eval env e := by
  intro e
  induction e with
  | int n => intro e' h env; simp only [fold] at h; cases h; rfl
  | bool b => intro e' h env; simp only [fold] at h; cases h; rfl
  | var x => intro e' h env; simp only [fold] at h; cases h; rfl
  | state f => intro e' h env; simp only [fold] at h; cases h; rfl
  | now => intro e' h env; simp only [fold] at h; cases h; rfl
  | balance => intro e' h env; simp only [fold] at h; cases h; rfl
  | tokenBalance e ih =>
    intro e' h env
    simp [fold] at h
    obtain ⟨a, ha, rfl⟩ := h
    simp only [eval, ih a ha env]
  | not e ih =>
    intro e' h env
    simp only [fold] at h
    split at h
    · rename_i e₁ he₁
      have ih₁ := ih e₁ he₁ env
      split at h
      · rename_i b hb
        cases h
        have := eval_lit hb env
        simp only [eval, ← ih₁, this]
      · cases h
        exact eval_not_congr env ih₁
    · cases h
  | bin op a b iha ihb =>
    intro e' h env
    simp only [fold] at h
    split at h
    · rename_i a' b' ha' hb'
      rw [foldBin_correct op a' b' e' h env]
      exact eval_bin_congr env op (iha a' ha' env) (ihb b' hb' env)
    · cases h

/-- What the compiler folds to a literal is what the program would have computed. -/
theorem fold_literal (e e' : Expr) (v : Val) (h : fold e = some e') (hl : lit? e' = some v)
    (env : Env) : eval env e = .ok v := by
  rw [← fold_correct e e' h env]
  exact eval_lit hl env

/-- A total optimization pass on already accepted code. On a folding error
    keep the original expression; this is not the compiler's rejection policy. -/
def optimize (e : Expr) : Expr := (fold e).getD e

theorem optimize_eval (env : Env) (e : Expr) : eval env (optimize e) = eval env e := by
  unfold optimize
  cases h : fold e with
  | none => rfl
  | some a => exact fold_correct e a h env

def optimizeStmt : Stmt → Stmt
  | .skip => .skip
  | .seq a b => .seq (optimizeStmt a) (optimizeStmt b)
  | .let_ x e => .let_ x (optimize e)
  | .set f e => .set f (optimize e)
  | .require e c => .require (optimize e) c
  | .ite c a b => .ite (optimize c) (optimizeStmt a) (optimizeStmt b)
  | .transfer a n => .transfer (optimize a) (optimize n)
  | .transferToken a b n => .transferToken (optimize a) (optimize b) (optimize n)

/-- Whole bodies, including errors, short-circuit conditions and payment effects. -/
theorem optimize_correct (s : Stmt) (env : Env) :
    exec env (optimizeStmt s) = exec env s := by
  induction s generalizing env <;> simp_all only [optimizeStmt, exec, optimize_eval]

theorem optimize_sound {s : Stmt} {Γ Γ' : Ctx} {env : Env}
    (h : check Γ s = some Γ') (ok : EnvOk Γ env) :
    SoundS Γ' (exec env (optimizeStmt s)) := by
  rw [optimize_correct]
  exact exec_sound s Γ Γ' env h ok

end Sust
