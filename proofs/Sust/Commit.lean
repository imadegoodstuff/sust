import Sust.Artifact
import Sust.V2Trace

namespace Sust.Artifact

open V2

/-- `passed` abstracts the account loader and runtime checks on the decoded
    parameters. Only the contract path (purpose zero) invokes a generated arm. -/
def commit (p : Policy) (s : State) (tx : Tx) (payload : Nat) (f : Arm)
    (passed : AccountCheck → Bool) (e : Env) : State × Env :=
  match execute p s tx (.contract payload) with
  | none => (s, e)
  | some t =>
    if f.sig.checks.all passed then
      match exec e f.body with
      | .ok r => (t, r)
      | .error _ => (s, e)
    else (s, e)

variable {p : Policy} {s t : State} {tx : Tx} {payload : Nat} {f : Arm}
  {passed : AccountCheck → Bool} {e r : Env} {i : Interface} {o : Emission}

theorem rollback (bad : execute p s tx (.contract payload) = none ∨
    (∃ g ∈ f.sig.checks, passed g = false) ∨ (∃ err, exec e f.body = .error err)) :
    commit p s tx payload f passed e = (s, e) := by
  unfold commit
  split
  · rfl
  · rename_i next ok
    split
    · rename_i checks
      rcases bad with denied | ⟨g, mem, failed⟩ | ⟨err, failed⟩
      · rw [denied] at ok; contradiction
      · have := List.all_eq_true.mp checks g mem
        rw [failed] at this; contradiction
      · simp [failed]
    · rfl

/-- Instantiate this predicate for each extracted pair. A successful change
    witnesses the IDL entry and every one of its ordered Rust preconditions. -/
def CommitSafe (i : Interface) (o : Emission) : Prop :=
  ∀ (p : Policy) (s t : State) (tx : Tx) (payload : Nat) (f : Arm)
    (passed : AccountCheck → Bool) (e r : Env),
    Inv p s → f ∈ o.arms → EnvOk (context i f) e →
    commit p s tx payload f passed e = (t, r) → (t, r) ≠ (s, e) →
    f.sig ∈ i.functions ∧ (∀ g ∈ f.sig.checks, passed g = true) ∧
    (∃ x, Authorized p s t tx (.contract payload) x) ∧
    Inv p t ∧ t.vault.nonce = s.vault.nonce + 1 ∧
    t.vault.keyVersion = s.vault.keyVersion ∧ t.sessions .operator = none ∧
    exec e f.body = .ok r ∧ EnvOk (context i f) r ∧ Payments e r

theorem commit_safe (cert : Certified i o) : CommitSafe i o := by
  intro p s t tx payload f passed e r inv mem typed h changed
  unfold commit at h
  split at h
  · exact False.elim (changed h.symm)
  · rename_i next accepted
    split at h
    · rename_i checks
      split at h
      · rename_i result ran
        cases h
        obtain ⟨hn, hv, closed, _⟩ := execute_exact inv accepted
        exact ⟨by rw [cert.dispatch]; exact List.mem_map_of_mem mem,
          List.all_eq_true.mp checks, authorized inv accepted, inv_execute inv accepted,
          hn, by simpa [Call.purpose] using hv, closed, ran,
          (cert.safe f mem e typed).2.2 _ ran⟩
      · exact False.elim (changed h.symm)
    · exact False.elim (changed h.symm)

/-- Independently specified behavior of the generated `examples/vault.sust`
    arm. Covers all arguments and balances, not just a sample run. -/
def PaySpec (o : Emission) : Prop :=
  ∃ arm, o.arms = [arm] ∧ arm.sig = ⟨0, "pay", [("to", .address), ("amount", .u64)], []⟩ ∧
    ∀ (e : Env) (to n : Nat), e.vars 0 = some (.address to) → e.vars 1 = some (.u64 n) →
      exec e arm.body =
        if n = 0 then .error (.require 0)
        else if n ≤ e.balance then .ok { e with balance := e.balance - n, paid := (to, n) :: e.paid }
        else .error .transfer

theorem pay_spec (arm : Arm) (arms : o.arms = [arm])
    (sig : arm.sig = ⟨0, "pay", [("to", .address), ("amount", .u64)], []⟩)
    (body : arm.body = .seq (.require (.bin .gt (.var 1) (.int 0)) 0)
      (.seq (.transfer (.var 0) (.var 1)) .skip)) : PaySpec o := by
  refine ⟨arm, arms, sig, ?_⟩
  intro e to n dest amount
  rw [body]
  cases n with
  | zero => simp [exec, eval, amount, applyBin, arith]
  | succ n =>
    by_cases enough : n + 1 ≤ e.balance <;>
      simp [exec, eval, amount, dest, applyBin, arith, enough]

end Sust.Artifact
