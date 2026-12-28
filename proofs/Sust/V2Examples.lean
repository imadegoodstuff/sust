import Sust.V2Trace

/-! Executable boundary checks, reduced by the kernel at build time.
    The fixture supplies opaque acceptance flags; it performs no cryptography. -/
namespace Sust.V2.Examples

def policy : Policy where
  genesis := 10
  program := 20
  vault := 30
  hybrid := true
  authority := id
  coSigner := fun _ => 9
  recoveryKey := 2
  delaySlots := 150
  hash := fun _ => 42
  valid := fun _ _ sig => sig == 1

def op (slot : Nat) : Tx := ⟨slot, fun a => a == 1 || a == 9⟩
def recovery (slot : Nat) : Tx := ⟨slot, fun a => a == 2⟩
def unsigned (slot : Nat) : Tx := ⟨slot, fun _ => false⟩

def prepared (s : State) (tx : Tx) (c : Call) (sig : Nat := 1) : State :=
  run policy s [(tx, .start (tx.slot + 1200) c), (tx, .upload c.role sig), (tx, .check c.role)]

def ready := prepared (init 1) (op 5) (.contract 0)
def both := prepared ready (recovery 6) (.initiate 7)
def proposed := step policy both (recovery 10, .execute (.initiate 7))
def atDeadline := step policy proposed (unsigned 160, .finalize)
def closedStale := step policy proposed (op 11, .close .operator 1)
def afterCancel := step policy (prepared closedStale (op 11) .cancel) (op 11, .execute .cancel)

example : (openSession policy (init 1) (op 5) 1206 (.contract 0)).isNone = true := by rfl
example : (openSession policy ready (op 6) 7 .cancel).isNone = true := by rfl
example : (execute policy ready (op 1204) (.contract 0)).isSome = true := by rfl
example : (execute policy ready (op 1205) (.contract 0)).isNone = true := by rfl
example : (execute policy ready (op 6) (.rotate 7)).isNone = true := by rfl
example : (execute policy ready ⟨6, fun a => a == 1⟩ (.contract 0)).isNone = true := by rfl
example : (execute policy (prepared (init 1) (op 5) (.contract 0) 0)
    (op 6) (.contract 0)).isNone = true := by rfl
example : (close ready (unsigned 1204) .operator 1).isNone = true := by rfl
example : (close ready (unsigned 1205) .operator 2).isNone = true := by rfl
example : (step policy ready (unsigned 1205, .close .operator 1)).refunds = [1] := by rfl
example : both.sessions .operator = ready.sessions .operator := by rfl
example : proposed.vault.pending = some ⟨7, 160⟩ := by rfl
example : (execute policy proposed (op 11) (.contract 0)).isNone = true := by rfl
example : (finalize proposed (unsigned 159)).isNone = true := by rfl
example : atDeadline.vault = ⟨2, 1, 7, none⟩ := by rfl
example : afterCancel.vault = ⟨2, 0, 1, none⟩ := by rfl
example : (finalize afterCancel (unsigned 160)).isNone = true := by rfl
example : (step policy (prepared (init 1) (op 5) (.rotate 7))
    (op 6, .execute (.rotate 7))).vault = ⟨1, 1, 7, none⟩ := by rfl
example : eligible { policy with delaySlots := 149 } (init 1).vault 0 (.initiate 7) = false := by rfl
example : eligible { policy with delaySlots := 10000000 } (init 1).vault 0 (.initiate 7) = true := by rfl
example : eligible { policy with delaySlots := 10000001 } (init 1).vault 0 (.initiate 7) = false := by rfl
example : eligible policy (init 1).vault U64_MAX (.initiate 7) = false := by rfl

end Sust.V2.Examples
