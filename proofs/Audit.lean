/-
  Lists what each main theorem depends on. `sorryAx` must not appear.
  Run: lake env lean Audit.lean
-/
import Sust

#print axioms Sust.eval_sound
#print axioms Sust.exec_sound
#print axioms Sust.sound_ne_stuck
#print axioms Sust.transfer_exact
#print axioms Sust.fold_correct
#print axioms Sust.fold_literal
#print axioms Sust.Protocol.authorized
#print axioms Sust.Protocol.no_replay
#print axioms Sust.Protocol.every_nonce
#print axioms Sust.Protocol.nothing_without_signature
