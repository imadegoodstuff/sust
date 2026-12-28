/-
  Lists what each main theorem depends on. `sorryAx` must not appear.
  Run: lake env lean Audit.lean
-/
import Lean
import Sust

open Lean

-- Check dependency names in the environment, not the pretty-printed output.
run_cmd do
  let env ← getEnv
  let allowed := [`propext, `Quot.sound, `Classical.choice]
  for (n, info) in env.constants do
    if (`Sust).isPrefixOf n then
      match info with
      | .axiomInfo _ => throwError "unexpected declaration: {n}"
      | .thmInfo _ =>
        for dep in ← collectAxioms n do
          unless allowed.contains dep do
            throwError "{n} depends on {dep}"
      | _ => pure ()

#print axioms Sust.eval_sound
#print axioms Sust.exec_sound
#print axioms Sust.sound_ne_stuck
#print axioms Sust.transfer_exact
#print axioms Sust.fold_correct
#print axioms Sust.fold_literal
#print axioms Sust.power_two_lowering
#print axioms Sust.Protocol.authorized
#print axioms Sust.Protocol.no_replay
#print axioms Sust.Protocol.every_nonce
#print axioms Sust.Protocol.nothing_without_signature
#print axioms Sust.optimize_correct
#print axioms Sust.optimize_sound
#print axioms Sust.token_exact
#print axioms Sust.exec_payments
#print axioms Sust.Protocol.transact_rollback
#print axioms Sust.Protocol.transact_commit
#print axioms Sust.Artifact.packed_safe
#print axioms Sust.Artifact.certify
#print axioms Sust.Artifact.Certified.mint_agreement
#print axioms Sust.Artifact.commit_safe
#print axioms Sust.Artifact.rollback
#print axioms Sust.Artifact.pay_spec
#print axioms Sust.V2.message_binding
#print axioms Sust.V2.open_exact
#print axioms Sust.V2.single_session
#print axioms Sust.V2.close_exact
#print axioms Sust.V2.cleanup_expired
#print axioms Sust.V2.authorized
#print axioms Sust.V2.execute_exact
#print axioms Sust.V2.finalize_iff
#print axioms Sust.V2.finalize_authorized
#print axioms Sust.V2.progress_run
#print axioms Sust.V2.reachable
#print axioms Sust.V2.no_replay
#print axioms Sust.V2.cancel_clears
