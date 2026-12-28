# Sust Lean proofs and generated-artifact checks

Run from the repository root with Python 3, Cargo, Bash and the Lean toolchain
pinned in `proofs/lean-toolchain`. No Solana node or deployment is needed.

```sh
(cd proofs && lake build)
bash scripts/lean-audit.sh
python3 scripts/verify-artifact.py examples/allowance.sust
python3 scripts/verify-artifact.py --self-test
```

The verifier builds the local `sustc`, runs its `idl` and `emit` commands and
checks the resulting pair. For existing files (including the IDL and generated
`src/lib.rs` from a build), pass one source and `--idl`, `--rust` or both.
Use the same spelling of the source path: it occurs in the generated comment.
The byte comparison intentionally rejects even a reformatted file. A missing
option means **generate** that side, not find it in a deployment directory.

```sh
tmp=$(mktemp -d)
cargo run -q --manifest-path sustc/Cargo.toml -- idl examples/vault.sust > "$tmp/vault.json"
cargo run -q --manifest-path sustc/Cargo.toml -- emit examples/vault.sust > "$tmp/lib.rs"
python3 scripts/verify-artifact.py examples/vault.sust \
  --idl "$tmp/vault.json" --rust "$tmp/lib.rs" --certificate "$tmp/Pair.lean"
(cd proofs && lake env lean "$tmp/Pair.lean")

# Expected failure: different source, same supplied files.
python3 scripts/verify-artifact.py examples/split.sust \
  --idl "$tmp/vault.json" --rust "$tmp/lib.rs"
```

Success prints `ARTIFACT-OK`; mismatches, unsupported syntax, failed builds
and failed proofs exit nonzero. `--certificate` creates a **new** file only
after Lean succeeds. Rechecking a saved certificate proves facts about its
embedded data, not about files that might have changed since extraction.

## What the checks establish

1. Re-emission checks identity with this compiler's output. This also catches
   a changed constant or recipient that would still be well typed.
2. A Python parser consumes the generated Rust subset, including dispatch,
   argument readers, argument order, `finish`, function signatures, scoped
   locals, expressions, state accesses, guards and transfers. It rejects
   unrecognized forms. It checks that emitted guard codes occur in IDL order
   and that emitted token operations have the IDL token flag. Dead code may
   leave extra entries in the IDL.
3. The parser constructs **separate** Lean values from the IDL and Rust.
   `Sust.Artifact.certify` is instantiated by kernel reduction (`by rfl`).
   The checker requires a packed layout of at most 10,164 bytes; matching
   state size, function names, selectors and parameter names/types; 1–256
   consecutive selectors; declared offset/type pairs for every extracted
   access; and successful statement type checking for every body.
   `Certified` gives disjoint fields, in-bounds accesses, unique byte selectors,
   and typed execution and SOL accounting for every extracted arm started
   in a well-typed model environment.
4. `--self-test` includes the examples, test programs and `optimization.sust`.
   It also **bypasses the byte comparison** for six mutations of real output.
   Lean must reduce `accepts` to `false` for a wrong state length, selector,
   read offset, write offset, payment amount type and overlapping IDL fields.

## Model and trust boundary

- `Lang` and `Effects` model checked u64 operations and typed state. Successful
  bodies prepend exactly the SOL payments deducted from the initial balance.
  Token moves require abstract permission and funds, preserve unrelated accounts
  and handle self-transfers; token balances are total, readable u64 values.
  Account loading, ownership, actual CPI outcomes, fees and rent are not proved.
- `Fold` proves model constant folding preserves results and errors, including
  whole statements (the total pass keeps an expression on folding failure).
  The shift/mask lemma justifies interpreting unsigned right shifts and low-bit
  masks as division/remainder by a power of two. This is not a proof of every
  optimizer pass or of source-to-Rust semantic equivalence.
- `Protocol` models a single vault, with upload and verification abstracted.
  `transact_commit` assumes the protocol invariant (proved from `init` by
  `inv_run`) and connects state changes to signer flags, the session's stored
  signature accepted by `valid` for the current nonce and call hash, bounded
  nonce increment, session consumption, a log entry and successful execution.
  `transact_rollback` covers denied access, nonce exhaustion, an unchanged
  protocol nonce and body errors. The body/environment are supplied by the
  caller; binding encoded calls to them, signer facts, the hash function and
  the signature predicate are external premises. No signature implementation
  or cryptographic security claim follows.
- Lean checks **the extracted data**. Python parsing, name assignment,
  normalization, the correspondence of access lists to syntax, and the
  association of source and emitted bytes remain outside that proof. Local
  Rust type annotations are parsed but model types are inferred. No Rust
  compiler, runtime, executable `.so`, arbitrary sBPF or deployed account is
  verified by this command.

`lean-audit.sh` builds the library and runs `Audit.lean`, which inspects
theorem dependencies under `Sust` and reports the main results. Only Lean's
standard `propext`, `Quot.sound` and `Classical.choice` are allowed. No
additional project assumptions are introduced as axioms.
