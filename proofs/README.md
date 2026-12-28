# Sust Lean proofs and generated-artifact checks

Run from the repository root with Python 3, Cargo, Bash and the Lean toolchain
pinned in `proofs/lean-toolchain`. No Solana node or deployment is needed.

```sh
(cd proofs && lake build)
bash scripts/lean-audit.sh
python3 scripts/verify-artifact.py examples/allowance.sust
python3 scripts/verify-artifact.py examples/vault.sust examples/typed_vault.sust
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
   locals, expressions, state accesses, guards and transfers. Between `finish`
   and the function call it extracts `signer`, `treasury_pda`, `pda`,
   `token_account`, `token2022_account`, `associated_token` and
   `associated_token2022` checks, including seed, mint, owner and decimals
   where applicable. Ordinary and associated accounts retain distinct checks
   but share balance and transfer methods for the same token program.
   The parser checks routes, including explicit source ownership by the
   treasury, before normalization. Unknown IDL fields or Rust
   forms fail the gate, including when invoked by `sustc build --verify`.
   It checks that emitted guard codes occur in IDL order
   and that emitted token operations have the IDL token flag. Dead code may
   leave extra entries in the IDL.
3. The parser constructs **separate** Lean values from the IDL and Rust.
   `Sust.Artifact.certify` is instantiated by kernel reduction (`by rfl`).
   The checker requires a packed layout of at most 10,164 bytes; matching
   state size, function names, selectors, parameter names/types and ordered
   account checks (including unused constrained parameters); 1–256
   consecutive selectors; declared offset/type pairs for every extracted
   access; and successful statement type checking for every body.
   `Signature.accountsOK` checks unique parameters and check targets, address
   references, plain or signer PDA seeds, plain mints, non-token owners and
   byte-sized decimals. `Certified.mint_agreement` proves that all checks
   naming the same mint in one arm agree on program and precision.
   `Certified` also gives disjoint fields, in-bounds accesses, unique byte selectors,
   and typed execution and SOL accounting for every extracted arm started
   in a well-typed model environment.
4. Each pair also instantiates `CommitSafe`: a changing V2 contract transaction
   requires authorization, every account check in the matching IDL signature,
   a successful body and SOL conservation. `rollback` covers denial, a failed
   account check or a body error. For the repository's `examples/vault.sust`,
   `PaySpec` additionally checks the extracted body against an independent
   specification for every recipient, amount and balance: zero fails guard 0,
   insufficient funds fail, and success pays exactly the specified recipient
   once and debits exactly the requested amount.
5. `--self-test` includes the examples, test programs, `optimization.sust`
   and `associated.sust` (forward references and mixed token routes).
   It also **bypasses the byte comparison** for mutations of real output.
   Lean must reduce `accepts` to `false` for a wrong state length, selector,
   read offset, write offset, payment amount type, overlapping IDL fields,
   missing signer check, dropped token owner, substituted account check or
   mismatched seed, owner or Token-2022 decimals. Mutating **both** signatures
   identically must still fail for invalid seed, mint or owner roles and
   conflicting decimals on an unused account. The parser rejects malformed
   metadata and incompatible balance or transfer methods.

## V2 state machine

`Sust/V2.lean` and `Sust/V2Trace.lean` model one configured vault. `lake build`
also runs the kernel-reduced traces in `Sust/V2Examples.lean`, including both
sides of expiry and delay boundaries, simultaneous role sessions, unsigned
cleanup, stale sessions, failed verification, rotation and cancellation.

- `message_binding` concerns equality of ten structural fields: genesis,
  program, vault, protocol 2, algorithm, keyVersion, nonce, expiresAt, purpose
  and callHash. Contract, rotation, cancellation and independent recovery
  initiation map to purposes 0, 1, 2 and 3. The algorithm tag is 1 or 2 for
  operator calls and 3 for recovery. No byte serialization or digest
  injectivity is assumed. `authorized` uses the **stored** verification
  result, the active key, authority signature and, for hybrid operator calls,
  the additional signer. Recovery uses its own key and authority.
- `open_exact` and `single_session` bound the lifetime to 1–1200 slots and
  keep a separate slot per role. Upload, verification and execution require
  `slot < expiresAt`. `close_exact`, `cleanup_expired` and `execute_exact`
  model the refund recipient, not the rent amount. At or after expiry the
  authority's signature is unnecessary for cleanup.
- `progress_run` proves the invariant and monotone counters over arbitrary
  traces, including refused attempts. `no_replay` orders the nonces of any
  two successful executions. Each consumes one nonce; only active rotation
  also advances keyVersion on the execute path. `finalize_iff` requires a
  pending proposal, `slot ≥ pendingSlot` and room in both counters.
  `finalize_authorized` recovers an accepted recovery signature and a schedule
  made with a delay of 150–10,000,000 slots, installs the proposed key, clears
  the proposal and increments both counters. `cancel_clears` rules out
  finalization until there is another proposal.

## Model and trust boundary

- `Lang` and `Effects` model checked u64 operations and typed state. Successful
  bodies prepend exactly the SOL payments deducted from the initial balance.
  Token moves require abstract permission and funds, preserve unrelated accounts
  and handle self-transfers; token balances are total, readable u64 values.
  Account loading, PDA/ATA derivation, ownership, actual CPI outcomes, fees
  and rent are not proved.
- `Fold` proves model constant folding preserves results and errors, including
  whole statements (the total pass keeps an expression on folding failure).
  The shift/mask lemma justifies interpreting unsigned right shifts and low-bit
  masks as division/remainder by a power of two. This is not a proof of every
  optimizer pass or of source-to-Rust semantic equivalence.
- `Protocol` models the original single-vault protocol, with upload and verification abstracted.
  `transact_commit` assumes the protocol invariant (proved from `init` by
  `inv_run`) and connects state changes to signer flags, the session's stored
  signature accepted by `valid` for the current nonce and call hash, bounded
  nonce increment, session consumption, a log entry and successful execution.
  `transact_rollback` covers denied access, nonce exhaustion, an unchanged
  protocol nonce and body errors. The body/environment are supplied by the
  caller; binding encoded calls to them, signer facts, the hash function and
  the signature predicate are external premises. No signature implementation
  or cryptographic security claim follows.
- V2 is selected by the runtime Cargo feature, not by a different generated
  contract body or standard IDL. The certificate does not establish the
  deployed feature, deployment configuration or V2 account space (the
  runtime trailer is additional to the ordinary state limit). Key identifiers
  stand for validated configurations; role independence, signer facts, clock,
  account-check outcomes, payload decoding, call hashes and verification are
  external inputs. Upload and verification each collapse multiple chunks
  into a step. Sessions are logical role slots, not physical PDA accounts.
  `execute` models the protocol transition; `Sust.Artifact.commit` stages
  it with the extracted arm before committing.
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
