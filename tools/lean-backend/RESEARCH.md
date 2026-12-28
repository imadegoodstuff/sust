# P1: a byte-level experiment for a one-shot Sust state transition

The local result is a **48-byte body**, not a Solana ELF. Lean checks that
executing those literal bytes in a small instruction model implements one
precise state transition. A second output is a candidate LeanSVM entrypoint.
It is a separate lowering, not the source of the 48 bytes. No upstream code
was installed or run, and no LeanSVM certificate was obtained.

## Reproduce locally

From PowerShell, with Python 3 (standard library only) and the already
installed Lean 4.24.0 under elan, rebuild the local compiler first:

```powershell
wsl -d Ubuntu-24.04 -- bash -lc 'cd /mnt/e/scash/sust && cargo build --locked --offline --release -p sustc'
wsl -d Ubuntu-24.04 -- bash -lc 'cd /mnt/e/scash/sust && python3 -B tools/lean-backend/test_backend.py -v'
wsl -d Ubuntu-24.04 -- bash -lc 'cd /mnt/e/scash/sust && cd tools/lean-backend && if test ! -e out; then python3 -B backend.py consume.sust --out out; fi && python3 -B backend.py consume.sust --out out --check'
wsl -d Ubuntu-24.04 -- bash -lc 'cd /mnt/e/scash/sust && lean +leanprover/lean4:v4.24.0 -DwarningAsError=true tools/lean-backend/out/Model.lean && sha256sum tools/lean-backend/out/consume.bin'
```

`--out` creates a new directory only after the local proof passes. `--check`
regenerates in a temporary directory here, checks the fresh model, then
compares the three expected files byte for byte without executing supplied
files. Checking a detached `Model.lean` alone says nothing about a neighboring
binary. Use a new directory for changed inputs.

Observed with the invariant-enabled compiler and Lean 4.24.0:

- `consume.sust` has two bytes, `used` at offset 1. `consume.bin` SHA-256:
  `366ce4044ae539a4227b9bc54e84d62a42e1c9a7caa38199647e217b18545f63`.
- Six tests passed, including the same body with `single_use(consume, self.used)`
  declared and checked by `sustc`, offsets 0 and 15, eight excluded programs,
  altered artifacts, truncated binary readback and a deliberately incorrect
  store immediate. In the last test Lean **must fail** on a newly generated
  model containing the wrong instruction, not merely on a stale file comparison.

## Recognition boundary

`backend.py` invokes `sustc compile <absolute-source-path> --strict`. The
closed family is `vault Ticket` with 1–16 contiguous, uniquely named Boolean
bytes (lowercase ASCII identifiers starting with a letter), including `used`.
The only function is `guarded fn consume()` at selector 0. Its generated
body must require `!self.used` then set `self.used = true`. The recognizer
checks the entire emitted Rust including the dispatch and empty-argument
check against `consume.rs.in`, the entire Sust IDL, and agreement of the
effects, warning status, Solana state and call types. The file name in the
compiler comment is matched literally and restricted to simple paths.
Duplicate JSON keys and numeric type substitutions in checked fields fail.
No Rust input is executed; only bounded numeric values enter generated Lean.

This is recognition **after** compiler simplification. Different sources
with the same accepted outputs are indistinguishable. The full Solana
runtime IDL, diagnostics prose and CU estimates are not certified or used
for lowering. The compiler, metadata checks, template, byte readback and
Python generator are trusted; there is no theorem about the Rust compiler,
Rust execution, or source extraction. Changes to emitted Rust formatting
require review of the recognizer, not a permissive fallback.

## What Lean checks

`out/Model.lean` takes `r1` to denote an already authorized, accessible,
writable state slice, **after** vault-header removal and argument dispatch.
Addresses are relative to that slice. `Mem` is an arbitrary function from
natural offsets to bytes. The model uses `get_bool`'s nonzero interpretation
and the first `require_failed` code in `runtime/src/lib.rs`; the nonzero
case includes bytes 2 through 255. There is no borrow failure in this model.

`consume.bin` is six little-endian sBPF v3 instruction slots:

```text
0  mov64 r0, 0x5400
1  ldxb  r2, [r1 + used]
2  jne   r2, 0, +2          ; target = next slot + 2 = 5
3  stb   [r1 + used], 1
4  mov64 r0, 0
5  exit
```

The generator reads back the binary and embeds the bytes in `text`.
`run` decodes the exact restricted register and immediate forms, checks
state bounds and consumes a slot budget. Invalid executed forms, an
out-of-bounds access, falling off the code or exhausting fuel produce `none`.
`refines` quantifies over every memory and initial `r0` and `r2`, and proves
`run 6 text m a b = some (consume m)`. The result includes both return code
and full modeled memory. `in_bounds`, `accepted_iff`, `frame`, `rejected`
and `replay` establish:

- Zero succeeds and writes 1. Every other byte is preserved.
- Any nonzero value returns `0x5400` with memory unchanged.
- Running again on the resulting memory always rejects without mutation.

Lean reported only `propext`, `Classical.choice`, `Quot.sound` for
`refines` and `replay`. The interpreter is original and intentionally
small, not proven equivalent to Agave, rbpf or LeanSVM. It does not model
absolute pointers, mapping faults, other registers, the loader, a call
stack, metering, serialization, signatures, nonces, CPI or transaction
rollback. Nothing here certifies the normal `sustc build` output.

## LeanSVM integration: inspected, not executed

Public interfaces inspected via read-only `gh api` at
[`aeyakovenko/lean-svm@8393f43f591e5caf7a0b4e68725d0d231bc7bc44`](https://github.com/aeyakovenko/lean-svm/tree/8393f43f591e5caf7a0b4e68725d0d231bc7bc44):

- [`lean-toolchain`](https://github.com/aeyakovenko/lean-svm/blob/8393f43f591e5caf7a0b4e68725d0d231bc7bc44/lean-toolchain)
  pins **4.36.0**, not local 4.24.0.
  [`lakefile.toml`](https://github.com/aeyakovenko/lean-svm/blob/8393f43f591e5caf7a0b4e68725d0d231bc7bc44/lakefile.toml)
  defines the `Examples` library and `lean-svm` executable.
- [`Examples/Counter.lean`](https://github.com/aeyakovenko/lean-svm/blob/8393f43f591e5caf7a0b4e68725d0d231bc7bc44/Examples/Counter.lean)
  and [`LeanSVM/Input.lean`](https://github.com/aeyakovenko/lean-svm/blob/8393f43f591e5caf7a0b4e68725d0d231bc7bc44/LeanSVM/Input.lean)
  supply the entrypoint shape, parser, account checks and byte operations.
  [`LeanSVM/SBPF/ISA.lean`](https://github.com/aeyakovenko/lean-svm/blob/8393f43f591e5caf7a0b4e68725d0d231bc7bc44/LeanSVM/SBPF/ISA.lean)
  documents the slot encoding used above.
- [`Main.lean`](https://github.com/aeyakovenko/lean-svm/blob/8393f43f591e5caf7a0b4e68725d0d231bc7bc44/Main.lean)
  and the [upstream quick start](https://github.com/aeyakovenko/lean-svm/blob/8393f43f591e5caf7a0b4e68725d0d231bc7bc44/README.md#quick-start)
  define the build, certificate and ELF comparison flags below.

`out/SustConsume.lean` uses `Ptr → SolanaM Unit`, inline constants of type
`UInt64`, the same `fresh` predicate and no allocation-dependent user data.
It requires exactly one nonduplicate, signing, writable, program-owned test
account of the state length, and exactly one instruction byte equal to 0.
`Input.parseStrict1` alone does not enforce exact count, hence the separate
`Input.numAccounts` check. The test account's data is the state slice, not
a Sust vault. Its signer is **not** a substitute for Sust authorization.
The generated code targets LeanSVM's monomorphic Lean lowering; the local
proof interpreter, `Nat` memory function and byte list are not compiler inputs.

### Future experiment in a separate, already reviewed upstream environment

Prerequisites: a clean checkout of the exact revision with its toolchain
already provisioned, and the generated `SustConsume.lean` staged as
`Examples/SustConsume.lean` there. These commands are a proposed experiment,
not part of the local test. Run from that checkout only:

```bash
set -eu
test "$(git rev-parse HEAD)" = 8393f43f591e5caf7a0b4e68725d0d231bc7bc44
lake build Examples.SustConsume lean-svm
mod=Examples.SustConsume
entry=$mod.entrypoint
so=consume.cert.so
lake exe lean-svm build "$mod" "$entry" -o "$so" --certify --dump-ir --dump-asm
lake exe lean-svm certify "$mod" "$entry" --check-frame-layout "$so"
lake exe lean-svm certify "$mod" "$entry" --so "$so" --kernel-proof --jobs 1
sha256sum "$so"
```

Require all steps to succeed, retain the toolchain, module, exact ELF and
proof logs, and report any unsupported lowering or proof obligation. Do not
substitute a plain build: `--certify` selects the pre-peephole ELF. A
separate `--require-read-bounds` build is an additional upstream check;
do not infer it from the default flags. Frame-layout replay compares a
fresh compilation against the named ELF. Even successful upstream checks
would concern that generated entrypoint under upstream assumptions, **not**
our handwritten body bytes or a Sust vault. In particular there is no
reason for the two instruction streams to be identical.

The next semantic milestone is to prove, in LeanSVM's own `SvmState`
model, that the adapter on a well-formed test account refines `consume`
under a byte-slice projection. Compare the observed code and all account
bytes for each initial `used` value, both layouts at the extremes and
malformed counts, owners, lengths and selectors. A real Sust integration
would additionally need the runtime's authorization, vault layout, dispatch,
error and rollback semantics and a checked connection to the compiler input.
