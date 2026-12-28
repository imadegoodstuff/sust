# Reproducible Sust releases

Run from the repository root on Linux or WSL. The build and verification
commands are local, offline, and do not need a validator, RPC URL, or wallet.
Use Python 3.11+ (`python3` on PATH), Cargo/Rust, `cargo-build-sbf` with its
platform tools already installed, a populated Cargo cache, and Elan with the
toolchain in `proofs/lean-toolchain` installed. Use a normal executable Linux
temporary directory. Keep checkout bytes (including LF endings) and tool
versions identical on both machines.

## Produce and independently verify

```sh
python3 tools/release/release.py create examples/allowance.sust /tmp/allowance-v1
python3 tools/release/release.py verify examples/allowance.sust /tmp/allowance-v1
```

For V2, obtain the **full** nonzero, base58-encoded 32-byte genesis hash from
an independently trusted source, not a shortened cluster identifier. Supply
the same expected value to both commands:

```sh
python3 tools/release/release.py create examples/allowance.sust /tmp/allowance-v2 \
  --genesis-hash "$GENESIS"
python3 tools/release/release.py verify examples/allowance.sust /tmp/allowance-v2 \
  --genesis-hash "$GENESIS"
```

`create` requires a new directory. Distribute that directory, the public
`.sust` source, and the exact reviewed Sust revision separately. The source
path may change. On another machine use the **trusted checkout's** verifier
and independently chosen source and domain. Do not use executables, manifests
or Lean code from a received bundle as build inputs. Success prints
`RELEASE-OK` and the SHA-256 of the complete `program.so`. All mismatches,
missing tools, proof failures and build failures exit nonzero. If the checkout
changes during the build, retry against a stable snapshot.

### What the evidence means

* Both commands do **two** fresh builds in different temporary roots. They
  stage only source inputs, using `main.sust` so the compiler's path comment
  is stable. There is no shared target, generated crate, `.lake`, or deployment
  directory. Installed tools and the dependency download cache are shared.
* `certificate.json` records per-file SHA-256 values for the original source,
  workspace lock and manifest, compiler, runtime and `crates/sust-slh`
  (complete `src` trees, manifests and any `build.rs`), workspace members,
  release builder/adapter, checker, Lean sources, Lake lock and configuration.
  It records tool versions, architecture, domain and all public artifacts.
  It is deterministic, unsigned build evidence, **not** proof of authorship,
  a signature, or a formal proof of the binary.
* The private Cargo adapter freezes host builds. When `sustc` creates its
  standalone crate, the adapter seeds it with the workspace `Cargo.lock`,
  uses offline Cargo resolution to prune it, and rejects registry dependencies
  outside the pinned name/version/source/checksum set. The SBF v3 build uses
  `--offline --skip-tools-install` and Cargo `--locked`. The resulting lock
  must not change. Only the absolute runtime path in the exported generated
  `Cargo.toml` is replaced by `${ROOT}/runtime`; it is a record, not a build
  script. Neither the ELF nor the source, IDL or Lean bytes are normalized.
* `sustc build --verify` checks emission before SBF compilation. The builder
  also runs `scripts/verify-artifact.py` with the generated IDL and Rust and
  saves the checked `Pair.lean`. Lean checks the extracted model (including
  layout, dispatch and typed statements); see [proof scope](../../proofs/README.md).
  It does not prove source-to-machine-code equivalence, the extractor, runtime,
  cryptography, compiled domain binding, or deployed behavior. The Solana IDL
  is compared as bytes, not a separate Lean input. Compiler warnings are not
  a policy approval. Review them separately.
* Only `certificate.json`, `idl.json`, `solana.json`, `lib.rs`, `Pair.lean`,
  `Cargo.toml`, `Cargo.lock`, `domain.json`, `program.so`, and (V2 only)
  `genesis.rs` are exported. The V2 feature, decoded genesis pin and domain
  sidecar must agree with the requested domain. The program ID is not baked
  into this bundle; the deployment check requires it explicitly. No generated
  keypair, wallet, private key, build directory or environment dump is copied.
  Never put secrets in contract source or public build inputs.
* `verify` checks the fixed file list, rejects links, checks inputs and
  hashes, then recomputes the complete canonical certificate and every
  artifact byte from scratch. Rewriting the hashes is insufficient. Trust
  the reviewed checkout, local tools, Cargo configuration/cache and host;
  builds are not a sandbox for an untrusted repository.

## Optional immutable deployment workflow

This is a **read-only** check for the upgradeable loader. Only this optional
command contacts the selected RPC endpoint. It requires the Solana CLI and
uses only `genesis-hash`, `program show` and `program dump`, with finalized
commitment. Use a trusted RPC; reads are not an atomic on-chain guarantee.
For V1 replace `--genesis-hash "$GENESIS"` with `--v1-cluster "$GENESIS"`
and use the V1 directory. This checks the cluster but does not give V1 a
compiled genesis pin.

1. Verify the release offline. A human reviews the source, policy warnings,
   program ID, intended cluster, binary hash, and upgrade authority. Record
   an explicit **deployment approval**. If approved, deployment is a separate
   operator action outside this tool; it never creates or submits a transaction.
2. For an already deployed program, check the expected current **public**
   authority and exact local ELF bytes. Only trailing zero allocation padding
   beyond the full local file is permitted. The loader, program, deployment
   slot, length and authority must be consistent across the dump.

```sh
python3 -B tools/release/deployment.py examples/allowance.sust /tmp/allowance-v2 \
  --url "$RPC" --program-id "$PROGRAM_ID" --genesis-hash "$GENESIS" \
  --expect-authority "$AUTHORITY_PUBKEY"
```

3. **Stop.** A successful check still means the program is upgradeable.
   Obtain a separate, explicit, recorded **irreversible finalization approval**
   from the authorized reviewer for that exact genesis, program ID, slot,
   binary hash and authority. Recheck immediately before any operator action.
   If anything changes, discard approval and repeat. Removing authority
   prevents future upgrades and rollback. This tool has no finalization flag,
   accepts no signing keys and cannot revoke authority.
4. After any independently authorized external finalization, rerun with the
   *assertion* `--immutable`. Missing/unknown authority fields fail closed.

```sh
python3 -B tools/release/deployment.py examples/allowance.sust /tmp/allowance-v2 \
  --url "$RPC" --program-id "$PROGRAM_ID" --genesis-hash "$GENESIS" --immutable
```

## Offline tests

```sh
python3 -B tools/release/test_release.py -v
python3 -B tools/release/integration.py
python3 -B tools/release/integration.py --v2
```

Unit tests mock the Solana CLI. Each slow test stages two separate source
snapshots, runs the actual producer and verifier (four clean builds), then
requires rejection of the wrong domain mode and a modified ELF. Negative
controls deliberately print `RELEASE-FAILED` before `INTEGRATION-OK`. Nothing
is deployed, signed or finalized.
