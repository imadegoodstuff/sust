# Proof Mode: local admission for one Sust V2 function

The model can ask for evidence but does not select the RPC, trusted source
hash, function, required claims, or spending limit. It cannot upload a
report for approval. There is no transaction sender or signer in this mode.

## Reproduce the demo

Use Linux or WSL, Node 22.13+, `npm ci --prefix js`, the [offline release
prerequisites](../release/README.md), Solana CLI and a test validator.
From the repository root:

```sh
cargo build --locked --release -p sustc
target/release/sustc audit tools/proof/examples/permit.sust --strict
python3 -B tools/proof/integration.py
```

The last command uses temporary keys, a new loopback ledger on port 19447
and local test SOL. It builds and deploys a non-upgradeable Permit, starts
the actual stdio MCP server and asks it to reproduce the program from
scratch. Expected: four checked claims, `redeem: ALLOW`, `configure: DENY`,
wrong source rejected. This exercises the MCP protocol, not a Claude client.

`redeem` can spend at most 1,000,000 lamports **once per fresh vault**.
`only_payee` pins the destination to the payee at call entry. It does
**not** freeze that value: `configure` can write it until redemption. The
`stateWriters` result makes this distinction visible even though `configure`
doesn't transfer funds. The demo explicitly acknowledges this writer. If
your requirement is *nobody can change the payee*, reject this program.

## Inspect a deployment independently

```sh
python3 -B tools/proof/verify.py contract.sust \
  --program-id "$PROGRAM" --genesis-hash "$GENESIS" --url "$RPC"
```

Supply the independently trusted full cluster genesis, program ID and RPC.
Add `--bundle DIR` to also compare a release bundle. Use `--offline`
**instead of** `--url` for a local build only: deployment is `not_checked`
and the program ID is only a label. Use this with a trusted checkout,
toolchain and dependency cache. Input is one Sust file up to 64 KiB.

Two separate clean builds must agree on artifacts, compiler audit and tools.
`Pair.lean` checks an extracted model, not all source claims or machine code.
For online comparison the verifier reads finalized metadata before and after
the dump, checks loader, genesis, slot, program length and bytes (zero
allocation padding allowed), and reports the upgrade authority. Reads rely
on the chosen RPC, not a light client or atomic snapshot. CLI success means a
report was produced; an upgradeable deployment may match but cannot pass the
agent's policy. Build, comparison or RPC errors never grant admission.

`evidenceSha256` is SHA-256 of `release.canonical(evidence)` (Python JSON
sorted keys, two-space indent, ASCII escapes and one trailing LF). It binds
the source digest, program ID, cluster, audit, binary, build certificate,
model and deployment observations. It is not a signature or a trust root.
Use the exact digest from your own verified result as the optional
`evidenceSha256` input to the [rotation approval SDK](../../js/AGILITY-POLICY.md).
Verify the same program and cluster before binding it; each approver should
reproduce the evidence independently.

## Connect a local MCP client

Keep `policy.json` outside the checkout and outside model-writable paths.
Replace the three deployment fields below; the example digest is for
the exact LF bytes in [permit.sust](examples/permit.sust). Independently
review your own source and pin its `sha256sum` rather than trusting a
digest supplied by a project or assistant. Only canonical HTTPS RPC URLs
or loopback HTTP (`127.0.0.1`) are accepted. Do not use URL credentials.

```json
{
  "programId": "PROGRAM",
  "genesisHash": "GENESIS",
  "rpc": "https://RPC",
  "sourceSha256": "1303b5c732dcd8dbb4eaa7438319d8c5994074b9915969c47f3a4ef1f52ea4d2",
  "function": "redeem",
  "maxLamports": "1000000",
  "require": [
    {"id":"one_use","kind":"single_use"},
    {"id":"only_payee","kind":"recipient"},
    {"id":"cap","kind":"sol_per_call"},
    {"id":"funded","kind":"conserve_sol"}
  ],
  "writers": [
    {"field":"payee","function":"configure"},
    {"field":"used","function":"redeem"}
  ]
}
```

Launch from a trusted environment with `python3`, Solana CLI, Cargo and
Lean on PATH. Example stdio configuration for a client running inside WSL:

```json
{
  "mcpServers": {
    "sust-proof": {
      "command": "node",
      "args": ["/mnt/e/scash/sust/js/server.js", "--stdio", "--proof"],
      "env": {
        "SUST_PROOF_POLICY": "/absolute/trusted/policy.json",
        "SUSTC": "/mnt/e/scash/sust/target/release/sustc"
      }
    }
  }
}
```

Restart to change policy. `--proof` requires that file; in stdio mode
setting `SUST_PROOF_POLICY` also selects Proof Mode. The hosted server
does not install these tools. Keep unrelated signers out of this client.

Use prompt `sust_review` with `function=redeem`, or:

1. `sust_verify_program({source, programId})`: supply exact source text,
   not a filename. Only the pinned bytes start a job. The older
   `sust_verify` still checks a signature, not a deployment.
2. Poll `sust_evidence({})` while `status=building`. Wait a few seconds
   between calls. A failed job replaces any prior result; restart verification
   after fixing the issue. Evidence expires after five minutes in this process.
3. `sust_proof_agent({function:"redeem", evidenceSha256})` uses the active
   internal result. A mismatched digest, function, claim target, writer list,
   nonzero warnings, unbounded/excess SOL, token use, incomplete proof check,
   missing or mutable deployment or expired job denies admission.

`ALLOW` is an advisory decision for this program/function under the declared
source assumptions, **not** permission to sign an arbitrary transaction.
It does not validate live vault keys, account state, call arguments, fees,
other instructions, or the absence of application administrators. No source
claim implicitly proves user exit. See [invariants](../../sustc/INVARIANTS.md)
and the separate [experimental 48-byte model](../lean-backend/RESEARCH.md).
