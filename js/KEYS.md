# Sust vault keys and migration

Run examples from `js/` with the dependencies in `package.json`. Use trusted
program IDs, locally built IDLs and independently authenticated public keys.
The examples below use placeholders. `migration-plan` and `verify-migration`
are offline and never execute a plan.

## Native keys

`vaultConfigSchema` is a strict Zod discriminated union. Its JSDoc type is
`import("./sdk.js").VaultConfig`. Public JSON has exactly these fields:

- `algorithm: "slh-dsa-sha2-128s"` and `publicKey` (32 bytes, hex).
- `algorithm: "slh-dsa-sha2-128s+ed25519"`, `publicKey` and `ed25519`
  (a nonzero on-curve Solana signer address in base58).

The private file adds `secretKey` (64 bytes, hex). The Ed25519 private key is
never included. Existing `{publicKey, secretKey}` and `{publicKey}` hex files
are plain SLH-DSA. `keygen --out FILE` still writes the original two fields.
Use `export-key` to convert legacy files to explicit **public** configs.
Output files are created exclusively with mode `0600`; they are not encrypted.
Use a private directory with appropriate ACLs, especially on Windows.

```sh
node cli.js keygen --algorithm slh-dsa-sha2-128s+ed25519 --ed25519 ED_ADDRESS --out new-sol.key.json
node cli.js keygen --algorithm slh-dsa-sha2-128s --out new-token.key.json
node cli.js export-key --key new-sol.key.json --out new-sol.json
node cli.js export-key --key new-token.key.json --out new-token.json
node cli.js export-key --key old-sol.key.json --out old-sol.json
node cli.js export-key --key old-token.key.json --out old-token.json
```

The native ABI is unchanged. `configHash` is SHA-256 of the SLH public key,
one flag byte and 32 Ed25519 bytes (all zero for plain). The vault PDA uses
`["vault", configHash]`; the treasury PDA uses `["treasury", vault]`.
Every call still needs the 7,856-byte pure SLH-DSA-SHA2-128s signature using
context `sust-v1`. Hybrid **also** requires the configured Ed25519 key to sign
the Solana transaction containing Execute, not a second detached signature
over the call hash. The session authority can be that signer.

```js
import * as sust from "./sdk.js";

// programId, payer and ed are web3.js PublicKey, Keypair and Keypair respectively.
const file = sust.generateVaultKey({ algorithm: sust.HYBRID, ed25519: ed.publicKey.toBase58() });
const keys = sust.parseVaultKey(file);
const { vault, treasury, configHash } = sust.describeVault(programId, keys.config);
const ix = sust.initConfiguredVaultIx(programId, payer.publicKey, keys.config);
// The instruction is not sent. Only share keys.config, never file or keys.
```

The original byte APIs (`keygen`, `signCall`, `verifyCall`, `vaultAddress`,
`initVaultIx`, `planCall`) remain available. `verifyCall` checks only SLH.
For an actual authorized call, `sendCall(connection, payer, { programId, idl,
keys, hybridSigner: ed, fn, args })` **sends transactions**. Alternatively,
pass `config` alongside `keys: { publicKey: bytes, sign: asyncSigner }`.
Do not mix typed config with the legacy `hybrid`/`edPk` pair. With the CLI,
`init`, `show` and `token-account` accept public configs. `call` requires the
private SLH key file and `--hybrid-signer ed-keypair.json` for hybrid, unless
`--payer` already matches. `init`, `token-account` and `call` can spend funds.

## Two vaults, two independent migrations

No runtime instruction replaces keys on an existing PDA. Changing either key
or the mode changes the vault and treasury. Generate fresh SLH material to
rotate that key; changing only the Ed25519 address does not rotate SLH.
Retain access to each old signing set until reconciliation. Explicitly check
the destination mode: a plain vault has no Ed25519 gate.

First confirm the deployed code (including upgrade authority), cluster and
source addresses. `export-vault` uses read-only RPC and records the confirmed
slot, addresses, public config, nonce and IDL-decoded state. It checks the
owner and config. This is a snapshot, not a restorable backup or an inventory
of SOL and token balances. Use the intended `--url` for each RPC command.

```sh
node cli.js export-vault --url RPC --program SOL_PROGRAM --idl vault.json --key old-sol.json --out sol-before.json
node cli.js export-vault --url RPC --program TOKEN_VAULT_PROGRAM --idl token_vault.json --key old-token.json --out token-before.json
```

Build and independently recompute the plans using **public configs**, not
the snapshots or private files. Amounts and limits are decimal base units.

```sh
node cli.js migration-plan --program SOL_PROGRAM --idl vault.json --from old-sol.json --to new-sol.json --amount 250000000 --out sol-plan.json
node cli.js verify-migration --program SOL_PROGRAM --idl vault.json --from old-sol.json --to new-sol.json --amount 250000000 --plan sol-plan.json
node cli.js migration-plan --program TOKEN_VAULT_PROGRAM --idl token_vault.json --from old-token.json --to new-token.json --mint MINT --limit 500000000 --out token-plan.json
node cli.js verify-migration --program TOKEN_VAULT_PROGRAM --idl token_vault.json --from old-token.json --to new-token.json --mint MINT --limit 500000000 --plan token-plan.json
```

`planMigration({ programId, idl, from, to, amount })` or
`planMigration({ programId, idl, from, to, mint, limit })` takes web3.js
`PublicKey` objects for program and mint. `verifyMigrationPlan(plan, options)`
compares every field against a fresh plan from **independent** inputs. Invalid
inputs throw; a different plan returns false. The plan contains InitVault
instruction data, guarded call bytes (selector and arguments) and hashes in
hex. No nonce, transaction signature or live balance is assumed. Matching
an example ABI does not prove deployed behavior or guarantee execution.

Review and authorize each step separately:

1. For each destination, verify signer control, initialize the new PDA with
   `init --program ID --key NEW_PUBLIC --payer PAYER --url RPC`, then check
   `show` with the IDL. A fresh vault has nonce zero and zeroed state.
   Stop and reconcile any pre-existing destination before continuing.
2. **`examples/vault.sust`:** the old vault's `pay(to, amount)` must target
   `destination.treasury`, not `destination.vault`. Check available lamports
   and rent constraints. The example requests exactly 250,000,000 lamports,
   not an automatic sweep.
3. **`examples/token_vault.sust`:** use `token-account` with the new public
   config and mint. Confirm the ATA and old `self.reserve` are initialized
   SPL accounts of that mint, owned by the respective treasuries. The old
   reserve need not be an ATA. Under the **new** keys call
   `configure(reserve=NEW_ATA, limit=500000000)`; check the resulting state.
   Under the **old** keys call `sweep(to=NEW_ATA)` only after checking the
   reserve again. This moves its **entire balance at execution**, not a
   quoted amount. The new limit is a policy choice, not a sweep cap.
4. Each guarded call uses its own current nonce and signing set. Recheck
   state and balances after each confirmation or interruption before retrying.
   Verify both sides, redirect deposits and monitor the old addresses.
   The steps are not atomic. Nothing closes the old vault or imports state.

Other ABIs are refused. For example, `Allowance.spend` is subject to freeze
and window limits; `Split.payout` requires two distinct recipients. There is
no universal transfer or recovery path for inaccessible keys.

## Optional detached approvals (offline only)

```sh
node cli.js offline-keygen --out reviewer.key.json
node cli.js export-key --key reviewer.key.json --out reviewer.json
node cli.js offline-sign --key reviewer.key.json --input sol-plan.json --out approval.json
node cli.js offline-verify --key reviewer.json --input sol-plan.json --signature approval.json
```

`offlineKeygen`, `offlinePublic`, `signOffline` and `verifyOffline` use noble
SLH-DSA-SHA2-128s **and** ML-DSA-65. Both must verify against an independently
trusted public pair. Both sign `SLH_PK || ML_PK || exact_file_bytes` with
the UTF-8 context `sust-offline-v1/slh-dsa-sha2-128s+ml-dsa-65`; reformatting
JSON changes the signed bytes. This is a local file format, not a chain
algorithm, a threshold scheme or permission to execute a call.

Run `node --test keys.test.js` for local wire, signer, CLI, migration and
detached-signature checks. Tests use generated keys and mocked RPC only.
