# Account parameters

See [`constrained.sust`](../examples/constrained.sust) for a signed beneficiary,
program-derived profile and classic associated token accounts (ATAs), and
[`typed_vault.sust`](../examples/typed_vault.sust) for non-ATA transfers.
From the repository root:

```sh
cargo test -p sustc -p sust-runtime
cargo run -p sustc -- check examples/constrained.sust --strict
cargo run -p sustc -- compile examples/constrained.sust
cargo run -p sustc -- check examples/typed_vault.sust --strict
cargo run -p sustc -- compile examples/typed_vault.sust
cargo run -p sustc -- build examples/typed_vault.sust --out /tmp/typed-vault
```

`compile` emits both IDLs, the policy report and Rust. `build` needs the Solana
toolchain. V1 and V2 share the same argument encoding and `Call` methods.
`build --verify` runs the independent artifact checker before the backend.
Unsupported shapes are errors, not skipped checks. Matching the IDL to
generated account checks is not a proof of the runtime or token program.

## Language

Account types are allowed only on guarded function parameters. Each is one
signed 32-byte `address`. Once all arguments decode exactly, the generated
dispatcher checks every constraint, even on unused parameters, before entering
the body. A failed check aborts Execute.

- `who: signer` requires a listed account with that key and Solana's `is_signer`
  privilege. It does not by itself pin a particular approver: compare `who`
  to a configured address when required. It does not replace vault authorization.
- `t: treasury_pda` must equal the fixed, system-owned treasury. Execute
  authenticates the PDA using `["treasury", vault]`, the stored bump and the
  current program ID. Only this treasury signs outgoing transfers.
- `profile: pda(seed)` requires the canonical PDA of `[b"sust", seed.as_ref()]`
  under the current program ID (`cx.vault.owner`). `seed` names a plain
  `address` or `signer` parameter. This compares keys only: no account must
  exist, no account data or ownership is asserted, and no signing authority
  or caller-chosen bump, program ID or CPI is exposed.
- `a: token_account`, `token_account(m)` or `token_account(m, who)` checks
  a classic SPL Token account. Optional arguments bind its mint key and
  token authority. The classic path compares the stored mint key; it does
  not need a mint account or decimals.
- `a: token2022_account(m, 6)` or `token2022_account(m, 6, who)` also checks
  the listed mint account and its decimals. The decimals are a required
  integer literal from 0 through 255, not another wire argument.
- `a: associated_token(m, who)` applies the classic `token_account(m, who)`
  checks and requires the canonical ATA. `a: associated_token2022(m, 6, who)`
  does the same for `token2022_account(m, 6, who)`, also allowing the
  standard `ImmutableOwner` layout described below.
  Both require `who`. The seeds are `[who, token_program_id, m]` as raw
  32-byte keys in that order, using the corresponding fixed token program
  below, under `ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL`.
  Validation neither creates an ATA nor invokes the associated token program.

`m` must name a plain `address` parameter. `who` must name an `address`,
`signer`, `treasury_pda` or `pda` parameter. Forward references are allowed.
`who` denotes the token account's internal owner, not its Solana program
owner. Omitting `who` does not constrain the destination authority. To pin
an asset or recipient across calls, compare the corresponding signed
argument to configured state.

`token_balance(a)` and `transfer_token(src, dst, amount)` select the route
statically, including through immutable local copies. Both transfer endpoints
must be plain addresses, both classic token accounts, or both Token-2022
accounts with the same mint parameter and decimals. ATAs and ordinary typed
accounts of the same program can be paired. Two explicit mint references
must agree. If the source declares an owner, it must be a `treasury_pda`
parameter. Typed transfers always check the source owner at runtime.
The compiler rejects self-transfers through the same binding, its `let`
aliases, the same unchanged state field or two ATAs known to be identical.
Distinct argument names do not guarantee distinct keys at runtime.
A state field stores
only the address, not its checked type. Pass it back as a constrained
parameter and require equality to use it for Token-2022. Plain addresses
retain the original classic-only behavior. SOL `transfer` accepts plain
addresses and signers.

## Execute and IDL

The Sust IDL leaves `type` unchanged and adds fields only where needed:

```json
[
  {"name":"owner","type":"address","constraint":"signer"},
  {"name":"profile","type":"address","constraint":"pda","seed":"owner"},
  {"name":"treasury","type":"address","constraint":"treasury_pda"},
  {"name":"mint","type":"address"},
  {"name":"src","type":"address","constraint":"associated_token","mint":"mint","owner":"treasury"},
  {"name":"dst","type":"address","constraint":"associated_token","mint":"mint","owner":"owner"},
  {"name":"amount","type":"u64"}
]
```

`seed`, `mint` and `owner` are parameter names. `associated_token2022`
adds a numeric `decimals` field. The global `tokens` flag includes
typed token accounts; `token2022: true` appears if any function uses that
type. Inspect the selected function's constraints for account planning.
The Solana IDL keeps `pubkey` fields and describes constraints in field docs.

After the fixed Execute accounts, append the following by key:

- Each signer with signer privilege, **even when it repeats the fixed
  authority**. Supply the corresponding signatures on the Execute transaction.
- Each token account (writable for transfers) and each referenced Token-2022
  mint (read-only suffices). Neither PDA check requires an extra account.
  Do not append the ATA program for validation. Preserve existing accounts for SOL, state reads and hybrid
  signing. When combining remaining entries, union their required privileges.
- For transfers append the corresponding executable program read-only:
  `TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA` for classic SPL or
  `TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb` for Token-2022.

## CPI boundary

Typed token accounts must be non-executable, owned by the expected program,
initialized, unfrozen and normally exactly 165 bytes. A Token-2022 mint
must be initialized, owned by Token-2022 and exactly 82 bytes.
`associated_token2022` also accepts the canonical 170-byte ATA with only
`ImmutableOwner` (Account tag 2, TLV type 7, length 0). Ordinary
`token2022_account` remains base-only. No transfer fees, hooks, extra
TLVs or extended mints are supported. See `examples/associated.sust`.

Typed transfers require distinct writable accounts with matching mints.
The source's internal owner must be the treasury; delegate-only authority
is insufficient. The token program enforces funds and transfer semantics.
Amounts are raw `u64` units. Classic uses SPL `Transfer`. Token-2022 uses
only `TransferChecked`: byte `12`, eight little-endian amount bytes, one
decimals byte. CPI metas are exactly source, mint, destination and treasury
PDA signer, in that order. No remaining accounts, arbitrary programs,
multisig signers or hook accounts are forwarded.
