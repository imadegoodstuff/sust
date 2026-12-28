# Account parameters

See [`typed_vault.sust`](../examples/typed_vault.sust). From the repository root:

```sh
cargo test -p sustc -p sust-runtime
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
  current program ID. There is no general seed or program-ID parameter.
- `a: token_account`, `token_account(m)` or `token_account(m, who)` checks
  a classic SPL Token account. Optional arguments bind its mint key and
  token authority. The classic path compares the stored mint key; it does
  not need a mint account or decimals.
- `a: token2022_account(m, 6)` or `token2022_account(m, 6, who)` also checks
  the listed mint account and its decimals. The decimals are a required
  integer literal from 0 through 255, not another wire argument.

`m` must name a plain `address` parameter. `who` must name an `address`,
`signer` or `treasury_pda` parameter. Forward references are allowed.
`who` denotes the token account's internal owner, not its Solana program
owner. Omitting `who` does not constrain the destination authority. To pin
an asset or recipient across calls, compare the corresponding signed
argument to configured state.

`token_balance(a)` and `transfer_token(src, dst, amount)` select the route
statically, including through immutable local copies. Both transfer endpoints
must be plain addresses, both classic token accounts, or both Token-2022
accounts with the same mint parameter and decimals. A state field stores
only the address, not its checked type. Pass it back as a constrained
parameter and require equality to use it for Token-2022. Plain addresses
retain the original classic-only behavior. SOL `transfer` accepts plain
addresses and signers.

## Execute and IDL

The Sust IDL leaves `type` unchanged and adds fields only where needed:

```json
[
  {"name":"approver","type":"address","constraint":"signer"},
  {"name":"treasury","type":"address","constraint":"treasury_pda"},
  {"name":"mint","type":"address"},
  {"name":"src","type":"address","constraint":"token2022_account","mint":"mint","decimals":6,"owner":"treasury"},
  {"name":"dst","type":"address","constraint":"token2022_account","mint":"mint","decimals":6},
  {"name":"amount","type":"u64"}
]
```

`mint` and `owner` are parameter names. The global `tokens` flag includes
typed token accounts; `token2022: true` appears if any function uses that
type. Inspect the selected function's constraints for account planning.
The Solana IDL keeps `pubkey` fields and describes constraints in field docs.

After the fixed Execute accounts, append the following by key:

- Each signer with signer privilege, **even when it repeats the fixed
  authority**. Supply the corresponding signatures on the Execute transaction.
- Each token account (writable for transfers) and each referenced Token-2022
  mint (read-only suffices). The fixed treasury needs no extra entry for
  its PDA check. Preserve existing accounts for SOL, state reads and hybrid
  signing. When combining remaining entries, union their required privileges.
- For transfers append the corresponding executable program read-only:
  `TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA` for classic SPL or
  `TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb` for Token-2022.

## CPI boundary

Typed token accounts must be non-executable, owned by the expected program,
initialized, unfrozen and exactly 165 bytes. A Token-2022 mint must be
initialized, owned by Token-2022 and exactly 82 bytes. **All extensions
are refused**, including transfer hooks, fees and immutable-owner accounts.
This excludes Token-2022 associated accounts with an immutable-owner extension.

Typed transfers require distinct writable accounts with matching mints.
The source's internal owner must be the treasury; delegate-only authority
is insufficient. The token program enforces funds and transfer semantics.
Amounts are raw `u64` units. Classic uses SPL `Transfer`. Token-2022 uses
only `TransferChecked`: byte `12`, eight little-endian amount bytes, one
decimals byte. CPI metas are exactly source, mint, destination and treasury
PDA signer, in that order. No remaining accounts, arbitrary programs,
multisig signers or hook accounts are forwarded.
