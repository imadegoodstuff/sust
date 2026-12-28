# Sust source invariants

An invariant is a vault member, not an instruction or a runtime assertion:

```sust
vault Ticket {
    state { used: bool }
    invariant one_use: single_use(redeem, self.used)

    guarded fn redeem() {
        require !self.used
        self.used = true
    }
}
```

Write `invariant ID: KIND(ARGUMENTS)` with an optional final `;`. Choose an
explicit, case-sensitive Sust identifier as the ID. It must be unique among
invariants of this vault; it is not generated from a line number or selector.
Declarations may precede or follow the functions they name. `invariant` is
contextual, so existing bindings with that name still work.

From the repository root:

```sh
cargo test --offline --locked -p sustc
cargo run --offline --locked -p sustc -- compile tools/proof/examples/permit.sust --strict
```

`compile` includes `report.invariants` in source order. `audit` and the
build audit file expose the same array at top level. Each item has `id`,
`kind`, `status: "checked"`, a human-readable `scope` and `function` (null for
vault-wide `conserve_sol` and `sol_per_call`, otherwise the checked function). For the first
declaration in `permit.sust`:

```json
{
  "id": "one_use",
  "kind": "single_use",
  "status": "checked",
  "scope": "Source check, stock runtime: redeem succeeds at most once per fresh vault; self.used starts false, only a guarded write to true is allowed. No availability guarantee.",
  "function": "redeem"
}
```

No declarations means no new report key. Type errors, duplicate IDs,
unknown kinds, bad references and unestablished obligations fail compilation
even without `--strict`. No partial success report is emitted. This applies
to `check`, `audit`, `compile`, `emit`, `idl`, `solana-idl` and `build`.
`tokens` and `fmt` do not run semantic checks. Existing policy warnings are
independent and can still fail `--strict`.

## Accepted obligations

**`single_use(redeem, self.used)`** checks at most one successful `redeem`
per fresh vault. A fresh stock vault has zero-filled state, so the required
`bool` starts false. Only `redeem` may write the flag. Every syntactic write
must set it to a constant `true` and be preceded on every incoming path by
evidence that it is false, with no possible prior write. Examples include
`require !self.used`, `require self.used == false`, `require self.used != true`
and required terms of `&&`. The checker follows both `if` arms, intersecting
guarantees and retaining any possible write. Every successful path must set
the flag. `if !self.used { self.used = true }` alone fails: a later call
could succeed without writing. Resets, variable assignments and other
writers (even nested or apparently dead ones) fail. This assumes atomic
rollback on failure and no changes outside the checked program. It does
not establish a first success or say how many transfers a call performs.

**`sol_per_call(UNIT * 2)`** checks the gross sum of explicit `transfer`
amounts in **every** guarded function, in lamports per completed call. The
limit is a checked `u64` constant expression using literals, vault constants
and arithmetic. The [effects analysis](EFFECTS.md) tracks guard bounds,
adds sequential sites in `u128` and joins alternative upper bounds by max.
An unknown or excessive bound fails if it cannot establish the limit.
This is independent of the optional `MAX_SOL_PER_CALL` warning policy.
It excludes tokens, fees, rent, net changes and totals over multiple calls.

**`authority(pay, approver, self.owner)`** requires `approver: signer` in
`pay` and a leading `require approver == self.owner`. The field must be an
address. This checks equality to entry state in addition to the generated
signer precondition, not who configured the address or whether it can change.

**`recipient(pay, self.dest)`** requires at least one transfer site in `pay`.
All SOL and token transfer destinations there must be this address field
directly or a parameter pinned to it by a leading equality. `pay` may not
write the field. Both address rules accept equality in either direction and
required terms of `&&` in the opening sequence of `require` statements.
An optional branch, `||`, an unrelated state address or a late equality
is insufficient. Other functions are not restricted. This is an account
address, not proof of a token account's owner, mint or economic beneficiary.
For example:

```sust
vault Payment {
    state { owner: address, dest: address }
    invariant approved: authority(pay, approver, self.owner)
    invariant routed: recipient(pay, self.dest)

    guarded fn configure(owner: address, dest: address) {
        self.owner = owner
        self.dest = dest
    }

    guarded fn pay(approver: signer, to: address) {
        require approver == self.owner && to == self.dest
        transfer(to, 10)
    }
}
```

**`conserve_sol()`** is a restricted model of explicit SOL transfers only.
The whole vault must be token-free (no token constraints, reads or transfers)
and contain a SOL transfer. At every site either transfer `balance()` itself,
or put `require n <= balance()` immediately before `transfer(to, n)` in
the same block. Reversed and strict comparisons also work. `n` must be the
same constant, parameter, local or state field; an earlier payment invalidates
an old balance check. The compiler checks coverage against the current
treasury balance. The model assumes each successful System transfer debits
and credits exactly that amount, or has zero net effect for a self-transfer.
Thus the sum over the treasury and destinations, counting each address
once, is unchanged by these transfers. This is not conservation of a custom
ledger, fees, rent, tokens or changes from other instructions.

**`exit(withdraw, to)`** accepts only this shape (names may vary):

```sust
vault Liquid {
    invariant out: exit(withdraw, to)
    guarded fn withdraw(to: address) {
        transfer(to, balance())
    }
}
```

The sole parameter must be a plain address. No extra parameters, account
constraints, branches, guards, other operations, fixed destinations or
partial payments are accepted. For **an already authorized dispatch** the
body has no state-dependent obstacle to requesting the entire SOL balance.
This assumes a valid runtime session, signatures, nonce and arguments,
a funded writable System treasury, a distinct listed writable destination
able to receive that balance, valid System program, applicable rent rules
and sufficient resources. It does not guarantee authorization, transaction
inclusion, future liquidity, token recovery or unconditional liveness.
The deliberately unrestricted destination and amount still cause policy
warnings S101 and S103; this example does not pass `--strict`.

## Trust boundary

These are conservative checks of typed Sust source under stock runtime
semantics. A correct program outside the accepted shapes can be rejected.
The declarations add no executable logic, selectors, fields or IDL entries.
Moving source lines can still move existing `require` locations in IDLs.
`checked` is not a Lean proof, an artifact certificate or a claim about
a deployed binary. Independent IDL/Rust verification remains separate.
