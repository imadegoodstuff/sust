# Guarded function effects

`sustc audit FILE` adds `functions[].effects` to the schema-1 report. The
same report is available under `report` in `sustc compile` and in the build's
`.audit.json`. Existing CU estimates are independent of spending bounds.

## Optional per-call budget

Declare `MAX_SOL_PER_CALL` as a vault `u64` constant **in lamports**. It
applies separately to every guarded function, including functions that do not
mention the constant. Earlier constants and checked constant arithmetic work.
No runtime check is generated. Use `--strict` to enforce the policy at build
time. Put runtime restrictions on arguments in `require` before spending.

```sust
vault V {
    const MAX_SOL_PER_CALL: u64 = 10
    state { dest: address }
    guarded fn pay(a: u64) {
        require a <= 9
        transfer(self.dest, a + 1)
    }
}
```

Save as `pay.sust`, then run from the repository root:

```sh
cargo test --locked -p sustc
cargo run --locked -p sustc -- audit pay.sust --strict
cargo run --locked -p sustc -- check pay.sust --strict
```

`audit --strict` prints JSON even when a policy warning causes exit status 1.
For `pay`, the `effects` object is:

```json
{
  "stateReads": ["dest"],
  "stateWrites": [],
  "authorization": ["verifiedCall", "authoritySigner", "currentNonce", "hybridSignerIfConfigured"],
  "accountConstraints": [],
  "requireCodes": [0],
  "readsClock": false,
  "readsBalance": false,
  "readsTokenBalance": false,
  "transfers": [{
    "kind": "systemTransfer", "line": 6, "column": 9,
    "recipientConstraint": "entryState", "amountConstraint": "bounded",
    "amountUpperBound": "10"
  }],
  "solUpperBoundLamports": "10",
  "solBudgetLamports": "10",
  "solBudgetStatus": "withinBudget"
}
```

## Reading the report

- State field names are deduplicated in declaration order. Reads and writes,
  clock and balance reads, `requireCodes` and transfer sites are **may**
  effects of the checked source, not an execution trace. A conditional site
  need not execute. Requirement codes and transfers follow source order.
  Locations use one-based lines and columns.
- `authorization` lists stock runtime requirements, not observed signatures.
  `accountConstraints` lists checked parameter requirements in parameter order,
  e.g. `{"parameter":"approver","constraint":"signer"}`. A signer or typed
  token account alone does not establish an entry-state recipient.
- Transfer `kind` is `systemTransfer`, `splTransfer` or `token2022Transfer`.
  `recipientConstraint` is `entryState` for a recipient derived from or checked
  equal to an entry-state address on every incoming path; otherwise `unknown`.
  This says nothing about the business meaning of that address.
- `amountUpperBound` uses lamports for System and raw token units for SPL.
  `amountConstraint` is `exact` for a singleton interval, `bounded` for a
  smaller-than-type upper bound, or `typeOnly` when the only upper bound
  established is `u64::MAX`. All monetary amounts are decimal strings to
  preserve integers above JavaScript's exact range.
- `solUpperBoundLamports` bounds the **gross sum of explicit System transfers**
  in a single completed invocation, not net balance changes, token transfers,
  transaction fees, session rent or spending across multiple calls.
  A function with no SOL transfer has bound `"0"`.

`solBudgetStatus` has five values:

- `notDeclared`: no opt-in; `solBudgetLamports` is `null`.
- `withinBudget`: the upper bound is at most the declared limit.
- `exceedsBudget` (S501): even the lower bound exceeds the limit. This is
  conditional on completion; the analysis does not assert a feasible call.
- `unproven` (S502): the interval straddles the limit. A large upper bound
  alone is not evidence of actual overspending.
- `invalid` (S503): the reserved constant is not a compile-time `u64`;
  `solBudgetLamports` is `null`. Ordinary type errors still precede analysis.

S501 and S502 point to the function declaration because the limit applies
to the aggregate. S503 points to the constant. Existing warnings such as
S103 remain independent and can also cause `--strict` to reject a program.

## Analysis boundaries

The compiler walks checked operations forward. It tracks unsigned intervals,
copies, `<=` relations and entry-state address provenance. Strict comparisons
tighten current endpoints; subsequent propagation retains the weaker `<=`
relation. Assignments discard relations to the previous field value.
Fresh balance or clock reads are not treated as immutable variables.
Arithmetic bounds describe successful checked operations, not wrapping math.

Sequential transfers add in `u128`. Alternatives join by minimum lower and
maximum upper spend, interval hull and intersection of guaranteed facts.
Constant branches and literal short circuits skip discarded code. The
continuation is analyzed once per join; there is no enumeration of complete
paths. Correlations between branches, general algebraic identities and path
feasibility can be lost, so the bound may be loose. This is a source-level
policy under the stock runtime assumptions, not a proof of a deployed binary.
