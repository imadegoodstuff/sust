# Local Sust debugger and tests

Run from the repository root on Linux or WSL with Python 3.10+, `rustc` and
a host linker. No packages, Solana tools, network, keys or validator are needed.
Use `python3 tools/testing/sust-test` if the checkout lacks the executable bit.

```sh
tools/testing/sust-test debug examples/allowance.sust \
  --now 86400 --balance 50 --wallet sam=1 \
  --call spend to=sam amount=25 --call set_frozen frozen=true

tools/testing/sust-test test examples/split.sust tools/testing/split.py --seed 777 --cases 100
tools/testing/sust-test test tests/checks.sust tools/testing/checks.py --seed 777 --cases 100
tools/testing/sust-test test examples/token_vault.sust tools/testing/token_vault.py
python3 tools/testing/selftest.py
```

The runner builds the dependency-free compiler from this checkout with `rustc`.
Set `SUSTC` to a trusted, compatible local compiler executable to reuse it.
It runs `sustc emit` and `sustc idl` on the same copy of the source, compiles
the **unchanged emitted Rust** as a module of `mock.rs`, and invokes its
`Program.call` with the IDL selector and encoded arguments. All builds use
a temporary directory removed on normal exit. The contract is never parsed
or interpreted by Python.

## Debug a call sequence

Each `--call` takes a function and named arguments in any order. Calls share
the last committed state. `--balance` and `--now` default to zero. List SOL
destinations with `--wallet NAME=LAMPORTS` and SPL accounts with
`--token NAME=AMOUNT:MINT:owned` (treasury-owned) or `:other`.

```sh
tools/testing/sust-test debug examples/token_vault.sust --step \
  --token reserve=300:usd:owned --token bob=5:usd:other \
  --call configure reserve=reserve limit=100 \
  --call pay to=bob amount=100 --call pay to=bob amount=1 \
  --call sweep to=bob
```

The second `pay` rolls back at `require:32`. `sweep` still runs and moves the
remaining 200 tokens. The command exits 1 because one call failed.

- `--step` replays recorded events per call. Enter advances, `p` goes back,
  `c` prints the rest of that call. Replay does not re-execute transfers.
- Events show state accesses, checked arithmetic, clock/balance queries,
  transfer attempts and commit/rollback. Rejected requires include the
  original line, column, function and error code from the IDL. Pure Rust
  assignments, successful comparisons and branches are not breakpoints.
- Each invocation runs in a fresh host process. Only success returns a new
  state, SOL and token snapshot. A rejected call never publishes partial
  changes, even when the first of two transfers succeeded.
- Addresses are local aliases of 1–32 ASCII letters, digits, `_`, `-` or `.`,
  padded with zeroes; `-` denotes the all-zero address. Numbers are decimal
  unsigned 64-bit integers, booleans are `true` or `false`.

## Write a suite

Save a Python `unittest` module and pass it after the `.sust` source. For
`examples/vault.sust`:

```python
from unittest import TestCase
from susttest import Vault, property_test

class Payments(TestCase):
    def test_zero(self):
        v = Vault(balance=100, wallets={"sam": 0})
        before = v.snapshot()
        v.call("pay", {"to": "sam", "amount": 0}, expect="require:4")
        self.assertEqual(v.snapshot(), before)

    @property_test
    def test_conservation(self, rng):
        amount = rng.randint(1, 100)
        v = Vault(balance=100, wallets={"sam": 0})
        v.call("pay", {"amount": amount, "to": "sam"})
        self.assertEqual(v.balance + v.wallets["sam"], 100)
```

`Vault()` starts with zeroed state. Read `v.state`, `v.balance`, `v.wallets`,
`v.tokens` and `v.trace` (last call). Set `v.now` between calls for time windows.
Use `v.token("reserve", 300, mint="usd", owned=True)` to add a token account.
`v.call("name")` also supports parameterless functions. A call expects `"ok"`
by default; unexpected outcomes fail the test with a trace. Other expectations
include `require:LINE`, `Overflow`, `DivideByZero`, `InsufficientFunds`,
`MissingAccount`, `NotTokenAccount`, `WrongOwner` and `MintMismatch`.

`@property_test` runs 100 cases by default with seed 1. Each case receives
an independent `random.Random` seeded from `seed:index`. Create a fresh vault
inside the method: `unittest` runs `setUp` once per method, not per case.
Use the supplied RNG and the same Python version to reproduce inputs.
The first failure reports its seed and zero-based index. For example:

```sh
tools/testing/sust-test test examples/split.sust tools/testing/split.py \
  --filter shares --seed 777 --case 27
```

`--filter` matches a test name substring. `--case` selects one index per
selected property; it does not suppress ordinary tests. A failed suite or
rejected debug call exits 1. Invalid CLI inputs, empty selections and build
errors exit 2. Success exits 0.

## Scope

This is a local, trusted-code tool, not a sandbox or a server endpoint.
Python suites and compiler output run as the current OS user. Tests exercise
defined vault behavior, not authorization, signatures, sessions, nonce handling,
fees, rent, real CPI/SPL execution, sBPF limits or validator behavior.
The mock models listed accounts, token ownership, mint matching, checked
balances and same-account token transfers; it does not model delegates,
frozen accounts, extensions or Token-2022.
