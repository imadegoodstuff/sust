# Sust

A small programming language for Solana programs that obey only a
post-quantum key.

```
vault Allowance {
    const WINDOW: u64 = 24 * 60 * 60
    const LIMIT: u64 = 2 * 1_000_000_000

    state {
        window_start: u64,
        spent: u64,
        frozen: bool,
    }

    guarded fn spend(to: address, amount: u64) {
        require !self.frozen
        require amount > 0

        // A new window starts once the old one is over.
        if now() - self.window_start >= WINDOW {
            self.window_start = now()
            self.spent = 0
        }

        let total = self.spent + amount
        require total <= LIMIT
        self.spent = total
        transfer(to, amount)
    }

    guarded fn set_frozen(frozen: bool) {
        self.frozen = frozen
    }
}
```

Every function of a Sust program is `guarded`: it runs only after an
SLH-DSA-SHA2-128s signature (FIPS 205, the standard that came out of SPHINCS+)
over exactly that call has been verified on chain. It needs no change to
Solana, no precompile and no one-time keys.

```sh
sustc build examples/allowance.sust     # deploy/allowance.so + deploy/allowance.json
```

Website, with the compiler to try, and hosted MCP server: https://sust.fly.dev

**Status: unaudited, not deployed to mainnet by this project. A Lean
model of the language and the protocol is proved; the Rust itself is tested,
not proved. Do not put funds you care about behind it.**

## The language

A file holds one `vault`. In it:

| | |
| --- | --- |
| `const NAME: u64 = 2 * 1_000` | computed by the compiler; overflow is a compile error |
| `state { spent: u64, ... }` | kept in the vault account, starts as zero |
| `guarded fn name(p: type, ...) { ... }` | callable only with a signature over this call |

Types: `u64`, `bool`, `address`.

| Statement | |
| --- | --- |
| `let x = expr` | fixed once set; a name means one thing in a function |
| `self.field = expr` | write state |
| `require expr` | stop the call, and undo it, unless true |
| `if expr { } else { }` | also `else if` |
| `transfer(to, amount)` | pay SOL from the vault's treasury |
| `transfer_token(from, to, amount)` | move SPL tokens out of a token account the treasury owns |

| Expression | |
| --- | --- |
| `+ - * / %` | checked: overflow, going below zero and division by zero stop the call |
| `== != < <= > >=` | no chaining, no mixing of types |
| `&& \|\| !` | `&&` and `\|\|` stop early |
| `now()`, `balance()`, `self.field` | cluster time in seconds, lamports in the treasury, state |
| `token_balance(account)` | the amount an SPL Token account holds |

`;` after a statement is optional. Comments are `//`.

Not in the language: loops, your own helper functions, calls to programs
other than System and SPL Token, Token-2022, address literals. A call
therefore always ends, and its cost is bounded by the length of the function.

Token transfers are done by the SPL Token program, which the runtime calls
with the treasury as signer. [`examples/token_vault.sust`](examples/token_vault.sust)
is a vault that pays at most a set amount of a token per day.

The grammar is at the top of [`sustc/src/parse.rs`](sustc/src/parse.rs).

## The compiler

```
program.sust -> lexer -> parser -> checker -> Rust on sust-runtime -> cargo build-sbf -> program.so + program.json
```

`sustc` is Rust with no dependencies: a hand-written lexer, a
recursive-descent parser, a checker that resolves names, checks types and
folds constants, and a generator. **It does not produce sBPF itself.** It
produces Rust that uses only `sust-runtime`, and `cargo build-sbf` produces
the binary. The runtime holds sessions, verifies signatures and keeps the
nonce; it is the same in every program.

```sh
sustc check program.sust      # errors as file:line:col, with the line and a caret
sustc emit  program.sust      # the generated Rust
sustc idl   program.sust      # the interface: functions, parameters, state layout, require lines
sustc build program.sust      # the .so and the interface, in deploy/
sustc fmt   program.sust      # the program in the standard layout; --write, --check
```

`build` targets sBPF v3: devnet and mainnet no longer accept deployments of
v0, v1 or v2. `fmt` keeps comments and blank lines, and the formatted program
compiles to the same code; the tests check that for every example.

```
program.sust:7:13: error: 'amount' cannot be assigned: variables are fixed once set; state is written as self.<field> = ...
                amount = balance() / 2
                ^
```

## What is here

| Path | What it is |
| --- | --- |
| `sustc` | The compiler. |
| `runtime` | `sust-runtime`, linked into every compiled program: vault, treasury, session, the six instructions. |
| `crates/sust-slh` | `no_std` SLH-DSA-SHA2-128s verifier that can pause between stages. The SHA-256 backend is a trait: `sol_sha256` on chain, `sha2` off chain. |
| `examples` | `vault.sust`, `allowance.sust`, `split.sust`, `token_vault.sust`. |
| `tests` | `.sust` fixtures for the end-to-end run. |
| `cli` | `sust`: keygen, sign, verify, bench, on all cores. |
| `difftest` | Differential tests of the verifier against RustCrypto `slh-dsa` and the NIST ACVP vectors. |
| `js` | SDK, command-line tool, end-to-end tests, MCP server, website. |
| `scripts` | One script per measurement below. |
| `proofs` | Lean 4 model of the language and the call protocol, with proofs. |

## What `guarded` means

A signature is 7,856 bytes and a transaction is at most 1,232, so the
signature goes into a session account first.

1. `OpenSession` fixes the function, its arguments and the vault's current nonce.
2. `Write` x8 uploads the signature in order. Only the session's authority may write.
3. `Verify` runs the verifier, all eight stages at once or a few at a time.
4. `Execute` checks that the signature verified for the current nonce and for
   exactly these arguments, adds one to the nonce, runs the function and
   closes the session.

`Verify` and `Execute` fit in one transaction, and instructions can share
transactions: the SDK's `sendCall` fills each to the 1,232-byte limit, which
makes a call 8 or 9 transactions, depending on how many accounts the function
lists. One instruction per transaction, it is 10.

The signed message is
`SHA-256("SUST-V1/call" || program id || vault || nonce || SHA-256(selector || arguments))`,
signed with the SLH-DSA context string `sust-v1`. Arguments are encoded as:
`u64` 8 bytes little-endian, `bool` one byte, `address` 32 bytes.

A vault's address is derived from a hash of its whole configuration (the
post-quantum key, and the ed25519 key if it is a hybrid vault), so nobody can
create your vault with other keys.

## Proved

`proofs/` holds a Lean 4 model of the language (`Sust/Lang.lean`), of constant
folding (`Sust/Fold.lean`) and of the call protocol (`Sust/Protocol.lean`):
27 theorems, about 1,000 lines, no `sorry`, no added axioms, no library
beyond Lean's own.

| Theorem | What it says |
| --- | --- |
| `exec_sound` | A function the checker accepts cannot go wrong. It ends with every variable and state field holding a value of its declared type, every `u64` within 64 bits, or it stops with one of the four named errors: overflow, division by zero, a failed `require`, a transfer the treasury cannot pay. |
| `fold_correct` | Constant folding, the one rewrite the compiler applies, does not change what an expression means in any state. |
| `transfer_exact` | A transfer never pays more than the treasury held, and the balance goes down by exactly the amount paid. |
| `authorized` | For any instructions, from anyone, in any order: every call that ran was covered by a valid signature for exactly that call at exactly that nonce. |
| `no_replay` | No nonce ever runs twice, so a signature runs at most one call. |
| `nothing_without_signature` | If no valid signature exists, nothing runs. |

```
bash scripts/lean-audit.sh    # installs nothing; run scripts/lean-setup.sh once first
```

`transfer_token` and `token_balance` are not in the Lean model yet. The Lean
definitions were written by hand to follow `sustc` and the runtime.
They are not generated from the Rust, so Lean would not catch a difference
between the two; the tests below have to. That the on-chain verifier computes
SLH-DSA is tested, not proved. That SLH-DSA cannot be forged and SHA-256 has
no collisions are assumptions.

## Measured

All from one run on `solana-test-validator` 4.1.2; the full output is in
[`js/public/results.json`](js/public/results.json). The cost of `Verify`
depends on the signature, so these are the values of that run.

<!-- measured:begin -->

| Step | Compute units |
| --- | ---: |
| `OpenSession` | 7,404 |
| `Write`, each | 927 |
| `Verify`, all stages in one transaction | 398,557 |
| `Verify`, one stage per transaction | 40,693 to 62,205 |
| `Execute`, `pay` of `vault.sust` | 5,999 |
| `Verify` + `Execute` in one transaction, `pay` of `vault.sust` | 424,284 |
| `Verify` + `Execute` in one transaction, `spend` of `allowance.sust` | 441,817 |
| `Verify` + `Execute` in one transaction, `payout` of `split.sust` | 418,341 |
| The last transaction of a packed call: end of the signature, `Verify`, `Execute`; `pay` of `vault.sust` | 422,423 |
| The same for `pay` of `token_vault.sust`, which ends in an SPL Token transfer | 437,131 |

The limit per transaction is 1,400,000.

Sent one instruction per transaction, a call is 10 transactions. `sendCall` packs
them by size: 8 transactions for `pay` of `vault.sust`, 9 for `pay` of
`token_vault.sust`, which lists more accounts. On the local validator that took
3.8 s and 4.7 s. From the command line (`scripts/cli-test.sh`, the program
deployed with `solana program deploy`): 8 transactions, 4.1 s.

| Example | Lines | Program, bytes |
| --- | ---: | ---: |
| `examples/allowance.sust` | 32 | 94,656 |
| `examples/split.sust` | 24 | 93,952 |
| `examples/token_vault.sust` | 41 | 99,152 |
| `examples/vault.sust` | 7 | 91,496 |

### The language

Each row is a real transaction sequence against a program compiled from
`.sust`.

| Check | | Result |
| --- | --- | --- |
| vault.sust: a failed require stops the call and changes nothing | ok | rejected with require:4 (the line of 'require amount > 0') |
| vault.sust: transfer cannot pay more than the treasury holds | ok | rejected by the System program, treasury unchanged |
| allowance: state persists and the limit holds across calls | ok | 900,000 ok; +100,001 rejected with require:23; +100,000 ok (exactly LIMIT) |
| allowance: now() opens a new window when the old one is over | ok | limit reached, then after the 45 s window: spent reset to 400,000 |
| allowance: a bool in state switches a function off and on | ok | frozen: rejected with require:14; unfrozen: paid |
| split: two transfers and two counters in one call | ok | 70/30 of 10,000,001 = 7,000,000 + 3,000,001; more than balance(): rejected with require:13 |
| a function is called only with its own arguments | ok | one byte too many: rejected with BadArguments |

`tests/checks.sust` uses every operator. 150 calls with random and
edge-case arguments were sent to the compiled program, and the resulting
state, or the error, was compared with the same computation written
separately in JavaScript (`reference` in `js/e2e.js`): 130 ran to the
end, 9 had to stop for overflow, 11 for division by zero.
Differences: 0.

### Tokens and the one-step call

| Check | | Result |
| --- | --- | --- |
| sendCall: one function call does the whole sequence, in fewer transactions | ok | pay of vault.sust: 8 transactions, 3822 ms, last one 422423 CU |
| tokens: transfer_token pays from the treasury's token account | ok | 400,000 of 1,000,000 moved by the SPL Token program; 9 transactions, last one 437131 CU |
| tokens: token_balance and the limit are checked on chain | ok | 600,001 of 600,000 held: rejected with require:21; over the limit: rejected with require:27; token_balance reads 300,000 |
| tokens: a token account the treasury does not own cannot be moved | ok | refused by the SPL Token program (rejected with token:0x4, owner does not match) |
| tokens: an account that is not a token account is refused | ok | token_balance: rejected with NotTokenAccount; transfer_token to a wallet address: rejected with NotTokenAccount |
| tokens: sweep moves the whole balance | ok | reserve 300,000 -> 0, recipient holds all 1,000,000 |

### On a fork of mainnet

`scripts/fork.sh` starts a local validator that clones the USDC mint from
mainnet, gives the treasury of a new vault 1,000 USDC, and runs
`examples/token_vault.sust` against it with the real SPL Token program:
`configure`, then `pay` of 125 USDC in 9 transactions (4.265 s), then a payment
over the limit, refused at `require:32`. The USDC in the treasury is put
there by the test; nothing here touches mainnet.

The compiler has 14 unit tests, among them 50 programs that must be
rejected at an exact line and column.

### The runtime

The same for every Sust program, because none of it is written by the
programmer.

| Attempt | | Result |
| --- | --- | --- |
| valid signature runs the function | ok | funds moved, nonce 0 -> 1, session closed |
| replay: the spent signature is rejected for the next nonce | ok | verifier says failed, Execute rejected with WrongStatus |
| a stranger cannot write to someone else's session | ok | rejected with WrongAuthority |
| writes must arrive in order | ok | rejected with OutOfOrderWrite |
| Execute before verification is refused | ok | rejected with WrongStatus |
| a signature with one flipped bit fails | ok | status failed |
| a signature for other arguments fails | ok | status failed |
| a signature by another key fails | ok | status failed |
| a signature for another program's vault fails | ok | status failed |
| the arguments cannot be changed at Execute | ok | rejected with WrongCall |
| two verified sessions for one nonce: only the first executes | ok | paid once, second rejected with StaleNonce |
| a vault address cannot be claimed with other keys | ok | rejected with WrongAddress |
| hybrid vault needs the ed25519 signature as well | ok | without it: rejected with HybridSignerMissing; with it: paid |
| Verify and Execute fit together in one transaction | ok | 424284 CU; a call is then 10 transactions |

### The verifier

| Check | Cases | Differences |
| --- | ---: | ---: |
| NIST ACVP vectors for SLH-DSA-SHA2-128s (sigVer and sigGen, pure and internal) | 56 | 0 |
| 20,000 signatures by RustCrypto, each with 64 damaged copies, `sust-slh` against RustCrypto | 1,300,000 | 0 |
| Signed by RustCrypto, verified by noble | 500 | 0 |
| Signed and damaged by noble, verified by `sust-slh` and RustCrypto | 100 | 0 |
| A compiled Sust program against noble, through real transactions | 200 | 0 |
| **Total** | **1,300,856** | **0** |

The 38 pre-hash cases in the ACVP files are not supported and not run. Almost
all of the random cases are rejections, since a damaged signature must fail;
the accepted ones are the 20,000 untouched signatures.

<!-- measured:end -->

## Run it yourself

You need Rust, the Solana CLI with `cargo-build-sbf` and `solana-test-validator`,
and Node 20 or later. Linux or WSL.

```sh
cargo test -p sustc                 # the compiler's tests
scripts/build-program.sh            # sustc build for every .sust in examples/ and tests/
(cd js && npm ci)
scripts/e2e.sh 200 150              # compute units, every check, 200 verifier cases and 150 language cases on chain
scripts/cli-test.sh                 # the command-line tool, with a program deployed the ordinary way
scripts/fork.sh                     # token_vault.sust against the USDC mint cloned from mainnet
scripts/lean-setup.sh               # once: installs Lean 4
scripts/lean-audit.sh               # builds the proofs and lists what they depend on
scripts/devnet.sh                   # deploys to devnet and runs calls; needs about 1 devnet SOL
scripts/difftest-big.sh 20000 64    # ACVP + 1.3M random cases, several minutes on 12 cores
scripts/interop.sh 500 100          # RustCrypto <-> noble <-> sust-slh
(cd js && node build-results.js)    # collect everything into js/public/results.json
```

## Calling a program

From the command line:

```sh
sustc build examples/vault.sust
solana program deploy deploy/vault.so --program-id deploy/vault-keypair.json

node js/cli.js keygen --out key.json                     # a post-quantum key
node js/cli.js init --program PROGRAM --key key.json     # the vault it controls; prints the treasury
node js/cli.js call --program PROGRAM --idl deploy/vault.json --key key.json pay to=ADDRESS amount=250_000_000
node js/cli.js show --program PROGRAM --idl deploy/vault.json --key key.json
node js/cli.js token-account --program PROGRAM --key key.json --mint MINT
node js/cli.js verify-build --program PROGRAM --so deploy/vault.so
```

`call` signs and sends the whole sequence. If the function stops at a
`require`, it says which line, closes the session and returns its rent.
`verify-build` compares the program on chain with a local build, byte for
byte, and says whether it can still be replaced. `--url devnet` and `--payer`
work as in the Solana CLI.

From JavaScript:

```js
import * as sust from "./js/sdk.js";

const idl = JSON.parse(fs.readFileSync("deploy/allowance.json"));
const r = await sust.sendCall(connection, payer, {
  programId, idl, fn: "spend", args: { to, amount: 500_000n },
  keys: { publicKey, secretKey },   // or { publicKey, sign: async (message) => signature }
});
// r.transactions, r.signatures, r.ms
```

The steps are there one by one as well: `encodeCall`, `callMessage`,
`signCall`, `planCall`, `openSessionIx`, `writeIx`, `verifyIx`, `executeIx`.
`js/e2e.js` uses both.

## MCP

```sh
# hosted: the compiler, addresses, messages, instructions. No keys.
https://sust.fly.dev/mcp

# local: the same, plus sust_keygen and sust_sign
cd js && node server.js --stdio
```

`sust_check`, `sust_compile` and `sust_fmt` run `sustc` on a source, so an
assistant can write Sust and see the compiler's answer. `sust_call_message` and
`sust_build_call` prepare a call of any compiled program from its interface.

The hosted server has no tool that takes a secret key. In local mode,
`sust_keygen` writes the key to a file you name and returns only the public
key, and `sust_sign` reads that file and returns only the signature.

`node mcp-smoke.js http https://sust.fly.dev/mcp` and `node mcp-smoke.js stdio`
check both.

## Limits

- A small language: no loops, no helper functions, no calls to programs other
  than System and SPL Token, no Token-2022. Enough for vaults with rules; not
  a replacement for Rust.
- `sustc` generates Rust; it is not a direct sBPF back end.
- Not audited. Not deployed to mainnet. Proved only in part: the proofs are about a Lean
  model. There is no proof that the verifier matches FIPS 205, that the
  generated Rust matches the model, or that the compiler as a whole preserves
  meaning.
- One parameter set: SLH-DSA-SHA2-128s, pure mode.
- The fee payer is an ed25519 key, as for every Solana transaction. Breaking it
  lets an attacker pay fees and open or close that payer's sessions. It does
  not let them call a function.
- The message does not name the cluster. A program at the same address on two
  clusters would accept a signature on both, for the same vault, nonce,
  function and arguments.
- A session holds rent for about 8 KB while it is open.
- A call is still 8 to 10 transactions and a few seconds.

## License

MIT
