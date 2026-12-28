# Replay a Restricted V1 execution

Run from the trusted checkout on Linux or WSL. Use the [release prerequisites](README.md),
Node 20+ with the locked `js` dependencies installed, and `solana-test-validator`
on `PATH`. No external RPC, wallet, genesis hash or existing ledger is needed.

```sh
python3 -B tools/release/release.py create examples/restricted.sust /tmp/restricted-v1
python3 -B tools/release/trace.py record /tmp/restricted-v1 /tmp/restricted.trace.json
python3 -B tools/release/trace.py replay /tmp/restricted-v1 /tmp/restricted.trace.json
```

Skip `create` for an existing release. `record` requires a new file outside
the bundle. To verify independently, take the bundle and trace to another
trusted checkout with matching release inputs and tools, then run `replay`.
Both commands invoke `release.reproduce` with the local `examples/restricted.sust`
and V1 (no genesis), including two clean builds **per invocation**. The source
hash is pinned to the reviewed reference model. An input change, including a
concurrent edit, requires a matching stable checkout and release.

Only the reproduced bytes are staged privately for execution. A fresh
loopback validator loads `program.so` via `--bpf-program`. The worker checks
the executable bytes and certified SHA-256 before and after the transactions.
All keys are disposable; the validator mints test lamports to the temporary
payer. The SDK initializes a vault and signs eight calls. The worker submits
Execute without preflight so **rejections are confirmed transactions**. It
checks the final instruction's program, selector and arguments, the failing
instruction index and custom error, session cleanup, and byte-for-byte vault
rollback on rejection.

The independent Python model predicts initial state and each result:
payment before configuration, configuration, reconfiguration, payment at
the cap, over-cap payment, wrong recipient, zero payment and a final valid
one-lamport payment. Final nonce is 3. The treasury holds 8,999,999 lamports,
the recipient 2,000,001 and the other account 1,000,000. Transaction fees
belong to the separate payer.

`TRACE-OK` means the observed run matched the model and, on replay, every
field of the canonical JSON trace. Any mismatch exits nonzero. The trace
binds source, certificate and all artifacts by SHA-256, with the loaded
program hash, ordered calls, errors, nonce, state and balances. Roles replace
random addresses; signatures, slots, timing, ports and variable compute-unit
counts are omitted. Neither the scenario nor expected outcomes are taken from
the submitted trace. This is a reproducible execution test, not a signed
receipt, proof for all inputs, or evidence about a public deployment.

## Tests

```sh
python3 -B tools/release/test_trace.py -v
SUST_TRACE_FIXTURE=/tmp/my-v1-build python3 -B tools/release/test_trace.py -v
```

The first command uses offline controls. The second additionally runs real
transactions with a trusted local `restricted.so` and `restricted.json`
from `sustc build examples/restricted.sust --out /tmp/my-v1-build`. That
fixture check exercises the worker and model only; it cannot issue a trace
or replace the certificate-level commands above.
