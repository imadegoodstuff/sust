# Sust hosted usage

The deployment defaults to `SUST_BILLING=preview`. Quotes and receipts are
live but charge zero. No wallet, deposit endpoint or database is needed.
`sustc tokens FILE.sust` is the canonical counter. Identifiers, integer
literals, punctuation and operators each count once. Comments, whitespace
and EOF are excluded. A source token is not an LLM token.

## Prepaid mode

Use Node 22.13+ with `node:sqlite`. Run a single service with a **persistent**
database outside the static directory. On Fly, provision a volume first,
mount it at `/data` on the application machine and ensure the `node` user can
write there. Do not enable billing on ephemeral storage or on independent
machines with different copies of the ledger. Keep the ledger, including
its transaction IDs, across deployments and rollbacks. Back it up with
SQLite's online backup mechanism and reconcile before reopening deposits.

Configure the following together:

```ini
SUST_BILLING=prepaid
SUST_RPC=https://YOUR_SOLANA_RPC
SUST_GENESIS=EXPECTED_NETWORK_GENESIS_HASH
SUST_MINT=YOUR_CLASSIC_SPL_MINT
SUST_RECIPIENT_TOKEN_ACCOUNT=EXISTING_TOKEN_ACCOUNT_FOR_THIS_MINT
SUST_ATOMS_PER_TOKEN=POSITIVE_INTEGER
SUST_LEDGER=/data/usage.sqlite
```

Do not use a wallet address for the recipient. Verify ownership of the
receiving token account before publishing. The server checks the network,
account program, state and mint at startup. RPC credentials stay server-side.
The public policy exposes only the network genesis, recipient, mint, decimals
and price. Changing the asset creates a separate ledger namespace. Settle
existing balances first. Local compilation and local stdio remain offline.

`SUST_ATOMS_PER_TOKEN` is denominated in the mint's smallest units. For
example, at six decimals and a rate of 10, a successful 49-token compilation
deducts 490 atoms, or 0.00049 coins, from the prepaid balance. This is an
example, not the live price. A compile returning Rust, both IDLs and the
policy report counts once. Check, standalone audit, format and compile
are separate source operations. An MCP tool given
an existing IDL does not need to compile source.

## Developer and agent workflow

1. Check `/api/agent-access`. In prepaid mode open Playground → Usage, generate
   a random `sust_` developer key, save it in a secret manager and load the
   balance. A key is a bearer credential, not a wallet key. Use separate,
   limited-balance keys for agents. Lost keys are not recoverable.
2. `GET /api/balance` with `Authorization: Bearer <developer key>` returns
   `balanceAtoms` and a public `memo`. Never publish the key. From a wallet,
   send one direct classic SPL `TransferChecked` to the configured token
   account and one Memo v2 instruction containing that exact memo in the
   same transaction. Compute-budget instructions are allowed. Do not use a
   plain transfer or combine deposits. Wait for finalization.
3. Submit its first signature via `POST /api/deposit` with the bearer header
   and JSON `{"signature":"..."}`. Repeating a claim credits nothing extra.
   No wallet delegation or per-compile on-chain transaction is needed.
4. Use `/api/quote` or `sust_quote` before any paid operation. Supply the
   developer key via the HTTP authorization header, never in source or MCP
   arguments. Include a new `requestId` UUID and an approved `maxAtoms`
   decimal string for each source operation. On uncertain delivery retry
   with the **same** ID, operation and arguments. Inspect `usage` in the
   result. The ledger commits only after a successful operation. Concurrent
   calls cannot spend more than the available balance.

Run `node --test js/meter.test.js` for isolated accounting and simulated
finalized RPC responses. Run `bash scripts/site-local.sh` in preview mode
to exercise the real compiler and both MCP transports.
