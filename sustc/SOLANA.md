# Using a Sust program with Anchor clients

`sustc solana-idl vault.sust --program-id ADDRESS` emits an Anchor spec
0.1.0 IDL. Supply the deployed program's address. The separate `sustc idl`
output remains the Sust interface. Use a client that supports **one-byte**
discriminators, such as `@coral-xyz/anchor` 0.32.1.

The six top-level instructions are the runtime protocol, not the guarded
functions. The `execute` argument is a Borsh `GuardedCall` enum. Its variant
index is the Sust selector, followed by the fields in declaration order.
An empty variant carries no extra bytes. For `open_session`, hash this
encoding **without** the `execute` tag.

`write` is the exception to ordinary Borsh encoding. The IDL describes the
header only: `[2, offset_low, offset_high]`. Append a nonempty signature
chunk directly, with **no** length prefix. Do not send the header alone.
Start at offset zero and advance by each chunk's byte count to 7,856.

```js
import { BorshCoder } from "@coral-xyz/anchor";
import { createHash } from "node:crypto";

// idl is the parsed Solana IDL. Use its original field and variant names.
const coder = new BorshCoder(idl);
const execute = coder.instruction.encode("execute", {
  call: { set_frozen: { frozen: true } }, // examples/allowance.sust
});
const callHash = createHash("sha256").update(execute.subarray(1)).digest();
const open = coder.instruction.encode("open_session", { call_hash: [...callHash] });
function writeChunk(offset, chunk) {
  const header = coder.instruction.encode("write", { offset });
  return Buffer.concat([header, chunk]);
}
```

These are instruction data bytes, not complete transactions. Pass the vault
PDA explicitly: the IDL cannot derive its hashed configuration seed. For
`execute`, append the remaining accounts needed by the chosen call after
the five fixed accounts: writable SOL recipients, accounts read by
`token_balance`, writable SPL Token sources and destinations and the
classic SPL Token program for `transfer_token`. A hybrid vault also needs
its Ed25519 signer if it differs from the authority.

`Vault` includes its one-byte tag in the 76-byte header; `VaultState` starts
at byte 76. `Session` includes its tag in the 168-byte header and occupies
8,024 bytes including the signature. The treasury is system-owned, not a
third program data type.
