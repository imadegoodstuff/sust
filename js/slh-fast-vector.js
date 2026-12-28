// Deterministic, public test fixture for difftest/tests/slh_fast.rs.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { slh_dsa_sha2_128f as slh } from "@noble/post-quantum/slh-dsa.js";

const msg = Buffer.from("sust SLH-DSA-SHA2-128f interoperability");
const ctx = Buffer.from("sust/test");
const { publicKey, secretKey } = slh.keygen(Uint8Array.from({ length: 48 }, (_, i) => i));
const sig = slh.sign(msg, secretKey, { context: ctx, extraEntropy: false });
secretKey.fill(0);
assert.equal(publicKey.length, 32);
assert.equal(sig.length, 17088);
assert.ok(slh.verify(sig, msg, publicKey, { context: ctx }));

if (process.argv[2] === "--pipe" && !process.stdout.isTTY) {
  // Only the Rust test consumes this frame, never the signing key or seed.
  process.stdout.write(Buffer.concat([publicKey, sig, Buffer.from([ctx.length]), ctx, msg]));
} else {
  const digest = createHash("sha256").update(sig).digest("hex");
  console.log(`SLH-DSA-SHA2-128f: verified, bytes=${sig.length}, signature_sha256=${digest}`);
}
