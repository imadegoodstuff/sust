// Interoperability between noble and the Rust implementations.
//
//   node interop.js verify <rustcrypto.json>
//       Verify signatures made by RustCrypto (sust-difftest export) with noble.
//
//   node interop.js make <count> <out.json>
//       Sign with noble, damage most of the signatures in some way, and write
//       each case with noble's verdict, for `sust-difftest check`.

import fs from "node:fs";
import crypto from "node:crypto";
import { slh_dsa_sha2_128s as slh } from "@noble/post-quantum/slh-dsa.js";

const hex = (b) => Buffer.from(b).toString("hex");
const nobleVerify = (pk, msg, ctx, sig) => {
  try {
    return slh.verify(sig, msg, pk, { context: ctx });
  } catch {
    return false;
  }
};

function flip(buf) {
  const out = Buffer.from(buf);
  if (out.length === 0) return Buffer.from([1]);
  out[crypto.randomInt(out.length)] ^= 1 << crypto.randomInt(8);
  return out;
}

const [mode, a, b] = process.argv.slice(2);

if (mode === "verify") {
  const cases = JSON.parse(fs.readFileSync(a));
  let bad = 0;
  for (const c of cases) {
    const ok = nobleVerify(Buffer.from(c.pk, "hex"), Buffer.from(c.msg, "hex"), Buffer.from(c.ctx, "hex"), Buffer.from(c.sig, "hex"));
    if (!ok) {
      bad++;
      console.log(`DIFFERENCE: noble rejects a RustCrypto signature, pk=${c.pk}`);
    }
  }
  console.log(`interop verify: cases=${cases.length} rejected_by_noble=${bad}`);
  process.exit(bad ? 1 : 0);
} else if (mode === "make") {
  const count = Number(a);
  const out = [];
  for (let i = 0; i < count; i++) {
    const { publicKey, secretKey } = slh.keygen();
    let pk = Buffer.from(publicKey);
    let msg = crypto.randomBytes(crypto.randomInt(200));
    let ctx = i % 2 ? crypto.randomBytes(1 + crypto.randomInt(255)) : Buffer.alloc(0);
    let sig = Buffer.from(slh.sign(msg, secretKey, { context: ctx }));
    switch (i % 5) {
      case 1: sig = flip(sig); break;
      case 2: msg = flip(msg); break;
      case 3: ctx = flip(ctx); break;
      case 4: pk = flip(pk); break;
    }
    out.push({ pk: hex(pk), msg: hex(msg), ctx: hex(ctx), sig: hex(sig), noble: nobleVerify(pk, msg, ctx, sig) });
  }
  fs.writeFileSync(b, JSON.stringify(out));
  console.log(`interop make: wrote ${count} cases to ${b}, ${out.filter((c) => c.noble).length} valid`);
} else {
  console.error("usage: node interop.js verify <rustcrypto.json> | make <count> <out.json>");
  process.exit(2);
}
