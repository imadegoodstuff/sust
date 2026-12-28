// Detached file approvals, never a Sust call signature or a Solana signer.
import { slh_dsa_sha2_128s as slh } from "@noble/post-quantum/slh-dsa.js";
import { ml_dsa65 as ml } from "@noble/post-quantum/ml-dsa.js";
import { z } from "zod";
import { checkSlhPair, hexBytes } from "./keys.js";

export const OFFLINE = "sust-offline-v1/slh-dsa-sha2-128s+ml-dsa-65";
const context = Buffer.from(OFFLINE);
const pair = (field) => z.object({
  slh: hexBytes(slh.lengths[field]),
  ml: hexBytes(ml.lengths[field]),
}).strict();
const publicConfig = z.object({ algorithm: z.literal(OFFLINE), publicKeys: pair("publicKey") }).strict();
const keyFile = publicConfig.extend({ secretKeys: pair("secretKey") });
const envelope = z.object({ algorithm: z.literal(OFFLINE), signatures: pair("signature") }).strict();
const hex = (b) => Buffer.from(b).toString("hex");
const bytes = (s) => Buffer.from(s, "hex");

export function offlineKeygen() {
  const a = slh.keygen();
  const b = ml.keygen();
  return {
    algorithm: OFFLINE,
    publicKeys: { slh: hex(a.publicKey), ml: hex(b.publicKey) },
    secretKeys: { slh: hex(a.secretKey), ml: hex(b.secretKey) },
  };
}

export function offlinePublic(input) {
  const { algorithm, publicKeys, secretKeys } = keyFile.parse(input);
  checkSlhPair(bytes(publicKeys.slh), bytes(secretKeys.slh));
  if (!bytes(publicKeys.ml).equals(ml.getPublicKey(bytes(secretKeys.ml)))) throw new Error("ML-DSA key mismatch");
  return { algorithm, publicKeys };
}

// Both signatures cover both fixed-width public keys, in suite order, and the exact file bytes.
function payload(publicKeys, message) {
  if (!(message instanceof Uint8Array)) throw new Error("expected message bytes");
  return Buffer.concat([bytes(publicKeys.slh), bytes(publicKeys.ml), message]);
}

export function signOffline(input, message) {
  const config = offlinePublic(input);
  const data = payload(config.publicKeys, message);
  const signed = {
    algorithm: OFFLINE,
    signatures: {
      slh: hex(slh.sign(data, bytes(input.secretKeys.slh), { context })),
      ml: hex(ml.sign(data, bytes(input.secretKeys.ml), { context })),
    },
  };
  if (!verifyOffline(config, message, signed)) throw new Error("offline signature self-check failed");
  return signed;
}

/** Trust the caller's public config, not any key supplied by a signature. */
export function verifyOffline(config, message, signed) {
  try {
    const { publicKeys } = publicConfig.parse(config);
    const { signatures } = envelope.parse(signed);
    const data = payload(publicKeys, message);
    return slh.verify(bytes(signatures.slh), data, bytes(publicKeys.slh), { context })
      && ml.verify(bytes(signatures.ml), data, bytes(publicKeys.ml), { context });
  } catch {
    return false;
  }
}
