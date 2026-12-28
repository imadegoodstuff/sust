// Public JSON is deliberately separate from signing material and wire bytes.
import { PublicKey } from "@solana/web3.js";
import { slh_dsa_sha2_128s as slh } from "@noble/post-quantum/slh-dsa.js";
import { z } from "zod";

export const SLH = "slh-dsa-sha2-128s";
export const HYBRID = "slh-dsa-sha2-128s+ed25519";

export const hexBytes = (size) => z.string().length(size * 2).regex(/^[0-9a-f]+$/i).transform((s) => s.toLowerCase());
const publicKey = hexBytes(slh.lengths.publicKey);
const secretKey = hexBytes(slh.lengths.secretKey).optional();
const ed25519 = z.string().min(32).max(44).refine((s) => {
  try {
    const key = new PublicKey(s);
    return key.toBase58() === s && !key.equals(PublicKey.default) && PublicKey.isOnCurve(key.toBytes());
  } catch {
    return false;
  }
}, "expected a nonzero Ed25519 signer address");

const plain = z.object({ algorithm: z.literal(SLH), publicKey }).strict();
const hybrid = z.object({ algorithm: z.literal(HYBRID), publicKey, ed25519 }).strict();
export const vaultConfigSchema = z.discriminatedUnion("algorithm", [plain, hybrid]);
/** @typedef {z.infer<typeof vaultConfigSchema>} VaultConfig */

const keyFile = z.union([
  plain.extend({ secretKey }),
  hybrid.extend({ secretKey }),
  // Existing CLI and MCP key files have no algorithm field.
  z.object({ publicKey, secretKey: secretKey.nullable() }).strict().transform((k) => ({ ...k, algorithm: SLH })),
]);

/** Check both the embedded public key and the root derived from the seed. */
export function checkSlhPair(pk, sk) {
  if (!pk.equals(slh.getPublicKey(sk))) throw new Error("SLH-DSA public and secret keys do not match");
  const derived = slh.keygen(sk.subarray(0, slh.lengths.seed));
  derived.secretKey.fill(0);
  if (!pk.equals(derived.publicKey)) throw new Error("SLH-DSA public and secret keys do not match");
}

/** Read private or public JSON. Only `config` is safe to export. */
export function parseVaultKey(input) {
  const result = keyFile.safeParse(input);
  if (!result.success) throw new Error("invalid vault key: check algorithm, key lengths and Ed25519 signer");
  const { secretKey: secret, ...config } = result.data;
  const publicKey = Buffer.from(config.publicKey, "hex");
  const secretKey = secret ? Buffer.from(secret, "hex") : null;
  if (secretKey) checkSlhPair(publicKey, secretKey);
  return { config, publicKey, secretKey };
}

/**
 * Generate a JSON key file. Hybrid stores only the external signer's address.
 * @param {{algorithm: typeof SLH} | {algorithm: typeof HYBRID, ed25519: string}} options
 */
export function generateVaultKey(options = { algorithm: SLH }) {
  const mode = z.discriminatedUnion("algorithm", [plain.omit({ publicKey: true }), hybrid.omit({ publicKey: true })]).parse(options);
  const { publicKey, secretKey } = slh.keygen();
  return { ...mode, publicKey: Buffer.from(publicKey).toString("hex"), secretKey: Buffer.from(secretKey).toString("hex") };
}

/** @param {VaultConfig} input */
export function vaultKeyBytes(input) {
  const config = vaultConfigSchema.parse(input);
  const hybrid = config.algorithm === HYBRID;
  const edPk = hybrid ? new PublicKey(config.ed25519).toBuffer() : Buffer.alloc(32);
  return { config, publicKey: Buffer.from(config.publicKey, "hex"), hybrid, edPk };
}
