// Narrow WebAuthn authentication profile. Enrollment is a separate trust decision.
import { createHash, verify } from "node:crypto";
import { isIP } from "node:net";
import { z } from "zod";

const sha256 = data => createHash("sha256").update(data).digest();
const encoded = max => z.string().min(1).max(Math.ceil(max * 4 / 3)).refine(value => {
  const bytes = Buffer.from(value, "base64url");
  return bytes.length <= max && bytes.toString("base64url") === value;
}, "expected canonical unpadded base64url");

export const enrollment = {
  credentialId: encoded(1023),
  userHandle: encoded(64),
  rpId: z.string().min(1).max(253),
  origin: z.string().max(300),
  backupEligible: z.boolean(),
  signCount: z.number().int().min(0).max(0xffffffff),
  allowZeroCounter: z.boolean().default(false),
};

export function checkEnrollment(member) {
  const { rpId, origin, key } = member;
  const url = new URL(origin);
  // An exact host avoids making a public-suffix or subdomain trust decision.
  if (url.protocol !== "https:" || url.origin !== origin || url.hostname !== rpId ||
      isIP(rpId) || !rpId.includes(".") ||
      !rpId.split(".").every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
    throw new Error("expected canonical HTTPS origin and exact DNS rpId");
  }
  if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails.namedCurve !== "prime256v1") {
    throw new Error("ES256 requires a P-256 public key");
  }
}

export function requestOptions(member, challenge) {
  return {
    rpId: member.rpId, challenge: challenge.toString("base64url"), userVerification: "required",
    allowCredentials: [{ type: "public-key", id: member.credentialId }],
  };
}

// PublicKeyCredential.toJSON() from a get() with no extensions.
const assertion = z.object({
  type: z.literal("public-key"), id: encoded(1023), rawId: encoded(1023),
  authenticatorAttachment: z.enum(["platform", "cross-platform"]).nullish(),
  clientExtensionResults: z.object({}).strict(),
  response: z.object({
    clientDataJSON: encoded(8192), authenticatorData: encoded(37), signature: encoded(72),
    userHandle: encoded(64).nullish(),
  }).strict(),
}).strict();

export function verifyAssertion(member, challenge, input) {
  const { id, rawId, response } = assertion.parse(input);
  if (id !== member.credentialId || rawId !== id ||
      (response.userHandle != null && response.userHandle !== member.userHandle)) {
    throw new Error("wrong credential or user handle");
  }
  const clientBytes = Buffer.from(response.clientDataJSON, "base64url");
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(clientBytes);
  const client = JSON.parse(text);
  // Deliberately accept only compact, round-tripping JSON (no duplicate fields).
  if (JSON.stringify(client) !== text || client?.type !== "webauthn.get" ||
      client.challenge !== challenge.toString("base64url") || client.origin !== member.origin ||
      (Object.hasOwn(client, "crossOrigin") && client.crossOrigin !== false) ||
      Object.hasOwn(client, "topOrigin") || Object.hasOwn(client, "tokenBinding")) {
    throw new Error("unexpected WebAuthn client data");
  }
  const auth = Buffer.from(response.authenticatorData, "base64url");
  if (auth.length !== 37 || !auth.subarray(0, 32).equals(sha256(member.rpId))) {
    throw new Error("wrong authenticator data length or rpId hash");
  }
  const flags = auth[32];
  const eligible = Boolean(flags & 0x08), backedUp = Boolean(flags & 0x10);
  // UP + UV required; no reserved bits, attested data or extensions.
  if ((flags & 0x05) !== 0x05 || (flags & 0xe2) || eligible !== member.backupEligible ||
      (backedUp && !eligible)) {
    throw new Error("invalid WebAuthn UP/UV or backup flags");
  }
  const signCount = auth.readUInt32BE(33);
  if (signCount <= member.signCount &&
      !(member.allowZeroCounter && signCount === 0 && member.signCount === 0)) {
    throw new Error("WebAuthn counter did not increase");
  }
  const signed = Buffer.concat([auth, sha256(clientBytes)]);
  if (!verify("sha256", signed, { key: member.key, dsaEncoding: "der" },
    Buffer.from(response.signature, "base64url"))) {
    throw new Error("invalid ES256 assertion");
  }
  return { credentialId: id, previous: member.signCount, signCount, backedUp };
}
