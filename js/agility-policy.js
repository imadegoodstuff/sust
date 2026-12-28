// One local authorization per pinned V2 state. No RPC, wallet, signing or storage.
import { createHash, createPublicKey, randomBytes, verify } from "node:crypto";
import { ml_dsa65 as ml } from "@noble/post-quantum/ml-dsa.js";
import { PublicKey } from "@solana/web3.js";
import { z } from "zod";
import * as v2 from "./v2.js";
import { checkEnrollment, enrollment, requestOptions, verifyAssertion } from "./agility-policy-passkey.js";

export const APPROVAL_CONTEXT = "sust-p2/v1/approval";
const hash = data => createHash("sha256").update(data).digest();
const digest = tuple => hash(JSON.stringify(tuple));
const hex = bytes => bytes.toString("hex");
const maxU64 = (1n << 64n) - 1n;
const slot = z.bigint().min(0n).max(maxU64);
const address = z.instanceof(PublicKey).transform(key => new PublicKey(key.toBuffer()));
const bytes = z.instanceof(Uint8Array).transform(value => Buffer.from(value));
const bytes32 = bytes.refine(value => value.length === 32, "expected 32 bytes");
const suite = z.enum([v2.SMALL, v2.FAST]);
const operatorFields = { publicKey: bytes32, operator: address, edPk: bytes32, suite };
const config = z.object({
  ...operatorFields, suite: suite.default(v2.SMALL), hybrid: z.boolean(),
  recovery: address, recoveryPQ: bytes32, recoverySuite: suite.default(v2.SMALL), delaySlots: slot,
}).strict();
const id = z.string().regex(/^[A-Za-z0-9_-]{1,64}$/);
const hex32 = z.string().regex(/^[0-9a-f]{64}$/);
const credential = { id, publicKey: bytes };
const member = z.discriminatedUnion("algorithm", [
  z.object({ ...credential, algorithm: z.literal("Ed25519") }).strict(),
  z.object({ ...credential, algorithm: z.literal("ML-DSA-65") }).strict(),
  z.object({ ...credential, algorithm: z.literal("ES256"), ...enrollment }).strict(),
]);
const policy = z.object({
  genesisHash: z.string(), programId: address, vault: address, expectedConfig: config,
  keyVersion: slot.max(maxU64 - 1n), nonce: slot.max(maxU64 - 1n),
  dueAtSlot: slot, lifetimeSlots: slot.min(1n).max(v2.MAX_LIFETIME_V2),
  next: z.object(operatorFields).strict(), evidenceSha256: hex32.optional(),
  approvers: z.array(member).min(2).max(64), threshold: z.number().int().min(2).max(64),
  minPasskeys: z.number().int().min(0).max(64).optional(),
}).strict();
const ticketSchema = z.object({
  policySha256: hex32, salt: hex32, issuedAtSlot: z.string().regex(/^(0|[1-9][0-9]{0,19})$/),
}).strict();
const approval = z.union([
  z.object({ id, signature: bytes }).strict(),
  z.object({ id, assertion: z.unknown() }).strict(),
]);

function importKey(m) {
  if (m.algorithm === "ML-DSA-65") {
    if (m.publicKey.length !== ml.lengths.publicKey || !m.publicKey.some(Boolean)) {
      throw new Error("invalid ML-DSA-65 public key");
    }
    return m.publicKey;
  }
  const key = createPublicKey({ key: m.publicKey, type: "spki", format: "der" });
  if (m.algorithm === "Ed25519" && key.asymmetricKeyType !== "ed25519") {
    throw new Error("expected Ed25519 public key");
  }
  if (m.algorithm === "ES256") checkEnrollment({ ...m, key });
  // Normalize EC points too: compressed/uncompressed aliases must not count twice.
  const normalized = createPublicKey({ key: key.export({ format: "jwk" }), format: "jwk" });
  if (!normalized.export({ format: "der", type: "spki" }).equals(m.publicKey)) {
    throw new Error("expected canonical DER SPKI");
  }
  return normalized;
}

function roster(p) {
  const members = new Map(), keys = new Set(), credentials = new Set(), accounts = new Set();
  const identities = [];
  for (const m of p.approvers) {
    const fingerprint = hex(hash(m.publicKey));
    if (members.has(m.id) || keys.has(fingerprint)) {
      throw new Error("duplicate approver or public key");
    }
    const key = importKey(m);
    keys.add(fingerprint);
    members.set(m.id, { ...m, key });
    const identity = [m.id, m.algorithm, fingerprint];
    if (m.algorithm === "ES256") {
      const account = `${m.rpId}:${m.userHandle}`;
      if (credentials.has(m.credentialId) || accounts.has(account)) {
        throw new Error("duplicate Passkey credential or RP account");
      }
      credentials.add(m.credentialId);
      accounts.add(account);
      identity.push(m.credentialId, m.userHandle, m.rpId, m.origin, m.backupEligible,
        m.signCount, m.allowZeroCounter);
    }
    identities.push(identity);
  }
  const minPasskeys = p.minPasskeys ?? (credentials.size ? 1 : 0);
  if (p.threshold > members.size || minPasskeys > credentials.size || minPasskeys > p.threshold) {
    throw new Error("invalid threshold or minPasskeys");
  }
  return { members, identities, minPasskeys };
}

function checkApprovals(approvals, members, threshold, minPasskeys, challenge) {
  const seen = new Set(), counterUpdates = [];
  for (const a of z.array(approval).min(threshold).max(members.size).parse(approvals)) {
    const m = members.get(a.id);
    if (!m || seen.has(a.id)) throw new Error("unknown or duplicate approver");
    seen.add(a.id);
    const message = challenge(a.id);
    if (m.algorithm === "ES256") {
      counterUpdates.push(verifyAssertion(m, message, a.assertion));
    } else {
      const valid = m.algorithm === "Ed25519"
        ? a.signature?.length === 64 && verify(null, message, m.key, a.signature)
        : a.signature?.length === ml.lengths.signature &&
          ml.verify(a.signature, message, m.key, { context: Buffer.from(APPROVAL_CONTEXT) });
      if (!valid) throw new Error("invalid approval signature");
    }
  }
  if (counterUpdates.length < minPasskeys) throw new Error("insufficient Passkey approvals");
  return { approverIds: [...seen], counterUpdates };
}

/** Pin trusted inputs once. Only plan() may issue a ticket usable by authorize(). */
export function createAgilityPolicy(input) {
  const p = policy.parse(input);
  const { programId, vault, genesisHash, nonce, keyVersion, expectedConfig: current, next } = p;
  v2.genesisBytesV2(genesisHash);
  if (programId.equals(PublicKey.default) || vault.equals(PublicKey.default)) {
    throw new Error("zero program or vault");
  }
  const currentBytes = v2.configBytesV2(current);
  const target = { ...current, ...next };
  const targetBytes = v2.configBytesV2(target);
  if (current.publicKey.equals(next.publicKey)) throw new Error("expected a fresh PQ public key");
  if (!keyVersion && !v2.vaultAddressV2(programId, genesisHash, current).equals(vault)) {
    throw new Error("wrong initial vault PDA");
  }
  const { members, identities, minPasskeys } = roster(p);
  const purpose = current.suite === next.suite ? 1 : 4;
  const payload = purpose === 1
    ? v2.rotationPayloadV2(next.publicKey, next.operator, next.edPk)
    : v2.migrationPayloadV2(next.suite, next.publicKey, next.operator, next.edPk);
  const policySha256 = hex(digest([
    "sust-p2/v1/policy", genesisHash, programId.toBase58(), vault.toBase58(),
    String(keyVersion), String(nonce), hex(currentBytes), hex(targetBytes),
    String(p.dueAtSlot), String(p.lifetimeSlots), p.evidenceSha256 ?? null,
    p.threshold, minPasskeys, identities,
  ]));
  let active = null, lastSlot = 0n, consumed = false;

  function checkSnapshot(snapshot) {
    const now = slot.parse(snapshot.slot);
    if (consumed) throw new Error("policy already consumed");
    if (now < lastSlot) throw new Error("slot moved backwards");
    if (!vault.equals(snapshot.vault)) throw new Error("wrong snapshot vault");
    const { info } = snapshot;
    if (info.executable !== false || !Buffer.isBuffer(info.data)) throw new Error("invalid account info");
    const state = v2.decodeConfiguredVaultV2(programId, genesisHash, vault, info, null, current);
    if (state.keyVersion !== keyVersion || state.nonce !== nonce) throw new Error("stale keyVersion or nonce");
    if (state.pendingSlot) throw new Error("recovery pending");
    lastSlot = now;
    return now;
  }

  function derive(ticket, now) {
    const issued = BigInt(ticket.issuedAtSlot);
    const expiresAtSlot = slot.parse(issued + p.lifetimeSlots);
    if (ticket.policySha256 !== policySha256) throw new Error("wrong policy digest");
    if (issued < p.dueAtSlot || issued > now || now >= expiresAtSlot) {
      throw new Error("not due, future or expired ticket");
    }
    const callParams = {
      programId, genesisHash, vault, keyVersion, nonce, expiresAtSlot, purpose,
      payload: Buffer.from(payload), hybrid: current.hybrid, suite: current.suite,
    };
    const message = v2.callMessageV2(callParams);
    function challenge(approverId) {
      if (!members.has(approverId)) throw new Error("unknown approver");
      return digest([APPROVAL_CONTEXT, policySha256, ticket.salt, ticket.issuedAtSlot,
        hex(message), approverId]);
    }
    return { callParams, message, challenge };
  }

  function describe(ticket, now) {
    const { callParams, message, challenge } = derive(ticket, now);
    return Object.freeze({
      ticket: Object.freeze(ticket), genesisHash, programId: programId.toBase58(), vault: vault.toBase58(),
      keyVersion, nonce, expiresAtSlot: callParams.expiresAtSlot, purpose,
      suite: current.suite, nextSuite: next.suite, hybrid: current.hybrid,
      payloadHex: hex(payload), messageHex: hex(message), evidenceSha256: p.evidenceSha256,
      threshold: p.threshold, minPasskeys, challenge,
      passkeyOptions(approverId) {
        const m = members.get(approverId);
        if (m?.algorithm !== "ES256") throw new Error("expected an enrolled Passkey");
        return requestOptions(m, challenge(approverId));
      },
    });
  }

  return Object.freeze({
    policySha256,
    plan(snapshot) {
      const now = checkSnapshot(snapshot);
      if (now < p.dueAtSlot) return null;
      if (!active || now >= BigInt(active.issuedAtSlot) + p.lifetimeSlots) {
        active = Object.freeze({ policySha256, issuedAtSlot: String(now), salt: hex(randomBytes(32)) });
      }
      return describe(active, now);
    },
    // Another approver independently reconstructs from their own policy + snapshot.
    review(snapshot, ticket) {
      return describe(ticketSchema.parse(ticket), checkSnapshot(snapshot));
    },
    authorize(snapshot, approvals) {
      const now = checkSnapshot(snapshot);
      if (!active) throw new Error("no locally issued ticket");
      const { callParams, message, challenge } = derive(active, now);
      const audit = checkApprovals(approvals, members, p.threshold, minPasskeys, challenge);
      const hybridKey = new PublicKey(current.edPk);
      const planParams = {
        programId, authority: current.operator, vault, purpose, expiresAtSlot: callParams.expiresAtSlot,
        call: Buffer.from(payload), suite: current.suite,
        hybridSigner: current.hybrid && !current.operator.equals(hybridKey) ? hybridKey : null,
      };
      consumed = true;
      return {
        ...audit, ticket: active, evidenceSha256: p.evidenceSha256,
        callParams, message, planParams, nextConfig: config.parse(target),
      };
    },
  });
}
