// Local cryptographic fixtures only. No browser, authenticator, wallet or RPC.
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import test from "node:test";
import { ml_dsa65 as ml } from "@noble/post-quantum/ml-dsa.js";
import { Keypair, PublicKey } from "@solana/web3.js";
import * as v2 from "./v2.js";
import { APPROVAL_CONTEXT, createAgilityPolicy } from "./agility-policy.js";

const address = () => Keypair.generate().publicKey;
const sha = data => createHash("sha256").update(data).digest();
const b64 = bytes => bytes.toString("base64url");
const spki = pair => pair.publicKey.export({ type: "spki", format: "der" });
const ed = generateKeyPairSync("ed25519"), second = generateKeyPairSync("ed25519");
const es = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const offline = ml.keygen(), current = v2.keygen(v2.FAST), small = v2.keygen(v2.SMALL);
const replacement = v2.keygen(v2.FAST);
const alice = { id: "alice", algorithm: "Ed25519", publicKey: spki(ed) };
const bob = { id: "bob", algorithm: "ML-DSA-65", publicKey: offline.publicKey };
const carol = {
  id: "carol", algorithm: "ES256", publicKey: spki(es),
  credentialId: b64(randomBytes(32)), userHandle: b64(randomBytes(16)),
  origin: "https://vault.example.test", rpId: "vault.example.test", signCount: 11, backupEligible: true,
};
const dave = { id: "dave", algorithm: "Ed25519", publicKey: spki(second) };
const le = n => {
  const data = Buffer.alloc(8);
  data.writeBigUInt64LE(n);
  return data;
};

function fixture({ migrate = true, hybrid = true, approvers = [alice, bob, carol] } = {}) {
  const programId = address(), genesisHash = address().toBase58();
  const c = {
    suite: current.suite, publicKey: Buffer.from(current.publicKey), hybrid,
    edPk: hybrid ? address().toBuffer() : Buffer.alloc(32), operator: address(),
    recovery: address(), recoveryPQ: randomBytes(32), recoverySuite: v2.SMALL, delaySlots: 200n,
  };
  const vault = v2.vaultAddressV2(programId, genesisHash, c);
  const keys = migrate ? small : replacement;
  const p = {
    programId, genesisHash, vault, expectedConfig: c, keyVersion: 0n, nonce: (1n << 54n) + 9n,
    dueAtSlot: 1000n, lifetimeSlots: 100n, threshold: 2, approvers,
    evidenceSha256: sha("local report bytes").toString("hex"),
    next: { suite: keys.suite, publicKey: Buffer.from(keys.publicKey), operator: address(),
      edPk: hybrid ? address().toBuffer() : Buffer.alloc(32) },
  };
  function snapshot(slot = 1000n, { config = c, nonce = p.nonce, version = p.keyVersion, pending = 0n } = {}) {
    const data = Buffer.concat([
      Buffer.from([3, 254, 253, v2.configBytesV2(config)[32]]), config.publicKey, config.edPk, le(nonce),
      v2.genesisBytesV2(genesisHash), le(version), config.operator.toBuffer(), config.recovery.toBuffer(),
      le(config.delaySlots), le(pending), Buffer.alloc(96), config.recoveryPQ,
    ]);
    return { slot, vault, info: { data, owner: programId, executable: false } };
  }
  return { p, snapshot };
}

const edApproval = (plan, id = "alice", pair = ed) =>
  ({ id, signature: sign(null, plan.challenge(id), pair.privateKey) });
const mlApproval = plan => ({
  id: "bob", signature: ml.sign(plan.challenge("bob"), offline.secretKey, { context: Buffer.from(APPROVAL_CONTEXT) }),
});

// Sign even deliberately incorrect fields so validation cannot rely on signature failure.
function passkey(plan, overrides = {}) {
  const options = plan.passkeyOptions("carol");
  const client = Buffer.from(overrides.text ?? JSON.stringify({
    type: "webauthn.get", origin: carol.origin, crossOrigin: false, challenge: options.challenge,
    ...overrides.client,
  }));
  const auth = Buffer.alloc(37);
  sha(overrides.rpId ?? options.rpId).copy(auth);
  auth[32] = overrides.flags ?? 0x1d;
  auth.writeUInt32BE(overrides.count ?? 12, 33);
  const signature = sign("sha256", Buffer.concat([auth, sha(client)]), overrides.key ?? es.privateKey);
  return { id: "carol", assertion: {
    type: "public-key", id: carol.credentialId, rawId: carol.credentialId,
    authenticatorAttachment: "platform", clientExtensionResults: {},
    response: { authenticatorData: b64(auth), clientDataJSON: b64(client), signature: b64(signature),
      userHandle: carol.userHandle },
  } };
}

test("due migration: independent review, quorum, V2 current-suite signature and unsigned instructions", () => {
  const { p, snapshot } = fixture();
  const gate = createAgilityPolicy(p), reviewer = createAgilityPolicy(p);
  assert.equal(gate.plan(snapshot(999n)), null);
  const plan = gate.plan(snapshot());
  assert.equal(plan.purpose, 4);
  assert.equal(plan.expiresAtSlot, 1100n);
  assert.deepEqual(gate.plan(snapshot(1001n)).ticket, plan.ticket);
  const reviewed = reviewer.review(snapshot(1001n), JSON.parse(JSON.stringify(plan.ticket)));
  assert.deepEqual(reviewed.challenge("bob"), plan.challenge("bob"));
  assert.notDeepEqual(plan.challenge("alice"), plan.challenge("bob"));
  const approvals = [mlApproval(reviewed), passkey(plan)];
  assert.throws(() => reviewer.authorize(snapshot(1001n), approvals), /locally issued/);
  const out = gate.authorize(snapshot(1002n), approvals);
  assert.deepEqual(out.approverIds, ["bob", "carol"]);
  assert.deepEqual(out.counterUpdates, [{ credentialId: carol.credentialId, previous: 11, signCount: 12, backedUp: true }]);
  assert.equal(out.evidenceSha256, p.evidenceSha256);
  assert.equal(out.nextConfig.suite, v2.SMALL);
  assert.deepEqual(out.nextConfig.recoveryPQ, p.expectedConfig.recoveryPQ);
  assert.equal(out.planParams.suite, v2.FAST);
  assert.deepEqual(out.planParams.hybridSigner.toBuffer(), p.expectedConfig.edPk);
  assert.deepEqual(out.planParams.call, v2.migrationPayloadV2(v2.SMALL, small.publicKey, p.next.operator, p.next.edPk));
  assert.deepEqual(out.message, v2.callMessageV2(out.callParams));
  assert.equal(plan.messageHex, out.message.toString("hex"));
  const signature = v2.signCallV2(current.secretKey, out.message, current.suite);
  assert.ok(v2.verifyCallV2(current.publicKey, out.message, signature, current.suite));
  const txs = v2.planCallV2({ ...out.planParams, signature });
  assert.deepEqual(txs.at(-1).at(-1).data, Buffer.concat([Buffer.from([36, 4]), out.planParams.call]));
  assert.throws(() => gate.authorize(snapshot(1003n), approvals), /consumed/);
});

test("non-hybrid rotation, two Ed25519 approvals, defensive copies, no recovery changes", () => {
  const { p, snapshot } = fixture({ migrate: false, hybrid: false, approvers: [alice, dave] });
  const gate = createAgilityPolicy(p), plan = gate.plan(snapshot());
  const wanted = v2.rotationPayloadV2(replacement.publicKey, p.next.operator);
  p.next.publicKey.fill(0);
  p.approvers[0] = dave;
  p.threshold = 1;
  plan.challenge("alice").fill(0);
  assert.throws(() => gate.authorize(snapshot(), [edApproval(plan)]));
  const out = gate.authorize(snapshot(), [edApproval(plan), edApproval(plan, "dave", second)]);
  assert.equal(out.callParams.purpose, 1);
  assert.equal(out.planParams.hybridSigner, null);
  assert.deepEqual(out.callParams.payload, wanted);
  assert.equal(out.nextConfig.recoverySuite, v2.SMALL);
  assert.deepEqual(out.counterUpdates, []);
});

test("rotated state keeps original PDA; 128s to 128f uses 128s message", () => {
  const { p, snapshot } = fixture({ approvers: [alice, bob] });
  p.keyVersion = 7n;
  p.expectedConfig.publicKey = small.publicKey;
  p.expectedConfig.suite = v2.SMALL;
  p.expectedConfig.edPk = p.expectedConfig.operator.toBuffer();
  p.next.publicKey = replacement.publicKey;
  p.next.suite = v2.FAST;
  const gate = createAgilityPolicy(p), plan = gate.plan(snapshot());
  const out = gate.authorize(snapshot(), [edApproval(plan), mlApproval(plan)]);
  assert.equal(out.callParams.suite, v2.SMALL);
  assert.equal(out.callParams.payload[0], 1);
  assert.equal(out.planParams.hybridSigner, null);
  assert.ok(out.callParams.vault.equals(p.vault));
});

test("reject malformed policies, ambiguous membership, non-V2 targets and inexact slots", () => {
  const { p } = fixture();
  const { next, expectedConfig } = p;
  const another = { ...carol, id: "x", publicKey: spki(generateKeyPairSync("ec", { namedCurve: "prime256v1" })) };
  for (const change of [
    { threshold: 1 }, { threshold: 4 }, { threshold: 2.1 }, { minPasskeys: 2 },
    { approvers: [alice, { ...dave, id: "alice" }] }, { approvers: [alice, { ...alice, id: "x" }] },
    { approvers: [carol, { ...another, userHandle: b64(randomBytes(16)) }] },
    { approvers: [carol, { ...another, credentialId: b64(randomBytes(32)) }] },
    { approvers: [alice, { ...carol, publicKey: spki(second) }] },
    { approvers: [alice, { ...carol, publicKey: spki(generateKeyPairSync("ec", { namedCurve: "secp384r1" })) }] },
    { approvers: [alice, { ...carol, origin: "http://vault.example.test" }] },
    { approvers: [alice, { ...carol, rpId: "example.test" }] },
    { approvers: [alice, { ...carol, signCount: -1 }] },
    { approvers: [alice, { ...carol, credentialId: "not_canonical=" }] },
    { approvers: [alice, { ...bob, publicKey: Buffer.alloc(32) }] },
    { next: { ...next, suite: "ML-DSA-65" } }, { next: { ...next, publicKey: expectedConfig.publicKey } },
    { next: { ...next, publicKey: expectedConfig.recoveryPQ } }, { next: { ...next, operator: expectedConfig.recovery } },
    { next: { ...next, hybrid: false } }, { next: { ...next, edPk: Buffer.alloc(32) } },
    { next: { ...next, secretKey: randomBytes(32) } }, { evidenceSha256: "a".repeat(63) },
    { nonce: Number.MAX_SAFE_INTEGER + 1 }, { keyVersion: (1n << 64n) - 1n },
    { lifetimeSlots: 0n }, { lifetimeSlots: 1201n }, { genesisHash: "invalid" }, { vault: address() },
  ]) assert.throws(() => createAgilityPolicy({ ...p, ...change }));
});

test("threshold, required Passkey, unknown or duplicate IDs, mismatched and extra signatures fail closed", () => {
  const { p, snapshot } = fixture();
  const gate = createAgilityPolicy(p), plan = gate.plan(snapshot());
  const a = edApproval(plan), b = mlApproval(plan), c = passkey(plan);
  for (const responses of [
    [a], [a, b], [c, c], [a, c, a], [a, c, { ...a, id: "unknown" }],
    [a, { ...c, publicKey: spki(es) }], [a, { id: "carol", signature: a.signature }],
    [c, edApproval(plan, "alice", second)], [c, { ...a, signature: sign(null, plan.challenge("bob"), ed.privateKey) }],
    [a, c, { ...b, signature: ml.sign(plan.challenge("bob"), offline.secretKey) }],
  ]) assert.throws(() => gate.authorize(snapshot(), responses));
  assert.equal(gate.authorize(snapshot(), [a, c]).counterUpdates.length, 1);
});

test("review pins full policy including evidence, roster, schedule, target and counter", () => {
  const { p, snapshot } = fixture();
  const gate = createAgilityPolicy(p), { ticket } = gate.plan(snapshot());
  for (const changed of [
    { evidenceSha256: undefined }, { evidenceSha256: sha("other").toString("hex") },
    { next: { ...p.next, operator: address() } }, { threshold: 3 }, { lifetimeSlots: 101n },
    { dueAtSlot: 900n }, { minPasskeys: 0 }, { approvers: [alice, dave, carol] },
    { approvers: [alice, bob, { ...carol, signCount: 12 }] },
  ]) {
    const other = createAgilityPolicy({ ...p, ...changed });
    assert.throws(() => other.review(snapshot(), ticket), /policy digest/);
  }
  for (const issuedAtSlot of ["999", "1001", "01000", "18446744073709551615"]) {
    assert.throws(() => gate.review(snapshot(), { ...ticket, issuedAtSlot }));
  }
  assert.throws(() => gate.review(snapshot(), { ...ticket, threshold: 1 }));
});

test("evidence is local: same salt and V2 message, different approvals", () => {
  const { p, snapshot } = fixture();
  const plan = createAgilityPolicy(p).plan(snapshot());
  const other = createAgilityPolicy({ ...p, evidenceSha256: sha("new bytes").toString("hex") });
  const reviewed = other.review(snapshot(), { ...plan.ticket, policySha256: other.policySha256 });
  assert.equal(plan.messageHex, reviewed.messageHex);
  assert.notDeepEqual(plan.challenge("bob"), reviewed.challenge("bob"));
  assert.notEqual(plan.passkeyOptions("carol").challenge, reviewed.passkeyOptions("carol").challenge);
});

test("snapshot changes, stale state, rollback, expiry and new random tickets", () => {
  const { p, snapshot } = fixture();
  const gate = createAgilityPolicy(p), plan = gate.plan(snapshot());
  const responses = [edApproval(plan), passkey(plan)];
  const state = snapshot(), wrongGenesis = snapshot();
  wrongGenesis.info.data[76] ^= 1;
  for (const bad of [
    snapshot(999n), snapshot(1000n, { pending: 1500n }), snapshot(1000n, { nonce: p.nonce + 1n }),
    snapshot(1000n, { version: 1n }), snapshot(1000n, { config: { ...p.expectedConfig, delaySlots: 300n } }),
    { ...state, vault: address() }, { ...state, info: { ...state.info, owner: address() } },
    { ...state, info: { ...state.info, executable: true } }, wrongGenesis,
  ]) assert.throws(() => gate.authorize(bad, responses));
  assert.throws(() => gate.authorize(snapshot(1100n), responses), /expired/);
  assert.throws(() => gate.authorize(snapshot(1099n), responses), /backwards/);
  const fresh = gate.plan(snapshot(1100n));
  assert.notEqual(fresh.ticket.salt, plan.ticket.salt);
  assert.throws(() => gate.authorize(snapshot(1100n), responses));
  const other = createAgilityPolicy(p), concurrent = other.plan(snapshot());
  assert.equal(concurrent.messageHex, plan.messageHex);
  assert.notDeepEqual(concurrent.challenge("alice"), plan.challenge("alice"));
  assert.throws(() => other.authorize(snapshot(), responses));
});

test("ES256 fixture: bind origin, challenge, type, rpId, UP/UV, backup, count, credential and DER signature", () => {
  const { p, snapshot } = fixture();
  const gate = createAgilityPolicy(p), plan = gate.plan(snapshot());
  const options = plan.passkeyOptions("carol");
  assert.equal(options.userVerification, "required");
  assert.deepEqual(options.allowCredentials, [{ type: "public-key", id: carol.credentialId }]);
  assert.equal(options.challenge, b64(plan.challenge("carol")));
  assert.throws(() => plan.passkeyOptions("bob"));
  const accept = response => gate.authorize(snapshot(), [edApproval(plan), response]);
  for (const invalid of [
    { client: { origin: carol.origin + ".invalid" } }, { client: { crossOrigin: true } },
    { client: { topOrigin: carol.origin } }, { client: { type: "webauthn.create" } },
    { client: { challenge: b64(randomBytes(32)) } }, { client: { challenge: options.challenge + "=" } },
    { rpId: "example.test" }, { count: 11 }, { count: 10 }, { count: 0 },
    ...[0x0c, 0x09, 0x05, 0x15, 0x0f, 0x2d, 0x4d, 0x8d].map(flags => ({ flags })),
    { text: `{"type":"bad","type":"webauthn.get","origin":"${carol.origin}","challenge":"${options.challenge}"}` },
    { key: generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey },
  ]) assert.throws(() => accept(passkey(plan, invalid)));
  for (const changes of [
    { id: "AAAA" }, { rawId: "AAAA" }, { type: "other" }, { clientExtensionResults: { appid: true } },
    { response: { userHandle: "AAAA" } }, { response: { signature: "AA" } },
    { response: { authenticatorData: b64(randomBytes(38)) } },
  ]) {
    const c = passkey(plan);
    if (changes.response) Object.assign(c.assertion.response, changes.response);
    else Object.assign(c.assertion, changes);
    assert.throws(() => accept(c));
  }
  assert.equal(accept(passkey(plan, { flags: 0x0d })).counterUpdates[0].backedUp, false);
});

test("zero counters require explicit opt-in and cannot replace an increasing count", () => {
  for (const [signCount, allowZeroCounter] of [[0, false], [1, true], [0, true]]) {
    const { p, snapshot } = fixture({ approvers: [alice, { ...carol, signCount, allowZeroCounter }] });
    const gate = createAgilityPolicy(p), plan = gate.plan(snapshot());
    const approve = () => gate.authorize(snapshot(), [edApproval(plan), passkey(plan, { count: 0 })]);
    if (!signCount && allowZeroCounter) assert.equal(approve().counterUpdates[0].signCount, 0);
    else assert.throws(approve, /counter/);
  }
});
