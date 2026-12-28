// Offline only. No Connection, validator, wallet files, network, or deployment.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { Keypair, PublicKey, SystemProgram } from "@solana/web3.js";
import { slh_dsa_sha2_128s as slh } from "@noble/post-quantum/slh-dsa.js";
import * as sdk from "./sdk.js";
import * as v2 from "./v2.js";

const b = (n) => Buffer.alloc(32, n);
const signer = (n) => Keypair.fromSeed(b(n));
const hash = (...parts) => createHash("sha256").update(Buffer.concat(parts)).digest();
const le = (n) => {
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64LE(n);
  return buf;
};
const programId = new PublicKey(b(2));
const genesisHash = new PublicKey(b(1)).toBase58();
const ed = signer(4), operator = signer(5), recovery = signer(6);
const config = {
  publicKey: b(3), hybrid: true, edPk: ed.publicKey.toBuffer(), operator: operator.publicKey,
  recovery: recovery.publicKey, recoveryPQ: b(7), delaySlots: 150n,
};
const vault = new PublicKey("EJ25Wj8FfMfGvSM4ag6DiaUcwmm5CZWPKgYex8us4E1m");
const nextOp = signer(8).publicKey, nextEd = signer(9).publicKey;
const change = Buffer.concat([b(10), nextOp.toBuffer(), nextEd.toBuffer()]);
const idl = {
  name: "Example", tokens: true, stateLen: 40,
  state: [{ name: "amount", type: "u64", offset: 0 }, { name: "reserve", type: "address", offset: 8 }],
  functions: [{ name: "pay", selector: 5, params: [{ name: "to", type: "address" }, { name: "ok", type: "bool" }] }],
};
const nonce = 0x1817161514131211n;
const transfer = Buffer.concat([Buffer.from([5]), b(12), Buffer.from([1])]);

function account(c = config, version = 0n, pending = 0n) {
  return {
    executable: false, owner: programId,
    data: Buffer.concat([
      Buffer.from([3, 254, 253, +c.hybrid]), c.publicKey, c.edPk, le(nonce),
      le(42n), b(11), // IDL state
      b(1), le(version), c.operator.toBuffer(), c.recovery.toBuffer(), le(c.delaySlots),
      le(pending), pending ? change : Buffer.alloc(96), c.recoveryPQ,
    ]),
  };
}

test("fixed V2 PDA, InitVault, and message vectors", () => {
  const encoded = Buffer.concat([
    b(3), Buffer.from([1]), ed.publicKey.toBuffer(), operator.publicKey.toBuffer(), recovery.publicKey.toBuffer(),
    b(7), Buffer.from("9600000000000000", "hex"),
  ]);
  assert.deepEqual(v2.configBytesV2(config), encoded);
  assert.deepEqual(v2.vaultAddressV2(programId, genesisHash, config), vault);
  const init = v2.initVaultV2Ix(programId, operator.publicKey, genesisHash, config);
  assert.deepEqual(init.data, Buffer.concat([Buffer.from([32]), encoded]));
  assert.deepEqual(init.keys.map((k) => k.pubkey), [operator.publicKey, vault, SystemProgram.programId]);
  assert.deepEqual(init.keys.map((k) => [k.isSigner, k.isWritable]), [[true, true], [false, true], [false, false]]);
  assert.deepEqual(v2.rotationPayloadV2(b(10), nextOp, nextEd.toBuffer()), change);
  const fields = {
    programId, genesisHash, vault, hybrid: true, keyVersion: 0x0807060504030201n, nonce,
    expiresAtSlot: 0x2827262524232221n, payload: Buffer.from([5, 1]),
  };
  assert.equal(v2.callMessageV2(fields).toString("hex"), "fc7575587c6eb74b9b5a0149387632338e81a41b8bc802a0504e7b3ed5e73b1f");
  for (const bad of [{ purpose: 4 }, { purpose: 2 }, { purpose: 1 }, { nonce: -1n },
    { keyVersion: 1n << 64n }, { expiresAtSlot: Number.MAX_SAFE_INTEGER + 1 }]) {
    assert.throws(() => v2.callMessageV2({ ...fields, ...bad }));
  }
});

test("full base58 genesis and runtime configuration limits", () => {
  assert.deepEqual(v2.genesisBytesV2(genesisHash), b(1));
  for (const bad of [b(1), "", "1".repeat(32), "1".repeat(33), genesisHash.slice(0, 32),
    "1" + genesisHash, "0" + genesisHash.slice(1), genesisHash + " "]) {
    assert.throws(() => v2.genesisBytesV2(bad), /genesisHash/);
  }
  for (const invalid of [
    { delaySlots: 149n }, { delaySlots: 10_000_001n }, { hybrid: false }, { hybrid: 1 }, { edPk: b(0) },
    { operator: vault }, { recovery: operator.publicKey }, { recovery: ed.publicKey }, { publicKey: b(7) },
    { recoveryPQ: b(0) }, { publicKey: Buffer.alloc(31) },
  ]) assert.throws(() => v2.configBytesV2({ ...config, ...invalid }));
  assert.equal(v2.configBytesV2({ ...config, delaySlots: 10_000_000n, hybrid: false, edPk: b(0) }).length, 169);
});

test("vault state precedes the trailer; rotated keys do not move the original PDA", () => {
  const current = { ...config, publicKey: b(10), operator: nextOp, edPk: nextEd.toBuffer() };
  const info = account(current, 2n, 2000n);
  const decode = (i, expected) => v2.decodeConfiguredVaultV2(programId, genesisHash, vault, i, idl, expected);
  const state = decode(info, current);
  assert.equal(state.genesisHash, genesisHash);
  assert.equal(state.keyVersion, 2n);
  assert.equal(state.nonce, nonce);
  assert.deepEqual(state.state, { amount: 42n, reserve: new PublicKey(b(11)) });
  assert.equal(state.pendingSlot, 2000n);
  assert.deepEqual(state.nextPQ, b(10));
  assert.deepEqual(state.nextOperator, nextOp);
  assert.deepEqual(state.nextEd, nextEd);
  assert.deepEqual(state.recoveryPQ, b(7));
  assert.equal(info.data[0], 3);
  assert.throws(() => decode(info, config), /expected config/);
  assert.throws(() => decode(account(current), current), /address/);
  assert.throws(() => decode({ ...info, owner: vault }), /owner/);
  assert.throws(() => decode({ ...info, executable: true }), /account type/);
  assert.throws(() => v2.decodeVaultV2(info.data.subarray(0, -1), idl));
  info.data[76 + idl.stateLen] ^= 1;
  assert.throws(() => decode(info, current), /genesis/);
  info.data[0] = 1;
  assert.throws(() => v2.decodeVaultV2(info.data), /V2 vault/);
});

test("session offsets, write ordering, close, cleanup, and finalize metas", () => {
  const authority = operator.publicKey;
  const session = sdk.sessionAddress(programId, vault, authority);
  const sig = Buffer.alloc(7856, 42);
  const raw = Buffer.concat([
    Buffer.from([4, 3, 250, 8]), authority.toBuffer(), vault.toBuffer(), le(nonce), b(20), b(21),
    Buffer.from([0xb0, 0x1e]), Buffer.alloc(26), le(400n), le(3n), Buffer.from([1]), sig,
  ]);
  assert.deepEqual(v2.decodeSessionV2(raw), {
    status: "verified", stage: 8, authority, vault, nonce, callHash: b(20), message: b(21),
    written: 7856, expiresAtSlot: 400n, keyVersion: 3n, purpose: 1, signature: sig,
  });
  assert.throws(() => v2.decodeSessionV2(raw.subarray(1)));
  raw[0] = 2;
  assert.throws(() => v2.decodeSessionV2(raw));
  const chunks = v2.writeV2Ixs(programId, authority, session, sig);
  assert.deepEqual(Buffer.concat(chunks.map((ix) => ix.data.subarray(3))), sig);
  assert.deepEqual(chunks.map((ix) => ix.data.readUInt16LE(1)), [0, 1000, 2000, 3000, 4000, 5000, 6000, 7000]);
  assert.throws(() => v2.writeV2Ixs(programId, authority, session, sig, 0));
  assert.throws(() => v2.verifyV2Ix(programId, authority, session, vault, 9));
  for (const [tag, ix, accounts] of [
    [37, v2.closeSessionV2Ix(programId, authority, session), [authority, session]],
    [38, v2.cleanupV2Ix(programId, authority, session), [authority, session]],
    [39, v2.finalizeV2Ix(programId, vault), [vault]],
  ]) {
    assert.deepEqual(ix.data, Buffer.from([tag]));
    assert.deepEqual(ix.keys, accounts.map((pubkey, i) => ({ pubkey, isWritable: true, isSigner: tag === 37 && i === 0 })));
  }
});

test("planner rejects oversized Execute and includes all transaction signatures in the limit", () => {
  const base = { programId, authority: operator.publicKey, vault, expiresAtSlot: 800n, signature: Buffer.alloc(7856) };
  const hybridSigner = ed.publicKey;
  assert.throws(() => v2.planCallV2({ ...base, call: Buffer.alloc(1232), hybridSigner }), /packet limit/);
  for (const length of [1, 125, 126, 690]) {
    const plan = v2.planCallV2({ ...base, call: Buffer.alloc(length), hybridSigner });
    assert.ok(plan.every((ixs) => sdk.transactionSize(ixs, base.authority) <= 1232));
  }
});

const options = {
  programId, genesisHash, vault, idl, keys: { publicKey: config.publicKey }, expectedConfig: config,
  fn: "pay", args: { to: new PublicKey(b(12)), ok: true }, hybridSigner: ed,
};

test("wrong domain, role, signers, policy, pending state and expiry fail before signing", async () => {
  const rpc = {
    getGenesisHash: async () => genesisHash,
    getAccountInfo: async (key) => key.equals(vault) ? account() : null,
    getSlot: async () => 100,
  };
  for (const [opts, reason] of [
    [{ genesisHash: programId.toBase58() }, /RPC genesis/],
    [{ expectedConfig: { ...config, delaySlots: 151n } }, /expected config/],
    [{ keys: { publicKey: b(7) } }, /SLH-DSA key/],
    [{ hybridSigner: null }, /hybrid signer/],
    [{ purpose: 3, payload: change }, /authority/],
    [{ purpose: 1, payload: v2.rotationPayloadV2(b(10), nextOp) }, /edPk/],
    [{ purpose: 2 }, /no pending/],
    [{ payload: b(9) }, /encoded call/],
    [{ expiresAtSlot: 100n }, /expiry/],
    [{ expiresAtSlot: 1301n }, /expiry/],
  ]) await assert.rejects(v2.sendCallV2(rpc, operator, { ...options, ...opts }), reason);
  await assert.rejects(v2.sendCallV2({ ...rpc, getAccountInfo: async () => account() }, operator, options), /already exists/);
});

test("all four purposes: noble verifies the wire message; web3 signs and serializes entirely in memory", async () => {
  const main = sdk.keygen(), backup = sdk.keygen();
  for (const [purpose, hybrid, payload, algorithm] of [
    [0, false, transfer, 1], [0, true, transfer, 2], [1, true, change, 2], [2, true, Buffer.alloc(0), 2], [3, true, change, 3],
  ]) {
    const c = { ...config, hybrid, publicKey: main.publicKey, recoveryPQ: backup.publicKey, edPk: hybrid ? config.edPk : b(0) };
    const authority = purpose === 3 ? recovery : operator;
    const keys = purpose === 3 ? backup : main;
    const cosigner = hybrid && purpose !== 3 ? ed : null;
    const address = v2.vaultAddressV2(programId, genesisHash, c);
    const session = sdk.sessionAddress(programId, address, authority.publicKey);
    const txs = [];
    const rpc = {
      getGenesisHash: async () => genesisHash,
      getAccountInfo: async (key) => key.equals(address) ? account(c, 0n, purpose === 2 ? 500n : 0n) : null,
      getSlot: async () => 100,
      async sendTransaction(tx, signers) {
        tx.recentBlockhash = PublicKey.default.toBase58();
        tx.feePayer = authority.publicKey;
        tx.sign(...signers);
        const length = tx.serialize().length;
        assert.equal(length, sdk.transactionSize(tx.instructions, tx.feePayer));
        assert.ok(length <= 1232);
        txs.push(tx);
        return "offline";
      },
      async confirmTransaction() { return { value: { err: null } }; },
    };
    const result = await v2.sendCallV2(rpc, authority, {
      ...options, keys, vault: address, expectedConfig: c, hybridSigner: cosigner, purpose,
      payload: purpose === 1 || purpose === 3 ? payload : undefined,
    });
    assert.equal(result.transactions, txs.length);
    assert.equal(result.nonce, nonce);
    assert.equal(result.expiresAtSlot, 1300n);
    assert.ok(txs.slice(0, -1).every((tx) => tx.signatures.length === 1));
    assert.equal(txs.at(-1).signatures.length, cosigner ? 2 : 1);
    const ixs = txs.flatMap((tx) => tx.instructions).filter((ix) => ix.programId.equals(programId));
    assert.deepEqual(ixs[0].data, Buffer.concat([Buffer.from([33, purpose]), le(1300n), hash(payload)]));
    assert.deepEqual(ixs[0].keys.map((k) => k.pubkey), [authority.publicKey, session, address, SystemProgram.programId]);
    assert.deepEqual(ixs.at(-2).data, Buffer.from([35, 8]));
    const execute = ixs.at(-1);
    assert.deepEqual(execute.data, Buffer.concat([Buffer.from([36, purpose]), payload]));
    assert.deepEqual(execute.keys.map((k) => k.pubkey), [
      authority.publicKey, session, address, sdk.treasuryAddress(programId, address), SystemProgram.programId,
      ...(purpose === 0 ? [new PublicKey(b(12)), new PublicKey(b(11)), sdk.TOKEN_PROGRAM] : []),
      ...(cosigner ? [ed.publicKey] : []),
    ]);
    let offset = 0;
    const signature = Buffer.concat(ixs.slice(1, -2).map((ix) => {
      assert.equal(ix.data[0], 34);
      assert.equal(ix.data.readUInt16LE(1), offset);
      offset += ix.data.length - 3;
      return ix.data.subarray(3);
    }));
    assert.equal(offset, 7856);
    const message = hash(
      Buffer.from("SUST-V2/call"), Buffer.from([2, algorithm]), b(1), b(2), address.toBuffer(),
      le(0n), le(nonce), le(1300n), Buffer.from([purpose]), hash(payload),
    );
    assert.ok(slh.verify(signature, message, keys.publicKey, { context: Buffer.from("sust-v2") }));
    assert.equal(sdk.verifyCall(keys.publicKey, message, signature), false);
    assert.equal(v2.verifyCallV2(keys.publicKey, hash(message), signature), false);
  }
});
