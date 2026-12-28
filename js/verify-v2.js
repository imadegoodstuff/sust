// Fresh loopback ledger, ephemeral keys, no wallet or public cluster.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { Connection, Keypair, SystemProgram, Transaction, sendAndConfirmTransaction } from "@solana/web3.js";
import * as v2 from "./v2.js";
import { initVaultIx } from "./sdk.js";

const dir = mkdtempSync(path.join(tmpdir(), "sust-v2-"));
const out = path.resolve(process.argv.slice(2).find(arg => !arg.startsWith("--")) || path.join(dir, "out"));
const endpoint = "http://127.0.0.1:19047";
const validator = spawn("solana-test-validator", [
  "--ledger", path.join(dir, "ledger"), "--quiet", "--bind-address", "127.0.0.1",
  "--rpc-port", "19047", "--faucet-port", "19049", "--gossip-port", "19050",
  "--dynamic-port-range", "19051-19090",
], { stdio: ["ignore", "ignore", "inherit"] });
const stopped = once(validator, "exit");
const keyFile = (name, kp) => {
  const p = path.join(dir, name + ".json");
  writeFileSync(p, JSON.stringify([...kp.secretKey]), { mode: 0o600 });
  return p;
};
try {
  await once(validator, "spawn");
  const rpc = new Connection(endpoint, "confirmed");
  let genesisHash;
  for (let i = 0; !genesisHash; i++) {
    if (validator.exitCode !== null || i > 120) throw Error("validator failed to start");
    try { genesisHash = await rpc.getGenesisHash(); } catch { await delay(250); }
  }
  const program = Keypair.generate(), programId = program.publicKey;
  const payer = Keypair.generate(), recovery = Keypair.generate(), next = Keypair.generate();
  const recipient = Keypair.generate().publicKey, cosigner = Keypair.generate();
  const file = ext => path.join(out, `restricted.${ext}`);
  const read = ext => JSON.parse(readFileSync(file(ext)));
  execFileSync(process.env.SUSTC || "target/release/sustc", ["build", "examples/restricted.sust", "--out", out,
    "--strict", "--genesis-hash", genesisHash, "--program-id", programId.toBase58()], { stdio: "inherit" });
  assert.equal(read("domain.json").genesisHash, genesisHash);
  assert.deepEqual(read("solana.json").instructions.map(x => x.discriminator[0]), [32,33,34,35,36,37,38,39]);
  const idl = read("json");
  const airdrop = await rpc.requestAirdrop(payer.publicKey, 8_000_000_000);
  assert.equal((await rpc.confirmTransaction(airdrop, "confirmed")).value.err, null);
  execFileSync("solana", ["program", "deploy", "--url", endpoint, "--keypair", keyFile("payer", payer),
    "--program-id", keyFile("program", program), file("so")], { stdio: "inherit" });
  const onChain = await rpc.getAccountInfo(programId);
  assert(onChain.executable);
  const bytes = readFileSync(file("so"));
  const programData = await rpc.getAccountInfo(new programId.constructor(onChain.data.subarray(4, 36)));
  assert(programData.data.subarray(45, 45 + bytes.length).equals(bytes));
  assert(programData.data.subarray(45 + bytes.length).every(x => x === 0));
  const keys = v2.keygen(), backup = v2.keygen(), rotated = v2.keygen();
  const config = { publicKey: keys.publicKey, hybrid: true, edPk: cosigner.publicKey.toBuffer(),
    operator: payer.publicKey, recovery: recovery.publicKey, recoveryPQ: backup.publicKey, delaySlots: 150n };
  const vault = v2.vaultAddressV2(programId, genesisHash, config);
  const treasury = v2.treasuryAddress(programId, vault);
  const tx = (who, ...ixs) => sendAndConfirmTransaction(rpc, new Transaction().add(...ixs), [who], { commitment: "confirmed" });
  const transfer = (toPubkey, lamports) => SystemProgram.transfer({ fromPubkey: payer.publicKey, toPubkey, lamports });
  const state = async () => v2.decodeVaultV2((await rpc.getAccountInfo(vault)).data, idl);
  const slot = async () => BigInt(await rpc.getSlot());
  async function waitUntil(target) {
    const deadline = Date.now() + 150000;
    while (await slot() < target) {
      if (Date.now() > deadline) throw Error("validator slot timeout");
      await delay(350);
    }
  }
  await assert.rejects(tx(payer, initVaultIx(programId, payer.publicKey, keys.publicKey)), /0x5300/);
  await tx(payer, v2.initVaultV2Ix(programId, payer.publicKey, genesisHash, config),
    transfer(treasury, 10_000_000), transfer(recipient, 1_000_000), transfer(recovery.publicKey, 500_000_000),
    transfer(next.publicKey, 500_000_000));
  const base = { programId, genesisHash, vault, idl };
  if (process.argv.includes("--agility")) {
    const recipient = Keypair.generate().publicKey;
    const newKeys = v2.keygen(v2.FAST);
    const fresh = v2.keygen(v2.SMALL);
    const newBackup = v2.keygen(v2.FAST);
    const policy = { ...config, recoverySuite: v2.FAST, recoveryPQ: newBackup.publicKey };
    const agile = v2.vaultAddressV2(programId, genesisHash, policy);
    const funds = v2.treasuryAddress(programId, agile);
    const inspect = async () => v2.decodeVaultV2((await rpc.getAccountInfo(agile)).data, idl);
    const invoke = (keyPair, opts) => v2.sendCallV2(rpc, payer,
      { ...base, vault: agile, keys: keyPair, hybridSigner: cosigner, ...opts });
    const migrate = (current, target) => invoke(current, { purpose: 4,
      payload: v2.migrationPayloadV2(target.suite, target.publicKey, payer.publicKey, config.edPk) });
    await tx(payer, v2.initVaultV2Ix(programId, payer.publicKey, genesisHash, policy),
      transfer(funds, 5_000_000), transfer(recipient, 1_000_000));
    await migrate(keys, newKeys);
    assert.equal((await inspect()).suite, v2.FAST);
    assert.equal((await inspect()).keyVersion, 1n);
    await assert.rejects(invoke(keys, { fn: "configure", args: { recipient } }), /wrong V2 signature suite/);
    const configured = await invoke(newKeys, { fn: "configure", args: { recipient } });
    console.log("128f three-batch verify and configure OK", configured.transactions);
    const before = await rpc.getBalance(recipient);
    await invoke(newKeys, { fn: "pay", args: { to: recipient, amount: 100_000n } });
    assert.equal(await rpc.getBalance(recipient), before + 100_000);
    await migrate(newKeys, fresh);
    const result = await inspect();
    assert.equal(result.suite, v2.SMALL);
    assert(result.hybrid && result.pqPk.equals(fresh.publicKey) && result.state.recipient.equals(recipient));
    assert.equal(result.keyVersion, 2n);
    assert.equal(result.nonce, 4n);
    assert.equal(result.recoverySuite, v2.FAST);
    await v2.sendCallV2(rpc, recovery, { ...base, vault: agile, keys: newBackup, purpose: 3,
      payload: v2.rotationPayloadV2(rotated.publicKey, next.publicKey, config.edPk) });
    assert((await inspect()).pendingSlot > await slot());
    await invoke(fresh, { purpose: 2 });
    assert.equal((await inspect()).pendingSlot, 0n);
    assert.equal(await rpc.getBalance(funds), 4_900_000);
    assert.equal(await rpc.getAccountInfo(v2.sessionAddress(programId, agile, payer.publicKey)), null);
    console.log("AGILITY-OK: 128s -> 128f -> 128s, role-specific recovery, hybrid, state and rent");
  }
  const send = opts => v2.sendCallV2(rpc, payer, { ...base, keys, hybridSigner: cosigner, ...opts });
  const recoveryCall = payload => v2.sendCallV2(rpc, recovery, { ...base, keys: backup, purpose: 3, payload });
  const session = v2.sessionAddress(programId, vault, payer.publicKey);
  const open = expiry => v2.openSessionV2Ix(programId, payer.publicKey, vault, 0, expiry, Buffer.alloc(32));
  const expiry = await slot() + 12n;
  await tx(payer, open(expiry));
  const rent = await rpc.getBalance(session), balance = await rpc.getBalance(payer.publicKey);
  assert(rent > 0);
  await assert.rejects(tx(payer, open(expiry + 1n)), /already in use|custom program error: 0x0/);
  const cleanup = v2.cleanupV2Ix(programId, payer.publicKey, session);
  await assert.rejects(tx(recovery, cleanup), /0x5306/);
  await waitUntil(expiry);
  await assert.rejects(tx(payer, v2.writeV2Ix(programId, payer.publicKey, session, 0, Buffer.of(1))), /0x5313/);
  await assert.rejects(tx(recovery, v2.cleanupV2Ix(programId, recovery.publicKey, session)), /0x5305/);
  await tx(recovery, cleanup);
  assert.equal(await rpc.getBalance(payer.publicKey), balance + rent);
  assert.equal(await rpc.getAccountInfo(session), null);
  console.log("V2 expiry, concurrency limit and refund OK");
  await send({ fn: "configure", args: { recipient } });
  const paid = await send({ fn: "pay", args: { to: recipient, amount: 1_000_000n } });
  assert.equal(await rpc.getBalance(recipient), 2_000_000);
  assert.equal(await rpc.getBalance(treasury), 9_000_000);
  assert.equal((await state()).nonce, 2n);
  const receipt = await rpc.getTransaction(paid.signatures.at(-1), { maxSupportedTransactionVersion: 0 });
  assert(receipt.meta.computeUnitsConsumed > 0);
  console.log("V2 hybrid payment OK");
  const payload = v2.rotationPayloadV2(rotated.publicKey, next.publicKey, cosigner.publicKey.toBuffer());
  const finalize = v2.finalizeV2Ix(programId, vault);
  await tx(payer, open(await slot() + 1100n));
  await recoveryCall(payload);
  await assert.rejects(tx(payer, v2.verifyV2Ix(programId, payer.publicKey, session, vault)), /0x530a/);
  await tx(payer, v2.closeSessionV2Ix(programId, payer.publicKey, session));
  await assert.rejects(tx(next, finalize), /0x5316/);
  await send({ purpose: 2 });
  assert.equal((await state()).pendingSlot, 0n);
  await send({ purpose: 1, payload });
  assert.equal((await state()).keyVersion, 1n);
  assert((await state()).operator.equals(next.publicKey));
  await assert.rejects(tx(payer, open(await slot() + 100n)), /0x5305/);
  console.log("V2 concurrent stale nonce, cancellation and rotation OK");
  await recoveryCall(v2.rotationPayloadV2(keys.publicKey, payer.publicKey, cosigner.publicKey.toBuffer()));
  const pending = await state();
  assert(pending.pendingSlot > await slot());
  await waitUntil(pending.pendingSlot);
  await tx(payer, finalize);
  const final = await state();
  assert.equal(final.nonce, 7n);
  assert.equal(final.keyVersion, 2n);
  assert.equal(final.pendingSlot, 0n);
  assert(final.operator.equals(payer.publicKey) && final.pqPk.equals(keys.publicKey));
  await assert.rejects(tx(next, finalize), /0x5316/);
  console.log(JSON.stringify({
    fixture: "restricted.sust", validator: (await rpc.getVersion())["solana-core"], genesisHash,
    programId: programId.toBase58(), sha256: createHash("sha256").update(bytes).digest("hex"),
    checks: ["deployed bytes", "V1 refusal", "concurrency limit", "expiry", "rent recipient", "hybrid payment",
      "stale nonce", "early finalize refusal", "cancel", "rotation", "old authority refusal", "delayed recovery", "single finalize"],
    payFinalTransactionCu: receipt.meta.computeUnitsConsumed, nonce: Number(final.nonce), keyVersion: Number(final.keyVersion),
  }));
} finally {
  if (validator.pid && validator.exitCode === null) validator.kill("SIGTERM");
  await stopped.catch(() => {});
  rmSync(dir, { recursive: true, force: true });
}
process.exit(0);
