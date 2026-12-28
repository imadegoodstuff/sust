// Execution worker for tools/release/trace.py. Not a certificate verifier.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomInt } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import {
  BPF_LOADER_PROGRAM_ID, Connection, Keypair, PublicKey, SendTransactionError,
  SystemProgram, Transaction, sendAndConfirmTransaction,
} from "@solana/web3.js";
import * as sust from "./sdk.js";

const sha256 = data => createHash("sha256").update(data).digest("hex");
const [so, idlPath, expectedHash] = process.argv.slice(2);
const elf = readFileSync(so);
assert.equal(sha256(elf), expectedHash, "local program hash mismatch");
const idl = JSON.parse(readFileSync(idlPath, "utf8"));
assert.equal(idl.name, "Restricted");
const calls = JSON.parse(readFileSync(0, "utf8"));
const programId = Keypair.generate().publicKey;
const payer = Keypair.generate();

async function loadedHash(rpc) {
  const info = await rpc.getAccountInfo(programId);
  assert(info?.executable);
  let bytes = info.data;
  if (info.owner.toBase58() === "BPFLoaderUpgradeab1e11111111111111111111111") {
    assert.equal(bytes.length, 36);
    assert.equal(bytes.readUInt32LE(), 2); // Program
    const data = await rpc.getAccountInfo(new PublicKey(bytes.subarray(4)));
    assert(data.owner.equals(info.owner) && !data.executable);
    assert.equal(data.data.readUInt32LE(), 3); // ProgramData
    // Agave 4.1.2 uses Some(Pubkey::default()) for --bpf-program.
    const noAuthority = data.data[12] === 0 ||
      (data.data[12] === 1 && data.data.subarray(13, 45).equals(PublicKey.default.toBuffer()));
    assert(noAuthority, "unexpected test-validator authority");
    bytes = data.data.subarray(45);
  } else {
    assert(info.owner.equals(BPF_LOADER_PROGRAM_ID));
  }
  assert(bytes.equals(elf), "loaded ELF differs from the reproduced program");
  const digest = sha256(bytes);
  assert.equal(digest, expectedHash);
  return digest;
}

// A normal sendCall can reject at preflight. Submit Execute even when it
// fails so the transaction and the exact failing instruction are in the ledger.
class ValidatorConnection extends Connection {
  sendTransaction(tx, signers, options) {
    const last = tx.instructions.at(-1);
    const execute = last.programId.equals(programId) && last.data[0] === 4;
    return super.sendTransaction(tx, signers, execute ? { ...options, skipPreflight: true } : options);
  }
}

async function execute(rpc, keys, call, target) {
  const configure = call.fn === "configure";
  const args = configure ? { recipient: target } : { to: target, amount: BigInt(call.amount) };
  let signature, rejected = false;
  try {
    const result = await sust.sendCall(rpc, payer, { programId, idl, keys, fn: call.fn, args });
    signature = result.signatures.at(-1);
  } catch (e) {
    if (!(e instanceof SendTransactionError) || !e.signature) throw e;
    signature = e.signature;
    rejected = true;
  }
  // The RPC history index can lag the confirmation notification.
  let tx;
  for (let i = 0; i < 20; i++) {
    tx = await rpc.getTransaction(signature, { maxSupportedTransactionVersion: 0 });
    if (tx) break;
    await delay(100);
  }
  assert(tx?.meta?.computeUnitsConsumed > 0, "missing confirmed execution");
  const message = tx.transaction.message;
  const instructions = message.compiledInstructions;
  const last = instructions.at(-1);
  assert(message.staticAccountKeys[last.programIdIndex].equals(programId));
  const amount = Buffer.alloc(configure ? 0 : 8);
  if (!configure) amount.writeBigUInt64LE(args.amount);
  const expected = Buffer.concat([Buffer.from([4, configure ? 0 : 1]), target.toBuffer(), amount]);
  assert(Buffer.from(last.data).equals(expected), "wrong Execute payload");
  const err = tx.meta.err;
  if (!rejected) {
    assert.equal(err, null);
    return null;
  }
  const code = err?.InstructionError?.[1]?.Custom;
  assert(Number.isInteger(code), `unexpected failure: ${JSON.stringify(err)}`);
  assert.deepEqual(err, { InstructionError: [instructions.length - 1, { Custom: code }] });
  return code;
}

async function observe(rpc) {
  const program_sha256 = await loadedHash(rpc);
  const keys = sust.keygen();
  const vault = sust.vaultAddress(programId, keys.publicKey);
  const treasury = sust.treasuryAddress(programId, vault);
  const session = sust.sessionAddress(programId, vault, payer.publicKey);
  const recipient = Keypair.generate().publicKey, other = Keypair.generate().publicKey;
  const fund = (toPubkey, lamports) => SystemProgram.transfer({ fromPubkey: payer.publicKey, toPubkey, lamports });
  await sendAndConfirmTransaction(rpc, new Transaction().add(
    sust.initVaultIx(programId, payer.publicKey, keys.publicKey),
    fund(treasury, 10_000_000), fund(recipient, 1_000_000), fund(other, 1_000_000),
  ), [payer], { commitment: "confirmed" });

  let previous;
  async function snapshot(rollback) {
    const [v, t, r, o, s] = await rpc.getMultipleAccountsInfo([vault, treasury, recipient, other, session]);
    assert.equal(s, null, "session was not closed");
    assert(v.owner.equals(programId) && !v.executable);
    if (rollback) {
      assert(v.data.equals(previous.data), "vault bytes changed on rejection");
      assert.equal(v.lamports, previous.lamports);
    }
    previous = v;
    const { nonce, pqPk, state } = sust.decodeVault(v.data, idl);
    assert(pqPk.equals(keys.publicKey));
    assert(state.recipient.equals(PublicKey.default) || state.recipient.equals(recipient));
    return {
      nonce: Number(nonce), configured: state.configured,
      recipient: state.recipient.equals(PublicKey.default) ? null : "recipient",
      balances: { treasury: t.lamports, recipient: r.lamports, other: o.lamports },
    };
  }
  const initial = await snapshot(false), steps = [];
  for (const call of calls) {
    const error = await execute(rpc, keys, call, { recipient, other }[call.target]);
    steps.push({ call, error, after: await snapshot(error !== null) });
  }
  assert.equal(await loadedHash(rpc), program_sha256);
  return { program_sha256, initial, steps };
}

async function run() {
  const port = randomInt(16000, 30000);
  const home = mkdtempSync(path.join(tmpdir(), "sust-trace-"));
  const validator = spawn("solana-test-validator", [
    "--ledger", path.join(home, "ledger"), "--quiet", "--bind-address", "127.0.0.1",
    "--rpc-port", String(port), "--faucet-port", String(port + 2), "--gossip-port", String(port + 3),
    "--dynamic-port-range", `${port + 4}-${port + 48}`, "--mint", payer.publicKey.toBase58(),
    "--bpf-program", programId.toBase58(), path.resolve(so),
  ], { cwd: home, env: { PATH: process.env.PATH, HOME: home }, stdio: ["ignore", "ignore", "inherit"] });
  const closed = new Promise(resolve => validator.once("close", resolve));
  const stop = () => validator.kill("SIGTERM");
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  try {
    await once(validator, "spawn");
    const rpc = new ValidatorConnection(`http://127.0.0.1:${port}`, "confirmed");
    for (let i = 0; i < 120; i++) {
      if (validator.exitCode !== null || validator.signalCode) throw Error("validator stopped");
      const info = await rpc.getAccountInfo(programId).catch(() => null);
      // The genesis account is visible before its first executable slot.
      if (info?.executable && await rpc.getSlot() >= 2) return await observe(rpc);
      await delay(250);
    }
    throw Error("validator startup timed out");
  } finally {
    stop();
    await closed;
    rmSync(home, { recursive: true, force: true });
  }
}

// Finish the write before exiting: web3.js may otherwise keep reconnecting.
const result = await run();
process.stdout.write(JSON.stringify(result) + "\n", () => process.exit(0));
