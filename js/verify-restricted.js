// Run the actual restricted.so fixture on a disposable loopback validator.
// No wallet files, public RPC, deployed program or pre-existing ledger used.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as delay } from "node:timers/promises";
import { Connection, Keypair, SystemProgram, Transaction, sendAndConfirmTransaction } from "@solana/web3.js";
import * as sust from "./sdk.js";

const directory = path.resolve(process.argv[2] ?? "deploy");
const file = suffix => path.join(directory, `restricted.${suffix}`);
const read = suffix => JSON.parse(readFileSync(file(suffix), "utf8"));
const idl = read("json"), report = read("audit.json");
assert.equal(idl.name, "Restricted");
assert.equal(report.warningCount, 0);
assert.deepEqual(read("solana.json").instructions.map(i => i.discriminator[0]), [0, 1, 2, 3, 4, 5]);

const programId = Keypair.generate().publicKey;
const endpoint = "http://127.0.0.1:18947";
const ledger = mkdtempSync(path.join(tmpdir(), "sust-verify-"));
const validator = spawn("solana-test-validator", [
  "--ledger", ledger, "--quiet", "--bind-address", "127.0.0.1",
  "--rpc-port", "18947", "--faucet-port", "18949", "--gossip-port", "18950",
  "--dynamic-port-range", "18951-18990", "--bpf-program", programId.toBase58(), file("so"),
], { stdio: ["ignore", "ignore", "inherit"] });
const stopped = once(validator, "exit");
try {
  await once(validator, "spawn");
  const rpc = new Connection(endpoint, "confirmed");
  for (let attempt = 0; ; attempt++) {
    if (validator.exitCode !== null || attempt > 100) throw Error("Local validator did not start");
    try {
      if ((await rpc.getAccountInfo(programId))?.executable) break;
    } catch { /* local RPC not ready */ }
    await delay(300);
  }
  execFileSync(process.execPath, [fileURLToPath(new URL("./cli.js", import.meta.url)), "verify-build",
    "--url", endpoint, "--program", programId.toBase58(), "--so", file("so")], { stdio: "inherit" });
  const payer = Keypair.generate(), to = Keypair.generate().publicKey;
  const keys = sust.keygen();
  const vault = sust.vaultAddress(programId, keys.publicKey);
  const treasury = sust.treasuryAddress(programId, vault);
  const drop = await rpc.requestAirdrop(payer.publicKey, 2_000_000_000);
  assert.equal((await rpc.confirmTransaction(drop, "confirmed")).value.err, null);
  await sendAndConfirmTransaction(rpc, new Transaction().add(
    sust.initVaultIx(programId, payer.publicKey, keys.publicKey),
    SystemProgram.transfer({ fromPubkey: payer.publicKey, toPubkey: treasury, lamports: 10_000_000 }),
    SystemProgram.transfer({ fromPubkey: payer.publicKey, toPubkey: to, lamports: 1_000_000 }),
  ), [payer]);
  const call = (fn, args) => sust.sendCall(rpc, payer, { programId, idl, keys, fn, args });
  const snapshot = async () => {
    const [v, t, r] = await rpc.getMultipleAccountsInfo([vault, treasury, to]);
    const state = sust.decodeVault(v.data, idl);
    assert(state.state.configured && state.state.recipient.equals(to));
    return { nonce: Number(state.nonce), treasury: t.lamports, paid: r.lamports - 1_000_000 };
  };
  await call("configure", { recipient: to });
  await assert.rejects(call("configure", { recipient: payer.publicKey }),
    e => sust.errorName(e, idl) === `require:${idl.requires[0].line}`);
  assert.deepEqual(await snapshot(), { nonce: 1, treasury: 10_000_000, paid: 0 });
  const ok = await call("pay", { to, amount: 1_000_000n });
  const expected = { nonce: 2, treasury: 9_000_000, paid: 1_000_000 };
  assert.deepEqual(await snapshot(), expected);
  const tx = await rpc.getTransaction(ok.signatures.at(-1), { maxSupportedTransactionVersion: 0 });
  assert(tx?.meta?.computeUnitsConsumed > 0);
  for (const [recipient, amount, rule] of [[to, 1_000_001n, 3], [payer.publicKey, 1n, 2]]) {
    await assert.rejects(call("pay", { to: recipient, amount }),
      e => sust.errorName(e, idl) === `require:${idl.requires[rule].line}`);
    assert.deepEqual(await snapshot(), expected);
  }
  console.log(JSON.stringify({
    fixture: "restricted.sust", validator: (await rpc.getVersion())["solana-core"],
    sha256: createHash("sha256").update(readFileSync(file("so"))).digest("hex"),
    checks: ["binary match", "configure once", "pay up to cap", "cap refusal", "recipient refusal", "nonce and balances"],
    finalTransactionCu: tx.meta.computeUnitsConsumed, estimatedVerifyExecuteCu: report.functions[1].estimatedCu,
  }));
} finally {
  if (validator.pid && validator.exitCode === null) validator.kill("SIGTERM");
  await stopped.catch(() => {});
  rmSync(ledger, { recursive: true, force: true });
}
// web3.js v1 reconnects its WebSocket when the disposable validator stops.
// The CLI has finished all assertions and cleanup; do not reconnect.
process.exit(0);
