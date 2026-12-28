// Exercise the generated account guards and actual Token-2022 TransferChecked CPI.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { Connection, Keypair, SystemProgram, Transaction, TransactionInstruction, sendAndConfirmTransaction } from "@solana/web3.js";
import * as sdk from "./sdk.js";

const dir = path.resolve(process.argv[2] || "deploy");
const idl = JSON.parse(readFileSync(path.join(dir, "typed_vault.json")));
const ledger = mkdtempSync(path.join(tmpdir(), "sust-typed-"));
const programId = Keypair.generate().publicKey;
const validator = spawn("solana-test-validator", [
  "--ledger", ledger, "--quiet", "--bind-address", "127.0.0.1",
  "--rpc-port", "19147", "--faucet-port", "19149", "--gossip-port", "19150",
  "--dynamic-port-range", "19151-19190", "--bpf-program", programId.toBase58(), path.join(dir, "typed_vault.so"),
], { stdio: ["ignore", "ignore", "inherit"] });
const stopped = once(validator, "exit");
try {
  await once(validator, "spawn");
  const rpc = new Connection("http://127.0.0.1:19147", "confirmed");
  for (let i = 0; ; i++) {
    if (validator.exitCode !== null || i > 120) throw Error("validator failed to start");
    try { if ((await rpc.getAccountInfo(programId))?.executable) break; } catch { /* starting */ }
    await delay(250);
  }
  const token = sdk.TOKEN_2022_PROGRAM;
  assert((await rpc.getAccountInfo(token))?.executable);
  const payer = Keypair.generate(), signer = Keypair.generate(), keys = sdk.keygen();
  const vault = sdk.vaultAddress(programId, keys.publicKey), treasury = sdk.treasuryAddress(programId, vault);
  const mint = Keypair.generate(), src = Keypair.generate(), dst = Keypair.generate();
  const airdrop = await rpc.requestAirdrop(payer.publicKey, 2_000_000_000);
  assert.equal((await rpc.confirmTransaction(airdrop, "confirmed")).value.err, null);
  const send = (signers, ...ixs) => sendAndConfirmTransaction(rpc, new Transaction().add(...ixs), [payer, ...signers]);
  const meta = (kp, isWritable = false, isSigner = false) => ({ pubkey: kp.publicKey, isWritable, isSigner });
  const ix = (keys, ...data) => new TransactionInstruction({ programId: token, keys, data: Buffer.concat(data) });
  const create = async (kp, space) => SystemProgram.createAccount({
    fromPubkey: payer.publicKey, newAccountPubkey: kp.publicKey, space,
    lamports: await rpc.getMinimumBalanceForRentExemption(space), programId: token,
  });
  // InitializeMint2, InitializeAccount3, MintTo. Exact base layouts: no extensions.
  await send([mint], sdk.initVaultIx(programId, payer.publicKey, keys.publicKey),
    await create(mint, 82), ix([meta(mint, true)], Buffer.of(20, 6), payer.publicKey.toBuffer(), Buffer.of(0)));
  const init = (account, owner) => ix([meta(account, true), meta(mint)], Buffer.of(18), owner.toBuffer());
  const amount = Buffer.alloc(8);
  amount.writeBigUInt64LE(2_000_000n);
  await send([src, dst], await create(src, 165), init(src, treasury), await create(dst, 165), init(dst, payer.publicKey),
    ix([meta(mint, true), meta(src, true), meta(payer, false, true)], Buffer.of(7), amount));
  const base = { programId, idl, keys, accountSigners: [signer] };
  const args = { approver: signer.publicKey, mint: mint.publicKey, recipient: dst.publicKey };
  await assert.rejects(sdk.sendCall(rpc, payer, { ...base, fn: "configure", args, accountSigners: [] }), /missing signer/);
  await sdk.sendCall(rpc, payer, { ...base, fn: "configure", args });
  await sdk.sendCall(rpc, payer, { ...base, fn: "pay2022", args: {
    approver: signer.publicKey, treasury, mint: mint.publicKey, src: src.publicKey, dst: dst.publicKey, amount: 750_000n,
  } });
  const balance = async kp => (await rpc.getTokenAccountBalance(kp.publicKey)).value.amount;
  assert.equal(await balance(src), "1250000");
  assert.equal(await balance(dst), "750000");
  console.log("TOKEN-2022-OK: approver signature, treasury PDA, mint, decimals, TransferChecked, conservation");
} finally {
  if (validator.pid && validator.exitCode === null) validator.kill("SIGTERM");
  await stopped.catch(() => {});
  rmSync(ledger, { recursive: true, force: true });
}
process.exit(0);
