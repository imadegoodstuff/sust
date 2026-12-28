// Run both ATA programs against a disposable validator with actual token CPIs.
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
const programs = [["constrained", sdk.TOKEN_PROGRAM], ["associated", sdk.TOKEN_2022_PROGRAM]]
  .map(([name, token]) => ({
    name, token, programId: Keypair.generate().publicKey,
    idl: JSON.parse(readFileSync(path.join(dir, `${name}.json`))),
  }));
const ledger = mkdtempSync(path.join(tmpdir(), "sust-ata-"));
const validator = spawn("solana-test-validator", [
  "--ledger", ledger, "--quiet", "--bind-address", "127.0.0.1",
  "--rpc-port", "19347", "--faucet-port", "19349", "--gossip-port", "19350",
  "--dynamic-port-range", "19351-19390",
  ...programs.flatMap(p => ["--bpf-program", p.programId.toBase58(), path.join(dir, `${p.name}.so`)]),
], { stdio: ["ignore", "ignore", "inherit"] });
const stopped = once(validator, "exit");
try {
  await once(validator, "spawn");
  const rpc = new Connection("http://127.0.0.1:19347", "confirmed");
  for (let i = 0; ; i++) {
    if (validator.exitCode !== null || i > 120) throw Error("validator failed to start");
    try { if ((await rpc.getAccountInfo(programs[0].programId))?.executable) break; } catch { /* starting */ }
    await delay(250);
  }
  const payer = Keypair.generate(), owner = Keypair.generate();
  const airdrop = await rpc.requestAirdrop(payer.publicKey, 2_000_000_000);
  assert.equal((await rpc.confirmTransaction(airdrop, "confirmed")).value.err, null);
  const send = (signers, ...ixs) => sendAndConfirmTransaction(rpc, new Transaction().add(...ixs), [payer, ...signers]);
  const meta = (pubkey, isWritable = false, isSigner = false) => ({ pubkey, isWritable, isSigner });
  for (const { name, programId, token, idl } of programs) {
    const keys = sdk.keygen(), mint = Keypair.generate();
    const vault = sdk.vaultAddress(programId, keys.publicKey), treasury = sdk.treasuryAddress(programId, vault);
    const src = sdk.associatedTokenAddress(treasury, mint.publicKey, token);
    const dst = sdk.associatedTokenAddress(owner.publicKey, mint.publicKey, token);
    const ix = (keys, ...data) => new TransactionInstruction({ programId: token, keys, data: Buffer.concat(data) });
    await send([mint], sdk.initVaultIx(programId, payer.publicKey, keys.publicKey),
      SystemProgram.createAccount({ fromPubkey: payer.publicKey, newAccountPubkey: mint.publicKey, space: 82,
        lamports: await rpc.getMinimumBalanceForRentExemption(82), programId: token }),
      ix([meta(mint.publicKey, true)], Buffer.of(20, 6), payer.publicKey.toBuffer(), Buffer.of(0)));
    const amount = Buffer.alloc(8);
    amount.writeBigUInt64LE(2_000_000n);
    await send([], sdk.createAssociatedTokenIx(payer.publicKey, treasury, mint.publicKey, token),
      sdk.createAssociatedTokenIx(payer.publicKey, owner.publicKey, mint.publicKey, token),
      ix([meta(mint.publicKey, true), meta(src, true), meta(payer.publicKey, false, true)], Buffer.of(7), amount));
    const info = await rpc.getAccountInfo(dst);
    assert.equal(info.data.length, token.equals(sdk.TOKEN_PROGRAM) ? 165 : 170);
    const call = (fn, more = {}) => sdk.sendCall(rpc, payer, {
      programId, idl, keys, accountSigners: [owner], fn,
      args: { owner: owner.publicKey, mint: mint.publicKey, ...more },
    });
    await assert.rejects(call("configure", { dst: src }), /does not match associated_token/);
    await assert.rejects(call("configure", { profile: src }), /does not match pda/);
    assert.equal(await rpc.getAccountInfo(sdk.sessionAddress(programId, vault, payer.publicKey)), null);
    await call("configure");
    await call("pay", { amount: 750_000n });
    const result = sdk.decodeVault((await rpc.getAccountInfo(vault)).data, idl);
    assert(result.state.profile.equals(sdk.sustPda(programId, owner.publicKey)));
    assert(result.state.recipient.equals(dst));
    assert.equal(result.nonce, 2n);
    assert.equal((await rpc.getTokenAccountBalance(src)).value.amount, "1250000");
    assert.equal((await rpc.getTokenAccountBalance(dst)).value.amount, "750000");
    console.log(`ATA-OK: ${name}, ${info.data.length} bytes, profile PDA, signer, canonical ATAs, 750000 units`);
  }
} finally {
  if (validator.pid && validator.exitCode === null) validator.kill("SIGTERM");
  await stopped.catch(() => {});
  rmSync(ledger, { recursive: true, force: true });
}
process.exit(0);
