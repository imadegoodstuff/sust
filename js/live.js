// examples/token_vault.sust against real accounts.
//
//   node live.js prep DIR    make a vault key and the treasury's USDC account
//                            for a local fork of mainnet (scripts/fork.sh)
//   MODE=fork   node live.js run   on that fork: the real USDC mint and the
//                            real SPL Token program, state cloned from mainnet
//   MODE=devnet node live.js run   on devnet, with a mint made for the test
//                            (scripts/devnet.sh)
//
// Writes public/fork.json or public/devnet.json: every address and every
// transaction, for anyone to look up.

import fs from "node:fs";
import path from "node:path";
import { Connection, Keypair, LAMPORTS_PER_SOL, PublicKey, SystemProgram, Transaction, sendAndConfirmTransaction } from "@solana/web3.js";
import * as sust from "./sdk.js";

const USDC = new PublicKey("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v");
const at = (p) => new URL(p, import.meta.url);
const readJson = (p) => JSON.parse(fs.readFileSync(p, "utf8"));
const programId = Keypair.fromSecretKey(Uint8Array.from(readJson(at("../deploy/token_vault-keypair.json")))).publicKey;
const idl = readJson(at("../deploy/token_vault.json"));
const hexKeys = (k) => ({ publicKey: k.publicKey.toString("hex"), secretKey: k.secretKey.toString("hex") });
const fromHex = (k) => ({ publicKey: Buffer.from(k.publicKey, "hex"), secretKey: Buffer.from(k.secretKey, "hex") });

const UNIT = 1_000_000n; // both USDC and the test mint have 6 decimals
const HELD = 1_000n * UNIT;
const LIMIT = 500n * UNIT;
const PAID = 125n * UNIT;

function prep(dir) {
  const keys = sust.keygen();
  const treasury = sust.treasuryAddress(programId, sust.vaultAddress(programId, keys.publicKey));
  const reserve = sust.associatedTokenAddress(treasury, USDC);
  // An SPL Token account: mint, owner, amount, no delegate, initialized,
  // not native, nothing delegated, no close authority.
  const data = Buffer.alloc(165);
  USDC.toBuffer().copy(data, 0);
  treasury.toBuffer().copy(data, 32);
  data.writeBigUInt64LE(HELD, 64);
  data[108] = 1;
  fs.writeFileSync(path.join(dir, "key.json"), JSON.stringify(hexKeys(keys)));
  fs.writeFileSync(
    path.join(dir, "reserve.json"),
    JSON.stringify({
      pubkey: reserve.toBase58(),
      account: { lamports: 2_039_280, data: [data.toString("base64"), "base64"], owner: sust.TOKEN_PROGRAM.toBase58(), executable: false, rentEpoch: 0, space: 165 },
    })
  );
  fs.writeFileSync(path.join(dir, "reserve.txt"), reserve.toBase58());
  console.log(`reserve ${reserve.toBase58()}: ${HELD / UNIT} USDC owned by treasury ${treasury.toBase58()}`);
}

async function run() {
  const mode = process.env.MODE;
  if (mode !== "fork" && mode !== "devnet") throw new Error("MODE must be fork or devnet");
  const conn = new Connection(process.env.RPC_URL, "confirmed");
  const send = (ixs, signers) => sendAndConfirmTransaction(conn, new Transaction().add(...ixs), signers, { commitment: "confirmed" });

  let payer;
  if (process.env.PAYER) {
    payer = Keypair.fromSecretKey(Uint8Array.from(readJson(process.env.PAYER)));
  } else {
    payer = Keypair.generate();
    const sig = await conn.requestAirdrop(payer.publicKey, 5 * LAMPORTS_PER_SOL);
    await conn.confirmTransaction({ signature: sig, ...(await conn.getLatestBlockhash()) }, "confirmed");
  }

  // The vault's key. On devnet it is kept, so a second run uses the same vault.
  const keyFile = mode === "fork" ? path.join(process.env.FORK_DIR, "key.json") : at("./.devnet-key.json");
  if (!fs.existsSync(keyFile)) fs.writeFileSync(keyFile, JSON.stringify(hexKeys(sust.keygen())), { mode: 0o600 });
  const keys = fromHex(readJson(keyFile));
  const vault = sust.vaultAddress(programId, keys.publicKey);
  const treasury = sust.treasuryAddress(programId, vault);
  const out = { mode, rpc: process.env.RPC_URL, program: programId.toBase58(), vault: vault.toBase58(), treasury: treasury.toBase58(), transactions: {} };

  if (!(await conn.getAccountInfo(vault))) {
    out.transactions.initVault = await send([sust.initVaultIx(programId, payer.publicKey, keys.publicKey)], [payer]);
  }

  let mint;
  if (mode === "fork") {
    mint = USDC;
    const info = await conn.getAccountInfo(USDC);
    if (!info || !info.owner.equals(sust.TOKEN_PROGRAM)) throw new Error("the USDC mint was not cloned from mainnet");
    out.mint = { address: USDC.toBase58(), what: "USDC, the account cloned from mainnet", supply: info.data.readBigUInt64LE(36).toString() };
  } else {
    const m = Keypair.generate();
    mint = m.publicKey;
    const reserve = sust.associatedTokenAddress(treasury, mint);
    const amount = Buffer.alloc(9);
    amount[0] = 7; // MintTo
    amount.writeBigUInt64LE(HELD, 1);
    const key = (pubkey, isSigner, isWritable) => ({ pubkey, isSigner, isWritable });
    out.transactions.createMint = await send(
      [
        SystemProgram.createAccount({
          fromPubkey: payer.publicKey,
          newAccountPubkey: mint,
          lamports: await conn.getMinimumBalanceForRentExemption(82),
          space: 82,
          programId: sust.TOKEN_PROGRAM,
        }),
        { programId: sust.TOKEN_PROGRAM, keys: [key(mint, false, true)], data: Buffer.concat([Buffer.from([20, 6]), payer.publicKey.toBuffer(), Buffer.from([0])]) },
        sust.createAssociatedTokenIx(payer.publicKey, treasury, mint),
        { programId: sust.TOKEN_PROGRAM, keys: [key(mint, false, true), key(reserve, false, true), key(payer.publicKey, true, false)], data: amount },
      ],
      [payer, m]
    );
    out.mint = { address: mint.toBase58(), what: "a mint made for this test, 6 decimals" };
  }

  const reserve = sust.associatedTokenAddress(treasury, mint);
  const friend = Keypair.generate().publicKey;
  const friendAccount = sust.associatedTokenAddress(friend, mint);
  await send([sust.createAssociatedTokenIx(payer.publicKey, friend, mint)], [payer]);
  const held = async (a) => sust.tokenAmount((await conn.getAccountInfo(a)).data);
  const call = (fn, args) => sust.sendCall(conn, payer, { programId, idl, keys, fn, args });
  out.reserve = reserve.toBase58();
  out.recipient = friendAccount.toBase58();
  out.before = { reserve: (await held(reserve)).toString(), recipient: "0" };

  const configure = await call("configure", { reserve, limit: LIMIT });
  out.transactions.configure = configure.signatures;
  const pay = await call("pay", { to: friendAccount, amount: PAID });
  out.transactions.pay = pay.signatures;
  out.pay = { transactions: pay.transactions, seconds: pay.ms / 1000 };

  // 125 are spent; 400 more would pass the limit of 500.
  try {
    await call("pay", { to: friendAccount, amount: 400n * UNIT });
    throw new Error("a payment over the limit went through");
  } catch (e) {
    const name = sust.errorName(e, idl);
    if (!name?.startsWith("require:")) throw e;
    out.refused = { call: "pay 400 more, over the limit of 500 per day", error: name };
  }

  out.after = { reserve: (await held(reserve)).toString(), recipient: (await held(friendAccount)).toString() };
  if (BigInt(out.after.recipient) !== PAID || BigInt(out.before.reserve) - BigInt(out.after.reserve) !== PAID) {
    throw new Error(`balances are wrong: ${JSON.stringify(out.after)}`);
  }
  out.ranAt = new Date().toISOString();
  fs.writeFileSync(at(`./public/${mode}.json`), JSON.stringify(out, null, 2));
  console.log(
    `${mode}: paid ${PAID / UNIT} of ${BigInt(out.before.reserve) / UNIT} ${mode === "fork" ? "USDC" : "test tokens"} in ${pay.transactions} transactions, ` +
      `${out.pay.seconds} s; over the limit refused with ${out.refused.error}`
  );
}

if (process.argv[2] === "prep") prep(process.argv[3]);
else if (process.argv[2] === "run") await run();
else console.error("usage: node live.js prep DIR | MODE=fork|devnet node live.js run");
