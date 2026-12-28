// End-to-end tests against a running validator that has the compiled .sust
// programs loaded (scripts/e2e.sh starts one).
//
//   node e2e.js [verifier-differential-cases] [language-differential-cases]
//
// 1-2  compute units of every step of a call
// 3    every attack the runtime is meant to stop is in fact stopped
// 4    the language: require, state, if/else, now(), transfer, on real programs
// 4b   one-step calls (sendCall) and SPL tokens: transfer_token, token_balance
// 5    the compiler: what the compiled code computes on chain against the same
//      computation done here, on random and edge-case arguments
// 6    the verifier: the on-chain verdict against noble's
// Results go to e2e-results.json.

import fs from "node:fs";
import crypto from "node:crypto";
import {
  ComputeBudgetProgram,
  Connection,
  Keypair,
  LAMPORTS_PER_SOL,
  SystemProgram,
  Transaction,
  sendAndConfirmTransaction,
} from "@solana/web3.js";
import * as sust from "./sdk.js";

const RPC = process.env.RPC_URL ?? "http://127.0.0.1:8899";
const DIFF_CASES = Number(process.argv[2] ?? 60);
const LANG_CASES = Number(process.argv[3] ?? 60);
const CONCURRENCY = Number(process.env.CONCURRENCY ?? 6);

const root = new URL("../", import.meta.url);
/** A compiled program: its id, its interface and its source. */
function load(name, source) {
  const read = (p) => fs.readFileSync(new URL(p, root), "utf8");
  return {
    name,
    id: Keypair.fromSecretKey(Uint8Array.from(JSON.parse(read(`deploy/${name}-keypair.json`)))).publicKey,
    idl: JSON.parse(read(`deploy/${name}.json`)),
    source: read(source).split("\n"),
    soBytes: fs.statSync(new URL(`deploy/${name}.so`, root)).size,
  };
}
const P = {
  vault: load("vault", "examples/vault.sust"),
  allowance: load("allowance_fast", "tests/allowance_fast.sust"),
  split: load("split", "examples/split.sust"),
  checks: load("checks", "tests/checks.sust"),
  token: load("token_fast", "tests/token_fast.sust"),
};

const conn = new Connection(RPC, "confirmed");
const results = {
  programs: Object.fromEntries(Object.values(P).map((p) => [p.name, { id: p.id.toBase58(), bytes: p.soBytes }])),
  cu: {},
  checks: [],
  language: null,
  differential: null,
};

async function airdrop(pubkey, sol) {
  const sig = await conn.requestAirdrop(pubkey, sol * LAMPORTS_PER_SOL);
  const bh = await conn.getLatestBlockhash();
  await conn.confirmTransaction({ signature: sig, ...bh }, "confirmed");
}

/** Send one transaction and return the compute units it used. */
async function send(ixs, signers, cuLimit = null) {
  const tx = new Transaction();
  if (cuLimit) tx.add(ComputeBudgetProgram.setComputeUnitLimit({ units: cuLimit }));
  tx.add(...ixs);
  const sig = await sendAndConfirmTransaction(conn, tx, signers, { commitment: "confirmed" });
  for (let i = 0; i < 40; i++) {
    const info = await conn.getTransaction(sig, { commitment: "confirmed", maxSupportedTransactionVersion: 0 });
    if (info) return info.meta.computeUnitsConsumed;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("transaction not found after confirmation");
}

async function newFunded(sol = 2) {
  const kp = Keypair.generate();
  await airdrop(kp.publicKey, sol);
  return kp;
}

async function newVault(prog, payer, { hybrid = false, edPk = null, fund = 1 } = {}) {
  const keys = sust.keygen();
  const ed = edPk ? edPk.toBuffer() : Buffer.alloc(32);
  const vault = sust.vaultAddress(prog.id, keys.publicKey, hybrid, ed);
  const cu = await send([sust.initVaultIx(prog.id, payer.publicKey, keys.publicKey, hybrid, ed)], [payer]);
  const treasury = sust.treasuryAddress(prog.id, vault);
  if (fund) {
    await send(
      [SystemProgram.transfer({ fromPubkey: payer.publicKey, toPubkey: treasury, lamports: fund * LAMPORTS_PER_SOL })],
      [payer]
    );
  }
  return { ...keys, prog, vault, treasury, initCu: cu };
}

async function vaultData(v) {
  return sust.decodeVault((await conn.getAccountInfo(v.vault)).data, v.prog.idl);
}
const vaultNonce = async (v) => (await vaultData(v)).nonce;

async function sessionState(session) {
  const info = await conn.getAccountInfo(session);
  return info ? sust.decodeSession(info.data) : null;
}

const sessionOf = (v, authority) => sust.sessionAddress(v.prog.id, v.vault, authority.publicKey);

/** Encode a call of the vault's program and sign it for `nonce`. */
function signed(v, nonce, fn, args, secretKey = v.secretKey) {
  const call = sust.encodeCall(v.prog.idl, fn, args);
  const hash = sust.callHash(call.data);
  const message = sust.callMessage(v.prog.id, v.vault, nonce, hash);
  return { call, hash, message, sig: sust.signCall(secretKey, message) };
}

/** OpenSession + all Writes. Returns compute units per transaction. */
async function upload(authority, v, hash, signature) {
  const session = sessionOf(v, authority);
  const open = await send([sust.openSessionIx(v.prog.id, authority.publicKey, v.vault, hash)], [authority]);
  const writes = [];
  for (const ix of sust.writeIxs(v.prog.id, authority.publicKey, session, signature)) {
    writes.push(await send([ix], [authority]));
  }
  return { session, open, writes };
}

/** Run Verify transactions of `stagesPerTx` stages until the verifier is done. */
async function runVerify(authority, v, stagesPerTx) {
  const session = sessionOf(v, authority);
  const cus = [];
  for (let i = 0; i < sust.STAGES; i++) {
    const s = await sessionState(session);
    if (s.status !== "verifying") break;
    cus.push(await send([sust.verifyIx(v.prog.id, authority.publicKey, session, v.vault, stagesPerTx)], [authority], 1_400_000));
  }
  return { cus, status: (await sessionState(session)).status };
}

const execIx = (authority, v, call, hybridSigner = null) =>
  sust.executeIx(v.prog.id, authority.publicKey, v.vault, call, hybridSigner);
const closeSession = (authority, v) =>
  send([sust.closeSessionIx(v.prog.id, authority.publicKey, sessionOf(v, authority))], [authority]);

/**
 * A whole call the short way: upload, then Verify and Execute in one
 * transaction. Returns that transaction's compute units. If the function
 * fails the transaction is rolled back; the session is then closed and the
 * error rethrown.
 */
async function call(authority, v, fn, args) {
  const s = signed(v, await vaultNonce(v), fn, args);
  const u = await upload(authority, v, s.hash, s.sig);
  try {
    return await send(
      [sust.verifyIx(v.prog.id, authority.publicKey, u.session, v.vault, sust.STAGES), execIx(authority, v, s.call)],
      [authority],
      1_400_000
    );
  } catch (e) {
    await closeSession(authority, v);
    throw e;
  }
}

async function check(name, fn) {
  try {
    const detail = await fn();
    results.checks.push({ name, pass: true, detail: detail ?? null });
    console.log(`  ok    ${name}${detail ? "  (" + detail + ")" : ""}`);
  } catch (e) {
    results.checks.push({ name, pass: false, detail: String(e.message ?? e) });
    console.log(`  FAIL  ${name}: ${e.message ?? e}`);
  }
}

async function expectError(promise, name, idl = null) {
  try {
    await promise;
  } catch (e) {
    const got = sust.errorName(e, idl);
    if (got === name) return `rejected with ${name}`;
    throw new Error(`expected ${name}, got ${got ?? e.message}`);
  }
  throw new Error(`expected ${name}, but the transaction succeeded`);
}

/** The error a `require` reports: "require:<line>", the line found in the source. */
function requireAt(prog, text) {
  const i = prog.source.findIndex((l) => l.trim() === text);
  if (i < 0) throw new Error(`'${text}' is not in the source of ${prog.name}`);
  return `require:${i + 1}`;
}

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

function flipRandomBit(buf) {
  const out = Buffer.from(buf);
  out[crypto.randomInt(out.length)] ^= 1 << crypto.randomInt(8);
  return out;
}

const sum = (xs) => xs.reduce((a, b) => a + b, 0);

async function main() {
  console.log(`validator ${RPC}`);
  for (const p of Object.values(P)) console.log(`  ${p.name.padEnd(15)} ${p.id.toBase58()}  ${p.soBytes} bytes`);
  const payer = await newFunded(50);

  // ---------- 1. A whole call, one stage per transaction ----------
  console.log("\n[1] examples/vault.sust: pay(to, amount), one verifier stage per transaction");
  const v = await newVault(P.vault, payer);
  const alice = await newFunded();
  const dest = Keypair.generate().publicKey;
  const amount = 0.25 * LAMPORTS_PER_SOL;
  const pay = { to: dest, amount };

  const s0 = signed(v, 0n, "pay", pay);
  const up = await upload(alice, v, s0.hash, s0.sig);
  const ver = await runVerify(alice, v, 1);
  const execCu = await send([execIx(alice, v, s0.call)], [alice]);

  results.cu.initVault = v.initCu;
  results.cu.openSession = up.open;
  results.cu.write = up.writes;
  results.cu.verifyStages = ver.cus;
  results.cu.execute = execCu;
  results.cu.verifyTotal = sum(ver.cus);
  results.cu.callTotal = up.open + sum(up.writes) + results.cu.verifyTotal + execCu;
  results.cu.callTransactions = 1 + up.writes.length + ver.cus.length + 1;
  console.log(`  open=${up.open} writes=${up.writes.join(",")}`);
  console.log(`  verify stages=${ver.cus.join(",")} (sum ${results.cu.verifyTotal})`);
  console.log(`  execute=${execCu}  transactions=${results.cu.callTransactions}`);

  await check("valid signature runs the function", async () => {
    assert(ver.status === "verified", `status ${ver.status}`);
    assert((await conn.getBalance(dest)) === amount, "destination balance");
    assert((await vaultNonce(v)) === 1n, "nonce");
    assert((await conn.getAccountInfo(up.session)) === null, "session not closed");
    return "funds moved, nonce 0 -> 1, session closed";
  });

  // ---------- 2. Whole verification in one transaction ----------
  console.log("\n[2] all eight stages in one transaction");
  const s1 = signed(v, 1n, "pay", pay);
  await upload(alice, v, s1.hash, s1.sig);
  let single = null;
  try {
    const one = await runVerify(alice, v, sust.STAGES);
    single = one.cus.length === 1 && one.status === "verified" ? one.cus[0] : null;
  } catch (e) {
    console.log(`  does not fit: ${String(e.message).split("\n")[0]}`);
  }
  results.cu.verifySingleTransaction = single;
  console.log(`  single-transaction verify: ${single ?? "does not fit in 1.4M CU"}`);
  const stagesPerTx = single ? sust.STAGES : 2;

  // ---------- 3. Attacks ----------
  console.log("\n[3] attacks");

  await check("replay: the spent signature is rejected for the next nonce", async () => {
    // alice's open session is for nonce 1; finish it so the nonce moves to 2
    if (!single) await runVerify(alice, v, stagesPerTx);
    await send([execIx(alice, v, s1.call)], [alice]);
    // now upload the nonce-1 signature again
    await upload(alice, v, s1.hash, s1.sig);
    const r = await runVerify(alice, v, stagesPerTx);
    assert(r.status === "failed", `status ${r.status}`);
    const out = await expectError(send([execIx(alice, v, s1.call)], [alice]), "WrongStatus");
    await closeSession(alice, v);
    return `verifier says failed, Execute ${out}`;
  });

  await check("a stranger cannot write to someone else's session", async () => {
    const mallory = await newFunded();
    await send([sust.openSessionIx(v.prog.id, alice.publicKey, v.vault, s1.hash)], [alice]);
    const out = await expectError(
      send([sust.writeIx(v.prog.id, mallory.publicKey, up.session, 0, Buffer.alloc(100))], [mallory]),
      "WrongAuthority"
    );
    // ... nor verify or close it
    await expectError(send([sust.verifyIx(v.prog.id, mallory.publicKey, up.session, v.vault, 1)], [mallory]), "WrongAuthority");
    await expectError(send([sust.closeSessionIx(v.prog.id, mallory.publicKey, up.session)], [mallory]), "WrongAuthority");
    return out;
  });

  await check("writes must arrive in order", async () => {
    return expectError(
      send([sust.writeIx(v.prog.id, alice.publicKey, up.session, 500, Buffer.alloc(100))], [alice]),
      "OutOfOrderWrite"
    );
  });

  await check("Execute before verification is refused", async () => {
    const out = await expectError(send([execIx(alice, v, s1.call)], [alice]), "WrongStatus");
    await closeSession(alice, v);
    return out;
  });

  await check("a signature with one flipped bit fails", async () => {
    const s = signed(v, await vaultNonce(v), "pay", pay);
    await upload(alice, v, s.hash, flipRandomBit(s.sig));
    const r = await runVerify(alice, v, stagesPerTx);
    await closeSession(alice, v);
    assert(r.status === "failed", `status ${r.status}`);
    return "status failed";
  });

  await check("a signature for other arguments fails", async () => {
    const n = await vaultNonce(v);
    const wanted = signed(v, n, "pay", pay);
    const other = signed(v, n, "pay", { to: dest, amount: amount + 1 });
    await upload(alice, v, wanted.hash, other.sig);
    const r = await runVerify(alice, v, stagesPerTx);
    await closeSession(alice, v);
    assert(r.status === "failed", `status ${r.status}`);
    return "status failed";
  });

  await check("a signature by another key fails", async () => {
    const s = signed(v, await vaultNonce(v), "pay", pay, sust.keygen().secretKey);
    await upload(alice, v, s.hash, s.sig);
    const r = await runVerify(alice, v, stagesPerTx);
    await closeSession(alice, v);
    assert(r.status === "failed", `status ${r.status}`);
    return "status failed";
  });

  await check("a signature for another program's vault fails", async () => {
    // Same key, same call, same nonce, but signed for the vault of split.sust.
    const n = await vaultNonce(v);
    const wanted = signed(v, n, "pay", pay);
    const elsewhere = sust.callMessage(P.split.id, sust.vaultAddress(P.split.id, v.publicKey), n, wanted.hash);
    await upload(alice, v, wanted.hash, sust.signCall(v.secretKey, elsewhere));
    const r = await runVerify(alice, v, stagesPerTx);
    await closeSession(alice, v);
    assert(r.status === "failed", `status ${r.status}`);
    return "status failed";
  });

  await check("the arguments cannot be changed at Execute", async () => {
    const s = signed(v, await vaultNonce(v), "pay", pay);
    await upload(alice, v, s.hash, s.sig);
    const r = await runVerify(alice, v, stagesPerTx);
    assert(r.status === "verified", `status ${r.status}`);
    const thief = sust.encodeCall(v.prog.idl, "pay", { to: Keypair.generate().publicKey, amount });
    const out = await expectError(send([execIx(alice, v, thief)], [alice]), "WrongCall");
    const more = sust.encodeCall(v.prog.idl, "pay", { to: dest, amount: amount * 2 });
    await expectError(send([execIx(alice, v, more)], [alice]), "WrongCall");
    return out; // session stays verified for the next check
  });

  await check("two verified sessions for one nonce: only the first executes", async () => {
    const bob = await newFunded();
    const s = signed(v, await vaultNonce(v), "pay", pay);
    await upload(bob, v, s.hash, s.sig);
    const r = await runVerify(bob, v, stagesPerTx);
    assert(r.status === "verified", `bob status ${r.status}`);
    const before = await conn.getBalance(dest);
    await send([execIx(alice, v, s.call)], [alice]);
    const out = await expectError(send([execIx(bob, v, s.call)], [bob]), "StaleNonce");
    assert((await conn.getBalance(dest)) === before + amount, "paid exactly once");
    await closeSession(bob, v);
    return `paid once, second ${out}`;
  });

  await check("a vault address cannot be claimed with other keys", async () => {
    const victim = sust.keygen();
    const attackerEd = Keypair.generate().publicKey.toBuffer();
    // the attacker asks for the victim's plain vault address but with a hybrid key of their own
    const ix = sust.initVaultIx(v.prog.id, payer.publicKey, victim.publicKey, true, attackerEd);
    ix.keys[1].pubkey = sust.vaultAddress(v.prog.id, victim.publicKey);
    return expectError(send([ix], [payer]), "WrongAddress");
  });

  await check("hybrid vault needs the ed25519 signature as well", async () => {
    const ed = Keypair.generate();
    const hv = await newVault(P.vault, payer, { hybrid: true, edPk: ed.publicKey });
    const s = signed(hv, 0n, "pay", pay);
    await upload(alice, hv, s.hash, s.sig);
    const r = await runVerify(alice, hv, stagesPerTx);
    assert(r.status === "verified", `status ${r.status}`);
    const out = await expectError(send([execIx(alice, hv, s.call)], [alice]), "HybridSignerMissing");
    const before = await conn.getBalance(dest);
    await send([execIx(alice, hv, s.call, ed.publicKey)], [alice, ed]);
    assert((await conn.getBalance(dest)) === before + amount, "hybrid payment");
    return `without it: ${out}; with it: paid`;
  });

  await check("Verify and Execute fit together in one transaction", async () => {
    const before = await conn.getBalance(dest);
    const cu = await call(alice, v, "pay", pay);
    assert((await conn.getBalance(dest)) === before + amount, "payment");
    results.cu.verifyAndExecute = cu;
    results.cu.minCallTransactions = 1 + up.writes.length + 1;
    return `${cu} CU; a call is then ${results.cu.minCallTransactions} transactions`;
  });

  // ---------- 4. The language on real programs ----------
  console.log("\n[4] language");

  await check("vault.sust: a failed require stops the call and changes nothing", async () => {
    const nonce = await vaultNonce(v);
    const before = await conn.getBalance(v.treasury);
    const out = await expectError(call(alice, v, "pay", { to: dest, amount: 0 }), requireAt(P.vault, "require amount > 0"), P.vault.idl);
    assert((await vaultNonce(v)) === nonce, "nonce moved");
    assert((await conn.getBalance(v.treasury)) === before, "treasury changed");
    return `${out} (the line of 'require amount > 0')`;
  });

  await check("vault.sust: transfer cannot pay more than the treasury holds", async () => {
    const all = await conn.getBalance(v.treasury);
    try {
      await call(alice, v, "pay", { to: dest, amount: all + 1 });
    } catch (e) {
      assert((await conn.getBalance(v.treasury)) === all, "treasury changed");
      return "rejected by the System program, treasury unchanged";
    }
    throw new Error("the transfer succeeded");
  });

  const al = await newVault(P.allowance, payer);
  const spendTo = Keypair.generate().publicKey;
  await check("allowance: state persists and the limit holds across calls", async () => {
    results.cu.allowanceSpend = await call(alice, al, "spend", { to: spendTo, amount: 900_000 });
    const st = (await vaultData(al)).state;
    assert(st.spent === 900_000n, `spent ${st.spent}`);
    assert(st.window_start > 0n, "window_start not set from now()");
    const out = await expectError(
      call(alice, al, "spend", { to: spendTo, amount: 100_001 }),
      requireAt(P.allowance, "require total <= LIMIT"),
      P.allowance.idl
    );
    await call(alice, al, "spend", { to: spendTo, amount: 100_000 });
    assert((await vaultData(al)).state.spent === 1_000_000n, "spent after the second call");
    assert((await conn.getBalance(spendTo)) === 1_000_000, "recipient balance");
    return `900,000 ok; +100,001 ${out}; +100,000 ok (exactly LIMIT)`;
  });

  await check("allowance: now() opens a new window when the old one is over", async () => {
    await expectError(
      call(alice, al, "spend", { to: spendTo, amount: 1 }),
      requireAt(P.allowance, "require total <= LIMIT"),
      P.allowance.idl
    );
    const start = (await vaultData(al)).state.window_start;
    // Wait until the validator's clock is past the end of the 45 s window.
    for (;;) {
      const now = await conn.getBlockTime(await conn.getSlot("confirmed"));
      if (BigInt(now) >= start + 47n) break;
      await new Promise((r) => setTimeout(r, 2000));
    }
    await call(alice, al, "spend", { to: spendTo, amount: 400_000 });
    const st = (await vaultData(al)).state;
    assert(st.spent === 400_000n, `spent ${st.spent}`);
    assert(st.window_start >= start + 45n, "window_start did not move");
    return "limit reached, then after the 45 s window: spent reset to 400,000";
  });

  await check("allowance: a bool in state switches a function off and on", async () => {
    await call(alice, al, "set_frozen", { frozen: true });
    assert((await vaultData(al)).state.frozen === true, "frozen not stored");
    const out = await expectError(
      call(alice, al, "spend", { to: spendTo, amount: 1_000 }),
      requireAt(P.allowance, "require !self.frozen"),
      P.allowance.idl
    );
    await call(alice, al, "set_frozen", { frozen: false });
    await call(alice, al, "spend", { to: spendTo, amount: 1_000 });
    return `frozen: ${out}; unfrozen: paid`;
  });

  await check("split: two transfers and two counters in one call", async () => {
    const sp = await newVault(P.split, payer);
    const [a, b] = [Keypair.generate().publicKey, Keypair.generate().publicKey];
    results.cu.splitPayout = await call(alice, sp, "payout", { first: a, second: b, amount: 10_000_001 });
    assert((await conn.getBalance(a)) === 7_000_000, `first got ${await conn.getBalance(a)}`);
    assert((await conn.getBalance(b)) === 3_000_001, `second got ${await conn.getBalance(b)}`);
    await call(alice, sp, "payout", { first: a, second: b, amount: 5_000_000 });
    const st = (await vaultData(sp)).state;
    assert(st.paid_out === 15_000_001n && st.payouts === 2n, `state ${st.paid_out}/${st.payouts}`);
    await expectError(
      call(alice, sp, "payout", { first: a, second: a, amount: 5_000_000 }),
      requireAt(P.split, "require first != second"),
      P.split.idl
    );
    const out = await expectError(
      call(alice, sp, "payout", { first: a, second: b, amount: 2 * LAMPORTS_PER_SOL }),
      requireAt(P.split, "require amount <= balance()"),
      P.split.idl
    );
    return `70/30 of 10,000,001 = 7,000,000 + 3,000,001; more than balance(): ${out}`;
  });

  await check("a function is called only with its own arguments", async () => {
    // Bytes that do not decode as the function's parameters are refused,
    // even though the signature over them is valid.
    const n = await vaultNonce(v);
    const data = Buffer.concat([sust.encodeCall(P.vault.idl, "pay", pay).data, Buffer.from([0])]);
    const bad = { data, addresses: [dest] };
    const hash = sust.callHash(data);
    const u = await upload(alice, v, hash, sust.signCall(v.secretKey, sust.callMessage(v.prog.id, v.vault, n, hash)));
    const out = await expectError(
      send([sust.verifyIx(v.prog.id, alice.publicKey, u.session, v.vault, sust.STAGES), execIx(alice, v, bad)], [alice], 1_400_000),
      "BadArguments"
    );
    await closeSession(alice, v);
    return `one byte too many: ${out}`;
  });

  // ---------- 4b. One-step calls and SPL tokens ----------
  console.log("\n[4b] sendCall and SPL tokens");
  const cuOf = async (sig) =>
    (await conn.getTransaction(sig, { commitment: "confirmed", maxSupportedTransactionVersion: 0 })).meta.computeUnitsConsumed;
  const tokenIx = (keys, data) => ({ programId: sust.TOKEN_PROGRAM, keys, data: Buffer.from(data) });
  const meta = (pubkey, isSigner, isWritable) => ({ pubkey, isSigner, isWritable });
  const u64 = (n) => {
    const b = Buffer.alloc(8);
    b.writeBigUInt64LE(BigInt(n));
    return b;
  };
  const tokens = async (account) => sust.tokenAmount((await conn.getAccountInfo(account)).data);
  results.call = {};

  await check("sendCall: one function call does the whole sequence, in fewer transactions", async () => {
    const to = Keypair.generate().publicKey;
    const pv = await newVault(P.vault, payer);
    const r = await sust.sendCall(conn, alice, { programId: P.vault.id, idl: P.vault.idl, keys: pv, fn: "pay", args: { to, amount } });
    assert((await conn.getBalance(to)) === amount, "payment");
    assert((await conn.getAccountInfo(sessionOf(pv, alice))) === null, "session not closed");
    results.call.vaultPay = { transactions: r.transactions, ms: r.ms, lastCu: await cuOf(r.signatures.at(-1)) };
    return `pay of vault.sust: ${r.transactions} transactions, ${r.ms} ms, last one ${results.call.vaultPay.lastCu} CU`;
  });

  // A mint, the treasury's token account (the reserve), and two other token accounts.
  const tv = await newVault(P.token, payer, { fund: 0 });
  const tcall = (fn, args) => sust.sendCall(conn, alice, { programId: P.token.id, idl: P.token.idl, keys: tv, fn, args });
  const mint = Keypair.generate();
  const reserve = sust.associatedTokenAddress(tv.treasury, mint.publicKey);
  const friend = Keypair.generate().publicKey;
  const friendAcct = sust.associatedTokenAddress(friend, mint.publicKey);
  const aliceAcct = sust.associatedTokenAddress(alice.publicKey, mint.publicKey);
  await send(
    [
      SystemProgram.createAccount({
        fromPubkey: payer.publicKey,
        newAccountPubkey: mint.publicKey,
        lamports: await conn.getMinimumBalanceForRentExemption(82),
        space: 82,
        programId: sust.TOKEN_PROGRAM,
      }),
      // InitializeMint2: 6 decimals, payer mints, nobody freezes
      tokenIx([meta(mint.publicKey, false, true)], Buffer.concat([Buffer.from([20, 6]), payer.publicKey.toBuffer(), Buffer.from([0])])),
      sust.createAssociatedTokenIx(payer.publicKey, tv.treasury, mint.publicKey),
      sust.createAssociatedTokenIx(payer.publicKey, friend, mint.publicKey),
      sust.createAssociatedTokenIx(payer.publicKey, alice.publicKey, mint.publicKey),
    ],
    [payer, mint]
  );
  const mintTo = (dest, n) =>
    tokenIx([meta(mint.publicKey, false, true), meta(dest, false, true), meta(payer.publicKey, true, false)], Buffer.concat([Buffer.from([7]), u64(n)]));
  await send([mintTo(reserve, 1_000_000), mintTo(aliceAcct, 50)], [payer]);

  await check("tokens: transfer_token pays from the treasury's token account", async () => {
    const c = await tcall("configure", { reserve, limit: 700_000 });
    const r = await tcall("pay", { to: friendAcct, amount: 400_000 });
    assert((await tokens(friendAcct)) === 400_000n, `friend holds ${await tokens(friendAcct)}`);
    assert((await tokens(reserve)) === 600_000n, `reserve holds ${await tokens(reserve)}`);
    assert((await vaultData(tv)).state.spent === 400_000n, "spent");
    results.call.tokenConfigure = { transactions: c.transactions, ms: c.ms };
    results.call.tokenPay = { transactions: r.transactions, ms: r.ms, lastCu: await cuOf(r.signatures.at(-1)) };
    results.cu.tokenPay = results.call.tokenPay.lastCu;
    return `400,000 of 1,000,000 moved by the SPL Token program; ${r.transactions} transactions, last one ${results.cu.tokenPay} CU`;
  });

  await check("tokens: token_balance and the limit are checked on chain", async () => {
    const tooMuch = await expectError(
      tcall("pay", { to: friendAcct, amount: 600_001 }),
      requireAt(P.token, "require amount <= token_balance(self.reserve)"),
      P.token.idl
    );
    const overLimit = await expectError(
      tcall("pay", { to: friendAcct, amount: 300_001 }),
      requireAt(P.token, "require total <= self.limit"),
      P.token.idl
    );
    await tcall("pay", { to: friendAcct, amount: 300_000 });
    await tcall("look", { account: reserve });
    assert((await vaultData(tv)).state.seen === 300_000n, "token_balance read");
    assert((await tokens(friendAcct)) === 700_000n, "friend total");
    return `600,001 of 600,000 held: ${tooMuch}; over the limit: ${overLimit}; token_balance reads 300,000`;
  });

  await check("tokens: a token account the treasury does not own cannot be moved", async () => {
    const out = await expectError(tcall("move_from", { from: aliceAcct, to: friendAcct, amount: 1 }), "token:0x4", P.token.idl);
    assert((await tokens(aliceAcct)) === 50n, "alice's tokens moved");
    return `refused by the SPL Token program (${out}, owner does not match)`;
  });

  await check("tokens: an account that is not a token account is refused", async () => {
    const out = await expectError(tcall("look", { account: Keypair.generate().publicKey }), "NotTokenAccount", P.token.idl);
    const out2 = await expectError(tcall("move_from", { from: reserve, to: friend, amount: 1 }), "NotTokenAccount", P.token.idl);
    return `token_balance: ${out}; transfer_token to a wallet address: ${out2}`;
  });

  await check("tokens: sweep moves the whole balance", async () => {
    await tcall("sweep", { to: friendAcct });
    assert((await tokens(reserve)) === 0n, "reserve not empty");
    assert((await tokens(friendAcct)) === 1_000_000n, "friend total");
    return "reserve 300,000 -> 0, recipient holds all 1,000,000";
  });

  // ---------- 5. Differential: compiled code against a reference ----------
  console.log(`\n[5] language differential, ${LANG_CASES} cases, ${CONCURRENCY} at a time`);
  const U64 = (1n << 64n) - 1n;
  const edge = [0n, 1n, 2n, 3n, 1n << 32n, (1n << 32n) - 1n, 1n << 63n, U64 - 1n, U64];
  const randU64 = () => {
    const r = crypto.randomInt(10);
    if (r < 4) return edge[crypto.randomInt(edge.length)];
    if (r < 7) return BigInt(crypto.randomInt(1000));
    return crypto.randomBytes(8).readBigUInt64LE() >> BigInt(crypto.randomInt(64));
  };

  /** What tests/checks.sust must do, written independently of the compiler. */
  function reference(fn, a, state) {
    const next = { ...state };
    if (fn === "math") {
      if (a.a + a.b > U64) return { error: "Overflow" };
      if (a.a < a.b) return { error: "Overflow" };
      if (a.a * a.b > U64) return { error: "Overflow" };
      if (a.b === 0n) return { error: "DivideByZero" };
      Object.assign(next, { sum: a.a + a.b, diff: a.a - a.b, prod: a.a * a.b, quot: a.a / a.b, rem: a.a % a.b });
    } else if (fn === "logic") {
      next.branch = a.a < a.b && a.c ? 1n : a.a === a.b || !a.c ? 2n : 3n;
      next.hit = a.a >= a.b !== a.c;
      next.last = a.who.toBase58();
    } else {
      next.branch = a.b !== 0n && a.a / a.b >= 2n ? 10n : 20n;
    }
    return { state: next };
  }
  const plain = (st) => ({ ...st, last: st.last.toBase58() });
  const same = (x, y) => Object.keys(x).every((k) => x[k] === y[k]);

  const lang = { cases: 0, succeeded: 0, overflow: 0, divideByZero: 0, differences: 0 };
  let nextLang = 0;
  async function langWorker() {
    const who = await newFunded(2);
    const cv = await newVault(P.checks, payer, { fund: 0 });
    while (nextLang < LANG_CASES) {
      const i = nextLang++;
      const fn = ["math", "logic", "short"][i % 3];
      const args = { a: randU64(), b: randU64() };
      if (fn === "math" && i % 2) {
        // Mostly small values, so that many cases pass every operation.
        args.b = BigInt(1 + crypto.randomInt(1000));
        args.a = args.b + BigInt(crypto.randomInt(1_000_000));
      } else if (fn === "math" && crypto.randomInt(3) === 0) {
        // Division by zero is only reached when nothing before it overflows.
        args.b = 0n;
      }
      if (fn === "logic") Object.assign(args, { c: crypto.randomInt(2) === 1, who: Keypair.generate().publicKey });

      const before = plain((await vaultData(cv)).state);
      const want = reference(fn, args, before);
      let got;
      try {
        await call(who, cv, fn, args);
        got = { state: plain((await vaultData(cv)).state) };
      } catch (e) {
        got = { error: sust.errorName(e, P.checks.idl) ?? String(e.message), state: plain((await vaultData(cv)).state) };
      }

      lang.cases++;
      const agree = want.error ? got.error === want.error && same(before, got.state) : !got.error && same(want.state, got.state);
      if (want.error === "Overflow") lang.overflow++;
      else if (want.error === "DivideByZero") lang.divideByZero++;
      else lang.succeeded++;
      if (!agree) {
        lang.differences++;
        const show = (o) => JSON.stringify(o, (_, x) => (typeof x === "bigint" ? x.toString() : x));
        console.log(`  DIFFERENCE case ${i}: ${fn}(${show(args)}) want=${show(want)} got=${show(got)}`);
      }
    }
  }
  await Promise.all(Array.from({ length: CONCURRENCY }, langWorker));
  results.language = lang;
  console.log(
    `  cases=${lang.cases} ran=${lang.succeeded} overflow=${lang.overflow} divide-by-zero=${lang.divideByZero} differences=${lang.differences}`
  );

  // ---------- 6. Differential: the on-chain verifier against noble ----------
  console.log(`\n[6] verifier differential, ${DIFF_CASES} cases, ${CONCURRENCY} at a time`);
  const dv = await newVault(P.vault, payer, { fund: 0 });
  let next = 0;
  const diff = { cases: 0, accepted: 0, rejected: 0, differences: 0 };
  async function worker() {
    const who = await newFunded(1);
    while (next < DIFF_CASES) {
      const i = next++;
      const args = { to: Keypair.generate().publicKey, amount: 1 + crypto.randomInt(1_000_000) };
      const s = signed(dv, 0n, "pay", args);
      let sig = s.sig;
      const kind = i % 4;
      if (kind === 1) sig = flipRandomBit(sig);
      if (kind === 2) sig = signed(dv, 1n, "pay", args).sig;
      if (kind === 3) sig = sust.signCall(sust.keygen().secretKey, s.message);
      const expected = sust.verifyCall(dv.publicKey, s.message, sig);

      await upload(who, dv, s.hash, sig);
      const r = await runVerify(who, dv, stagesPerTx);
      await closeSession(who, dv);

      const onChain = r.status === "verified";
      diff.cases++;
      onChain ? diff.accepted++ : diff.rejected++;
      if (onChain !== expected) {
        diff.differences++;
        console.log(`  DIFFERENCE case ${i}: chain=${r.status} noble=${expected} sig=${sig.toString("hex")}`);
      }
    }
  }
  await Promise.all(Array.from({ length: CONCURRENCY }, worker));
  results.differential = diff;
  console.log(`  cases=${diff.cases} accepted=${diff.accepted} rejected=${diff.rejected} differences=${diff.differences}`);

  const failed = results.checks.filter((c) => !c.pass).length;
  results.summary = { checks: results.checks.length, failed };
  fs.writeFileSync(new URL("./e2e-results.json", import.meta.url), JSON.stringify(results, null, 2));
  console.log(
    `\n${results.checks.length - failed}/${results.checks.length} checks passed, ` +
      `${lang.differences} language differences, ${diff.differences} verifier differences`
  );
  process.exit(failed || diff.differences || lang.differences ? 1 : 0);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
