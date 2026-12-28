// node --test js/keys.test.js. Ephemeral keys, in-memory CLI files and local transaction signing only.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { createHash } from "node:crypto";
import { Connection, Keypair, PublicKey } from "@solana/web3.js";
import { slh_dsa_sha2_128s as slh } from "@noble/post-quantum/slh-dsa.js";
import { ml_dsa65 as ml } from "@noble/post-quantum/ml-dsa.js";
import * as sdk from "./sdk.js";

const programId = Keypair.generate().publicKey;
const payer = Keypair.generate();
const ed = Keypair.generate();
const mint = Keypair.generate().publicKey;
const hex = (s) => Buffer.from(s, "hex");
const sha256 = (...parts) => createHash("sha256").update(Buffer.concat(parts)).digest();
const pair = sdk.keygen();
const legacy = { publicKey: pair.publicKey.toString("hex"), secretKey: pair.secretKey.toString("hex") };
const from = sdk.parseVaultKey(legacy).config;
const hybrid = sdk.generateVaultKey({ algorithm: sdk.HYBRID, ed25519: ed.publicKey.toBase58() });
const parsed = sdk.parseVaultKey(hybrid);
const to = parsed.config;
const address = { name: "to", type: "address" };
const pay = { name: "pay", selector: 0, params: [address, { name: "amount", type: "u64" }] };
const vaultIdl = { name: "Vault", tokens: false, functions: [pay], state: [], stateLen: 0 };
const tokenIdl = {
  name: "TokenVault", tokens: true, stateLen: 56,
  state: [
    { name: "reserve", type: "address", offset: 0 },
    { name: "limit", type: "u64", offset: 32 },
    { name: "window_start", type: "u64", offset: 40 },
    { name: "spent", type: "u64", offset: 48 },
  ],
  functions: [
    { name: "configure", selector: 0, params: [{ name: "reserve", type: "address" }, { name: "limit", type: "u64" }] },
    { ...pay, selector: 1 },
    { name: "sweep", selector: 2, params: [address] },
  ],
};
const amount = "9007199254740993";
const sol = { programId, from, to, idl: vaultIdl, amount };
const spl = { programId, from, to, idl: tokenIdl, mint, limit: "350000" };

function account(config) {
  const data = Buffer.alloc(76);
  data[0] = 1;
  data[3] = Number(config.algorithm === sdk.HYBRID);
  hex(config.publicKey).copy(data, 4);
  if (data[3]) ed.publicKey.toBuffer().copy(data, 36);
  data.writeBigUInt64LE(42n, 68);
  return { data, owner: programId, executable: false };
}

test("legacy keys and typed configs produce the runtime's SHA-256, PDA and InitVault bytes", () => {
  assert.deepEqual(sdk.parseVaultKey(legacy).publicKey, pair.publicKey);
  assert.equal(sdk.parseVaultKey({ publicKey: legacy.publicKey }).secretKey, null);
  for (const config of [from, to]) {
    const flag = config.algorithm === sdk.HYBRID;
    const key = hex(config.publicKey);
    const edPk = flag ? ed.publicKey.toBuffer() : Buffer.alloc(32);
    const bytes = Buffer.concat([key, Buffer.from([+flag]), edPk]);
    const hash = sha256(bytes);
    const [vault] = PublicKey.findProgramAddressSync([Buffer.from("vault"), hash], programId);
    const v = sdk.describeVault(programId, config);
    assert.deepEqual(v.vault, vault);
    assert.equal(v.configHash, hash.toString("hex"));
    assert.deepEqual(sdk.vaultAddress(programId, key, flag, edPk), vault);
    const init = sdk.initConfiguredVaultIx(programId, payer.publicKey, config);
    assert.deepEqual(init, sdk.initVaultIx(programId, payer.publicKey, key, flag, edPk));
    assert.deepEqual(init.data, Buffer.concat([Buffer.from([0]), bytes]));
    assert.deepEqual(init.keys[1].pubkey, vault);
    assert.equal(sdk.decodeConfiguredVault(programId, config, account(config), vaultIdl).nonce, 42n);
  }
});

test("reject mismatched keys, invalid modes, wrong owner and noncanonical vault headers", () => {
  for (const invalid of [
    { ...legacy, publicKey: legacy.publicKey + "xx" }, { ...legacy, algorithm: "unknown" },
    { ...legacy, hybrid: true }, { ...from, ed25519: to.ed25519 }, { ...to, ed25519: undefined },
    { ...to, ed25519: PublicKey.default.toBase58() }, { ...to, ed25519: sdk.describeVault(programId, to).vault.toBase58() },
    { ...hybrid, publicKey: from.publicKey }, { ...legacy, secretKey: "ab" },
  ]) assert.throws(() => sdk.parseVaultKey(invalid));
  assert.throws(() => sdk.describeVault(programId, hybrid)); // private input
  assert.throws(() => sdk.decodeConfiguredVault(programId, to, { ...account(to), owner: mint }), /owner/);
  assert.throws(() => sdk.decodeConfiguredVault(programId, to, account(from)), /config/);
  const info = account(from);
  info.data[3] = 2;
  assert.throws(() => sdk.decodeConfiguredVault(programId, from, info), /config/);
});

test("sendCall checks hybrid signers and config before any RPC or SLH signing", async () => {
  const opts = { programId, keys: parsed, idl: vaultIdl, fn: "pay" };
  await assert.rejects(sdk.sendCall({}, payer, opts), /hybrid Ed25519/);
  await assert.rejects(sdk.sendCall({}, payer, { ...opts, hybridSigner: payer }), /hybrid Ed25519/);
  await assert.rejects(sdk.sendCall({}, payer, { ...opts, hybrid: false }), /mix/);
  await assert.rejects(sdk.sendCall({}, payer, { ...opts, keys: pair, config: to }), /SLH-DSA signer/);
  await assert.rejects(sdk.sendCall({}, payer, { ...opts, keys: pair, hybridSigner: ed }), /requires a hybrid/);
});

test("native and hybrid calls interoperate with noble and web3: only Execute needs a cosigner", async () => {
  const args = { amount, to: mint };
  for (const [authority, config, options] of [
    [payer, from, { keys: pair }],
    [payer, to, { keys: parsed, hybridSigner: ed }],
    [ed, to, { keys: { publicKey: parsed.publicKey, sign: async (m) => sdk.signCall(parsed.secretKey, m) },
      hybrid: true, edPk: ed.publicKey.toBuffer() }],
  ]) {
    const { vault } = sdk.describeVault(programId, config);
    const transactions = [];
    const connection = {
      async getAccountInfo(address) { return address.equals(vault) ? account(config) : null; },
      async sendTransaction(tx, signers) {
        tx.recentBlockhash = PublicKey.default.toBase58();
        tx.feePayer = authority.publicKey;
        tx.sign(...signers);
        assert.ok(tx.verifySignatures());
        assert.ok(tx.serialize().length <= 1232);
        transactions.push(tx);
        return "mock";
      },
      async confirmTransaction() { return { value: { err: null } }; },
    };
    const result = await sdk.sendCall(connection, authority, { programId, idl: vaultIdl, fn: "pay", args, ...options });
    assert.equal(result.nonce, 42n);
    assert.equal(result.transactions, transactions.length);
    assert.ok(transactions.slice(0, -1).every((tx) => tx.signatures.length === 1));
    const last = transactions.at(-1);
    assert.equal(last.signatures.length, options.hybridSigner ? 2 : 1);
    const execute = last.instructions.at(-1);
    assert.equal(execute.data[0], 4);
    if (config === to) assert.ok(execute.keys.some((k) => k.isSigner && k.pubkey.equals(ed.publicKey)));
    const signature = Buffer.concat(transactions.flatMap((tx) => tx.instructions)
      .filter((ix) => ix.programId.equals(programId) && ix.data[0] === 2).map((ix) => ix.data.subarray(3)));
    const nonce = Buffer.alloc(8);
    nonce.writeBigUInt64LE(42n);
    const message = sha256(Buffer.from("SUST-V1/call"), programId.toBuffer(), vault.toBuffer(), nonce, sha256(execute.data.subarray(1)));
    assert.equal(signature.length, 7856);
    assert.ok(slh.verify(signature, message, hex(config.publicKey), { context: Buffer.from("sust-v1") }));
    assert.equal(sdk.verifyCall(hex(config.publicKey), Buffer.alloc(32), signature), false);
  }
});

test("SOL migration: old pay targets the new treasury, not the new vault", () => {
  const plan = sdk.planMigration(sol);
  assert.ok(sdk.verifyMigrationPlan(JSON.parse(JSON.stringify(plan)), sol));
  assert.notEqual(plan.source.vault, plan.destination.vault);
  assert.notEqual(plan.source.treasury, plan.destination.treasury);
  assert.deepEqual(plan.steps.map((s) => s.action), ["export-vault", "init", "call"]);
  const call = plan.steps[2];
  assert.equal(call.vault, plan.source.vault);
  assert.equal(call.fn, "pay");
  assert.deepEqual(call.args, { to: plan.destination.treasury, amount });
  assert.equal(hex(call.callData).readBigUInt64LE(33), BigInt(amount));
  assert.equal(call.callHash, sha256(hex(call.callData)).toString("hex"));
  assert.equal(sdk.verifyMigrationPlan(plan, { ...sol, amount: "10" }), false);
  call.args.to = plan.destination.vault;
  assert.equal(sdk.verifyMigrationPlan(plan, sol), false);
});

test("TokenVault migration: create the new ATA, configure under new keys, sweep under old keys", () => {
  const plan = sdk.planMigration(spl);
  assert.ok(sdk.verifyMigrationPlan(plan, spl));
  const ata = sdk.associatedTokenAddress(new PublicKey(plan.destination.treasury), mint).toBase58();
  const [, , create, configure, sweep] = plan.steps;
  assert.equal(create.account, ata);
  assert.equal(configure.vault, plan.destination.vault);
  assert.deepEqual(configure.args, { reserve: ata, limit: spl.limit });
  assert.equal(sweep.vault, plan.source.vault);
  assert.equal(sweep.fn, "sweep");
  assert.deepEqual(sweep.args, { to: ata });
  assert.equal(sweep.callData, "02" + new PublicKey(ata).toBuffer().toString("hex"));
  assert.equal(sdk.verifyMigrationPlan(plan, { ...spl, mint: programId }), false);
  assert.doesNotMatch(JSON.stringify(plan), /secretKey/);
});

test("migration refuses unsupported contracts, wrong ABI, same vault and ambiguous amounts", () => {
  for (const opts of [
    { ...sol, to: from }, { ...sol, amount: "0" }, { ...sol, amount: 2 ** 53 }, { ...sol, amount: 2n ** 64n },
    { ...sol, idl: { ...vaultIdl, name: "Split" } }, { ...sol, idl: { ...vaultIdl, functions: [{ ...pay, selector: 1 }] } },
    { ...spl, amount: 1 }, { ...spl, limit: undefined }, { ...spl, mint: undefined }, { ...spl, to: hybrid },
  ]) assert.throws(() => sdk.planMigration(opts));
});

test("detached file signatures require both noble algorithms, bound to the trusted pair and exact bytes", () => {
  const file = sdk.offlineKeygen();
  const trusted = sdk.offlinePublic(file);
  const bytes = Buffer.from("plan\n");
  const signed = sdk.signOffline(file, bytes);
  assert.ok(sdk.verifyOffline(trusted, bytes, signed));
  const data = Buffer.concat([hex(trusted.publicKeys.slh), hex(trusted.publicKeys.ml), bytes]);
  for (const [name, alg] of [["slh", slh], ["ml", ml]]) {
    assert.ok(alg.verify(hex(signed.signatures[name]), data, hex(trusted.publicKeys[name]), { context: Buffer.from(sdk.OFFLINE) }));
    const bad = structuredClone(signed);
    bad.signatures[name] = "00".repeat(alg.lengths.signature);
    assert.equal(sdk.verifyOffline(trusted, bytes, bad), false);
    delete bad.signatures[name];
    assert.equal(sdk.verifyOffline(trusted, bytes, bad), false);
  }
  assert.equal(sdk.verifyOffline(trusted, Buffer.from("plan"), signed), false);
  assert.equal(sdk.verifyOffline(trusted, bytes, { ...signed, algorithm: sdk.SLH }), false);
  assert.throws(() => sdk.parseVaultKey(trusted));
  assert.throws(() => sdk.describeVault(programId, trusted));
});

test("CLI round-trip uses public configs, exclusive files and no real wallet, RPC or disk writes", async (t) => {
  const files = new Map([["idl", JSON.stringify(vaultIdl)]]);
  const cliSource = fs.readFileSync(new URL("./cli.js", import.meta.url));
  const logs = [];
  t.mock.method(console, "log", (s) => logs.push(s));
  t.mock.method(fs, "existsSync", (path) => files.has(path));
  t.mock.method(fs, "readFileSync", (path, encoding) => {
    // Node's synchronous ESM loader also uses fs.readFileSync.
    if (String(path).includes("cli.js")) return cliSource;
    assert.ok(files.has(path));
    return encoding ? files.get(path) : Buffer.from(files.get(path));
  });
  t.mock.method(fs, "writeFileSync", (path, data, opts) => {
    assert.deepEqual(opts, { flag: "wx", mode: 0o600 });
    assert.ok(!files.has(path));
    files.set(path, data);
  });
  t.mock.method(Connection.prototype, "getAccountInfoAndContext", async () => ({
    context: { slot: 123 }, value: account(JSON.parse(files.get("old"))),
  }));
  const argv = process.argv;
  t.after(() => { process.argv = argv; });
  let run = 0;
  const cli = async (...args) => {
    process.argv = [process.execPath, "cli.js", ...args];
    await import(`./cli.js?test=${++run}`);
  };
  await cli("keygen", "--out", "a");
  await cli("keygen", "--out", "b", "--algorithm", sdk.HYBRID, "--ed25519", to.ed25519);
  await cli("export-key", "--key", "a", "--out", "old");
  await cli("export-key", "--key", "b", "--out", "new");
  assert.deepEqual(Object.keys(JSON.parse(files.get("a"))), ["publicKey", "secretKey"]);
  assert.equal(JSON.parse(files.get("new")).ed25519, to.ed25519);
  const program = ["--program", programId.toBase58(), "--idl", "idl"];
  await cli("export-vault", ...program, "--key", "old", "--out", "snapshot");
  assert.equal(JSON.parse(files.get("snapshot")).nonce, "42");
  const args = [...program, "--from", "old", "--to", "new", "--amount", amount];
  await cli("migration-plan", ...args, "--out", "plan");
  await cli("verify-migration", ...args, "--plan", "plan");
  await cli("offline-keygen", "--out", "private");
  await cli("export-key", "--key", "private", "--out", "public");
  await cli("offline-sign", "--key", "private", "--input", "plan", "--out", "sig");
  await cli("offline-verify", "--key", "public", "--input", "plan", "--signature", "sig");
  for (const name of ["old", "new", "plan", "snapshot", "public", "sig"]) assert.doesNotMatch(files.get(name), /secretKey/);
  assert.ok(logs.includes("both offline signatures verified"));
  assert.ok(!logs.join("\n").includes(JSON.parse(files.get("a")).secretKey));
});
