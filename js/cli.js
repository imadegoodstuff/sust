#!/usr/bin/env node
// sust: use a deployed Sust program from the command line.
//
//   node cli.js keygen --out key.json [--algorithm slh-dsa-sha2-128s+ed25519 --ed25519 ADDRESS]
//   node cli.js export-key --key key.json --out public.json
//   node cli.js export-vault --program ID --idl program.json --key public.json --out state.json
//   node cli.js migration-plan --program ID --idl program.json --from old.json --to new.json --amount LAMPORTS --out plan.json
//   node cli.js verify-migration --program ID --idl program.json --from old.json --to new.json --amount LAMPORTS --plan plan.json
//   For TokenVault use --mint MINT --limit UNITS instead of --amount. See KEYS.md.
//   node cli.js offline-keygen --out offline.json
//   node cli.js offline-sign --key offline.json --input FILE --out signature.json
//   node cli.js offline-verify --key public.json --input FILE --signature signature.json
//   node cli.js init   --program ID --key key.json
//   node cli.js call   --program ID --idl program.json --key key.json [--hybrid-signer FILE] FN [name=value ...]
//   node cli.js show   --program ID --idl program.json --key key.json
//   node cli.js token-account --program ID --key key.json --mint MINT
//   node cli.js verify-build  --program ID --so program.so
//
// Common options:
//   --url    localhost (default), devnet, testnet, mainnet or an RPC URL
//   --payer  keypair file that pays the fees (default ~/.config/solana/id.json)
//
// `call` signs with the key in the file, on this machine, and sends the whole
// sequence. The key file holds the vault's secret key: keep it offline for
// anything that matters and sign there instead (sust_call_message / sust_sign).

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createHash } from "node:crypto";
import { Connection, Keypair, LAMPORTS_PER_SOL, PublicKey, Transaction, sendAndConfirmTransaction } from "@solana/web3.js";
import * as sust from "./sdk.js";

const CLUSTERS = {
  localhost: "http://127.0.0.1:8899",
  devnet: "https://api.devnet.solana.com",
  testnet: "https://api.testnet.solana.com",
  mainnet: "https://api.mainnet-beta.solana.com",
};
const UPGRADEABLE_LOADER = "BPFLoaderUpgradeab1e11111111111111111111111";

function fail(msg) {
  console.error(`sust: ${msg}`);
  process.exit(1);
}

/** `--name value` options and everything else, in order. */
function parse(argv) {
  const opts = Object.create(null);
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith("--")) {
      if (i + 1 >= argv.length || argv[i + 1].startsWith("--")) fail(`${argv[i]} needs a value`);
      if (Object.hasOwn(opts, argv[i].slice(2))) fail(`duplicate option ${argv[i]}`);
      opts[argv[i].slice(2)] = argv[++i];
    } else {
      rest.push(argv[i]);
    }
  }
  return { opts, rest };
}

const { opts, rest } = parse(process.argv.slice(3));
const command = process.argv[2];

function need(name) {
  if (!opts[name]) fail(`${command} needs --${name}`);
  return opts[name];
}
const connection = () => new Connection(CLUSTERS[opts.url ?? "localhost"] ?? opts.url, "confirmed");
const programId = () => new PublicKey(need("program"));
function readJson(file) {
  const text = fs.readFileSync(file, "utf8");
  try {
    return JSON.parse(text);
  } catch {
    fail(`invalid JSON in ${file}`); // JSON.parse errors can include key material.
  }
}
const idl = () => readJson(need("idl"));
const keys = () => sust.parseVaultKey(readJson(need("key")));
function writeJson(data) {
  const out = need("out");
  const text = JSON.stringify(data, (_, v) => typeof v === "bigint" ? v.toString() : v, 2);
  fs.writeFileSync(out, text + "\n", { flag: "wx", mode: 0o600 });
  console.log(`written to ${out}`);
}
function signer(file) {
  const bytes = readJson(file);
  if (!Array.isArray(bytes) || bytes.length !== 64 || !bytes.every((x) => Number.isInteger(x) && x >= 0 && x <= 255)) {
    fail(`invalid Solana keypair in ${file}`);
  }
  return Keypair.fromSecretKey(Uint8Array.from(bytes));
}
function payer() {
  const file = opts.payer ?? path.join(os.homedir(), ".config", "solana", "id.json");
  if (!fs.existsSync(file)) fail(`no fee payer at ${file}: use --payer or run solana-keygen new`);
  return signer(file);
}

function migrationOptions() {
  return {
    programId: programId(), idl: idl(), from: readJson(need("from")), to: readJson(need("to")),
    amount: opts.amount, limit: opts.limit, mint: opts.mint === undefined ? undefined : new PublicKey(opts.mint),
  };
}

/** A command-line value as the type the function expects. */
function value(type, text, name) {
  if (type === "u64") {
    if (!/^[0-9][0-9_]*$/.test(text)) fail(`${name} must be a number, got '${text}'`);
    return BigInt(text.replaceAll("_", ""));
  }
  if (type === "bool") {
    if (text !== "true" && text !== "false") fail(`${name} must be true or false, got '${text}'`);
    return text === "true";
  }
  try {
    return new PublicKey(text);
  } catch {
    fail(`${name} must be an address, got '${text}'`);
  }
}

const show = (v) => (typeof v === "bigint" ? v.toString() : v instanceof PublicKey ? v.toBase58() : v);

const commands = {
  async keygen() {
    const out = need("out");
    if (fs.existsSync(out)) fail(`${out} exists; a key is never overwritten`);
    const options = { algorithm: opts.algorithm ?? sust.SLH };
    if (opts.ed25519 !== undefined) options.ed25519 = opts.ed25519;
    const k = sust.generateVaultKey(options);
    // Preserve the exact two-field file shape for existing keygen users.
    if (!opts.algorithm) delete k.algorithm;
    console.log(`public key ${k.publicKey}`);
    writeJson(k);
  },

  async "export-key"() {
    const k = readJson(need("key"));
    writeJson(k.algorithm === sust.OFFLINE ? sust.offlinePublic(k) : sust.parseVaultKey(k).config);
  },

  async "export-vault"() {
    const [id, iface, k] = [programId(), idl(), keys()];
    const description = sust.describeVault(id, k.config);
    const { context, value } = await connection().getAccountInfoAndContext(description.vault);
    if (!value) fail(`vault ${description.vault} does not exist`);
    const { nonce, state } = sust.decodeConfiguredVault(id, k.config, value, iface);
    writeJson({ programId: id, contract: iface.name, slot: context.slot, ...description, nonce, state });
  },

  async "migration-plan"() {
    writeJson(sust.planMigration(migrationOptions()));
  },

  async "verify-migration"() {
    if (!sust.verifyMigrationPlan(readJson(need("plan")), migrationOptions())) fail("migration plan mismatch");
    console.log("migration plan matches the supplied public configs, program, ABI and arguments");
  },

  async "offline-keygen"() {
    writeJson(sust.offlineKeygen());
  },

  async "offline-sign"() {
    writeJson(sust.signOffline(readJson(need("key")), fs.readFileSync(need("input"))));
  },

  async "offline-verify"() {
    if (!sust.verifyOffline(readJson(need("key")), fs.readFileSync(need("input")), readJson(need("signature")))) {
      fail("invalid offline signature");
    }
    console.log("both offline signatures verified");
  },

  async init() {
    const [conn, id, k, p] = [connection(), programId(), keys(), payer()];
    const { vault } = sust.describeVault(id, k.config);
    const info = await conn.getAccountInfo(vault);
    if (info) {
      sust.decodeConfiguredVault(id, k.config, info);
      console.log(`vault ${vault.toBase58()} already exists`);
    } else {
      const sig = await sendAndConfirmTransaction(conn, new Transaction().add(sust.initConfiguredVaultIx(id, p.publicKey, k.config)), [p]);
      console.log(`vault    ${vault.toBase58()}\ncreated  ${sig}`);
    }
    console.log(`treasury ${sust.treasuryAddress(id, vault).toBase58()}   (send SOL here)`);
  },

  async call() {
    const [conn, id, k, p, iface] = [connection(), programId(), keys(), payer(), idl()];
    if (!k.secretKey) fail("the key file has no secret key");
    const [fn, ...pairs] = rest;
    const def = iface.functions.find((f) => f.name === fn);
    if (!def) fail(`${iface.name} has no guarded fn '${fn ?? ""}' (it has: ${iface.functions.map((f) => f.name).join(", ")})`);
    const args = {};
    for (const pair of pairs) {
      const at = pair.indexOf("=");
      const name = at < 0 ? pair : pair.slice(0, at);
      const param = def.params.find((q) => q.name === name);
      if (at < 0 || !param) fail(`${fn} takes: ${def.params.map((q) => `${q.name}=<${q.type}>`).join(" ") || "no arguments"}`);
      args[name] = value(param.type, pair.slice(at + 1), name);
    }
    try {
      const r = await sust.sendCall(conn, p, {
        programId: id,
        idl: iface,
        keys: k,
        hybridSigner: opts["hybrid-signer"] ? signer(opts["hybrid-signer"]) : null,
        fn,
        args,
        onProgress: (done, total) => process.stderr.write(`\r  transaction ${done}/${total}`),
      });
      process.stderr.write("\n");
      console.log(`${fn} ran at nonce ${r.nonce}: ${r.transactions} transactions, ${(r.ms / 1000).toFixed(1)} s`);
      console.log(r.signatures.at(-1));
    } catch (e) {
      process.stderr.write("\n");
      const name = sust.errorName(e, iface);
      if (name?.startsWith("require:")) {
        const line = Number(name.slice(8));
        fail(`${fn} stopped at the require on line ${line} of the program; nothing changed`);
      }
      fail(name ? `${fn} failed: ${name}; nothing changed` : String(e.message ?? e));
    }
  },

  async show() {
    const [conn, id, k] = [connection(), programId(), keys()];
    const iface = opts.idl ? idl() : null;
    const { vault, treasury } = sust.describeVault(id, k.config);
    const info = await conn.getAccountInfo(vault);
    if (!info) fail(`vault ${vault.toBase58()} does not exist: run init`);
    const v = sust.decodeConfiguredVault(id, k.config, info, iface);
    console.log(`vault    ${vault.toBase58()}`);
    console.log(`treasury ${treasury.toBase58()}   ${(await conn.getBalance(treasury)) / LAMPORTS_PER_SOL} SOL`);
    console.log(`nonce    ${v.nonce}`);
    for (const [name, x] of Object.entries(v.state ?? {})) console.log(`self.${name} = ${show(x)}`);
  },

  // The treasury's token account for a mint: what transfer_token pays from.
  async "token-account"() {
    const [conn, id, k, p] = [connection(), programId(), keys(), payer()];
    const mint = new PublicKey(need("mint"));
    const { treasury } = sust.describeVault(id, k.config);
    const account = sust.associatedTokenAddress(treasury, mint);
    if (!(await conn.getAccountInfo(account))) {
      await sendAndConfirmTransaction(conn, new Transaction().add(sust.createAssociatedTokenIx(p.publicKey, treasury, mint)), [p]);
    }
    const held = sust.tokenAmount((await conn.getAccountInfo(account)).data);
    console.log(`token account ${account.toBase58()}   holds ${held}   (send tokens here)`);
  },

  // Is the program on chain the one this .so is? Compares the bytes.
  async "verify-build"() {
    const [conn, id] = [connection(), programId()];
    const local = fs.readFileSync(need("so"));
    const info = await conn.getAccountInfo(id);
    if (!info) fail(`no program at ${id.toBase58()}`);
    let onChain = info.data;
    let authority = null;
    if (info.owner.toBase58() === UPGRADEABLE_LOADER) {
      const data = (await conn.getAccountInfo(new PublicKey(info.data.subarray(4, 36)))).data;
      // slot (8), then the upgrade authority as an optional address
      authority = data[12] === 1 ? new PublicKey(data.subarray(13, 45)).toBase58() : null;
      onChain = data.subarray(45);
    }
    // The account is allocated larger than the program and filled with zeros.
    const trim = (b) => {
      let end = b.length;
      while (end > 0 && b[end - 1] === 0) end--;
      return b.subarray(0, end);
    };
    const hash = (b) => createHash("sha256").update(trim(b)).digest("hex");
    const [a, b] = [hash(onChain), hash(local)];
    console.log(`on chain ${a}\n${opts.so.padEnd(8)} ${b}`);
    if (info.owner.toBase58() === UPGRADEABLE_LOADER) {
      console.log(authority ? `upgrade authority ${authority}: the program can still be replaced` : "no upgrade authority: the program is final");
    }
    if (a !== b) fail("the deployed program is NOT this build");
    console.log("the deployed program is this build, byte for byte");
  },
};

if (!Object.hasOwn(commands, command)) {
  console.error(fs.readFileSync(new URL(import.meta.url), "utf8").split(/\r?\n\r?\n/)[0].split("\n").slice(1).map((l) => l.replace(/^\/\/ ?/, "")).join("\n"));
  process.exit(2);
}
if (command !== "call" && rest.length) fail(`${command} does not take positional arguments`);
const allowed = {
  keygen: ["out", "algorithm", "ed25519"],
  "export-key": ["key", "out"],
  "export-vault": ["program", "idl", "key", "out", "url"],
  "migration-plan": ["program", "idl", "from", "to", "amount", "mint", "limit", "out"],
  "verify-migration": ["program", "idl", "from", "to", "amount", "mint", "limit", "plan"],
  "offline-keygen": ["out"],
  "offline-sign": ["key", "input", "out"],
  "offline-verify": ["key", "input", "signature"],
  init: ["program", "key", "url", "payer"],
  call: ["program", "key", "url", "payer", "idl", "hybrid-signer"],
  show: ["program", "key", "url", "idl"],
  "token-account": ["program", "key", "url", "payer", "mint"],
  "verify-build": ["program", "so", "url"],
};
for (const name of Object.keys(opts)) if (!allowed[command].includes(name)) fail(`unknown option --${name} for ${command}`);
await commands[command]().catch((e) => fail(String(e.message ?? e)));
