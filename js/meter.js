// Prepaid compiler usage. Only hashes of developer keys and requests enter
// the ledger. The hosted server never signs transactions or holds wallet keys.
import { createHash } from "node:crypto";
import { dirname, isAbsolute, resolve } from "node:path";
import { statSync } from "node:fs";
import { Connection, PublicKey } from "@solana/web3.js";

const TOKEN = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const MEMO = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
const hash = value => createHash("sha256").update(value).digest("hex");
const memo = account => `sust:v1:${account}`;
const preview = { mode: "preview", unit: "source_token", atomsPerToken: "0" };

export class UsageError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function accountOf(auth) {
  const key = /^Bearer (sust_[0-9a-f]{64})$/.exec(auth ?? "")?.[1];
  if (!key) throw new UsageError(401, "Provide a Sust developer key via Authorization: Bearer.");
  return hash(key);
}

// Accept only a direct, finalized classic SPL TransferChecked plus the
// account-specific memo. A signature visible on an explorer isn't a credential.
export function depositAmount(tx, signature, account, policy) {
  const reject = () => { throw new UsageError(422, "No matching finalized token deposit for this account."); };
  if (!tx?.meta || tx.meta.err !== null || tx.transaction.signatures[0] !== signature) reject();
  const { instructions, accountKeys } = tx.transaction.message;
  const index = accountKeys.findIndex(k => k.pubkey.toString() === policy.recipientTokenAccount);
  const ix = instructions.filter(i => i.programId.toString() !== "ComputeBudget111111111111111111111111111111");
  const transfer = ix.find(i => i.programId.toString() === TOKEN && i.parsed?.type === "transferChecked");
  const note = ix.find(i => i.programId.toString() === MEMO);
  if (index < 0 || ix.length !== 2 || note?.parsed !== memo(account) || !transfer) reject();
  const info = transfer.parsed.info;
  const { amount, decimals } = info.tokenAmount;
  if (info.mint !== policy.mint || info.destination !== policy.recipientTokenAccount ||
      decimals !== policy.decimals || !/^[1-9]\d*$/.test(amount)) reject();
  const balance = list => list?.find(b => b.accountIndex === index && b.mint === policy.mint)?.uiTokenAmount.amount;
  const before = balance(tx.meta.preTokenBalances), after = balance(tx.meta.postTokenBalances);
  if (before == null || after == null || BigInt(after) - BigInt(before) !== BigInt(amount)) reject();
  return BigInt(amount);
}

// Single persistent database for all workers. Amounts are decimal strings
// in mint base units; no JS floating point or SQLite integer rounding.
export function ledger(db, policy) {
  db.exec(`PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
    CREATE TABLE IF NOT EXISTS accounts(asset TEXT, account TEXT, balance TEXT, PRIMARY KEY(asset,account));
    CREATE TABLE IF NOT EXISTS events(
      asset TEXT, id TEXT, account TEXT, fingerprint TEXT, delta TEXT, units INTEGER,
      created INTEGER DEFAULT(unixepoch()), PRIMARY KEY(asset,id));`);
  const asset = `${policy.genesis}:${policy.mint}`;
  const balance = account => BigInt(db.prepare("SELECT balance FROM accounts WHERE asset=? AND account=?")
    .get(asset, account)?.balance ?? "0");
  const prior = id => db.prepare("SELECT * FROM events WHERE asset=? AND id=?").get(asset, id);
  function change(account, id, fingerprint, delta, units, commit) {
    db.exec("BEGIN IMMEDIATE");
    try {
      const entry = prior(id);
      if (entry && (entry.account !== account || entry.fingerprint !== fingerprint)) {
        throw new UsageError(409, "Request ID or deposit already used for a different operation.");
      }
      const remaining = balance(account) + (entry ? 0n : delta);
      if (remaining < 0n) throw new UsageError(402, "Insufficient prepaid tokens. No charge made.");
      if (!entry && commit) {
        db.prepare("INSERT INTO events(asset,id,account,fingerprint,delta,units) VALUES(?,?,?,?,?,?)")
          .run(asset, id, account, fingerprint, String(delta), units);
        db.prepare("INSERT OR REPLACE INTO accounts(asset,account,balance) VALUES(?,?,?)")
          .run(asset, account, String(remaining));
      }
      db.exec("COMMIT");
      return { balanceAtoms: String(remaining), duplicate: !!entry };
    } catch (e) {
      db.exec("ROLLBACK");
      throw e;
    }
  }
  return {
    close: () => db.close(),
    balance,
    credit: (account, signature, amount) => change(account, `deposit:${signature}`, "", amount, 0, true),
    debit: (account, id, fingerprint, amount, units, commit) =>
      change(account, `usage:${account}:${id}`, fingerprint, -amount, units, commit),
  };
}

export async function createMeter(env, compiler, local = false) {
  const mode = local ? "preview" : env.SUST_BILLING ?? "preview";
  if (!["prepaid", "preview"].includes(mode)) throw Error("Invalid SUST_BILLING");
  let policy = local ? { ...preview, mode:"local" } : preview, store, connection;
  if (mode === "prepaid") {
    const { SUST_RPC, SUST_GENESIS, SUST_MINT, SUST_RECIPIENT_TOKEN_ACCOUNT, SUST_ATOMS_PER_TOKEN, SUST_LEDGER } = env;
    if (!SUST_RPC || !SUST_GENESIS || !/^[1-9]\d{0,18}$/.test(SUST_ATOMS_PER_TOKEN) ||
        !SUST_LEDGER || !isAbsolute(SUST_LEDGER)) throw Error("Missing prepaid billing configuration");
    if (env.FLY_APP_NAME && (dirname(resolve(SUST_LEDGER)) !== "/data" ||
        statSync("/data").dev === statSync("/").dev)) throw Error("Prepaid billing requires a persistent /data volume");
    connection = new Connection(SUST_RPC, "finalized");
    const recipient = new PublicKey(SUST_RECIPIENT_TOKEN_ACCOUNT);
    const mint = new PublicKey(SUST_MINT).toBase58();
    const [genesis, result] = await Promise.all([connection.getGenesisHash(), connection.getParsedAccountInfo(recipient)]);
    const info = result.value?.data?.parsed?.info;
    if (genesis !== SUST_GENESIS || result.value?.owner.toString() !== TOKEN ||
        info?.mint !== mint || info.state !== "initialized") throw Error("Incorrect deposit account, network or mint");
    policy = { mode, unit: preview.unit, genesis, mint, recipientTokenAccount: recipient.toBase58(),
      decimals: info.tokenAmount.decimals, atomsPerToken: SUST_ATOMS_PER_TOKEN };
    const { DatabaseSync } = await import("node:sqlite");
    store = ledger(new DatabaseSync(SUST_LEDGER), policy);
  }

  async function quote(source) {
    if (typeof source !== "string" || Buffer.byteLength(source) > 65536) throw new UsageError(400, "Expected source up to 64 KiB.");
    const count = await compiler("tokens", source);
    if (!count.ok) throw new UsageError(422, count.stderr);
    const tokens = Number(count.stdout);
    if (!Number.isSafeInteger(tokens) || tokens < 0) throw Error("Invalid compiler token count");
    return { tokens, costAtoms: String(BigInt(tokens) * BigInt(policy.atomsPerToken)) };
  }

  async function run(context, operation, args, work) {
    if (local) return work();
    let usage;
    try {
      usage = await quote(args.source);
    } catch (e) {
      if (e.status === 422) return { ok: false, error: e.message };
      throw e;
    }
    let debit;
    if (store) {
      const account = accountOf(context.authorization);
      const { id, max } = context;
      if (typeof id !== "string" || !/^[\w-]{12,100}$/.test(id)) throw new UsageError(400, "Provide a unique requestId (12-100 letters, numbers, _ or -).");
      if (typeof max !== "string" || !/^\d{1,30}$/.test(max) || BigInt(max) < BigInt(usage.costAtoms))
        throw new UsageError(402, `Approve maxAtoms of at least ${usage.costAtoms} for ${usage.tokens} source tokens.`);
      const fingerprint = hash(JSON.stringify([operation, args]));
      debit = commit => store.debit(account, id, fingerprint, BigInt(usage.costAtoms), usage.tokens, commit);
      debit(false);
    }
    const result = await work();
    if (result.ok === false) return result;
    const receipt = debit?.(true);
    return { ...result, usage: { ...usage, ...receipt, chargedAtoms: receipt?.duplicate ? "0" : usage.costAtoms } };
  }

  function routes(app) {
    const route = fn => async (req, res) => {
      res.set("Cache-Control", "no-store");
      try {
        res.json(await fn(req));
      } catch (e) {
        const known = e instanceof UsageError;
        res.status(known ? e.status : 503).json({ ok: false, error: known ? e.message : "Meter unavailable. Retry with the same request ID." });
      }
    };
    app.get("/api/agent-access", route(() => policy));
    app.post("/api/quote", route(req => quote(req.body?.source)));
    if (!store) return;
    app.get("/api/balance", route(req => {
      const account = accountOf(req.headers.authorization);
      return { balanceAtoms: String(store.balance(account)), memo: memo(account) };
    }));
    app.post("/api/deposit", route(async req => {
      const account = accountOf(req.headers.authorization);
      const signature = req.body?.signature;
      if (typeof signature !== "string" || !/^[1-9A-HJ-NP-Za-km-z]{64,88}$/.test(signature)) throw new UsageError(400, "Expected a transaction signature.");
      const tx = await connection.getParsedTransaction(signature, { commitment:"finalized", maxSupportedTransactionVersion:0 });
      const amount = depositAmount(tx, signature, account, policy);
      const receipt = store.credit(account, signature, amount);
      return { ...receipt, creditedAtoms: receipt.duplicate ? "0" : String(amount) };
    }));
  }
  return { policy, quote, run, routes, close: () => store?.close() };
}
