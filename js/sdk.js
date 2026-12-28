// Sust SDK: everything a client needs to call a program compiled by sustc.
// Mirrors runtime/src/lib.rs byte for byte. A program is described by the
// interface file (IDL) that `sustc build` writes next to the .so.

import { createHash } from "node:crypto";
import {
  ComputeBudgetProgram,
  PublicKey,
  SystemProgram,
  Transaction,
  TransactionInstruction,
  sendAndConfirmTransaction,
} from "@solana/web3.js";
import { slh_dsa_sha2_128s as slh } from "@noble/post-quantum/slh-dsa.js";

export const DOMAIN = Buffer.from("SUST-V1/call");
export const SLH_CONTEXT = Buffer.from("sust-v1");
export const PK_LEN = 32;
export const SIG_LEN = 7856;
export const STAGES = 8;
export const VAULT_HEADER = 76;
export const SESSION_HEADER = 168;
export const SESSION_LEN = SESSION_HEADER + SIG_LEN;
/** Signature bytes per Write transaction (a transaction is at most 1,232 bytes). */
export const WRITE_CHUNK = 1000;
/** A transaction is at most this many bytes, signatures included. */
export const MAX_TRANSACTION = 1232;
/** The SPL Token program, for programs that use transfer_token or token_balance. */
export const TOKEN_PROGRAM = new PublicKey("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
export const ASSOCIATED_TOKEN_PROGRAM = new PublicKey("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
/** First error code of `require` statements. */
export const REQUIRE_BASE = 0x5400;

export const STATUS = {
  1: "filling",
  2: "verifying",
  3: "verified",
  4: "failed",
  5: "consumed",
};

export const ERRORS = {
  0x5300: "BadInstruction",
  0x5301: "NotSigner",
  0x5302: "WrongOwner",
  0x5303: "WrongAccountType",
  0x5304: "WrongAddress",
  0x5305: "WrongAuthority",
  0x5306: "WrongStatus",
  0x5307: "WrongVault",
  0x5308: "OutOfOrderWrite",
  0x5309: "SignatureTooLong",
  0x530a: "StaleNonce",
  0x530b: "WrongCall",
  0x530c: "HybridSignerMissing",
  0x530d: "BadConfig",
  0x530e: "Overflow",
  0x530f: "DivideByZero",
  0x5310: "BadArguments",
  0x5311: "MissingAccount",
  0x5312: "NotTokenAccount",
};

const sha256 = (...parts) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
};
const U64_MAX = (1n << 64n) - 1n;
const u64le = (n) => {
  const v = BigInt(n);
  if (v < 0n || v > U64_MAX) throw new Error(`${n} is not a u64`);
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(v);
  return b;
};
const u16le = (n) => {
  const b = Buffer.alloc(2);
  b.writeUInt16LE(n);
  return b;
};
const ZERO32 = Buffer.alloc(32);

function checkPk(pqPk) {
  if (pqPk.length !== PK_LEN) throw new Error(`public key must be ${PK_LEN} bytes`);
}

// ---------- keys and signatures (SLH-DSA-SHA2-128s, FIPS 205) ----------

/** New key pair. Keep `secretKey` on the machine that made it. */
export function keygen() {
  const { publicKey, secretKey } = slh.keygen();
  return { publicKey: Buffer.from(publicKey), secretKey: Buffer.from(secretKey) };
}

/** Sign a 32-byte call message. */
export function signCall(secretKey, message) {
  return Buffer.from(slh.sign(message, secretKey, { context: SLH_CONTEXT }));
}

/** Verify off chain exactly what the program verifies on chain. */
export function verifyCall(publicKey, message, signature) {
  if (publicKey.length !== PK_LEN || signature.length !== SIG_LEN) return false;
  try {
    return slh.verify(signature, message, publicKey, { context: SLH_CONTEXT });
  } catch {
    return false;
  }
}

// ---------- addresses ----------

export function configHash(pqPk, hybrid = false, edPk = ZERO32) {
  checkPk(pqPk);
  return sha256(pqPk, Buffer.from([hybrid ? 1 : 0]), edPk);
}

export function vaultAddress(programId, pqPk, hybrid = false, edPk = ZERO32) {
  return PublicKey.findProgramAddressSync(
    [Buffer.from("vault"), configHash(pqPk, hybrid, edPk)],
    programId
  )[0];
}

export function treasuryAddress(programId, vault) {
  return PublicKey.findProgramAddressSync(
    [Buffer.from("treasury"), vault.toBuffer()],
    programId
  )[0];
}

export function sessionAddress(programId, vault, authority) {
  return PublicKey.findProgramAddressSync(
    [Buffer.from("session"), vault.toBuffer(), authority.toBuffer()],
    programId
  )[0];
}

// ---------- calls ----------

function findFunction(idl, name) {
  const fn = idl.functions.find((f) => f.name === name);
  if (!fn) {
    throw new Error(`${idl.name} has no guarded fn '${name}' (it has: ${idl.functions.map((f) => f.name).join(", ")})`);
  }
  return fn;
}

/**
 * Encode a call of a guarded fn: selector (1 byte), then each argument
 * (u64: 8 bytes little-endian; bool: 1 byte; address: 32 bytes).
 * `args` is an object keyed by parameter name.
 * Returns the bytes and the addresses among the arguments: `transfer` can
 * only pay accounts that the Execute transaction lists.
 */
export function encodeCall(idl, name, args = {}) {
  const fn = findFunction(idl, name);
  const extra = Object.keys(args).filter((k) => !fn.params.some((p) => p.name === k));
  if (extra.length) throw new Error(`${name} has no parameter '${extra[0]}'`);
  const parts = [Buffer.from([fn.selector])];
  const addresses = [];
  for (const p of fn.params) {
    const v = args[p.name];
    if (v === undefined || v === null) throw new Error(`${name}: missing argument '${p.name}' (${p.type})`);
    if (p.type === "u64") {
      parts.push(u64le(v));
    } else if (p.type === "bool") {
      if (typeof v !== "boolean") throw new Error(`${name}: '${p.name}' must be true or false`);
      parts.push(Buffer.from([v ? 1 : 0]));
    } else if (p.type === "address") {
      const pk = v instanceof PublicKey ? v : new PublicKey(v);
      addresses.push(pk);
      parts.push(pk.toBuffer());
    } else {
      throw new Error(`unknown type ${p.type}`);
    }
  }
  return { data: Buffer.concat(parts), addresses, tokens: idl.tokens === true };
}

/** Hash of an encoded call. OpenSession stores it; Execute must present the same call. */
export function callHash(data) {
  return sha256(data);
}

/** The 32 bytes that get signed: program, vault, nonce, function and arguments. */
export function callMessage(programId, vault, nonce, hash) {
  return sha256(DOMAIN, programId.toBuffer(), vault.toBuffer(), u64le(nonce), hash);
}

// ---------- instructions ----------

const key = (pubkey, isSigner, isWritable) => ({ pubkey, isSigner, isWritable });

export function initVaultIx(programId, payer, pqPk, hybrid = false, edPk = ZERO32) {
  const vault = vaultAddress(programId, pqPk, hybrid, edPk);
  return new TransactionInstruction({
    programId,
    keys: [
      key(payer, true, true),
      key(vault, false, true),
      key(SystemProgram.programId, false, false),
    ],
    data: Buffer.concat([Buffer.from([0]), pqPk, Buffer.from([hybrid ? 1 : 0]), edPk]),
  });
}

export function openSessionIx(programId, authority, vault, hash) {
  if (hash.length !== 32) throw new Error("call hash must be 32 bytes");
  return new TransactionInstruction({
    programId,
    keys: [
      key(authority, true, true),
      key(sessionAddress(programId, vault, authority), false, true),
      key(vault, false, false),
      key(SystemProgram.programId, false, false),
    ],
    data: Buffer.concat([Buffer.from([1]), hash]),
  });
}

export function writeIx(programId, authority, session, offset, bytes) {
  return new TransactionInstruction({
    programId,
    keys: [key(authority, true, false), key(session, false, true)],
    data: Buffer.concat([Buffer.from([2]), u16le(offset), bytes]),
  });
}

/** One Write instruction per chunk, in the order they must be sent. */
export function writeIxs(programId, authority, session, signature, chunk = WRITE_CHUNK) {
  const out = [];
  for (let off = 0; off < signature.length; off += chunk) {
    out.push(writeIx(programId, authority, session, off, signature.subarray(off, off + chunk)));
  }
  return out;
}

export function verifyIx(programId, authority, session, vault, maxStages = 1) {
  return new TransactionInstruction({
    programId,
    keys: [key(authority, true, false), key(session, false, true), key(vault, false, false)],
    data: Buffer.from([3, maxStages]),
  });
}

/**
 * `call` is what encodeCall returned. Its address arguments are listed, and
 * the SPL Token program if the program uses tokens. `extra` lists further
 * accounts the function touches: addresses it reads from state.
 */
export function executeIx(programId, authority, vault, call, hybridSigner = null, extra = []) {
  const keys = [
    key(authority, true, true),
    key(sessionAddress(programId, vault, authority), false, true),
    key(vault, false, true),
    key(treasuryAddress(programId, vault), false, true),
    key(SystemProgram.programId, false, false),
  ];
  const seen = new Set();
  for (const a of [...call.addresses, ...extra]) {
    if (seen.has(a.toBase58())) continue;
    seen.add(a.toBase58());
    keys.push(key(a, false, true));
  }
  if (call.tokens && !seen.has(TOKEN_PROGRAM.toBase58())) keys.push(key(TOKEN_PROGRAM, false, false));
  if (hybridSigner) keys.push(key(hybridSigner, true, false));
  return new TransactionInstruction({ programId, keys, data: Buffer.concat([Buffer.from([4]), call.data]) });
}

export function closeSessionIx(programId, authority, session) {
  return new TransactionInstruction({
    programId,
    keys: [key(authority, true, true), key(session, false, true)],
    data: Buffer.from([5]),
  });
}

// ---------- a whole call ----------

/** Bytes of the transaction that `feePayer` would send with these instructions. */
export function transactionSize(ixs, feePayer) {
  const tx = new Transaction({ feePayer, recentBlockhash: PublicKey.default.toBase58() }).add(...ixs);
  const message = tx.compileMessage();
  return message.serialize().length + 1 + 64 * message.header.numRequiredSignatures;
}

/**
 * The transactions of one call, as few as the 1,232-byte limit allows.
 * The first carries OpenSession and the start of the signature, the last
 * carries the end of the signature, Verify and Execute; the ones between
 * carry signature bytes only. Returns a list of instruction lists, to be
 * sent in order, each confirmed before the next.
 */
export function planCall({ programId, authority, vault, call, signature, hybridSigner = null, extra = [], cuLimit = 1_400_000 }) {
  if (signature.length !== SIG_LEN) throw new Error(`signature must be ${SIG_LEN} bytes`);
  const session = sessionAddress(programId, vault, authority);
  const write = (off, len) => writeIx(programId, authority, session, off, signature.subarray(off, off + len));
  // How many signature bytes fit next to `ixs`. Beyond 124 bytes the length
  // prefix of the Write instruction's data takes a second byte.
  const room = (ixs) => MAX_TRANSACTION - transactionSize([...ixs, write(0, 0)], authority) - 1;

  const open = openSessionIx(programId, authority, vault, callHash(call.data));
  const finish = [
    ComputeBudgetProgram.setComputeUnitLimit({ units: cuLimit }),
    verifyIx(programId, authority, session, vault, STAGES),
    executeIx(programId, authority, vault, call, hybridSigner, extra),
  ];
  if (transactionSize(finish, authority) > MAX_TRANSACTION) {
    throw new Error("the call lists too many accounts to fit in one transaction");
  }
  const roomLast = Math.max(0, room(finish));

  const first = room([open]);
  const txs = [[open, write(0, first)]];
  let off = first;
  while (SIG_LEN - off > roomLast) {
    const len = Math.min(room([]), SIG_LEN - off);
    txs.push([write(off, len)]);
    off += len;
  }
  txs.push(off < SIG_LEN ? [finish[0], write(off, SIG_LEN - off), finish[1], finish[2]] : finish);
  for (const ixs of txs) {
    const size = transactionSize(ixs, authority);
    if (size > MAX_TRANSACTION) throw new Error(`planned a transaction of ${size} bytes`);
  }
  return txs;
}

/**
 * Sign and send one call of a guarded fn, start to finish.
 *   connection  web3.js Connection
 *   authority   Keypair that pays the fees and owns the session (any funded key)
 *   keys        { publicKey, secretKey } of the vault (SLH-DSA), or
 *               { publicKey, sign: async (message) => signature } to sign elsewhere
 * The vault's address state fields are listed as accounts, so a function may
 * pay or read them. If the last transaction fails, the session is closed, the
 * rent returned and the error rethrown; nothing the function did remains.
 */
export async function sendCall(connection, authority, { programId, idl, keys, fn, args = {}, hybrid = false, edPk = ZERO32, hybridSigner = null, onProgress = null }) {
  const started = Date.now();
  const vault = vaultAddress(programId, keys.publicKey, hybrid, edPk);
  const info = await connection.getAccountInfo(vault);
  if (!info) throw new Error(`vault ${vault.toBase58()} does not exist: create it first (initVaultIx)`);
  const state = decodeVault(info.data, idl);

  const call = encodeCall(idl, fn, args);
  const message = callMessage(programId, vault, state.nonce, callHash(call.data));
  const signature = keys.sign ? Buffer.from(await keys.sign(message)) : signCall(keys.secretKey, message);
  if (!verifyCall(keys.publicKey, message, signature)) throw new Error("the signature does not verify with the vault's key");

  const extra = idl.state
    .filter((f) => f.type === "address")
    .map((f) => state.state[f.name])
    .filter((a) => !a.equals(PublicKey.default));
  const plan = planCall({ programId, authority: authority.publicKey, vault, call, signature, hybridSigner: hybridSigner?.publicKey ?? null, extra });

  const session = sessionAddress(programId, vault, authority.publicKey);
  if (await connection.getAccountInfo(session)) {
    // Left over from a call that was interrupted.
    await sendAndConfirmTransaction(connection, new Transaction().add(closeSessionIx(programId, authority.publicKey, session)), [authority]);
  }

  const signatures = [];
  for (let i = 0; i < plan.length; i++) {
    const last = i === plan.length - 1;
    const signers = last && hybridSigner ? [authority, hybridSigner] : [authority];
    try {
      signatures.push(await sendAndConfirmTransaction(connection, new Transaction().add(...plan[i]), signers, { commitment: "confirmed" }));
    } catch (e) {
      try {
        await sendAndConfirmTransaction(connection, new Transaction().add(closeSessionIx(programId, authority.publicKey, session)), [authority]);
      } catch {
        // The session was never opened.
      }
      throw e;
    }
    onProgress?.(i + 1, plan.length);
  }
  return { vault, nonce: state.nonce, signatures, transactions: plan.length, ms: Date.now() - started };
}

// ---------- SPL Token helpers ----------

/** The associated token account of `owner` for `mint`. The owner may be a treasury. */
export function associatedTokenAddress(owner, mint) {
  return PublicKey.findProgramAddressSync(
    [owner.toBuffer(), TOKEN_PROGRAM.toBuffer(), mint.toBuffer()],
    ASSOCIATED_TOKEN_PROGRAM
  )[0];
}

/** Creates that account if it does not exist yet. */
export function createAssociatedTokenIx(payer, owner, mint) {
  return new TransactionInstruction({
    programId: ASSOCIATED_TOKEN_PROGRAM,
    keys: [
      key(payer, true, true),
      key(associatedTokenAddress(owner, mint), false, true),
      key(owner, false, false),
      key(mint, false, false),
      key(SystemProgram.programId, false, false),
      key(TOKEN_PROGRAM, false, false),
    ],
    data: Buffer.from([1]), // CreateIdempotent
  });
}

/** Amount held by an SPL Token account, from its data. */
export function tokenAmount(data) {
  if (data.length !== 165) throw new Error("not an SPL Token account");
  return data.readBigUInt64LE(64);
}

// ---------- account decoding ----------

/** With an IDL, the program's `state` is decoded too. */
export function decodeVault(data, idl = null) {
  if (data.length < VAULT_HEADER || data[0] !== 1) throw new Error("not a Sust vault");
  const out = {
    hybrid: data[3] === 1,
    pqPk: Buffer.from(data.subarray(4, 36)),
    edPk: new PublicKey(data.subarray(36, 68)),
    nonce: data.readBigUInt64LE(68),
  };
  if (idl) {
    if (data.length !== VAULT_HEADER + idl.stateLen) throw new Error(`not a vault of ${idl.name}`);
    out.state = {};
    for (const f of idl.state) {
      const o = VAULT_HEADER + f.offset;
      out.state[f.name] =
        f.type === "u64" ? data.readBigUInt64LE(o) : f.type === "bool" ? data[o] !== 0 : new PublicKey(data.subarray(o, o + 32));
    }
  }
  return out;
}

export function decodeSession(data) {
  if (data.length !== SESSION_LEN || data[0] !== 2) throw new Error("not a Sust session");
  return {
    status: STATUS[data[1]] ?? `unknown(${data[1]})`,
    stage: data[3],
    authority: new PublicKey(data.subarray(4, 36)),
    vault: new PublicKey(data.subarray(36, 68)),
    nonce: data.readBigUInt64LE(68),
    callHash: Buffer.from(data.subarray(76, 108)),
    message: Buffer.from(data.subarray(108, 140)),
    written: data.readUInt16LE(140),
  };
}

/**
 * Name of a Sust error inside a web3.js error or log, or null.
 * A failed `require` is reported as "require:<line>" with the IDL's help.
 */
export function errorName(err, idl = null) {
  const text = typeof err === "string" ? err : JSON.stringify(err?.logs ?? "") + String(err?.message ?? err);
  const m = text.match(/custom program error: 0x([0-9a-f]+)/i);
  if (!m) return null;
  const code = parseInt(m[1], 16);
  if (ERRORS[code]) return ERRORS[code];
  const req = idl?.requires.find((r) => r.code === code);
  if (req) return `require:${req.line}`;
  // Errors of the SPL Token program reach the caller unchanged.
  if (code < 0x100 && /Program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA failed/.test(text)) return `token:0x${m[1]}`;
  return `0x${m[1]}`;
}
