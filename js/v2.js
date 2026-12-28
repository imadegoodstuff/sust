// Sust V2. The program embeds the full genesis hash at build time.
import {
  ComputeBudgetProgram, PublicKey, Transaction, TransactionInstruction, sendAndConfirmTransaction,
} from "@solana/web3.js";
import { slh_dsa_sha2_128s as slh, slh_dsa_sha2_128f as fast } from "@noble/post-quantum/slh-dsa.js";
import {
  MAX_TRANSACTION, SIG_LEN, STAGES, STATUS, VAULT_HEADER, WRITE_CHUNK,
  callHash, closeSessionIx, decodeVault, encodeCall, executeIx, executionSigners, initVaultIx,
  openSessionIx, resolveAccounts, sessionAddress, transactionSize, verifyIx, writeIx,
} from "./sdk.js";

export { callHash, encodeCall, resolveAccounts, sessionAddress, transactionSize, treasuryAddress } from "./sdk.js";
export const SMALL = "SLH-DSA-SHA2-128s";
export const FAST = "SLH-DSA-SHA2-128f";
const suiteInfo = (suite) => {
  if (suite === SMALL) return { id: 0, impl: slh, batches: [STAGES] };
  if (suite === FAST) return { id: 1, impl: fast, batches: [7, 8, 8] };
  throw new Error("unknown V2 signature suite");
};
export function keygen(suite = SMALL) {
  const { publicKey, secretKey } = suiteInfo(suite).impl.keygen();
  return { suite, publicKey: Buffer.from(publicKey), secretKey: Buffer.from(secretKey) };
}
export const VAULT_TRAILER_V2 = 248;
export const SESSION_HEADER_V2 = 185;
export const SESSION_LEN_V2 = SESSION_HEADER_V2 + SIG_LEN;
export const FAST_SESSION_LEN_V2 = SESSION_HEADER_V2 + fast.lengths.signature;
export const MAX_LIFETIME_V2 = 1200n;
const DOMAIN = Buffer.from("SUST-V2/call", "ascii");
const CONTEXT = Buffer.from("sust-v2", "ascii");
const ZERO = Buffer.alloc(32);

function bytes(value, length, name) {
  if (!(value instanceof Uint8Array) || value.length !== length) {
    throw new Error(`${name} must be ${length} bytes`);
  }
  return Buffer.from(value);
}

function u64(n) {
  if (typeof n !== "bigint" && !Number.isSafeInteger(n)) throw new Error("expected an exact u64");
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n));
  return b;
}

export function genesisBytesV2(genesisHash) {
  // web3.js requires exactly 32 decoded bytes for string inputs, unlike byte inputs.
  if (typeof genesisHash === "string" && genesisHash.length >= 32 && genesisHash.length <= 44) {
    try {
      const key = new PublicKey(genesisHash);
      if (!key.equals(PublicKey.default) && key.toBase58() === genesisHash) return key.toBuffer();
    } catch { /* invalid base58 or decoded length */ }
  }
  throw new Error("genesisHash must be a full base58 encoding of 32 bytes, not the zero hash");
}

export async function assertGenesisV2(connection, genesisHash) {
  genesisBytesV2(genesisHash);
  if (await connection.getGenesisHash() !== genesisHash) throw new Error("RPC genesis hash mismatch");
}

function checkEd(hybrid, edPk) {
  if (typeof hybrid !== "boolean" || ZERO.equals(bytes(edPk, 32, "edPk")) === hybrid) {
    throw new Error("edPk must be nonzero for hybrid mode and zero otherwise");
  }
}

export function configBytesV2({ publicKey, hybrid, edPk, operator, recovery, recoveryPQ, delaySlots,
  suite = SMALL, recoverySuite = SMALL }) {
  const pq = bytes(publicKey, 32, "publicKey");
  const backup = bytes(recoveryPQ, 32, "recoveryPQ");
  checkEd(hybrid, edPk);
  if (pq.equals(backup) || pq.equals(ZERO) || backup.equals(ZERO)) throw new Error("expected distinct nonzero PQ keys");
  if (operator.equals(PublicKey.default) || recovery.equals(PublicKey.default) || operator.equals(recovery) ||
      !PublicKey.isOnCurve(operator.toBuffer()) || !PublicKey.isOnCurve(recovery.toBuffer())) {
    throw new Error("expected distinct, nonzero Ed25519 operator and recovery authorities");
  }
  if (hybrid && (recovery.equals(new PublicKey(edPk)) || !PublicKey.isOnCurve(edPk))) {
    throw new Error("hybrid edPk must be an Ed25519 key distinct from recovery");
  }
  if (delaySlots < 150n || delaySlots > 10_000_000n) throw new Error("delaySlots outside 150..10000000");
  const policy = +hybrid | (suiteInfo(suite).id << 1) | (suiteInfo(recoverySuite).id << 2);
  return Buffer.concat([
    pq, Buffer.from([policy]), edPk, operator.toBuffer(), recovery.toBuffer(), backup, u64(delaySlots),
  ]);
}

function deriveVault(programId, genesisHash, configBytes) {
  const seed = callHash(Buffer.concat([genesisBytesV2(genesisHash), configBytes]));
  return PublicKey.findProgramAddressSync([Buffer.from("vault-v2"), seed], programId)[0];
}

export function vaultAddressV2(programId, genesisHash, config) {
  return deriveVault(programId, genesisHash, configBytesV2(config));
}

function checkPurpose(purpose) {
  if (![0, 1, 2, 3, 4].includes(purpose)) throw new Error("invalid V2 purpose");
}

function checkPayload(purpose, payload) {
  checkPurpose(purpose);
  if (!(payload instanceof Uint8Array) ||
      (purpose === 0 ? !payload.length : payload.length !== (purpose === 2 ? 0 : purpose === 4 ? 97 : 96))
      || (purpose === 4 && payload[0] > 1)) {
    throw new Error(`invalid payload for purpose ${purpose}`);
  }
}

export function rotationPayloadV2(nextPQ, nextOperator, nextEd = ZERO) {
  return Buffer.concat([bytes(nextPQ, 32, "nextPQ"), nextOperator.toBuffer(), bytes(nextEd, 32, "nextEd")]);
}

export function migrationPayloadV2(suite, nextPQ, nextOperator, nextEd = ZERO) {
  return Buffer.concat([Buffer.of(suiteInfo(suite).id), rotationPayloadV2(nextPQ, nextOperator, nextEd)]);
}

export function callMessageV2({
  programId, genesisHash, vault, hybrid, keyVersion, nonce, expiresAtSlot, purpose = 0, payload, suite = SMALL,
}) {
  checkPayload(purpose, payload);
  if (typeof hybrid !== "boolean") throw new Error("expected the vault's hybrid flag");
  const algorithm = 3 * suiteInfo(suite).id + (purpose === 3 ? 3 : hybrid ? 2 : 1);
  return callHash(Buffer.concat([
    DOMAIN, Buffer.from([2, algorithm]), genesisBytesV2(genesisHash), programId.toBuffer(), vault.toBuffer(),
    u64(keyVersion), u64(nonce), u64(expiresAtSlot), Buffer.from([purpose]), callHash(payload),
  ]));
}

export function signCallV2(secretKey, message, suite = SMALL) {
  return Buffer.from(suiteInfo(suite).impl.sign(bytes(message, 32, "message"), secretKey, { context: CONTEXT }));
}

export function verifyCallV2(publicKey, message, signature, suite = SMALL) {
  try {
    const { impl } = suiteInfo(suite);
    return message.length === 32 && signature.length === impl.lengths.signature &&
      impl.verify(signature, message, publicKey, { context: CONTEXT });
  } catch {
    return false;
  }
}

// The V1 header and IDL state layout are unchanged apart from the account tag.
export function decodeVaultV2(data, idl = null) {
  const end = data.length - VAULT_TRAILER_V2;
  if (end < VAULT_HEADER || data[0] !== 3 || data[3] > 7) throw new Error("not a Sust V2 vault");
  const prefix = Buffer.from(data.subarray(0, end));
  prefix[0] = 1;
  prefix[3] &= 1;
  const v = decodeVault(prefix, idl);
  checkEd(v.hybrid, v.edPk.toBuffer());
  const t = data.subarray(end);
  const genesis = Buffer.from(t.subarray(0, 32));
  return {
    ...v, genesis, genesisHash: new PublicKey(genesis).toBase58(),
    suite: data[3] & 2 ? FAST : SMALL, recoverySuite: data[3] & 4 ? FAST : SMALL,
    keyVersion: t.readBigUInt64LE(32),
    operator: new PublicKey(t.subarray(40, 72)),
    recovery: new PublicKey(t.subarray(72, 104)),
    delaySlots: t.readBigUInt64LE(104),
    pendingSlot: t.readBigUInt64LE(112),
    nextPQ: Buffer.from(t.subarray(120, 152)),
    nextOperator: new PublicKey(t.subarray(152, 184)),
    nextEd: new PublicKey(t.subarray(184, 216)),
    recoveryPQ: Buffer.from(t.subarray(216, 248)),
  };
}

export function decodeSessionV2(data) {
  const large = data[0] === 5;
  if ((!large && data[0] !== 4) || (data.length !== SESSION_LEN_V2 &&
      !(large && data.length === FAST_SESSION_LEN_V2))) throw new Error("not a Sust V2 session");
  checkPurpose(data[184]);
  return {
    status: STATUS[data[1]] ?? `unknown(${data[1]})`, stage: data[3],
    ...(large && { suite: FAST }),
    authority: new PublicKey(data.subarray(4, 36)), vault: new PublicKey(data.subarray(36, 68)),
    nonce: data.readBigUInt64LE(68), callHash: Buffer.from(data.subarray(76, 108)),
    message: Buffer.from(data.subarray(108, 140)), written: data.readUInt16LE(140),
    expiresAtSlot: data.readBigUInt64LE(168), keyVersion: data.readBigUInt64LE(176),
    purpose: data[184], signature: Buffer.from(data.subarray(SESSION_HEADER_V2)),
  };
}

/** `vault` is the trusted original address; expectedConfig describes the current keys. */
export function decodeConfiguredVaultV2(programId, genesisHash, vault, info, idl, expectedConfig) {
  if (!info?.owner?.equals(programId) || info.executable) throw new Error("wrong vault owner or account type");
  const v = decodeVaultV2(info.data, idl);
  if (!genesisBytesV2(genesisHash).equals(v.genesis)) throw new Error("vault genesis hash mismatch");
  const current = { ...v, publicKey: v.pqPk, edPk: v.edPk.toBuffer() };
  const actual = configBytesV2(current);
  if (expectedConfig !== undefined && !actual.equals(configBytesV2(expectedConfig))) {
    throw new Error("vault does not match expected config");
  }
  // Rotation changes the live keys, never the PDA.
  if (v.keyVersion === 0n && !deriveVault(programId, genesisHash, actual).equals(vault)) {
    throw new Error("vault address does not match initial config");
  }
  return v;
}

// Reuse V1 metas, including its treasury, token program and address deduplication.
export function initVaultV2Ix(programId, payer, genesisHash, config) {
  const encoded = configBytesV2(config);
  const ix = initVaultIx(programId, payer, config.publicKey, config.hybrid, config.edPk);
  ix.keys[1].pubkey = deriveVault(programId, genesisHash, encoded);
  ix.data = Buffer.concat([Buffer.from([32]), encoded]);
  return ix;
}

export function openSessionV2Ix(programId, authority, vault, purpose, expiresAtSlot, hash) {
  checkPurpose(purpose);
  const ix = openSessionIx(programId, authority, vault, hash);
  ix.data = Buffer.concat([Buffer.from([33, purpose]), u64(expiresAtSlot), bytes(hash, 32, "hash")]);
  return ix;
}

export function writeV2Ix(programId, authority, session, offset, chunk, suite = SMALL) {
  const len = suiteInfo(suite).impl.lengths.signature;
  if (!Number.isInteger(offset) || offset < 0 || !chunk.length || offset + chunk.length > len) throw new Error("invalid write range");
  const ix = writeIx(programId, authority, session, offset, chunk);
  ix.data[0] = 34;
  return ix;
}

export function writeV2Ixs(programId, authority, session, signature, chunk = WRITE_CHUNK, suite = SMALL) {
  if (!Number.isSafeInteger(chunk) || chunk < 1 || signature.length !== suiteInfo(suite).impl.lengths.signature) throw new Error("invalid chunk or signature length");
  const ixs = [];
  for (let off = 0; off < SIG_LEN; off += chunk) {
    ixs.push(writeV2Ix(programId, authority, session, off, signature.subarray(off, off + chunk), suite));
  }
  return ixs;
}

export function verifyV2Ix(programId, authority, session, vault, maxStages = 1, suite = SMALL) {
  const stages = suiteInfo(suite).batches.reduce((a, b) => a + b);
  if (!Number.isInteger(maxStages) || maxStages < 1 || maxStages > stages) throw new Error("invalid maxStages");
  const ix = verifyIx(programId, authority, session, vault, maxStages);
  ix.data[0] = 35;
  return ix;
}

export function executeV2Ix(programId, authority, vault, purpose, call, hybridSigner = null, extra = []) {
  if (call instanceof Uint8Array) call = { data: call, addresses: [] };
  checkPayload(purpose, call.data);
  if (purpose === 3 && hybridSigner) throw new Error("recovery uses the recovery authority only");
  const ix = executeIx(programId, authority, vault, call, hybridSigner, extra);
  ix.data = Buffer.concat([Buffer.from([36, purpose]), call.data]);
  return ix;
}

export function closeSessionV2Ix(programId, authority, session) {
  const ix = closeSessionIx(programId, authority, session);
  ix.data[0] = 37;
  return ix;
}

const writable = (pubkey) => ({ pubkey, isSigner: false, isWritable: true });

export function cleanupV2Ix(programId, refundAuthority, session) {
  return new TransactionInstruction({
    programId, keys: [writable(refundAuthority), writable(session)], data: Buffer.from([38]),
  });
}

export function finalizeV2Ix(programId, vault) {
  return new TransactionInstruction({ programId, keys: [writable(vault)], data: Buffer.from([39]) });
}

/** Pack the signature only after measuring the V2 headers and all required signers. */
export function planCallV2({
  programId, authority, vault, expiresAtSlot, purpose = 0, call, signature, hybridSigner = null, extra = [], suite = SMALL,
}) {
  const { impl, batches } = suiteInfo(suite);
  const len = impl.lengths.signature;
  if (signature.length !== len) throw new Error(`signature must be ${len} bytes`);
  const session = sessionAddress(programId, vault, authority);
  const execute = executeV2Ix(programId, authority, vault, purpose, call, hybridSigner, extra);
  const open = openSessionV2Ix(programId, authority, vault, purpose, expiresAtSlot, callHash(execute.data.subarray(2)));
  const budget = ComputeBudgetProgram.setComputeUnitLimit({ units: 1_400_000 });
  const verify = batches.map(n => verifyV2Ix(programId, authority, session, vault, n, suite));
  const finish = [budget, verify.at(-1), execute];
  const size = (ixs) => {
    try {
      return transactionSize(ixs, authority);
    } catch (cause) {
      throw new Error("cannot serialize V2 transaction within the packet limit", { cause });
    }
  };
  if (size(finish) > MAX_TRANSACTION) throw new Error("V2 Execute transaction exceeds the packet limit");
  const write = (offset, n) => writeV2Ix(programId, authority, session, offset, signature.subarray(offset, offset + n), suite);
  // Reserve a second shortvec length byte for a large write.
  const room = (ixs) => MAX_TRANSACTION - size([...ixs, write(0, 1)]);
  const last = verify.length === 1 ? Math.max(0, room(finish)) : 0;
  const chunk = room([]);
  let off = room([open]);
  const plan = [[open, write(0, off)]];
  while (len - off > last) {
    const count = Math.min(chunk, len - off);
    plan.push([write(off, count)]);
    off += count;
  }
  for (const step of verify.slice(0, -1)) plan.push([budget, step]);
  plan.push(off === len ? finish : [budget, write(off, len - off), verify.at(-1), execute]);
  if (plan.some((ixs) => size(ixs) > MAX_TRANSACTION)) throw new Error("oversized V2 transaction");
  return plan;
}

/** Sign locally, then submit confirmed transactions in order. Never replace a live session. */
export async function sendCallV2(connection, authority, {
  programId, genesisHash, vault, idl, keys, fn, args = {}, hybridSigner = null, purpose = 0,
  payload, expectedConfig, expiresAtSlot, accountSigners = [],
}) {
  checkPurpose(purpose);
  await assertGenesisV2(connection, genesisHash);
  const info = await connection.getAccountInfo(vault, "confirmed");
  const v = decodeConfiguredVaultV2(programId, genesisHash, vault, info, idl, expectedConfig);
  const recovering = purpose === 3;
  const suite = recovering ? v.recoverySuite : v.suite;
  if ((keys.suite ?? SMALL) !== suite) throw new Error("wrong V2 signature suite for this role");
  const pq = recovering ? v.recoveryPQ : v.pqPk;
  if (!authority.publicKey.equals(recovering ? v.recovery : v.operator)) throw new Error("wrong V2 authority");
  if (!pq.equals(keys.publicKey)) throw new Error("wrong SLH-DSA key");
  if (!recovering && v.hybrid) {
    if (!(hybridSigner ?? authority).publicKey.equals(v.edPk)) throw new Error("missing or wrong hybrid signer");
    if (authority.publicKey.equals(v.edPk)) hybridSigner = null;
  } else if (hybridSigner) {
    throw new Error("unexpected hybrid signer");
  }

  let call, extra = [];
  if (purpose === 0) {
    call = encodeCall(idl, fn, resolveAccounts(programId, vault, idl, fn, args));
    if (payload !== undefined && !call.data.equals(payload)) throw new Error("payload differs from encoded call");
    extra = idl.state.filter((f) => f.type === "address").map((f) => v.state[f.name])
      .filter((key) => !key.equals(PublicKey.default));
  } else {
    if (purpose === 2 && payload === undefined) payload = Buffer.alloc(0);
    checkPayload(purpose, payload);
    if (purpose === 2 && !v.pendingSlot) throw new Error("no pending recovery to cancel");
    if (purpose !== 2 && v.pendingSlot) throw new Error("recovery already pending");
    call = { data: Buffer.from(payload), addresses: [] };
    if (purpose !== 2) {
      const next = purpose === 4 ? call.data.subarray(1) : call.data;
      if (purpose === 4 && (call.data[0] === suiteInfo(suite).id || next.subarray(0, 32).equals(pq))) {
        throw new Error("migration requires a different suite and a fresh public key");
      }
      configBytesV2({
        ...v, publicKey: next.subarray(0, 32), operator: new PublicKey(next.subarray(32, 64)), edPk: next.subarray(64),
      });
    }
  }
  const executeSigners = executionSigners(call, authority, hybridSigner, accountSigners);
  const session = sessionAddress(programId, vault, authority.publicKey);
  if (await connection.getAccountInfo(session, "confirmed")) throw new Error("V2 session already exists; inspect or close it first");
  const slot = BigInt(await connection.getSlot("confirmed"));
  expiresAtSlot ??= slot + MAX_LIFETIME_V2;
  if (expiresAtSlot <= slot || expiresAtSlot > slot + MAX_LIFETIME_V2) throw new Error("invalid V2 expiry");
  const { nonce, keyVersion, hybrid } = v;
  const message = callMessageV2({
    programId, genesisHash, vault, hybrid, keyVersion, nonce, expiresAtSlot, purpose, payload: call.data, suite,
  });
  const signature = signCallV2(keys.secretKey, message, suite);
  if (!verifyCallV2(pq, message, signature, suite)) throw new Error("signature does not match the vault key");
  const plan = planCallV2({
    programId, authority: authority.publicKey, vault, expiresAtSlot, purpose, call, signature, suite,
    hybridSigner: hybridSigner?.publicKey ?? null, extra,
  });
  const signatures = [];
  for (const [i, ixs] of plan.entries()) {
    const signers = i === plan.length - 1 ? executeSigners : [authority];
    signatures.push(await sendAndConfirmTransaction(connection, new Transaction().add(...ixs), signers, { commitment: "confirmed" }));
  }
  return { vault, nonce, keyVersion, expiresAtSlot, signatures, transactions: plan.length };
}
