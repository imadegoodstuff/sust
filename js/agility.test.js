import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey } from "@solana/web3.js";
import * as sdk from "./sdk.js";
import * as v2 from "./v2.js";

const key = n => new PublicKey(Buffer.alloc(32, n));
const programId = key(1), vault = key(2), authority = key(3);
const base = { programId, vault, genesisHash: key(4).toBase58(), hybrid: false,
  nonce: 7n, keyVersion: 2n, expiresAtSlot: 920n, payload: Buffer.of(1) };

test("V2: operator and recovery policies are independent, legacy defaults are stable", () => {
  const config = { publicKey: key(5).toBuffer(), hybrid: false, edPk: Buffer.alloc(32),
    operator: authority, recovery: key(6), recoveryPQ: key(7).toBuffer(), delaySlots: 150n };
  const legacy = v2.configBytesV2(config);
  assert.deepEqual(legacy, v2.configBytesV2({ ...config, suite: v2.SMALL, recoverySuite: v2.SMALL }));
  assert.equal(legacy[32], 0);
  assert.equal(v2.configBytesV2({ ...config, suite: v2.FAST })[32], 2);
  assert.equal(v2.configBytesV2({ ...config, recoverySuite: v2.FAST })[32], 4);
  assert.throws(() => v2.configBytesV2({ ...config, recoverySuite: "unknown" }), /unknown/);
  const payload = v2.migrationPayloadV2(v2.FAST, key(8).toBuffer(), authority);
  assert.equal(payload.length, 97);
  assert.equal(payload[0], 1);
  assert.throws(() => v2.callMessageV2({ ...base, purpose: 4, payload: Buffer.alloc(97, 2) }), /invalid payload/);
  const migration = { ...base, purpose: 4, payload };
  assert.notDeepEqual(v2.callMessageV2(migration), v2.callMessageV2({ ...migration, suite: v2.FAST }));
});

test("128f signs a role-bound message and uploads exactly 17088 bytes in order", () => {
  const suite = v2.FAST, keys = v2.keygen(suite);
  const msg = v2.callMessageV2({ ...base, suite });
  const signature = v2.signCallV2(keys.secretKey, msg, suite);
  assert.equal(signature.length, 17088);
  assert(v2.verifyCallV2(keys.publicKey, msg, signature, suite));
  assert(!v2.verifyCallV2(keys.publicKey, v2.callMessageV2(base), signature, suite));
  assert(!v2.verifyCallV2(keys.publicKey, msg, signature, v2.SMALL));
  const opts = { ...base, authority, signature, call: { data: base.payload, addresses: [] } };
  assert.throws(() => v2.planCallV2(opts), /7856/);
  const plan = v2.planCallV2({ ...opts, suite });
  for (const tx of plan) assert(sdk.transactionSize(tx, authority) <= sdk.MAX_TRANSACTION);
  const instructions = plan.flat().filter(ix => ix.programId.equals(programId)).map(ix => ix.data);
  const writes = instructions.filter(data => data[0] === 34);
  let offset = 0;
  for (const data of writes) {
    assert.equal(data.readUInt16LE(1), offset);
    offset += data.length - 3;
  }
  assert.deepEqual(Buffer.concat(writes.map(data => data.subarray(3))), signature);
  assert.deepEqual(instructions.filter(data => data[0] === 35).map(data => data[1]), [7, 8, 8]);
});

test("IDL derives forward references and rejects incorrect PDAs or token programs", () => {
  const address = (name, constraint, attrs) => ({ name, type: "address", constraint, ...attrs });
  const params = [
    address("ata", "associated_token2022", { owner: "profile", mint: "mint", decimals: 6 }),
    address("profile", "pda", { seed: "owner" }), address("owner", "signer"),
    address("mint"), address("treasury", "treasury_pda"),
  ];
  const idl = { tokens: true, functions: [{ name: "pay", selector: 0, params }] };
  const args = { owner: key(5), mint: key(6) };
  const resolve = extra => sdk.resolveAccounts(programId, vault, idl, "pay", { ...args, ...extra });
  const bound = resolve();
  assert(bound.profile.equals(sdk.sustPda(programId, args.owner)));
  assert(bound.treasury.equals(sdk.treasuryAddress(programId, vault)));
  assert(bound.ata.equals(sdk.associatedTokenAddress(bound.profile, args.mint, sdk.TOKEN_2022_PROGRAM)));
  assert.throws(() => resolve({ profile: key(9) }), /does not match pda/);
  assert.throws(() => resolve({ ata: sdk.associatedTokenAddress(bound.profile, args.mint) }), /does not match/);
  const call = sdk.encodeCall(idl, "pay", bound);
  assert.equal(call.token2022, true);
  assert.deepEqual(call.requiredSigners, [args.owner]);
});
