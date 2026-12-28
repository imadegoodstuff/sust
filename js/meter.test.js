// node --test js/meter.test.js (Node 22.13+). No wallet or network access.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { Connection, PublicKey } from "@solana/web3.js";
import { createMeter } from "./meter.js";

const account = new PublicKey(randomBytes(32));
const mint = new PublicKey(randomBytes(32)).toBase58();
const signature = "1".repeat(64);
const program = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const developer = () => `Bearer sust_${randomBytes(32).toString("hex")}`;
const tokenAmount = amount => ({ amount, decimals: 6 });
const balances = amount => [{ mint, accountIndex: 0, uiTokenAmount: tokenAmount(amount) }];
function transaction(memo) {
  return {
    meta: { err:null, preTokenBalances:balances("200"), postTokenBalances:balances("300") },
    transaction: {
      signatures:[signature],
      message: {
        accountKeys:[{ pubkey:account }],
        instructions:[
          { programId:program, parsed:{ type:"transferChecked", info:{
            mint, destination:account.toBase58(), tokenAmount:tokenAmount("100"),
          } } },
          { programId:"MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr", parsed:memo },
        ],
      },
    },
  };
}

test("paid mode rejects missing configuration, preview charges nothing", async () => {
  await assert.rejects(createMeter({ SUST_BILLING:"prepaid" }), /configuration/);
  const preview = await createMeter({}, async () => ({ ok:true, stdout:"9" }));
  const result = await preview.run({}, "compile", { source:"example" }, () => ({ ok:true }));
  assert.equal(result.usage.tokens, 9);
  assert.equal(result.usage.chargedAtoms, "0");
});

test("prepaid compiler ledger with finalized SPL RPC fixtures", async t => {
  const dir = mkdtempSync(join(tmpdir(), "sust-meter-"));
  const env = {
    SUST_BILLING:"prepaid", SUST_RPC:"http://localhost:8899", SUST_GENESIS:"fixture",
    SUST_MINT:mint, SUST_RECIPIENT_TOKEN_ACCOUNT:account.toBase58(),
    SUST_ATOMS_PER_TOKEN:"2", SUST_LEDGER:join(dir, "ledger.sqlite"),
  };
  let tx;
  t.mock.method(Connection.prototype, "getGenesisHash", async () => "fixture");
  t.mock.method(Connection.prototype, "getParsedAccountInfo", async () => ({
    value: { owner:program, data:{ parsed:{ info:{ mint, state:"initialized", tokenAmount:tokenAmount("200") } } } },
  }));
  t.mock.method(Connection.prototype, "getParsedTransaction", async (id, config) => {
    assert.equal(config.commitment, "finalized");
    return tx;
  });
  const compiler = async () => ({ ok:true, stdout:"15\n" });
  const meter = await createMeter(env, compiler);
  t.after(() => { meter.close(); rmSync(dir, { recursive:true, force:true }); });
  const routes = {};
  const register = (url, handler) => routes[url] = handler;
  meter.routes({ get:register, post:register });
  const authorization = developer();
  async function call(route, auth = authorization) {
    const response = {
      set() {}, status(code) { this.code = code; return this; }, json(value) { this.body = value; },
    };
    await routes[`/api/${route}`]({ headers:{ authorization:auth }, body:{ signature } }, response);
    return response;
  }
  const { memo } = (await call("balance")).body;
  const balance = async () => (await call("balance")).body.balanceAtoms;
  const context = { authorization, id:"test-request-0001", max:"30" };
  const use = (overrides, source = "A", ok = true) =>
    meter.run({ ...context, ...overrides }, "compile", { source }, async () => ({ ok }));
  await assert.rejects(use({}), /Insufficient/);
  assert.equal((await call("balance", "invalid")).code, 401);
  tx = transaction(memo);
  assert.equal((await call("deposit", developer())).code, 422);
  tx.meta.err = { failed:true };
  assert.equal((await call("deposit")).code, 422);
  tx = transaction(memo);
  tx.meta.postTokenBalances = balances("299");
  assert.equal((await call("deposit")).code, 422);
  tx = transaction(memo);
  tx.transaction.message.instructions[0].parsed.info.mint = account.toBase58();
  assert.equal((await call("deposit")).code, 422);
  tx = transaction(memo);
  assert.equal((await call("deposit")).body.creditedAtoms, "100");
  assert.equal((await call("deposit")).body.creditedAtoms, "0");
  assert.equal((await use({}, "invalid", false)).ok, false);
  await assert.rejects(use({ max:"29" }), /maxAtoms/);
  assert.equal(await balance(), "100");
  const results = await Promise.all([use({}), use({})]);
  assert.deepEqual(results.map(r => r.usage.chargedAtoms).sort(), ["0","30"]);
  await assert.rejects(use({}, "B"), /different operation/);
  const more = await Promise.allSettled([2,3,4].map(i => use({ id:`test-request-000${i}` })));
  assert.equal(more.filter(r => r.status === "fulfilled").length, 2);
  assert.equal(await balance(), "10");
  const second = await createMeter(env, compiler);
  try {
    const replay = await second.run(context, "compile", { source:"A" }, () => ({ ok:true }));
    assert.equal(replay.usage.chargedAtoms, "0");
    assert.equal(replay.usage.balanceAtoms, "10");
  } finally {
    second.close();
  }
});
