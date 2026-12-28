// Smoke test for the MCP server.
//
//   node mcp-smoke.js http <url>     e.g. http://127.0.0.1:18080/mcp
//   node mcp-smoke.js stdio          starts `node server.js --stdio`
//
// Both modes compile a program with sustc through the server and prepare a
// call of it. HTTP mode checks that no key-handling tool is offered. Stdio
// mode makes a key, signs the call, and checks the signature, and that the
// secret never comes back.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { Keypair } from "@solana/web3.js";

const [mode, url] = process.argv.slice(2);
const client = new Client({ name: "sust-smoke", version: "0.1.0" });
const assert = (c, m) => {
  if (!c) throw new Error(m);
};
const call = async (name, args = {}) => {
  const r = await client.callTool({ name, arguments: args });
  const t = r.content[0].text;
  if (r.isError) throw new Error(`${name}: ${t}`);
  return JSON.parse(t);
};

if (mode === "http") {
  await client.connect(new StreamableHTTPClientTransport(new URL(url)));
} else if (mode === "stdio") {
  await client.connect(new StdioClientTransport({ command: process.execPath, args: ["server.js", "--stdio"], env: process.env }));
} else {
  console.error("usage: node mcp-smoke.js http <url> | stdio");
  process.exit(2);
}

const tools = (await client.listTools()).tools.map((t) => t.name).sort();
console.log("tools:", tools.join(", "));
assert(tools.includes("sust_audit"), "policy report available");
const prompt = await client.getPrompt({ name: "sust_design", arguments: { goal: "Cap payments." } });
assert(prompt.messages[0].content.text.includes("sust_compile"), "compiler-guided prompt");

const programId = Keypair.generate().publicKey.toBase58();
const someone = () => Keypair.generate().publicKey.toBase58();

// ---------- the compiler, through the server ----------
const source = `vault Tip {
    state { tips: u64 }
    guarded fn tip(to: address, amount: u64) {
        require amount > 0
        self.tips = self.tips + 1
        transfer(to, amount)
    }
}`;
const checked = await call("sust_check", { source });
assert(checked.ok === true, `sust_check: ${checked.error}`);
const audit = await call("sust_audit", { source });
assert(audit.report.diagnostics.some(d => d.code === "S101" && d.line === 6), "recipient policy position");
assert(audit.report.functions[0].estimatedCu > audit.report.functions[0].verifyCu, "CU estimate");
const quote = await call("sust_quote", { source });
const commented = await call("sust_quote", { source: `// header\n  ${source}\n // footer` });
assert(quote.tokens > 0 && quote.tokens === commented.tokens, "source tokens exclude comments");
const operators = await call("sust_quote", { source: "a >= 10_000 && b != 0" });
assert(operators.tokens === 7, "one unit per multi-character symbol and numeric literal");
if (mode === "http") {
  assert(quote.mode === "preview" && quote.costAtoms === "0", "smoke requires a free preview server");
  assert(checked.usage.tokens === quote.tokens && checked.usage.chargedAtoms === "0", "usage receipt must match quote");
}
const wrong = await call("sust_check", { source: source.replace("amount > 0", "amount") });
assert(wrong.ok === false && /program\.sust:4:17: error: .*must be bool/.test(wrong.error), `wrong error: ${wrong.error}`);
const compiled = await call("sust_compile", { source, programId });
assert(JSON.stringify(compiled.report) === JSON.stringify(audit.report), "standalone vs compiled report");
assert(compiled.solanaIdl.address === programId && compiled.solanaIdl.instructions.length === 6, "Solana IDL");
if (mode === "http") assert(compiled.usage.tokens === quote.tokens, "IDL and Rust billed as one operation");
assert(compiled.idl.functions[0].name === "tip" && compiled.idl.stateLen === 8, "idl");
assert(compiled.rust.includes("fn f_tip(cx: &mut Call, p_to: sust_runtime::Pubkey, p_amount: u64)"), "generated Rust");
const messy = await call("sust_fmt", { source: "vault  A{ // c\nguarded fn f(x:u64){require x>(1+2)*3}}" });
assert(messy.source === "vault A {  // c\n    guarded fn f(x: u64) {\n        require x > (1 + 2) * 3\n    }\n}\n", `sust_fmt: ${JSON.stringify(messy)}`);
const tok = await call("sust_compile", { source: "vault T { guarded fn f(a: address, b: address) { transfer_token(a, b, token_balance(a)) } }" });
assert(tok.idl.tokens === true, "tokens flag in the idl");
const examples = await call("sust_examples");
if (mode === "http") {
  assert(Object.keys(examples).includes("allowance.sust"), "examples");
  const restricted = await call("sust_compile", { source: examples["restricted.sust"] });
  assert(restricted.report.warningCount === 0 && restricted.idl.functions.length === 2, "restricted fixture");
}

const to = someone();
const callOf = { idl: compiled.idl, function: "tip", args: { to, amount: "1000" } };

if (mode === "http") {
  assert(!tools.includes("sust_keygen") && !tools.includes("sust_sign"), "hosted server must not offer key tools");
  const pk = "11".repeat(32);
  const v = await call("sust_vault_address", { programId, publicKey: pk });
  assert(v.vault && v.treasury, "addresses");
  const associated = await call("sust_compile", { source: examples["associated.sust"] });
  const payment = { idl: associated.idl, function: "pay", args: { owner: someone(), mint: someone(), amount: "50" } };
  const prepared = await call("sust_call_message", { programId, vault: v.vault, nonce: "0", ...payment });
  assert(prepared.callHex.length === 2 * (1 + 6 * 32 + 8), "derived PDA, treasury and two ATAs");
  const tokenPlan = await call("sust_build_call", { programId, publicKey: pk, authority: someone(),
    ...payment, signature: "00".repeat(7856) });
  const metas = tokenPlan.transactions.at(-1).instructions.at(-1).keys;
  assert(metas.some(k => k.isSigner && k.pubkey === payment.args.owner), "owner signature required");
  assert(metas.some(k => k.pubkey === "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"), "Token-2022 program");
  const m = await call("sust_call_message", { programId, vault: v.vault, nonce: "0", ...callOf });
  assert(m.messageHex.length === 64 && m.callHex.length === 2 * (1 + 32 + 8), "message");
  // The same call given as source instead of idl must be the same bytes.
  const m2 = await call("sust_call_message", { programId, vault: v.vault, nonce: "0", source, function: "tip", args: callOf.args });
  assert(m2.messageHex === m.messageHex, "idl and source disagree");
  const bad = await call("sust_verify", { publicKey: pk, message: m.messageHex, signature: "00".repeat(7856) });
  assert(bad.valid === false, "garbage signature must be invalid");
  const built = await call("sust_build_call", { programId, publicKey: pk, authority: someone(), ...callOf, signature: "00".repeat(7856) });
  assert(built.transactions.length <= 9, `expected at most 9 transactions, got ${built.transactions.length}`);
  assert(built.transactions[0].instructions.length === 2, "the first transaction opens the session and starts the upload");
  const last = built.transactions.at(-1).instructions.at(-1);
  assert(last.keys.some((k) => k.pubkey === to && k.isWritable), "the paid address must be among Execute's accounts");
  console.log(`ok: compiler answers, no key tools; a call is ${built.transactions.length} transactions`);
} else {
  const keyFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "sust-")), "key.json");
  const k = await call("sust_keygen", { keyFile });
  assert(!JSON.stringify(k).includes(JSON.parse(fs.readFileSync(keyFile)).secretKey), "secret key leaked");
  const v = await call("sust_vault_address", { programId, publicKey: k.publicKey });
  const m = await call("sust_call_message", { programId, vault: v.vault, nonce: "0", ...callOf });
  const s = await call("sust_sign", { keyFile, message: m.messageHex });
  assert(!JSON.stringify(s).includes(JSON.parse(fs.readFileSync(keyFile)).secretKey), "secret key leaked");
  const ok = await call("sust_verify", { publicKey: k.publicKey, message: m.messageHex, signature: s.signatureHex });
  assert(ok.valid === true, "signature must verify");
  let refused = false;
  try {
    await call("sust_keygen", { keyFile });
  } catch {
    refused = true;
  }
  assert(refused, "keygen must not overwrite a key file");
  fs.rmSync(path.dirname(keyFile), { recursive: true });
  console.log("ok: compiler answers; key made and used locally, secret never returned, overwrite refused");
}
await client.close();
