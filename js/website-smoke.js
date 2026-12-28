// Usage: node js/website-smoke.js http://127.0.0.1:18135
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

const origin = new URL(process.argv[2]).origin;
async function request(path, data) {
  const res = await fetch(origin + path, {
    redirect: "error", signal: AbortSignal.timeout(20000),
    ...(data && { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data) }),
  });
  assert.equal(res.status, 200, path);
  return res;
}
const text = async path => (await request(path)).text();
const json = async (path, data) => (await request(path, data)).json();
assert.equal((await json("/api/agent-access")).mode, "preview", "smoke tests require free preview");
const [home, docs, guide] = await Promise.all(["/", "/docs", "/llms.txt"].map(text));
for (const page of [home, docs, guide]) {
  assert(!/sust\.fly\.dev|\w+\.sustlanguage\.com/.test(page));
  assert(page.includes("https://sustlanguage.com/mcp") && page.includes("sust_design"));
}
for (const link of docs.matchAll(/href="#([^"]+)"/g)) assert(docs.includes(`id="${link[1]}"`), link[1]);
for (const name of ["analysis", "verification", "toolchain", "keys", "v2", "benchmark"]) assert(docs.includes(`id="${name}"`));
assert(home.includes('data-view="report"') && home.includes('data-view="solanaIdl"'));
for (const proof of ["Artifact", "Effects", "Lang", "Fold", "Protocol", "V2", "V2Trace", "Commit"]) {
  assert.match(await text(`/proofs/${proof}.lean`), /theorem /);
}
const extension = Buffer.from(await (await request("/downloads/sust-0.1.0.vsix")).arrayBuffer());
assert(extension.includes("extension.vsixmanifest") && extension.includes("extension/extension.js"));
console.log("VSIX SHA-256", createHash("sha256").update(extension).digest("hex"));
const source = await text("/examples/restricted.sust");
const programId = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const good = await json("/api/compile", { source, programId });
assert(good.ok, good.error);
assert.equal(good.usage.chargedAtoms, "0");
assert.equal(good.solanaIdl.address, programId);
assert.equal(good.solanaIdl.instructions.length, 6);
assert.match(good.rust, /fn f_pay/);
assert.equal(good.report.warningCount, 0);
assert.equal(good.report.functions.length, good.idl.functions.length);
assert(good.report.functions.every(f => f.estimatedCu === f.verifyCu + f.executeCu && f.executeCu > 0));
const typed = await json("/api/compile", { source: await text("/examples/typed_vault.sust") });
assert(typed.ok && typed.idl.token2022, typed.error);
const effects = typed.report.functions.find(f => f.name === "pay2022").effects;
assert.equal(effects.transfers[0].kind, "token2022Transfer");
assert.equal(effects.transfers[0].amountUpperBound, "1000000");
assert.equal(effects.accountConstraints[0].constraint, "signer");
assert.equal((await json("/security-v2.json")).runtime.checks.length, 13);
assert.deepEqual((await json("/agility.json")).suiteMigration.operator, ["128s", "128f", "128s"]);
const trace = await json("/restricted-trace.json");
assert.equal(trace.execution.program_sha256, trace.artifacts_sha256["program.so"]);
assert.equal(trace.execution.steps.length, 8);
assert.equal(trace.execution.steps.filter(step => step.error === null).length, 3);
assert.equal(trace.execution.steps.at(-1).after.nonce, 3);
for (const [name, constraint] of [["constrained", "associated_token"], ["associated", "associated_token2022"]]) {
  assert(home.includes(`<option>${name}.sust</option>`));
  const source = await text(`/examples/${name}.sust`);
  const result = await json("/api/compile", { source });
  assert(result.ok, result.error);
  const params = result.idl.functions.find(f => f.name === "pay").params;
  assert.equal(params.find(p => p.name === "profile").seed, "owner");
  assert.equal(params.find(p => p.name === "src").constraint, constraint);
  assert.equal(params.find(p => p.name === "dst").owner, "owner");
  const incorrect = await json("/api/compile", { source: source.replace(", dst, amount)", ", src, amount)") });
  assert(!incorrect.ok && incorrect.error, "reject known self-transfers");
}
const open = { source: "vault V { guarded fn pay(user: address, amount: u64) {\n transfer(user, amount)\n} }" };
const audit = await json("/api/audit", open);
assert.deepEqual(audit.report.diagnostics.map(d => [d.code, d.line, d.column]), [["S101", 2, 2], ["S103", 2, 2]]);
assert.deepEqual((await json("/api/compile", open)).report, audit.report);
const denied = await json("/api/compile", { source: open.source.replace("guarded ", "") });
assert(!denied.ok && denied.error.includes("S100"));
console.log("OK: docs, proofs, VSIX, compiler, IDLs, CU, warnings, hard errors, free receipt");
