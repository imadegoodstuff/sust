// Used by tools/proof/integration.py, with a disposable local program.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const [policy, file, expected] = process.argv.slice(2);
const { programId, rpc } = JSON.parse(readFileSync(policy, "utf8"));
assert.equal(rpc, "http://127.0.0.1:19447");
const source = readFileSync(file, "utf8");
const client = new Client({ name: "proof-smoke", version: "1" });
async function call(name, args = {}) {
  const result = await client.callTool({ name, arguments: args });
  assert(!result.isError, result.content[0].text);
  return JSON.parse(result.content[0].text);
}
try {
  await client.connect(new StdioClientTransport({
    command: process.execPath, args: ["js/server.js", "--stdio", "--proof"],
    env: { ...process.env, SUST_PROOF_POLICY: policy },
  }));
  const tools = (await client.listTools()).tools.map(t => t.name);
  assert(!tools.includes("sust_sign") && !tools.includes("sust_keygen"));
  assert(tools.includes("sust_verify") && tools.includes("sust_verify_program"));
  const prompt = await client.getPrompt({ name: "sust_review", arguments: { function: "redeem" } });
  assert(prompt.messages[0].content.text.includes("sust_proof_agent"));
  assert.equal((await call("sust_verify_program", { source: source + " ", programId })).decision, "DENY");
  let state = await call("sust_verify_program", { source, programId });
  assert.equal(state.status, "building");
  while (state.status === "building") {
    await delay(1500);
    state = await call("sust_evidence");
  }
  assert.equal(state.status, "ready", JSON.stringify(state));
  const { evidence, evidenceSha256 } = state;
  assert.equal(evidence.artifactSha256["program.so"], expected);
  assert.equal(evidence.deployment.immutable, true);
  assert.equal(evidence.invariants.length, 4);
  const check = fn => call("sust_proof_agent", { function: fn, evidenceSha256 });
  assert.equal((await check("configure")).decision, "DENY");
  const result = await check("redeem");
  assert.equal(result.decision, "ALLOW", JSON.stringify(result));
  console.log("PROOF-MCP-OK", { evidenceSha256, deployment: evidence.deployment,
    claims: evidence.invariants.map(c => c.id), configure: "DENY", redeem: result.decision });
} finally {
  await client.close();
}
