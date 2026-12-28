import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { draft } from "./sust-ai.mjs";

test("model retries are driven by actual compiler errors and policy diagnostics", async () => {
  const good = readFileSync(new URL("../../examples/restricted.sust", import.meta.url), "utf8");
  const result = await draft("Pay one recipient", async messages => {
    const last = messages.at(-1).content;
    if (messages.length === 2) return "vault V { fn f() {} }";
    if (messages.length === 4) {
      assert.match(last, /guarded fn/);
      return "vault V { guarded fn f(to: address) { transfer(to, 1) } }";
    }
    assert.match(last, /S101/);
    return `\`\`\`sust\n${good}\n\`\`\``;
  }, { verify: process.env.SUST_TEST_LEAN === "1" });
  assert.equal(result.attempt, 3);
  assert.equal(result.report.warningCount, 0);
  assert.equal(result.idl.name, "Restricted");
  assert.equal(result.code.trim(), good.trim());
});

test("a non-compiling answer never becomes a successful draft", async () => {
  let calls = 0;
  await assert.rejects(draft("Write a vault", async () => { calls++; return "nonsense"; }), /three attempts/);
  assert.equal(calls, 3);
});
