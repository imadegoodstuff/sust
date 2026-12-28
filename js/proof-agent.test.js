import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { setImmediate } from "node:timers/promises";
import test from "node:test";
import { proofGate } from "./proof-agent.js";

const source = "fixture", programId = "1".repeat(31) + "3", genesisHash = "1".repeat(31) + "2";
const sourceSha256 = createHash("sha256").update(source).digest("hex");
const claim = { id: "one_use", kind: "single_use" };
const policy = {
  programId, genesisHash, sourceSha256, rpc: "http://127.0.0.1:19447", function: "redeem",
  maxLamports: "9007199254740993", require: [claim],
  writers: [{ field: "used", function: "redeem" }, { field: "payee", function: "configure" }],
};
const receipt = {
  evidenceSha256: "b".repeat(64),
  evidence: {
    schema: "sust-evidence-v1", programId, genesisHash, sourceSha256,
    lean: { status: "checked" }, cleanBuilds: 2, warningCount: 0, usesTokens: false,
    invariants: [{ ...claim, function: "redeem", status: "checked" }],
    stateWriters: { used: ["redeem"], payee: ["configure"] },
    functions: [{ name: "redeem", effects: { solUpperBoundLamports: policy.maxLamports } }],
    deployment: { status: "matched", commitment: "finalized", immutable: true, upgradeAuthority: null },
    notEstablished: ["source_to_elf_equivalence"],
  },
};
const input = { source, programId };
const request = { function: "redeem", evidenceSha256: receipt.evidenceSha256 };

test("only the operator-pinned source can start a job; no tool-supplied verdict or replay", async () => {
  let now = 0, calls = 0;
  const gate = proofGate(policy, () => { calls++; return receipt; }, () => now);
  assert.equal(gate.decide(request).decision, "DENY");
  assert.equal(gate.start({ ...input, programId: genesisHash }).decision, "DENY");
  assert.equal(gate.start({ ...input, source: source + "\n" }).decision, "DENY");
  gate.start(input);
  gate.start(input);
  assert.equal(gate.decide(request).decision, "DENY");
  await setImmediate();
  assert.equal(calls, 1);
  assert.equal(gate.decide({ ...request, function: "configure" }).decision, "DENY");
  assert.equal(gate.decide({ ...request, evidenceSha256: sourceSha256 }).decision, "DENY");
  assert.equal(gate.decide(request).decision, "ALLOW");
  now = 300_000;
  assert.deepEqual(gate.decide(request).reasons, ["expired"]);
});

test("failure invalidates previous successful evidence; rejected reports cannot be edited into grants", async () => {
  let pass = true;
  const gate = proofGate(policy, () => {
    if (!pass) throw Error("RPC unavailable");
    return receipt;
  });
  gate.start(input);
  await setImmediate();
  assert.equal(gate.decide(request).decision, "ALLOW");
  gate.current().evidence.stateWriters.payee.pop();
  assert.deepEqual(gate.current().evidence.stateWriters.payee, ["configure"]);
  pass = false;
  gate.start(input);
  assert.equal(gate.decide(request).decision, "DENY");
  await setImmediate();
  assert.deepEqual(gate.decide(request).reasons, ["verification_failed"]);
});

test("deployment, evidence, policy and state-write scope must all match", async () => {
  for (const [reason, mutate] of [
    ["immutable_deployment", e => e.deployment = { status: "not_checked" }],
    ["immutable_deployment", e => e.deployment.upgradeAuthority = programId],
    ["immutable_deployment", e => e.deployment.commitment = "confirmed"],
    ["target", e => e.genesisHash = programId],
    ["target", e => e.sourceSha256 = "0".repeat(64)],
    ["reproduction_or_model", e => e.cleanBuilds--],
    ["reproduction_or_model", e => e.lean.status = "unknown"],
    ["missing:one_use", e => e.invariants[0].kind = "exit"],
    ["missing:one_use", e => e.invariants[0].function = "configure"],
    ["missing:one_use", e => e.invariants[0].status = "unknown"],
    ["state_writers", e => e.stateWriters.payee.push("redirect")],
    ["sol_bound", e => e.functions[0].effects.solUpperBoundLamports = "9007199254740994"],
    ["sol_bound", e => e.functions[0].effects.solUpperBoundLamports = null],
    ["token_effects_not_supported", e => e.usesTokens = true],
    ["warnings", e => e.warningCount++],
  ]) {
    const other = structuredClone(receipt);
    mutate(other.evidence);
    const gate = proofGate(policy, () => other);
    gate.start(input);
    await setImmediate();
    assert.deepEqual(gate.decide(request).reasons, [reason]);
  }
});

test("invalid or underspecified operator policy fails at startup", () => {
  for (const invalid of [{ require: [] }, { maxLamports: 1 }, { rpc: "file:///tmp/not-rpc" },
    { rpc: "http://example.org" }, { maxLamports: "18446744073709551616" },
    { writers: undefined }, { allowAnyway: true }, { programId: "1".repeat(32) }])
    assert.throws(() => proofGate({ ...policy, ...invalid }));
});
