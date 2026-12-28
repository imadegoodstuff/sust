// Local-only, no wallet or signing tools. The model never supplies a policy,
// network endpoint, path, precomputed report, or admission result.
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { PublicKey } from "@solana/web3.js";
import { z } from "zod";

const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const hash = z.string().regex(/^[a-f0-9]{64}$/);
const name = z.string().regex(/^[A-Za-z_][A-Za-z0-9_]*$/);
const address = z.string().min(32).max(44).refine(s => {
  try {
    const pk = new PublicKey(s);
    return pk.toBase58() === s && !pk.equals(PublicKey.default);
  } catch { return false; }
});
const amount = z.string().regex(/^(0|[1-9][0-9]{0,19})$/).refine(s => BigInt(s) < 2n ** 64n);
const rule = z.object({
  id: name, kind: z.enum(["single_use", "authority", "recipient", "conserve_sol", "exit", "sol_per_call"]),
}).strict();
const policySchema = z.object({
  programId: address, genesisHash: address, sourceSha256: hash, function: name,
  maxLamports: amount, require: z.array(rule).min(1),
  // Explicitly acknowledge every function that may write any vault field.
  writers: z.array(z.object({ field: name, function: name }).strict()),
  rpc: z.string().url().refine(value => {
    const u = new URL(value);
    return !u.username && !u.password && !u.hash &&
      (u.protocol === "https:" || (u.protocol === "http:" && u.hostname === "127.0.0.1"));
  }),
}).strict();

function rebuild(p, source) {
  const path = fileURLToPath(new URL("../tools/proof/verify.py", import.meta.url));
  return new Promise((resolve, reject) => {
    const child = execFile("python3", ["-B", path, "-", "--program-id", p.programId,
      "--genesis-hash", p.genesisHash, "--url", p.rpc],
    { timeout: 900_000, maxBuffer: 8 << 20 }, (err, stdout) => {
      if (err) return reject(new Error("rebuild or deployment check failed"));
      try { resolve(JSON.parse(stdout)); } catch (e) { reject(e); }
    });
    child.stdin.on("error", reject);
    child.stdin.end(source);
  });
}

function evaluate(p, e) {
  const reasons = [];
  if (e.schema !== "sust-evidence-v1" || e.programId !== p.programId ||
      e.genesisHash !== p.genesisHash || e.sourceSha256 !== p.sourceSha256) reasons.push("target");
  if (e.cleanBuilds !== 2 || e.lean?.status !== "checked") reasons.push("reproduction_or_model");
  const d = e.deployment;
  if (d?.status !== "matched" || d.commitment !== "finalized" ||
      d.immutable !== true || d.upgradeAuthority !== null) reasons.push("immutable_deployment");
  if (e.warningCount !== 0) reasons.push("warnings");
  if (e.usesTokens !== false) reasons.push("token_effects_not_supported");
  for (const claim of p.require) {
    const target = ["conserve_sol", "sol_per_call"].includes(claim.kind) ? null : p.function;
    if (!e.invariants.some(i => i.id === claim.id && i.kind === claim.kind &&
        i.status === "checked" && i.function === target))
      reasons.push(`missing:${claim.id}`);
  }
  const writers = Object.entries(e.stateWriters).flatMap(([field, fns]) =>
    fns.map(fn => `${field}:${fn}`)).sort();
  const expected = p.writers.map(w => `${w.field}:${w.function}`).sort();
  if (JSON.stringify(writers) !== JSON.stringify(expected)) reasons.push("state_writers");
  const fn = e.functions.find(f => f.name === p.function);
  if (!fn) reasons.push("function");
  const bound = amount.safeParse(fn?.effects.solUpperBoundLamports);
  if (!bound.success || BigInt(bound.data) > BigInt(p.maxLamports)) reasons.push("sol_bound");
  return reasons;
}

// One pinned target per process. A long rebuild is started once; the client
// can poll without holding a single MCP request open across many minutes.
export function proofGate(config, run = rebuild, clock = () => performance.now()) {
  const p = policySchema.parse(config);
  let job;
  const deny = reason => ({ decision: "DENY", reasons: [reason] });
  function current() {
    if (!job) return deny("no_local_evidence");
    if (job.pending) return { status: "building", decision: "DENY", reasons: ["pending"] };
    if (!job.receipt) return deny("verification_failed");
    if (clock() - job.finished >= 300_000) return deny("expired");
    return { status: "ready", ...structuredClone(job.receipt) };
  }
  function start({ source, programId }) {
    if (programId !== p.programId || Buffer.byteLength(source) > 65536 || sha(source) !== p.sourceSha256)
      return deny("not_pinned");
    if (!job?.pending) {
      job = { pending: true };
      Promise.resolve().then(() => run(p, source)).then(receipt => {
        hash.parse(receipt.evidenceSha256);
        const checked = structuredClone(receipt);
        job = { receipt: checked, reasons: evaluate(p, checked.evidence), finished: clock() };
      }).catch(() => { job = {}; });
    }
    return current();
  }
  function decide({ evidenceSha256, function: fn }) {
    const result = current();
    if (result.status !== "ready") return result;
    if (evidenceSha256 !== result.evidenceSha256 || fn !== p.function) return deny("wrong_request");
    const permitted = job.reasons.length === 0;
    return {
      decision: permitted ? "ALLOW" : "DENY", reasons: [...job.reasons],
      function: fn, evidenceSha256, programId: p.programId, genesisHash: p.genesisHash,
      scope: "Function admission only. Not a signature, transaction approval or proof of account state.",
      notEstablished: result.evidence.notEstablished,
    };
  }
  return { start, current, decide };
}

export function installProofTools(server, file, guarded) {
  const gate = proofGate(JSON.parse(readFileSync(file, "utf8")));
  server.tool("sust_verify_program", "Start fresh V2 builds and finalized deployment comparison for the operator-pinned source. Poll sust_evidence.",
    { source: z.string().max(65536), programId: address }, guarded(gate.start));
  server.tool("sust_evidence", "Read the active local proof job. Never interpret pending as permission.",
    {}, guarded(gate.current));
  server.tool("sust_proof_agent", "Check one function against the pinned policy and current local evidence. No signing or execution.",
    { function: name, evidenceSha256: hash }, guarded(gate.decide));
  server.registerPrompt("sust_review", {
    description: "Review a Sust V2 deployment using independently reproduced local evidence.",
    argsSchema: { function: name },
  }, ({ function: fn }) => ({ messages: [{ role: "user", content: { type: "text", text:
    `Use sust_verify_program with exact user-provided source and program ID. Poll sust_evidence while building. ` +
    `Call sust_proof_agent for ${fn} with that evidenceSha256. Explain scope, writers, bounds and unproven items. ` +
    `Stop on denial or missing evidence. Never sign or send a transaction.` } }] }));
}
