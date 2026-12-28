// Sust MCP server and website.
//
//   node server.js            HTTP: website at /, MCP (Streamable HTTP) at POST /mcp.
//                             Holds no keys and never asks for one.
//   node server.js --stdio    Local MCP over stdio. Adds sust_keygen and sust_sign,
//                             which keep the secret key in a file on this machine;
//                             the key itself is never returned to the caller.
//
// The compiler tools run the sustc binary: $SUSTC, ./bin/sustc, or sustc on PATH.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { PublicKey } from "@solana/web3.js";
import { z } from "zod";
import * as sust from "./sdk.js";
import { createMeter, UsageError } from "./meter.js";

const LOCAL = process.argv.includes("--stdio");
const proofMode = LOCAL && (process.argv.includes("--proof") || process.env.SUST_PROOF_POLICY !== undefined);
if (proofMode && !process.env.SUST_PROOF_POLICY) throw Error("Proof mode requires SUST_PROOF_POLICY");
const proofTools = proofMode ? await import("./proof-agent.js") : null;
const here = path.dirname(fileURLToPath(import.meta.url));
const MAX_SOURCE = 64 * 1024;

const hexBytes = (s, what, len) => {
  const clean = s.replace(/^0x/, "");
  if (!/^([0-9a-fA-F]{2})*$/.test(clean)) throw new Error(`${what} is not valid hex`);
  const b = Buffer.from(clean, "hex");
  if (len !== undefined && b.length !== len) throw new Error(`${what} must be ${len} bytes, got ${b.length}`);
  return b;
};
const pubkey = (s, what) => {
  try {
    return new PublicKey(s);
  } catch {
    throw new Error(`${what} is not a valid Solana address`);
  }
};
const text = (value) => ({
  content: [{ type: "text", text: typeof value === "string" ? value : JSON.stringify(value, null, 2) }],
});
const fail = (e) => ({ content: [{ type: "text", text: `error: ${e.message ?? e}` }], isError: true });
const guarded = (fn) => async (args) => {
  try {
    return text(await fn(args));
  } catch (e) {
    return fail(e);
  }
};
const ixJson = (ix) => ({
  programId: ix.programId.toBase58(),
  keys: ix.keys.map((k) => ({ pubkey: k.pubkey.toBase58(), isSigner: k.isSigner, isWritable: k.isWritable })),
  dataBase64: ix.data.toString("base64"),
});
const show = (o) =>
  Object.fromEntries(
    Object.entries(o).map(([k, v]) => [
      k,
      typeof v === "bigint"
        ? v.toString()
        : Buffer.isBuffer(v)
          ? v.toString("hex")
          : v instanceof PublicKey
            ? v.toBase58()
            : v && typeof v === "object"
              ? show(v)
              : v,
    ])
  );

// ---------- the compiler ----------

const SUSTC =
  process.env.SUSTC ?? (fs.existsSync(path.join(here, "bin", "sustc")) ? path.join(here, "bin", "sustc") : "sustc");

/** Run `sustc <command>` on a source text. Resolves { ok, stdout, stderr }. */
function sustc(command, source, flags = []) {
  if (Buffer.byteLength(source) > MAX_SOURCE) throw new Error(`source is larger than ${MAX_SOURCE} bytes`);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sust-"));
  fs.writeFileSync(path.join(dir, "program.sust"), source);
  return new Promise((resolve, reject) => {
    execFile(SUSTC, [command, "program.sust", ...flags], { cwd: dir, timeout: 5000, maxBuffer: 8 << 20 }, (err, stdout, stderr) => {
      fs.rmSync(dir, { recursive: true, force: true });
      if (err && err.code === "ENOENT") return reject(new Error("the sustc compiler is not installed next to this server"));
      if (err && typeof err.code !== "number") return reject(new Error(`sustc did not finish: ${err.message}`));
      resolve({ ok: !err, stdout, stderr: stderr.trim() });
    });
  });
}

/** The interface of a program, given as IDL or compiled from source. */
async function interfaceOf({ idl, source }) {
  if (idl) {
    if (!Array.isArray(idl.functions) || typeof idl.stateLen !== "number") throw new Error("idl is not a sustc interface");
    return idl;
  }
  if (!source) throw new Error("give the program's idl or its source");
  const r = await sustc("idl", source);
  if (!r.ok) throw new Error(r.stderr);
  return JSON.parse(r.stdout);
}

const programArgs = {
  idl: z
    .object({})
    .passthrough()
    .optional()
    .describe("the program's interface: the <name>.json written by `sustc build`, or `idl` from sust_compile"),
  source: z.string().optional().describe("alternatively the program's .sust source; it is compiled to get the interface"),
};
const callArgs = {
  ...programArgs,
  function: z.string().describe("name of the guarded fn to call"),
  args: z
    .record(z.any())
    .optional()
    .describe("arguments by parameter name: u64 as a decimal string, bool as true/false, address as base58"),
};
/** MCP arguments to the SDK's: u64 may arrive as a string or a number. */
function encode(idl, fn, args = {}, program, vault) {
  const f = idl.functions.find((x) => x.name === fn);
  const fixed = { ...args };
  for (const p of f?.params ?? []) {
    const v = fixed[p.name];
    if (p.type === "u64" && (typeof v === "string" || typeof v === "number")) {
      if (!/^\d+$/.test(String(v))) throw new Error(`'${p.name}' must be a whole number, as a decimal string`);
      fixed[p.name] = BigInt(v);
    }
    if (p.type === "address" && typeof v === "string") fixed[p.name] = pubkey(v, `'${p.name}'`);
  }
  return sust.encodeCall(idl, fn, sust.resolveAccounts(program, vault, idl, fn, fixed));
}

const vaultArgs = {
  programId: z.string().describe("address of the deployed program"),
  publicKey: z.string().describe("SLH-DSA-SHA2-128s public key, 32 bytes, hex"),
  hybrid: z.boolean().optional().describe("true if the vault also requires an ed25519 signature"),
  ed25519: z.string().optional().describe("the ed25519 address, only for hybrid vaults"),
};
function vaultOf({ programId, publicKey, hybrid = false, ed25519 }) {
  const program = pubkey(programId, "programId");
  const pk = hexBytes(publicKey, "publicKey", sust.PK_LEN);
  if (hybrid && !ed25519) throw new Error("a hybrid vault needs the ed25519 address");
  if (!hybrid && ed25519) throw new Error("ed25519 is only for hybrid vaults");
  const ed = hybrid ? pubkey(ed25519, "ed25519").toBuffer() : Buffer.alloc(32);
  const vault = sust.vaultAddress(program, pk, hybrid, ed);
  return { program, pk, hybrid, ed, vault, treasury: sust.treasuryAddress(program, vault) };
}

const sourceExamples = path.join(here, "..", "examples");
const exampleDir = fs.existsSync(sourceExamples) ? sourceExamples : path.join(here, "public", "examples");
const examples = () => {
  return fs.existsSync(exampleDir)
    ? Object.fromEntries(fs.readdirSync(exampleDir).filter((f) => f.endsWith(".sust")).map((f) => [f, fs.readFileSync(path.join(exampleDir, f), "utf8")]))
    : {};
};

const meter = await createMeter(process.env, sustc, LOCAL);

async function compileSource(source, programId) {
  if (programId !== undefined && (typeof programId !== "string" || !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(programId))) {
    return { ok: false, error: "Expected a Solana program ID in base58." };
  }
  const r = await sustc("compile", source, programId ? ["--program-id", programId] : []);
  return r.ok ? { ok: true, ...JSON.parse(r.stdout) } : { ok: false, error: r.stderr };
}

async function auditSource(source) {
  const r = await sustc("audit", source);
  return r.ok ? { ok: true, report: JSON.parse(r.stdout) } : { ok: false, error: r.stderr };
}

async function formatSource(source) {
  const r = await sustc("fmt", source);
  return r.ok ? { ok: true, source: r.stdout } : { ok: false, error: r.stderr };
}

function buildServer(authorization) {
  const server = new McpServer({ name: "sust", version: "0.1.0" });
  function sourceTool(name, description, schema, work) {
    const billing = meter.policy.mode === "prepaid" ? {
      requestId: z.string().optional().describe("Unique UUID for this paid source operation. Reuse only for retries."),
      maxAtoms: z.string().optional().describe("Approved maximum charge in mint base units. Get a free sust_quote first."),
    } : {};
    server.tool(name, description, { ...schema, ...billing }, guarded(({ requestId, maxAtoms, ...args }) => {
      if (args.idl || args.source === undefined) return work(args);
      return meter.run({ authorization, id: requestId, max: maxAtoms }, name, args, () => work(args));
    }));
  }

  server.tool(
    "sust_info",
    "What Sust is, the language in brief, its sizes and limits, and which tools this server offers.",
    {},
    guarded(async () => ({
      what: "Sust is a small programming language for Solana programs whose functions run only with a post-quantum signature.",
      usage: LOCAL ? { mode: "local" } : meter.policy,
      language: {
        file: "one `vault Name { ... }` per .sust file",
        members: "const NAME: type = expr | state { field: type, ... } | invariant id: kind(args) | guarded fn name(param: type, ...) { ... }",
        invariants: "single_use(fn, self.flag), authority(fn, signer, self.owner), recipient(fn, self.dest), conserve_sol(), sol_per_call(lamports), exit(fn, to). Source checks, not ELF proofs.",
        types: "u64, bool, address. Parameters also support signer, treasury_pda, pda(seed), token_account(mint, owner), token2022_account(mint, decimals, owner), associated_token(mint, owner) and associated_token2022(mint, decimals, owner). Call builders derive PDAs and ATAs.",
        statements:
          "let x = expr | self.field = expr | require expr | if expr { } else { } | transfer(to, lamports) | transfer_token(from, to, amount)",
        expressions:
          "+ - * / % (checked: overflow and division by zero stop the call), == != < <= > >=, && || !, now(), balance(), token_balance(account), self.field",
        tokens:
          "transfer_token uses classic SPL or typed Token-2022 TransferChecked. Token-2022 requires matching mint, decimals and base layouts except ImmutableOwner on canonical ATAs. See associated.sust and constrained.sust.",
        notIncluded: "loops, user-defined function calls, arbitrary CPI, transfer fees or hooks",
      },
      signature: "SLH-DSA-SHA2-128s (FIPS 205), pure mode, context 'sust-v1'",
      v2: "Hosted transaction builders use V1. For domain separation use sustc build --genesis-hash and js/v2.js locally. Never send private keys. See https://sustlanguage.com/docs#v2",
      publicKeyBytes: sust.PK_LEN,
      signatureBytes: sust.SIG_LEN,
      call: "sust_build_call packs a call into as few transactions as fit: OpenSession with the first signature bytes, signature bytes, then the last bytes with Verify and Execute",
      compile: "sust_compile returns Rust, Sust IDL, Solana IDL and a source policy report. Use sust_audit for the report alone. Build the .so with sustc build locally.",
      workflow: "Use the sust_design prompt. Preserve the requested recipient and amount rules, review all diagnostics, and recompile after edits. Report estimates are not validator measurements or formal proofs.",
      keys: proofMode ? "Proof mode: no key generation or signing. Use sust_review for local function admission." : LOCAL
        ? "local mode: sust_keygen and sust_sign keep the secret key in a file on this machine"
        : "this server holds no keys; generate and sign locally (node server.js --stdio, or the sust CLI)",
      status: "unaudited; not deployed to devnet or mainnet by this project",
    }))
  );

  server.tool("sust_examples", "The example programs, as .sust source.", {}, guarded(async () => examples()));

  server.registerPrompt("sust_design", {
    description: "Draft a Sust vault and iterate with the real compiler in your AI client.",
    argsSchema: { goal: z.string().min(1).max(4096).describe("Required behavior and policy. No keys or credentials.") },
  }, ({ goal }) => ({
    messages: [{ role: "user", content: { type: "text", text: [
      `Design a Sust contract for this requirement: ${goal}`,
      "Read sust_info and sust_examples. Clarify recipients, initialization, spending limits and the trust model. Name unsupported features; do not invent syntax.",
      "Write one vault with guarded fn, typed parameters (u64, bool, address), explicit require rules, checked arithmetic and state updates before transfers. A signed request is not a recipient allowlist.",
      "Quote the exact source with sust_quote. Only proceed without approval at zero cost. Otherwise obtain approval for each new operation and use its requestId and maxAtoms.",
      "Call sust_compile. Fix errors using line/column diagnostics. Review report.diagnostics with the user; do not remove required behavior just to silence a warning. Requote edits and recompile, at most three attempts.",
      "Return the last exact source, compiler status, remaining warnings, IDL summary, CU estimates and positive/rollback tests. Never claim compilation proves implementation correctness. Do not sign, deploy or submit a transaction.",
    ].join("\n") } }],
  }));

  server.tool("sust_quote", "Count Sust source tokens and estimate the charge without spending.",
    { source: z.string() }, guarded(async ({ source }) => ({ ...meter.policy, ...await meter.quote(source) })));

  sourceTool(
    "sust_check",
    "Check a .sust program with the compiler. Returns ok, or the error with its line and column.",
    { source: z.string().describe("the .sust source") },
    async ({ source }) => {
      const r = await auditSource(source);
      if (r.ok) r.summary = `${r.report.functions.length} guarded functions; ${r.report.warningCount} policy warnings`;
      return r;
    }
  );

  sourceTool("sust_audit", "Check source policies, returning locations, suggested changes and estimated Verify + Execute CU. Not a proof.",
    { source: z.string() }, ({ source }) => auditSource(source));

  sourceTool(
    "sust_compile",
    "Compile a .sust program: returns Rust, Sust idl, solanaIdl and a policy report including CU estimates.",
    { source: z.string().describe("the .sust source"), programId: z.string().optional().describe("Bind the Solana IDL to a known deployment. Omit for an unbound schema.") },
    async ({ source, programId }) => {
      const result = await compileSource(source, programId);
      if (result.ok) result.next = "`sustc build program.sust` turns this into a deployable .so (needs cargo build-sbf)";
      return result;
    }
  );

  sourceTool(
    "sust_fmt",
    "Print a .sust program in the standard layout. Comments are kept and the program's meaning does not change.",
    { source: z.string().describe("the .sust source") },
    ({ source }) => formatSource(source)
  );

  server.tool(
    "sust_vault_address",
    "Derive the vault address and its treasury (the address that holds the SOL) for a post-quantum public key.",
    vaultArgs,
    guarded(async (a) => {
      const v = vaultOf(a);
      return { vault: v.vault.toBase58(), treasury: v.treasury.toBase58(), depositTo: v.treasury.toBase58() };
    })
  );

  server.tool(
    "sust_init_vault",
    "Build the instruction that creates a vault. Anyone can pay for it; the address is fixed by the keys.",
    { ...vaultArgs, payer: z.string().describe("address that pays the rent and signs") },
    guarded(async (a) => {
      const v = vaultOf(a);
      return {
        vault: v.vault.toBase58(),
        instruction: ixJson(sust.initVaultIx(v.program, pubkey(a.payer, "payer"), v.pk, v.hybrid, v.ed)),
      };
    })
  );

  sourceTool(
    "sust_call_message",
    "The 32 bytes the vault owner must sign to authorize one call of a guarded fn. It binds program, vault, nonce, function and every argument.",
    {
      programId: z.string(),
      vault: z.string(),
      nonce: z.string().describe("the vault's current nonce, as a decimal string"),
      ...callArgs,
    },
    async (a) => {
      const call = encode(await interfaceOf(a), a.function, a.args, pubkey(a.programId, "programId"), pubkey(a.vault, "vault"));
      const hash = sust.callHash(call.data);
      return {
        callHex: call.data.toString("hex"),
        callHashHex: hash.toString("hex"),
        messageHex: sust.callMessage(pubkey(a.programId, "programId"), pubkey(a.vault, "vault"), BigInt(a.nonce), hash).toString("hex"),
        signWith: "SLH-DSA-SHA2-128s, context 'sust-v1'",
      };
    }
  );

  server.tool(
    "sust_verify",
    "Check a signature off chain by the same rule the program applies on chain.",
    {
      publicKey: z.string().describe("32 bytes, hex"),
      message: z.string().describe("the 32-byte call message, hex"),
      signature: z.string().describe("7,856 bytes, hex"),
    },
    guarded(async (a) => ({
      valid: sust.verifyCall(hexBytes(a.publicKey, "publicKey"), hexBytes(a.message, "message"), hexBytes(a.signature, "signature")),
    }))
  );

  sourceTool(
    "sust_build_call",
    "Build every instruction of a call, grouped into the transactions to send in order. The authority signs each one.",
    {
      ...vaultArgs,
      authority: z.string().describe("address that pays fees and session rent and signs the transactions"),
      ...callArgs,
      signature: z.string().describe("the SLH-DSA signature over the call message, hex"),
      accounts: z
        .array(z.string())
        .optional()
        .describe("further accounts the function touches: addresses it reads from state, such as a token account kept in `self`"),
    },
    async (a) => {
      const v = vaultOf(a);
      const authority = pubkey(a.authority, "authority");
      const call = encode(await interfaceOf(a), a.function, a.args, v.program, v.vault);
      const signature = hexBytes(a.signature, "signature", sust.SIG_LEN);
      const session = sust.sessionAddress(v.program, v.vault, authority);
      const edSigner = v.hybrid ? new PublicKey(v.ed) : null;
      const plan = sust.planCall({
        programId: v.program,
        authority,
        vault: v.vault,
        call,
        signature,
        hybridSigner: edSigner,
        extra: (a.accounts ?? []).map((x) => pubkey(x, "accounts")),
      });
      // The last transaction starts with the compute budget instruction.
      const txs = plan.map((ixs, i) =>
        i < plan.length - 1
          ? { note: i === 0 ? "open the session and upload the start of the signature" : `upload signature part ${i + 1}`, instructions: ixs }
          : {
              note:
                "upload the end of the signature, verify it and run the function" + (edSigner ? "; the ed25519 key must sign too" : ""),
              computeUnitLimit: 1_400_000,
              instructions: ixs.slice(1),
            }
      );
      return {
        session: session.toBase58(),
        transactions: txs.map((t) => ({ ...t, instructions: t.instructions.map(ixJson) })),
      };
    }
  );

  sourceTool(
    "sust_decode_account",
    "Decode the data of a vault or session account. With the program's idl or source, the vault's state is decoded too.",
    { dataBase64: z.string().describe("account data, base64"), ...programArgs },
    async (a) => {
      const data = Buffer.from(a.dataBase64, "base64");
      if (data.length === sust.SESSION_LEN && data[0] === 2) return { type: "session", ...show(sust.decodeSession(data)) };
      const idl = a.idl || a.source ? await interfaceOf(a) : null;
      return { type: "vault", ...show(sust.decodeVault(data, idl)) };
    }
  );

  if (proofMode) {
    proofTools.installProofTools(server, process.env.SUST_PROOF_POLICY, guarded);
  } else if (LOCAL) {
    server.tool(
      "sust_keygen",
      "Generate a key pair on this machine. The secret key is written to keyFile and never returned.",
      { keyFile: z.string().describe("path for the new key file; must not exist yet") },
      guarded(async ({ keyFile }) => {
        const file = path.resolve(keyFile);
        const { publicKey, secretKey } = sust.keygen();
        // 'wx' fails if the file exists, so a key is never overwritten.
        fs.writeFileSync(file, JSON.stringify({ publicKey: publicKey.toString("hex"), secretKey: secretKey.toString("hex") }), {
          flag: "wx",
          mode: 0o600,
        });
        return { publicKey: publicKey.toString("hex"), keyFile: file };
      })
    );

    server.tool(
      "sust_sign",
      "Sign a 32-byte call message with the key in keyFile. Returns the signature, never the key.",
      { keyFile: z.string(), message: z.string().describe("the 32-byte call message, hex") },
      guarded(async ({ keyFile, message }) => {
        const key = JSON.parse(fs.readFileSync(path.resolve(keyFile), "utf8"));
        const msg = hexBytes(message, "message", 32);
        const sig = sust.signCall(hexBytes(key.secretKey, "secret key in keyFile"), msg);
        return { publicKey: key.publicKey, signatureHex: sig.toString("hex") };
      })
    );
  }

  return server;
}

if (LOCAL) {
  await buildServer().connect(new StdioServerTransport());
} else {
  const { default: express } = await import("express");
  const app = express();
  app.disable("x-powered-by");
  // Keep local development and internal health checks independent of public DNS.
  // A fixed destination preserves paths and query strings without trusting Host.
  app.use((req, res, next) => {
    const host = req.hostname?.toLowerCase().replace(/\.$/, "") ?? "";
    if (host === "sust.fly.dev" || host.endsWith(".sust.fly.dev") || host.endsWith(".sustlanguage.com")) {
      const pathAndQuery = req.originalUrl.startsWith("/") ? req.originalUrl : "/";
      return res.redirect(308, `https://sustlanguage.com${pathAndQuery}`);
    }
    next();
  });
  app.use(express.json({ limit: "1mb" }));
  meter.routes(app);

  // Stateless: a fresh server and transport per request.
  app.post("/mcp", async (req, res) => {
    const server = buildServer(req.headers.authorization);
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    res.on("close", () => {
      transport.close();
      server.close();
    });
    try {
      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch (e) {
      if (!res.headersSent) {
        res.status(500).json({ jsonrpc: "2.0", error: { code: -32603, message: "internal error" }, id: null });
      }
    }
  });
  const noSession = (_req, res) =>
    res.status(405).json({ jsonrpc: "2.0", error: { code: -32000, message: "stateless server: use POST /mcp" }, id: null });
  app.get("/mcp", noSession);
  app.delete("/mcp", noSession);

  for (const [operation, work] of [["compile", compileSource], ["audit", auditSource], ["fmt", formatSource]]) {
    app.post(`/api/${operation}`, async (req, res) => {
      const { source, requestId: id, maxAtoms: max } = req.body ?? {};
      const programId = operation === "compile" ? req.body?.programId : undefined;
      const args = programId === undefined ? { source } : { source, programId };
      try {
        res.json(await meter.run({ authorization: req.headers.authorization, id, max },
          operation, args, () => work(source, programId)));
      } catch (e) {
        const known = e instanceof UsageError;
        res.status(known ? e.status : 503).json({ ok: false, error: known ? e.message : "Compiler unavailable. Retry with the same request ID." });
      }
    });
  }

  app.get("/health", (_req, res) => res.json({ ok: true }));
  for (const name of ["Lang", "Fold", "Protocol", "Artifact", "Effects", "V2", "V2Trace", "Commit"]) {
    const file = path.join(here, "..", "proofs", "Sust", `${name}.lean`);
    app.get(`/proofs/${name}.lean`, (_req, res) => res.type("text/plain").sendFile(file));
  }
  for (const family of ["geist", "geist-mono"]) {
    const filename = `${family}-latin-wght-normal.woff2`;
    const font = path.join(here, "node_modules", "@fontsource-variable", family, "files", filename);
    app.get(`/fonts/${family}.woff2`, (_req, res) => res.sendFile(font, { maxAge: "7d" }));
  }
  const publicDir = path.join(here, "public");
  app.use("/examples", express.static(exampleDir));
  app.use("/downloads", express.static(path.join(here, "..", "editors", "vscode", "dist")));
  app.get(/^\/docs\/$/, (req, res) => res.redirect(308, req.originalUrl.replace(/^\/docs\//, "/docs")));
  app.use(express.static(publicDir, { extensions: ["html"] }));

  const port = Number(process.env.PORT ?? 8080);
  app.listen(port, "0.0.0.0", () => console.log(`sust: website and MCP on :${port}`));
}
