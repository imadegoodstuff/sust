#!/usr/bin/env node
// Bring your own chat-completions model. Never evaluate model output or
// invoke a wallet. The only accepted output is compiler-checked Sust source.
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const sample = readFileSync(new URL("../../examples/restricted.sust", import.meta.url), "utf8");
const instructions = `Return only one complete .sust file, without Markdown or commands.
One vault, with const, state and guarded fn. Types: u64, bool, address. No imports, loops, helper calls or address literals.
Use immutable let, self.field writes, require boolean, if/else, now(), balance(), transfer(to, amount), token_balance(account) or transfer_token(from, to, amount).
The runtime verifies an SLH-DSA signature binding this call and consumes the vault nonce. Do not invent signature primitives or request keys.
Honor the requested semantics. Establish payment recipients and limits before movement, bound arithmetic and write state before transfers.
Do not silence a diagnostic by removing requested behavior. If impossible, output an empty response.
Example:\n${sample}`;

export async function draft(goal, complete, { verify = false, compiler = process.env.SUSTC || "sustc" } = {}) {
  if (!goal?.trim() || goal.length > 4096) throw Error("Provide a goal of 1–4096 characters.");
  const messages = [{ role: "system", content: instructions }, { role: "user", content: goal }];
  const dir = mkdtempSync(join(tmpdir(), "sust-ai-"));
  const source = join(dir, "draft.sust");
  const env = { ...process.env };
  delete env.SUST_AI_KEY;
  try {
    for (let attempt = 1; attempt <= 3; attempt++) {
      const answer = await complete(messages);
      if (typeof answer !== "string" || !answer.trim()) throw Error("The model returned no source.");
      const code = (answer.trim().match(/^```(?:sust)?\s*\n([\s\S]*?)\n```$/i)?.[1] ?? answer.trim()) + "\n";
      if (Buffer.byteLength(code) > 65536) throw Error("Draft exceeds 64 KiB.");
      writeFileSync(source, code, { mode: 0o600 });
      let feedback;
      try {
        const raw = execFileSync(compiler, ["compile", "draft.sust"], {
          cwd: dir, env, timeout: 10000, maxBuffer: 8 << 20, stdio: ["ignore", "pipe", "pipe"],
        });
        const { report, idl } = JSON.parse(raw);
        if (report.warningCount === 0) {
          if (verify) {
            const checker = fileURLToPath(new URL("../../scripts/verify-artifact.py", import.meta.url));
            execFileSync("python3", [checker, source], { env, timeout: 180000, stdio: ["ignore", "pipe", "inherit"] });
          }
          return { code, idl, report, attempt };
        }
        feedback = JSON.stringify(report.diagnostics.slice(0, 12));
      } catch (error) {
        if (error.status !== 1 || !error.stderr?.length) throw error;
        feedback = String(error.stderr).slice(0, 3000);
      }
      if (attempt === 3) throw Error(`No clean draft after three attempts:\n${feedback}`);
      messages.push({ role: "assistant", content: code },
        { role: "user", content: `Correct the following compiler diagnostics. Keep the requirements intact.\n${feedback}` });
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function complete(messages) {
  const { SUST_AI_URL, SUST_AI_MODEL, SUST_AI_KEY } = process.env;
  if (!SUST_AI_URL || !SUST_AI_MODEL) throw Error("Set SUST_AI_URL and SUST_AI_MODEL for your chat completions provider.");
  const url = new URL(SUST_AI_URL);
  const local = url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (!local && url.protocol !== "https:") throw Error("Use HTTPS or loopback HTTP.");
  const headers = { "Content-Type": "application/json" };
  if (SUST_AI_KEY) headers.Authorization = `Bearer ${SUST_AI_KEY}`;
  const response = await fetch(url, {
    method: "POST", headers, redirect: "error", signal: AbortSignal.timeout(90000),
    body: JSON.stringify({ model: SUST_AI_MODEL, messages, max_tokens: 4096, stream: false }),
  });
  if (!response.ok) throw Error(`Model provider responded with HTTP ${response.status}.`);
  return (await response.json()).choices?.[0]?.message?.content;
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const args = process.argv.slice(2);
  try {
    const result = await draft(args.filter(a => a !== "--verify").join(" "), complete, { verify: args.includes("--verify") });
    console.error(`${result.idl.name}: compiled on attempt ${result.attempt}, no policy warnings. Review behavior before use.`);
    process.stdout.write(result.code);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
