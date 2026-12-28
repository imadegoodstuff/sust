// Collect the measured numbers into public/results.json, which the website
// reads, copy the example programs next to it, and rewrite the "Measured"
// section of the README. No number on the site or in the README is typed in
// by hand.
//
//   node build-results.js
//
// Inputs: e2e-results.json (scripts/e2e.sh), ../difftest/results.txt
// (scripts/difftest-big.sh), ../difftest/interop-results.txt (scripts/interop.sh),
// ../deploy/*.so, ../examples/*.sust, ../sustc/src/main.rs (its test count),
// cli-test.log (scripts/cli-test.sh), public/fork.json (scripts/fork.sh),
// public/devnet.json if there is one (scripts/devnet.sh), ../proofs/audit.log
// (scripts/lean-audit.sh).

import fs from "node:fs";

const at = (p) => new URL(p, import.meta.url);
const read = (p) => fs.readFileSync(at(p), "utf8");
const field = (line, key) => {
  const m = line?.match(new RegExp(`${key}=(\\d+)`));
  if (!m) throw new Error(`no ${key} in: ${line}`);
  return Number(m[1]);
};
const lineOf = (text, prefix) => text.split("\n").find((l) => l.startsWith(prefix));

const e2e = JSON.parse(read("./e2e-results.json"));
const big = read("../difftest/results.txt");
const interop = read("../difftest/interop-results.txt");

const acvp = lineOf(big, "acvp:");
const random = lineOf(big, "random:");
const rcToNoble = lineOf(interop, "interop verify:");
const nobleToRust = lineOf(interop, "check:");

// The examples, with the size of what each compiles to.
fs.mkdirSync(at("./public/examples/"), { recursive: true });
const examples = fs
  .readdirSync(at("../examples/"))
  .filter((f) => f.endsWith(".sust"))
  .sort()
  .map((file) => {
    fs.copyFileSync(at(`../examples/${file}`), at(`./public/examples/${file}`));
    const name = file.replace(/\.sust$/, "");
    const idl = JSON.parse(read(`../deploy/${name}.json`));
    return {
      file,
      lines: read(`../examples/${file}`).trimEnd().split("\n").length,
      bytes: fs.statSync(at(`../deploy/${name}.so`)).size,
      functions: idl.functions.map((f) => f.name),
    };
  });

// Checks are shown in three tables: what the runtime stops, what the language
// does, and tokens with the one-step call.
const isLanguage = (name) => /^(vault\.sust|allowance|split|a function is called)/.test(name);
const isToken = (name) => /^(tokens|sendCall):/.test(name);
const compilerSource = ["main", "lex", "parse", "check", "gen", "fmt"].map((f) => read(`../sustc/src/${f}.rs`));

const cliLog = read("./cli-test.log");
const cliRun = cliLog.match(/: (\d+) transactions, ([\d.]+) s/);
if (!cliLog.includes("CLI-OK") || !cliRun) throw new Error("cli-test.log does not show a passed run");
const audit = read("../proofs/audit.log");
if (!audit.includes("AUDIT-OK")) throw new Error("proofs/audit.log does not show a passed audit");
const fork = JSON.parse(read("./public/fork.json"));
const devnet = fs.existsSync(at("./public/devnet.json")) ? JSON.parse(read("./public/devnet.json")) : null;
const pick = (r) => r && { ...r, transactions: { configure: r.transactions.configure.at(-1), pay: r.transactions.pay.at(-1) } };

const out = {
  measuredAt: new Date().toISOString(),
  examples,
  compiler: {
    lines: compilerSource.reduce((n, s) => n + s.split("\n").length, 0),
    dependencies: 0,
    unitTests: (compilerSource[0].match(/#\[test\]/g) || []).length,
    rejectedPrograms: (compilerSource[0].match(/^\s+bad\(/gm) || []).length,
  },
  cu: e2e.cu,
  call: e2e.call,
  cli: { transactions: Number(cliRun[1]), seconds: Number(cliRun[2]) },
  proofs: { theorems: Number(audit.match(/theorems: (\d+)/)[1]), lines: Number(audit.match(/lines: (\d+)/)[1]) },
  fork: pick(fork),
  devnet: pick(devnet),
  tokenChecks: e2e.checks.filter((c) => isToken(c.name)).map(({ name, pass, detail }) => ({ name, pass, detail })),
  attacks: e2e.checks.filter((c) => !isLanguage(c.name) && !isToken(c.name)).map(({ name, pass, detail }) => ({ name, pass, detail })),
  languageChecks: e2e.checks.filter((c) => isLanguage(c.name)).map(({ name, pass, detail }) => ({ name, pass, detail })),
  language: e2e.language,
  tests: {
    acvp: { cases: field(acvp, "cases"), wrong: field(acvp, "sust_wrong"), skippedPrehash: field(acvp, "skipped_prehash") },
    random: { signatures: field(random, "signatures"), cases: field(random, "cases"), differences: field(random, "differences") },
    rustcryptoToNoble: { cases: field(rcToNoble, "cases"), differences: field(rcToNoble, "rejected_by_noble") },
    nobleToRust: { cases: field(nobleToRust, "cases"), differences: field(nobleToRust, "differences") },
    onChain: e2e.differential,
  },
};
out.tests.total = {
  cases:
    out.tests.acvp.cases + out.tests.random.cases + out.tests.rustcryptoToNoble.cases + out.tests.nobleToRust.cases + out.tests.onChain.cases,
  differences:
    out.tests.acvp.wrong + out.tests.random.differences + out.tests.rustcryptoToNoble.differences + out.tests.nobleToRust.differences + out.tests.onChain.differences,
};

fs.writeFileSync(at("./public/results.json"), JSON.stringify(out, null, 2));
const all = [...out.attacks, ...out.languageChecks, ...out.tokenChecks];

// The same numbers, as the "Measured" section of the README.
const n = (x) => Number(x).toLocaleString("en-US");
const { cu, tests: t, language: lang, call } = out;
const checkRows = (rows) => rows.map((c) => `| ${c.name} | ${c.pass ? "ok" : "**FAILED**"} | ${c.detail ?? ""} |`).join("\n");
const measured = `
| Step | Compute units |
| --- | ---: |
| \`OpenSession\` | ${n(cu.openSession)} |
| \`Write\`, each | ${n(cu.write[0])} |
| \`Verify\`, all stages in one transaction | ${n(cu.verifySingleTransaction)} |
| \`Verify\`, one stage per transaction | ${n(Math.min(...cu.verifyStages))} to ${n(Math.max(...cu.verifyStages))} |
| \`Execute\`, \`pay\` of \`vault.sust\` | ${n(cu.execute)} |
| \`Verify\` + \`Execute\` in one transaction, \`pay\` of \`vault.sust\` | ${n(cu.verifyAndExecute)} |
| \`Verify\` + \`Execute\` in one transaction, \`spend\` of \`allowance.sust\` | ${n(cu.allowanceSpend)} |
| \`Verify\` + \`Execute\` in one transaction, \`payout\` of \`split.sust\` | ${n(cu.splitPayout)} |
| The last transaction of a packed call: end of the signature, \`Verify\`, \`Execute\`; \`pay\` of \`vault.sust\` | ${n(call.vaultPay.lastCu)} |
| The same for \`pay\` of \`token_vault.sust\`, which ends in an SPL Token transfer | ${n(cu.tokenPay)} |

The limit per transaction is 1,400,000.

Sent one instruction per transaction, a call is ${cu.minCallTransactions} transactions. \`sendCall\` packs
them by size: ${call.vaultPay.transactions} transactions for \`pay\` of \`vault.sust\`, ${call.tokenPay.transactions} for \`pay\` of
\`token_vault.sust\`, which lists more accounts. On the local validator that took
${(call.vaultPay.ms / 1000).toFixed(1)} s and ${(call.tokenPay.ms / 1000).toFixed(1)} s. From the command line (\`scripts/cli-test.sh\`, the program
deployed with \`solana program deploy\`): ${out.cli.transactions} transactions, ${out.cli.seconds} s.

| Example | Lines | Program, bytes |
| --- | ---: | ---: |
${examples.map((e) => `| \`examples/${e.file}\` | ${e.lines} | ${n(e.bytes)} |`).join("\n")}

### The language

Each row is a real transaction sequence against a program compiled from
\`.sust\`.

| Check | | Result |
| --- | --- | --- |
${checkRows(out.languageChecks)}

\`tests/checks.sust\` uses every operator. ${n(lang.cases)} calls with random and
edge-case arguments were sent to the compiled program, and the resulting
state, or the error, was compared with the same computation written
separately in JavaScript (\`reference\` in \`js/e2e.js\`): ${n(lang.succeeded)} ran to the
end, ${n(lang.overflow)} had to stop for overflow, ${n(lang.divideByZero)} for division by zero.
Differences: ${n(lang.differences)}.

### Tokens and the one-step call

| Check | | Result |
| --- | --- | --- |
${checkRows(out.tokenChecks)}

### On a fork of mainnet

\`scripts/fork.sh\` starts a local validator that clones the USDC mint from
mainnet, gives the treasury of a new vault ${n(Number(fork.before.reserve) / 1e6)} USDC, and runs
\`examples/token_vault.sust\` against it with the real SPL Token program:
\`configure\`, then \`pay\` of ${n(Number(fork.after.recipient) / 1e6)} USDC in ${fork.pay.transactions} transactions (${fork.pay.seconds} s), then a payment
over the limit, refused at \`${fork.refused.error}\`. The USDC in the treasury is put
there by the test; nothing here touches mainnet.
${devnet ? `
### On devnet

Program [\`${devnet.program}\`](https://explorer.solana.com/address/${devnet.program}?cluster=devnet),
vault \`${devnet.vault}\`.
\`pay\`: [${devnet.transactions.pay.slice(0, 16)}...](https://explorer.solana.com/tx/${devnet.transactions.pay}?cluster=devnet)
(${devnet.pay.transactions} transactions, ${devnet.pay.seconds} s). Over the limit: refused at \`${devnet.refused.error}\`.
` : ""}
The compiler has ${out.compiler.unitTests} unit tests, among them ${out.compiler.rejectedPrograms} programs that must be
rejected at an exact line and column.

### The runtime

The same for every Sust program, because none of it is written by the
programmer.

| Attempt | | Result |
| --- | --- | --- |
${checkRows(out.attacks)}

### The verifier

| Check | Cases | Differences |
| --- | ---: | ---: |
| NIST ACVP vectors for SLH-DSA-SHA2-128s (sigVer and sigGen, pure and internal) | ${n(t.acvp.cases)} | ${n(t.acvp.wrong)} |
| ${n(t.random.signatures)} signatures by RustCrypto, each with 64 damaged copies, \`sust-slh\` against RustCrypto | ${n(t.random.cases)} | ${n(t.random.differences)} |
| Signed by RustCrypto, verified by noble | ${n(t.rustcryptoToNoble.cases)} | ${n(t.rustcryptoToNoble.differences)} |
| Signed and damaged by noble, verified by \`sust-slh\` and RustCrypto | ${n(t.nobleToRust.cases)} | ${n(t.nobleToRust.differences)} |
| A compiled Sust program against noble, through real transactions | ${n(t.onChain.cases)} | ${n(t.onChain.differences)} |
| **Total** | **${n(t.total.cases)}** | **${n(t.total.differences)}** |

The ${t.acvp.skippedPrehash} pre-hash cases in the ACVP files are not supported and not run. Almost
all of the random cases are rejections, since a damaged signature must fail;
the accepted ones are the ${n(t.random.signatures)} untouched signatures.
`;
const readme = read("../README.md");
const [begin, end] = ["<!-- measured:begin -->", "<!-- measured:end -->"];
const [i, j] = [readme.indexOf(begin), readme.indexOf(end)];
if (i < 0 || j < i) throw new Error("README.md has lost its measured markers");
fs.writeFileSync(at("../README.md"), readme.slice(0, i + begin.length) + "\n" + measured + "\n" + readme.slice(j));

console.log(
  `results.json: ${all.filter((c) => c.pass).length}/${all.length} checks, ` +
    `language ${out.language.cases} cases / ${out.language.differences} differences, ` +
    `verifier ${out.tests.total.cases} cases / ${out.tests.total.differences} differences`
);
