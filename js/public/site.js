const $ = id => document.getElementById(id);
const all = selector => [...document.querySelectorAll(selector)];
const num = value => value.toLocaleString("en-US");
const el = (tag, text, style) => {
  const element = document.createElement(tag);
  element.textContent = text;
  if (style) element.className = style;
  return element;
};
const selectButton = (buttons, key, active) => {
  for (const button of buttons) button.setAttribute("aria-pressed", button.dataset[key] === active);
};
const apple = /Mac|iPhone|iPad/.test(navigator.platform);
if (apple) {
  $("hotkey").textContent = "⌘ K";
  $("compile-key").textContent = "⌘ ↵";
}

let toastTimer;
function notify(message) {
  clearTimeout(toastTimer);
  $("toast").textContent = message;
  toastTimer = setTimeout(() => $("toast").textContent = "", 2400);
}
for (const button of all("[data-copy]")) {
  button.onclick = async () => {
    const target = $(button.dataset.copy);
    try {
      await navigator.clipboard.writeText(target.value ?? target.textContent);
      notify("Copied to clipboard");
    } catch {
      notify("Clipboard unavailable. Select the text to copy.");
    }
  };
}
const snippets = all("[data-snippet]");
for (const button of snippets) {
  button.onclick = () => {
    const active = button.dataset.snippet;
    selectButton(snippets, "snippet", active);
    for (const item of snippets) $(item.dataset.snippet).hidden = item !== button;
    $("copy-doc").dataset.copy = active;
  };
}

// Source is user input. Only the fixed token classes become markup.
const escape = text => text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
const token = /(\/\/[^\n]*|--[^\n]*)|("(?:\\.|[^"\\])*")|\b(vault|const|state|guarded|fn|let|self|require|if|else|pub|use|static|match|mut|return|true|false|theorem|by|exact|cases|intro|induction|with|simp|have)\b|\b(u64|u8|bool|address|[A-Z]\w*)\b|\b([a-z_]\w*)(?=\()|\b(\d[\d_]*)\b|([{}[\]();:,.=+!*%<>/-])/g;
const styles = ["comment", "fn", "kw", "ty", "fn", "num", "sign"];
function highlight(text) {
  // Avoid creating thousands of DOM nodes for large compiler outputs.
  if (text.length > 24000) return escape(text);
  let result = "", last = 0;
  for (const match of text.matchAll(token)) {
    const style = styles[match.slice(1).findIndex(Boolean)];
    result += escape(text.slice(last, match.index)) + `<span class="${style}">${escape(match[0])}</span>`;
    last = match.index + match[0].length;
  }
  return result + escape(text.slice(last));
}

const src = $("src"), out = $("out"), files = $("files"), views = all("[data-view]");
const originals = new Map([[files.value, src.defaultValue]]);
const drafts = new Map();
let file = files.value, view = "output", result, request, locationError;
function position() {
  const before = src.value.slice(0, src.selectionStart);
  $("pos").textContent = `Ln ${before.split("\n").length}, Col ${before.length - before.lastIndexOf("\n")}`;
}
function scrollEditor() {
  $("paint").scrollTop = src.scrollTop;
  $("paint").scrollLeft = src.scrollLeft;
  $("lines").style.transform = `translateY(${-src.scrollTop}px)`;
}
function paint() {
  $("paint").innerHTML = highlight(src.value) + "\n ";
  $("lines").textContent = src.value.split("\n").map((_, i) => i + 1).join("\n");
  position();
  scrollEditor();
}
function status(text, mode = "") {
  $("state").textContent = text;
  $("state").dataset.mode = mode;
}
function invalidate(message = "Source changed. Compile to update the output.") {
  request?.abort();
  request = result = locationError = null;
  $("fmt").disabled = $("run").disabled = src.disabled;
  $("jump").hidden = true;
  $("usage").textContent = "Usage";
  out.className = "";
  out.textContent = message;
}
function display() {
  selectButton(views, "view", view);
  if (!result) return;
  out.dataset.view = view;
  out.classList.toggle("error", !result.ok);
  if (!result.ok) {
    out.textContent = result.error;
  } else if (view === "output") {
    const idl = result.idl;
    const count = idl.functions.length;
    out.replaceChildren(
      el("i", `$ sustc emit ${file}\n`),
      el("b", "✓ Compiled successfully\n\n"),
      `Vault          ${idl.name}\n`,
      `Entry points   ${count} guarded function${count === 1 ? "" : "s"}\n`,
      `State          ${idl.stateLen} bytes\n`,
      `Generated      Rust + JSON IDL\n`,
      result.usage ? `Usage          ${result.usage.tokens} source tokens · ${cost(result.usage.chargedAtoms)}\n` : "",
    );
  } else {
    const text = view === "rust" ? result.rust : JSON.stringify(result.idl, null, 2);
    out.innerHTML = highlight(text);
  }
  out.scrollTop = out.scrollLeft = 0;
}
for (const button of views) button.onclick = () => {
  view = button.dataset.view;
  display();
};
function failed(error) {
  const match = error.match(/program\.sust:(\d+):(\d+):/);
  locationError = match && [Number(match[1]), Number(match[2])];
  $("jump").hidden = !match;
  result = { ok: false, error: error.replace("program.sust:", file + ":") };
  status(match ? `Error at ${match[1]}:${match[2]}` : "Request failed", "error");
  display();
}
$("jump").onclick = () => {
  if (!locationError) return;
  const [line, column] = locationError;
  const offset = src.value.split("\n").slice(0, line - 1).reduce((n, s) => n + s.length + 1, 0) + column - 1;
  src.focus();
  src.setSelectionRange(offset, offset + 1);
  src.scrollTop = (line - 1) * parseFloat(getComputedStyle(src).lineHeight) - src.clientHeight / 2;
};
const key = $("developer-key");
const access = fetch("/api/agent-access").then(async response => {
  if (!response.ok) throw Error();
  const policy = await response.json();
  const paid = policy.mode === "prepaid";
  $("access-mode").textContent = paid ? "Prepaid" : "Free preview";
  $("token-info").textContent = paid
    ? `${policy.atomsPerToken} base units per source token. Mint: ${policy.mint}. Configure the Authorization bearer header in your MCP client.`
    : "Use sust_quote to count source tokens before compiling. No tokens are debited during preview.";
  $("prepaid").hidden = !paid;
  return policy;
}).catch(() => {
  $("access-mode").textContent = "Unavailable";
  return null;
});
function cost(value) {
  return value === "0" ? "no charge" : `${value} base units`;
}
async function api(route, body, signal) {
  const headers = { "Content-Type":"application/json" };
  if (route !== "quote" && key.value) headers.Authorization = `Bearer ${key.value}`;
  const res = await fetch(`/api/${route}`, {
    method: body ? "POST" : "GET", headers, signal, body: JSON.stringify(body),
  });
  const data = await res.json();
  if (!res.ok) throw Error(data.error || `HTTP ${res.status}`);
  return data;
}
function clearBalance() {
  $("fund").hidden = true;
  $("fund-info").textContent = $("credit").textContent = $("deposit-id").value = "";
}
key.oninput = clearBalance;
$("new-key").onclick = () => {
  if (key.value && !confirm("Replace the current key? Save it first to retain access to its balance.")) return;
  clearBalance();
  key.value = "sust_" + Array.from(crypto.getRandomValues(new Uint8Array(32)), b => b.toString(16).padStart(2, "0")).join("");
};
async function balance(deposit) {
  const policy = await access;
  const account = key.value;
  if (!policy || policy.mode !== "prepaid") return;
  try {
    const data = deposit ? await api("deposit", { signature: $("deposit-id").value.trim() }) : await api("balance");
    if (account !== key.value) return;
    if (!deposit) {
      $("fund").hidden = false;
      $("fund-info").textContent = `Top up via a classic SPL TransferChecked with one memo. Verify the network and token account in your wallet before sending.\nNetwork genesis: ${policy.genesis}\nMint: ${policy.mint}\nRecipient token account: ${policy.recipientTokenAccount}\nMemo: ${data.memo}`;
    }
    $("credit").textContent = `${deposit ? `Credited ${data.creditedAtoms}. ` : ""}Balance: ${data.balanceAtoms} base units (${policy.decimals} decimals).`;
  } catch (e) {
    if (account === key.value) $("credit").textContent = e.message;
  }
}
$("balance").onclick = () => balance(false);
$("deposit").onclick = () => balance(true);
$("close-usage").onclick = () => $("account").close();
$("usage").onclick = async () => {
  $("account").showModal();
  $("estimate").textContent = "Counting source tokens…";
  try {
    const q = await api("quote", { source:src.value });
    $("estimate").textContent = `${q.tokens} source tokens · ${cost(q.costAtoms)} per operation`;
  } catch (e) {
    $("estimate").textContent = e.message;
  }
};
let retry;
async function run(command, automatic = false) {
  if (src.disabled) return;
  const formatting = command === "fmt";
  const message = formatting ? "Formatting…" : "Compiling…";
  invalidate(message);
  if (new Blob([src.value]).size > 65536) return failed("Source exceeds the 64 KiB limit.");
  status(message);
  const task = request = new AbortController();
  let timeout;
  $("fmt").disabled = $("run").disabled = true;
  try {
    const policy = await access;
    if (request !== task) return;
    const body = { source: src.value };
    if (!policy) return failed("Could not load the current price. Reload to retry.");
    if (policy.mode === "prepaid") {
      const q = await api("quote", body, task.signal);
      if (request !== task) return;
      $("usage").textContent = `${q.tokens} tokens`;
      const price = `${q.tokens} source tokens · ${cost(q.costAtoms)}`;
      status("Ready");
      out.textContent = `${price}\nOpen Usage to manage your prepaid account.`;
      if (automatic) return;
      if (!/^sust_[a-f0-9]{64}$/.test(key.value)) return $("usage").click();
      if (!confirm(`${command}: ${price}\nMint: ${policy.mint}\nDeduct from prepaid balance on success?`)) return;
      if (!retry || retry.source !== body.source || retry.command !== command || retry.account !== key.value)
        retry = { source: body.source, command, account: key.value, id:crypto.randomUUID() };
      body.requestId = retry.id;
      body.maxAtoms = q.costAtoms;
      status(message);
    }
    timeout = setTimeout(() => task.abort(), 15000);
    const data = await api(command, body, task.signal);
    if (request !== task) return;
    if (!data.ok) return failed(data.error);
    retry = null;
    if (data.usage) {
      $("usage").textContent = `${data.usage.tokens} tokens`;
      if (data.usage.balanceAtoms != null) $("credit").textContent = `Balance: ${data.usage.balanceAtoms} base units.`;
    }
    if (formatting) {
      src.value = data.source;
      paint();
      status("Formatted");
      out.textContent = `Formatted. ${cost(data.usage?.chargedAtoms ?? "0")}. Compile to inspect the updated program.`;
    } else {
      result = data;
      status("Compiled successfully", "ok");
      display();
    }
  } catch (e) {
    if (request === task) failed(task.signal.aborted ? "Compiler timed out. Try again." : e.message);
  } finally {
    clearTimeout(timeout);
    if (request === task) {
      request = null;
      $("fmt").disabled = $("run").disabled = false;
    }
  }
}
async function loadFile(name, reset = false) {
  if (!src.disabled) drafts.set(file, src.value);
  file = files.value = name;
  if (reset) drafts.delete(name);
  src.disabled = true;
  invalidate(`Loading ${name}…`);
  status("Loading…");
  const task = request = new AbortController();
  try {
    if (!originals.has(name)) {
      const response = await fetch(`/examples/${name}`, { signal: task.signal });
      if (!response.ok) throw Error();
      originals.set(name, await response.text());
    }
    if (request !== task) return;
    request = null;
    src.value = drafts.get(name) ?? originals.get(name);
    src.disabled = false;
    src.setSelectionRange(0, 0);
    src.scrollTop = src.scrollLeft = 0;
    paint();
    if (src.value === originals.get(name)) run("compile", true);
    else {
      invalidate("Restored your draft. Compile to update the output.");
      status("Edited");
    }
  } catch {
    if (request !== task) return;
    src.value = "";
    paint();
    failed("Could not load the example. Press Reset to retry.");
  }
}
files.onchange = () => loadFile(files.value);
$("reset-source").onclick = () => {
  if (src.disabled || src.value === originals.get(file) || confirm(`Discard edits to ${file}?`)) loadFile(file, true);
};
$("run").onclick = () => run("compile");
$("fmt").onclick = () => run("fmt");
$("save").onclick = () => {
  if (src.disabled) return;
  const link = el("a", "");
  link.href = URL.createObjectURL(new Blob([src.value], { type: "text/plain" }));
  link.download = file;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
};
src.oninput = () => {
  invalidate();
  status("Edited");
  paint();
};
src.onscroll = scrollEditor;
src.onkeyup = src.onclick = src.onselect = position;
let allowTab = false;
src.onkeydown = e => {
  const leaveEditor = allowTab;
  allowTab = e.key === "Escape";
  if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
    e.preventDefault();
    run("compile");
  }
  if (e.key === "Tab" && !leaveEditor && !e.shiftKey && !e.ctrlKey && !e.metaKey && !e.altKey) {
    e.preventDefault();
    src.setRangeText("    ", src.selectionStart, src.selectionEnd, "end");
    src.oninput();
  }
};
function expand(on) {
  $("try").classList.toggle("expanded", on);
  const button = $("expand-ide");
  button.title = on ? "Exit expanded view (Esc)" : "Expand playground";
  button.setAttribute("aria-label", button.title);
  button.querySelector("use").setAttribute("href", on ? "#close" : "#expand");
  $("try").parentElement.querySelectorAll(":scope > :not(#try)").forEach(node => node.inert = on);
  for (const node of all("header,.intro,.skip,#privacy")) node.inert = on;
  requestAnimationFrame(scrollEditor);
}
$("expand-ide").onclick = () => expand(!$("try").classList.contains("expanded"));
paint();
run("compile", true);

// All performance and test data comes from the published measurement run.
function row(id, name, description) {
  $(id).append(el("dt", name), el("dd", description));
}
async function measurements() {
  const response = await fetch("/results.json");
  const r = await response.json();
  const groups = { Runtime: r.attacks, Language: r.languageChecks, "SDK & SPL Token": r.tokenChecks };
  const checks = Object.values(groups).flat();
  r.passed = `${checks.filter(c => c.pass).length}/${checks.length}`;
  r.fork.paid = Number(r.fork.after.recipient) / 1e6;
  r.fork.held = Number(r.fork.before.reserve) / 1e6;
  for (const label of all("[data-k]")) {
    const value = label.dataset.k.split(".").reduce((obj, k) => obj?.[k], r);
    if (value != null) label.textContent = num(value);
  }
  for (const example of r.examples) {
    const link = el("a", example.file);
    link.href = "#try";
    link.dataset.file = example.file;
    link.append(el("span", `${example.lines} lines · ${num(example.bytes)} bytes`));
    $("sizes").append(link);
  }
  const c = r.cu;
  for (const [name, units] of [
    ["Verify signature", c.verifySingleTransaction], ["Verify + pay SOL", c.verifyAndExecute],
    ["Verify + allowance spend", c.allowanceSpend], ["Verify + split payout", c.splitPayout],
    ["Packed SPL payment · final tx", c.tokenPay],
  ]) {
    const text = el("div", name);
    text.append(el("span", `${num(units)} CU`));
    const bar = el("meter", "");
    bar.max = 1400000;
    bar.value = units;
    bar.setAttribute("aria-label", name);
    $("bars").append(text, bar);
  }
  for (const [name, units] of [
    ["InitVault", c.initVault], ["OpenSession", c.openSession], ["Write · first chunk", c.write[0]],
    ["Verify · eight stages", c.verifyStages.map(num).join(" / ")], ["Execute · pay", c.execute],
  ]) row("cu", name, `${num(units)} CU`);
  for (const [label, call] of [["SOL payment", r.call.vaultPay], ["SPL payment", r.call.tokenPay]]) {
    row("cu", label, `${call.transactions} packed transactions · ${num(call.ms)} ms · ${num(call.lastCu)} CU in the last transaction`);
  }
  for (const [group, items] of Object.entries(groups)) {
    $("cases").append(el("h3", group));
    for (const check of items) {
      const item = el("p", ""), text = el("span", check.name);
      if (check.detail) text.append(el("small", check.detail));
      item.append(el("b", check.pass ? "PASS" : "FAIL", check.pass ? "" : "fail"), text);
      $("cases").append(item);
    }
  }
  for (const [key, label] of Object.entries({
    acvp: "NIST ACVP", random: "RustCrypto · randomized", rustcryptoToNoble: "RustCrypto → noble",
    nobleToRust: "noble → Rust", onChain: "Validator → noble", total: "Verifier total",
  })) {
    const t = r.tests[key];
    row("signature-tests", label, `${num(t.cases)} cases · ${num(t.differences ?? t.wrong)} differences`);
  }
  $("measured").textContent = `Measured ${r.measuredAt.slice(0, 10)} UTC`;
}
measurements().catch(() => {
  $("measured").textContent = "Measurements unavailable. Reload to retry.";
});

// Display the actual declaration, not a second hand-maintained proof excerpt.
const reader = $("proof-reader");
reader.querySelector("button").onclick = () => reader.close();
reader.onclick = e => { if (e.target === reader) reader.close(); };
for (const link of all(".proofs a")) {
  link.onclick = async e => {
    if (e.metaKey || e.ctrlKey || e.shiftKey) return;
    e.preventDefault();
    const theorem = link.closest("details").id;
    const code = $("proof-code");
    $("raw-proof").href = link.href;
    $("proof-title").textContent = theorem;
    code.textContent = "Loading Lean source…";
    reader.showModal();
    try {
      const response = await fetch(link.href);
      if (!response.ok) throw Error();
      const lines = (await response.text()).split(/\r?\n/);
      const start = lines.findIndex(line => line.startsWith(`theorem ${theorem} `));
      if (start < 0) throw Error();
      let end = start + 1;
      while (end < lines.length && !/^\S/.test(lines[end])) end++;
      if ($("proof-title").textContent !== theorem) return;
      code.innerHTML = highlight(lines.slice(start, end).join("\n").trimEnd());
      code.scrollTop = code.scrollLeft = 0;
    } catch {
      if ($("proof-title").textContent === theorem) code.textContent = "Could not load this declaration. Open the full file above.";
    }
  };
}

// Search and keyboard navigation
const dialog = $("palette"), query = dialog.querySelector("input");
let selected = 0;
const entries = [
  ...[...files.options].map(option => [option.value, "try", "Example"]),
  ...Object.entries({ language: "Language overview", tests: "Benchmarks", tokens: "USDC and SPL Token",
    proofs: "Lean 4 proofs", use: "Quickstart · Build and deploy", mcp: "MCP · Connect an editor" })
    .map(([id, title]) => [title, id, "Guide"]),
  ...all("details[id]").map(d => [d.querySelector("summary").firstChild.textContent.trim(), d.id, "Reference"]),
  ...snippets.map(b => [b.textContent, "use", "Command", b.dataset.snippet]),
];
function search() {
  const match = query.value.trim().toLowerCase();
  selected = 0;
  const links = entries.filter(([title, id, category]) =>
    `${title} ${category} ${id === "try" ? "" : $(id).textContent}`.toLowerCase().includes(match));
  $("matches").replaceChildren();
  for (const [name, id, category, snippet] of links) {
    const link = el("a", name);
    link.href = `#${id}`;
    if (id === "try") link.dataset.file = name;
    if (snippet) link.onclick = () => snippets.find(b => b.dataset.snippet === snippet).click();
    link.append(el("small", category));
    $("matches").append(link);
  }
  if (links.length) $("matches").firstChild.className = "selected";
  else $("matches").append(el("p", "No matches. Try “vault” or “verify”."));
  $("matches").scrollTop = 0;
}
query.oninput = search;
query.onkeydown = e => {
  const links = all("#matches a");
  if (!links.length) return;
  if (e.key === "Enter") links[selected].click();
  if (["ArrowDown", "ArrowUp"].includes(e.key)) {
    e.preventDefault();
    selected = (selected + (e.key === "ArrowDown" ? 1 : -1) + links.length) % links.length;
    links.forEach((link, i) => link.classList.toggle("selected", i === selected));
    links[selected].scrollIntoView({ block: "nearest" });
  }
};
function menu(open) {
  $("nav").classList.toggle("open", open);
  $("menu-button").setAttribute("aria-expanded", open);
  $("menu-button").querySelector("use").setAttribute("href", open ? "#close" : "#menu");
}
$("menu-button").onclick = () => menu(!$("nav").classList.contains("open"));
$("find").onclick = () => {
  menu(false);
  query.value = "";
  search();
  dialog.showModal();
  query.focus();
};
dialog.querySelector("button").onclick = () => dialog.close();
document.addEventListener("keydown", e => {
  if (reader.open || $("account").open) return;
  if (e.key === "Escape" && !dialog.open) {
    menu(false);
    if ($("try").classList.contains("expanded")) expand(false);
  }
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    dialog.open ? dialog.close() : $("find").click();
  }
});
document.addEventListener("click", e => {
  if (!e.target.closest("#menu-button")) menu(false);
  const link = e.target.closest('a[href^="#"]');
  if (dialog.open && (e.target === dialog || link)) dialog.close();
  if (!link) return;
  if ($("try").classList.contains("expanded")) expand(false);
  const target = $(link.hash.slice(1));
  if (target?.tagName === "DETAILS") target.open = true;
  if (link.dataset.file) loadFile(link.dataset.file);
});
function reveal() {
  const target = $(location.hash.slice(1));
  if (target?.tagName === "DETAILS") target.open = true;
}
window.addEventListener("hashchange", reveal);
reveal();
const navigation = all("nav a");
function activeLink() {
  const link = navigation.filter(a => $(a.hash.slice(1)).getBoundingClientRect().top < 150).at(-1);
  for (const a of navigation) a.classList.toggle("active", link === a);
}
window.addEventListener("scroll", activeLink, { passive: true });
activeLink();
