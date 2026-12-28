'use strict';

// All editor positions are zero-based UTF-16, including the stdio API.
function offset(text, { line, character }) {
  let start = 0;
  for (let i = 0; i < line; i++) {
    start = text.indexOf('\n', start) + 1;
    if (!start) return text.length;
  }
  const lf = text.indexOf('\n', start);
  const end = lf < 0 ? text.length : lf - Number(text[lf - 1] === '\r');
  return Math.min(start + character, end);
}

function position(text, index) {
  const before = text.slice(0, index);
  return { line: before.split('\n').length - 1, character: index - before.lastIndexOf('\n') - 1 };
}

function span(text, index, width) {
  const start = position(text, index);
  return { start, end: { ...start, character: start.character + width } };
}

const types = ['u64', 'bool', 'address'];
const parameterTypes = [...types, 'signer', 'treasury_pda', 'pda', 'token_account',
  'token2022_account', 'associated_token', 'associated_token2022'];
const docs = new Map(Object.entries({
  vault: 'Declares the single vault in this file.',
  state: 'Persistent vault fields, initially zero. Read or write them using self.field.',
  self: 'The current vault state. Use self.field to access a field.',
  const: 'A typed constant evaluated at compile time.',
  invariant: 'invariant id: kind(args) — compile-time source obligation, not an ELF proof.',
  single_use: 'single_use(fn, self.flag) — at most one successful call per fresh vault.',
  sol_per_call: 'sol_per_call(limit) — maximum gross explicit SOL transfers per call in lamports.',
  authority: 'authority(fn, signer, self.owner) — pin a signer to an entry-state address.',
  recipient: 'recipient(fn, self.dest) — pin every transfer destination to an entry-state address.',
  conserve_sol: 'conserve_sol() — require balance coverage in token-free vaults.',
  exit: 'exit(fn, to) — full SOL withdrawal body, conditional on authorization and runtime resources.',
  guarded: 'Requires verification of a signature over this call before execution.',
  fn: 'Declares a guarded vault entry point.',
  let: 'Binds an immutable local value in the current block.',
  require: 'Aborts the call and rolls back its changes if the condition is false.',
  if: 'Executes a block when the condition is true.',
  else: 'Alternative block or another if condition.',
  u64: 'Unsigned 64-bit integer. Arithmetic is checked.',
  bool: 'Boolean value: true or false.',
  address: '32-byte Solana address.',
  signer: 'Address that must sign the Execute transaction.',
  treasury_pda: 'The authenticated treasury PDA of this vault.',
  pda: 'pda(seed) — Canonical program address derived from "sust" and an address or signer parameter.',
  token_account: 'token_account(mint, owner) — Classic SPL token account. Both constraints are optional.',
  token2022_account: 'token2022_account(mint, decimals, owner) — Base Token-2022 account. Owner is optional.',
  associated_token: 'associated_token(mint, owner) — Canonical classic SPL associated token account.',
  associated_token2022: 'associated_token2022(mint, decimals, owner) — Canonical Token-2022 ATA, base or ImmutableOwner.',
  true: 'Boolean literal: true.',
  false: 'Boolean literal: false.',
  transfer: 'transfer(to: address, amount: u64) — Send lamports from the treasury.',
  transfer_token: 'transfer_token(from: address, to: address, amount: u64) — Move SPL tokens from a treasury-owned account.',
  balance: 'balance() → u64 — Treasury balance in lamports.',
  token_balance: 'token_balance(account: address) → u64 — SPL token account balance in base units.',
  now: 'now() → u64 — Cluster time in Unix seconds.'
}));

// Tolerate unfinished code: a missing closing brace must not break self. completion.
function tokens(text) {
  return Array.from(text.matchAll(/\/\/[^\n]*|[A-Za-z_]\w*|[0-9][0-9_]*|\S/g))
    .filter(m => !m[0].startsWith('//'));
}

function context(text, index) {
  const ts = tokens(text);
  const word = i => ts[i]?.[0];
  const fields = new Map(), constants = new Map(), functions = new Map();
  const scopes = [new Map()];
  let inState = false, parameters = false, body = false;
  const binding = (i, kind, prefix) => {
    const label = word(i);
    const type = word(i + 1) === ':' ? word(i + 2) : null;
    return { label, kind, detail: `${prefix}${label}${type ? ': ' + type : ''}` };
  };
  for (let i = 0; i < ts.length; i++) {
    const key = word(i), next = word(i + 1);
    if (key === 'state' && next === '{') inState = true;
    if (key === '}') inState = false;
    if (inState && next === ':') fields.set(key, binding(i, 5, 'self.'));
    if (key === 'const' && next) constants.set(next, binding(i + 1, 21, 'const '));
    if (key === 'fn' && next) functions.set(next, binding(i + 1, 3, 'guarded fn '));

    if (ts[i].index >= index) continue;
    if (key === 'fn' && scopes.length === 2) {
      parameters = true;
      scopes.push(new Map());
    } else if (key === '{') {
      if (parameters) {
        parameters = false;
        body = true;
      } else {
        scopes.push(new Map());
      }
    } else if (key === '}' && scopes.length > 1) {
      scopes.pop();
      if (scopes.length <= 2) body = parameters = false;
    } else if (parameters && next === ':') {
      scopes.at(-1).set(key, binding(i, 6, 'parameter '));
    } else if (body && key === 'let' && next && ts[i + 1].index <= index) {
      scopes.at(-1).set(next, binding(i + 1, 6, 'let '));
    }
  }
  const names = new Map(constants);
  for (const scope of scopes) for (const [k, v] of scope) names.set(k, v);
  return { names, fields, functions, body, parameters, depth: scopes.length - 1 };
}

function cursor(text, pos) {
  const index = offset(text, pos);
  const line = text.slice(text.lastIndexOf('\n', index - 1) + 1, index);
  if (line.includes('//')) return null;
  let start = index;
  while (start && /\w/.test(text[start - 1])) start--;
  const prefix = text.slice(start, index);
  const before = text.slice(0, start).trimEnd();
  return { index, start, prefix, before, field: /\bself\s*\.$/.test(before) };
}

function complete(text, pos) {
  const at = cursor(text, pos);
  if (!at) return [];
  const ctx = context(text, at.start);
  const items = [];
  function add(words, kind) {
    for (const label of words) items.push({ label, kind, detail: docs.get(label) });
  }
  if (at.field) items.push(...ctx.fields.values());
  else if (ctx.depth === 1 && /\binvariant\s+\w+\s*:$/.test(at.before))
    add(['single_use', 'sol_per_call', 'authority', 'recipient', 'conserve_sol', 'exit'], 3);
  else if (ctx.depth === 1 && /\binvariant\s+\w+\s*:\s*(single_use|authority|recipient|exit)\s*\($/.test(at.before))
    items.push(...ctx.functions.values());
  else if (at.before.endsWith(':')) add(ctx.parameters ? parameterTypes : types, 7);
  else if (!ctx.depth) add(['vault'], 14);
  else if (ctx.depth === 1) {
    if (/\bguarded$/.test(at.before)) add(['fn'], 14);
    else if (/[=(+*/%!-]$/.test(at.before)) {
      add(['true', 'false'], 12);
      items.push(...ctx.names.values());
    } else add(['const', 'state', 'guarded', 'invariant'], 14);
  } else if (ctx.body) {
    add(['let', 'require', 'if', 'else', 'self'], 14);
    add(['true', 'false'], 12);
    add(['transfer', 'transfer_token', 'now', 'balance', 'token_balance'], 3);
    items.push(...ctx.names.values());
  }
  return items.filter(item => item.label.startsWith(at.prefix));
}

function hover(text, pos, estimates) {
  const at = cursor(text, pos);
  if (!at) return null;
  const key = at.prefix + text.slice(at.index).match(/^\w*/)[0];
  if (!key) return null;
  const ctx = context(text, at.start + key.length);
  let value;
  if (at.field || (!ctx.body && !ctx.parameters && ctx.depth === 2)) {
    value = ctx.fields.get(key)?.detail;
  } else if (/\bfn$/.test(at.before)) {
    value = ctx.functions.get(key)?.detail;
    const cu = estimates?.get(key);
    if (value && cu != null) value += `\nEstimated compute: ${cu} CU`;
  } else value = ctx.names.get(key)?.detail;
  value ??= docs.get(key);
  return value ? { contents: { kind: 'plaintext', value }, range: span(text, at.start, key.length) } : null;
}

function localDiagnostics(text) {
  const stack = [];
  const closes = { '(': ')', '{': '}' };
  const issue = (token, message) => ({
    range: span(text, token.index, 1), severity: 1, source: 'Sust', message
  });
  for (const token of tokens(text)) {
    const key = token[0];
    if (key === '(' || key === '{') stack.push(token);
    if ((key === ')' || key === '}') && closes[stack.pop()?.[0]] !== key) {
      return [issue(token, `Unexpected '${key}'`)];
    }
  }
  return stack.length ? [issue(stack.at(-1), `Expected '${closes[stack.at(-1)[0]]}'`)] : [];
}

module.exports = { complete, hover, localDiagnostics, position };
