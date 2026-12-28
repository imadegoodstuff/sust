'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { complete, hover, position } = require('../language');
const { validatePath } = require('../compiler');
const root = path.resolve(__dirname, '..');

test('completions respect comments, function and nested block scope', () => {
  const labels = s => complete(s, position(s, s.length)).map(item => item.label);
  const vault = 'vault V { state { count: u64, key: address } const MAX: u64 = 3 ';
  const body = vault + 'guarded fn f(old: bool) {} guarded fn pay(to: address) { let n = MAX ';
  assert.deepEqual(labels('va'), ['vault']);
  assert.deepEqual(labels(vault + 'guarded '), ['fn']);
  assert.deepEqual(labels(vault + 'guarded fn f(x: '), ['u64', 'bool', 'address',
    'signer', 'treasury_pda', 'pda', 'token_account', 'token2022_account', 'associated_token', 'associated_token2022']);
  assert.deepEqual(labels('vault V { state { x: '), ['u64', 'bool', 'address']);
  assert.deepEqual(labels(vault + 'guarded fn f(x: associated_'), ['associated_token', 'associated_token2022']);
  assert.deepEqual(labels(body + 'self.'), ['count', 'key']);
  assert.deepEqual(labels(body + '// self.'), []);
  const locals = labels(body + 'if true { let x = n } ');
  for (const key of ['to', 'n', 'MAX', 'transfer_token']) assert.ok(locals.includes(key));
  for (const key of ['x', 'old', 'count']) assert.ok(!locals.includes(key));
  const comment = body + '// self.key';
  assert.equal(hover(comment, position(comment, comment.length)), null);
  assert.equal(hover(body, position(body, body.indexOf('to:'))).contents.value, 'parameter to: address');
  const text = body + 'self.key';
  assert.equal(hover(text, position(text, text.length), null).contents.value, 'self.key: address');
});

test('invariants suggest applicable declarations and existing guarded functions', () => {
  const prefix = 'vault V { guarded fn redeem() {} invariant one_use: ';
  const labels = s => complete(s, position(s, s.length)).map(item => item.label);
  assert.deepEqual(labels(prefix), ['single_use', 'sol_per_call', 'authority', 'recipient', 'conserve_sol', 'exit']);
  assert.deepEqual(labels(prefix + 'single_use('), ['redeem']);
  assert.deepEqual(labels(prefix + 'rec'), ['recipient']);
});

test('only a trusted user setting enables VS Code compiler features', () => {
  assert.throws(() => validatePath('sustc'));
  assert.throws(() => validatePath('\\\\server\\share\\sustc.exe'));
  const calls = [];
  const doc = { languageId: 'sust', uri: 'untitled:1', version: 1, getText: () => 'vault V {}' };
  const workspace = {
    textDocuments: [doc], isTrusted: false,
    getConfiguration: () => ({ inspect: () => ({ globalValue: process.execPath, workspaceValue: 'ignored' }) }),
    onDidGrantWorkspaceTrust(fn) { this.grant = fn; },
    onDidChangeConfiguration(fn) { this.change = fn; },
    onDidOpenTextDocument() {}, onDidChangeTextDocument() {}, onDidCloseTextDocument() {}
  };
  const languages = {
    createDiagnosticCollection() {}, registerCompletionItemProvider() {}, registerHoverProvider() {},
    registerDocumentFormattingEditProvider() { calls.push('formatter'); return { dispose() {} }; }
  };
  const module = {};
  vm.runInNewContext(fs.readFileSync(path.join(root, 'extension.js'), 'utf8'), {
    module, require(name) {
      if (name === 'vscode') return { workspace, languages };
      if (name === './compiler') return { Checks: class { update(...args) { calls.push(args[3]); } } };
      return require('../language');
    }
  });
  module.exports.activate({ subscriptions: [] });
  assert.deepEqual(calls, [undefined]);
  workspace.isTrusted = true;
  workspace.grant();
  assert.deepEqual(calls, [undefined, 'formatter', process.execPath]);
  workspace.getConfiguration = () => ({ inspect: () => ({ workspaceValue: process.execPath }) });
  workspace.change({ affectsConfiguration: () => true });
  assert.deepEqual(calls, [undefined, 'formatter', process.execPath, undefined]);
});

const uri = 'file:///does-not-exist/支付.sust';
const source = 'vault  V { // 🐾\r\n  guarded fn pay(to: address) {}\r\n}\r\n';
const document = { uri };
const notification = (method, params) => ({ method, params });
const request = (id, method, params) => ({ id, method, params });
const open = text => notification('textDocument/didOpen', {
  textDocument: { uri, languageId: 'sust', version: 1, text }
});
const change = (version, text) => notification('textDocument/didChange', {
  textDocument: { uri, version }, contentChanges: [{ text }]
});

function frame(message) {
  const body = Buffer.from(JSON.stringify({ jsonrpc: '2.0', ...message }));
  return Buffer.concat([Buffer.from(`Content-Length: ${body.length}\r\nContent-Type: application/vscode-jsonrpc; charset=utf-8\r\n\r\n`), body]);
}

async function* responses(stream) {
  let bytes = Buffer.alloc(0);
  for await (const chunk of stream) {
    bytes = Buffer.concat([bytes, chunk]);
    for (;;) {
      const boundary = bytes.indexOf('\r\n\r\n');
      if (boundary < 0) break;
      const header = bytes.toString('ascii', 0, boundary);
      assert.match(header, /^Content-Length: \d+$/);
      const end = boundary + 4 + Number(header.split(':')[1]);
      if (bytes.length < end) break;
      yield JSON.parse(bytes.toString('utf8', boundary + 4, end));
      bytes = bytes.subarray(end);
    }
  }
  assert.equal(bytes.length, 0);
}

async function start(t, compiler) {
  const tmp = fs.mkdtempSync(path.join(root, '.test-lsp-'));
  const stub = path.join(__dirname, 'compiler-stub.js').replace(/\\/g, '/');
  const args = [path.join(root, 'server.js'), '--stdio'];
  if (compiler) args.push('--sustc', process.execPath);
  const child = spawn(process.execPath, args, {
    cwd: tmp, stdio: ['pipe', 'pipe', 'inherit'],
    env: { ...process.env, TMP: tmp, TEMP: tmp, TMPDIR: tmp, NODE_OPTIONS: `--require="${stub}"` }
  });
  const closed = once(child, 'close');
  t.after(async () => {
    if (child.exitCode === null) child.kill();
    await closed;
    fs.rmSync(tmp, { recursive: true, force: true });
  });
  const reader = responses(child.stdout);
  const send = (...messages) => child.stdin.write(Buffer.concat(messages.map(frame)));
  const read = async id => {
    const { value } = await reader.next();
    assert.equal(value?.jsonrpc, '2.0');
    if (id !== undefined) assert.equal(value.id, id);
    else assert.equal(value.method, 'textDocument/publishDiagnostics');
    return value;
  };
  const stop = async () => {
    send(notification('textDocument/didClose', { textDocument: document }), request(99, 'shutdown'));
    assert.deepEqual((await read()).params.diagnostics, []);
    assert.equal((await read(99)).result, null);
    send(notification('exit'));
    assert.deepEqual(await closed, [0, null]);
    assert.deepEqual(fs.readdirSync(tmp), []);
  };
  const first = frame(request(0, 'initialize', {
    capabilities: {}, initializationOptions: { compilerPath: process.execPath }
  }));
  child.stdin.write(first.subarray(0, 7));
  child.stdin.write(first.subarray(7));
  const capabilities = (await read(0)).result.capabilities;
  assert.equal(capabilities.documentFormattingProvider, compiler);
  assert.equal(capabilities.textDocumentSync.change, 1);
  send(notification('initialized', {}));
  return { send, read, stop, child };
}

test('stdio: split UTF-8 frames, completion and local diagnostics without compiler', { timeout: 15000 }, async t => {
  const { child, send, read, stop } = await start(t, false);
  const text = 'vault V { // 🐾\nstate { spent: u64 } guarded fn f() { self.';
  const data = frame(open(text));
  const split = data.indexOf('🐾') + 1;
  child.stdin.write(data.subarray(0, split));
  child.stdin.write(data.subarray(split));
  send(request('c', 'textDocument/completion', { textDocument: document, position: position(text, text.length) }));
  assert.deepEqual((await read('c')).result.map(i => i.label), ['spent']);
  const issue = (await read()).params.diagnostics[0];
  assert.equal(issue.source, 'Sust');
  assert.equal(issue.severity, 1);
  send(change(2, source), change(3, source), change(2, text));
  assert.deepEqual((await read()).params, { uri, version: 3, diagnostics: [] });
  await stop();
});

test('stdio: external audit, CU hover, fmt, unsaved errors, cleanup and shutdown', { timeout: 15000 }, async t => {
  const { send, read, stop } = await start(t, true);
  send(open(source));
  const issues = (await read()).params.diagnostics;
  assert.deepEqual(issues.map(d => d.severity), [2, 3]);
  assert.deepEqual(issues[0].range.start, { line: 1, character: 2 });
  assert.equal(issues[0].code, 'S01');
  assert.match(issues[0].message, /Suggestion: Add a check/);
  assert.equal(issues[1].message, 'Note: 支付');
  send(request(1, 'textDocument/hover', { textDocument: document, position: { line: 1, character: 14 } }),
    request(2, 'textDocument/formatting', { textDocument: document, options: { tabSize: 4, insertSpaces: true } }));
  assert.match((await read(1)).result.contents.value, /1234 CU/);
  const edit = (await read(2)).result[0];
  assert.equal(edit.newText, source.replace('vault  ', 'vault '));
  assert.deepEqual(edit.range.end, { line: 3, character: 0 });
  send(change(2, 'vault V {\n        BROKEN\n}'));
  const issue = (await read()).params.diagnostics[0];
  assert.equal(issue.severity, 1);
  assert.equal(issue.message, 'expected bool');
  assert.deepEqual(issue.range.start, { line: 1, character: 8 });
  await stop();
});
