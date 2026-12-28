#!/usr/bin/env node
'use strict';

const { complete, hover } = require('./language');
const { Checks, format, validatePath } = require('./compiler');

// The launch command is the sole authority for compiler execution. In
// particular, initializationOptions and workspace configuration are ignored.
const args = process.argv.slice(2);
if (args[0] === '--stdio') args.shift();
if (args.length && (args.length !== 2 || args[0] !== '--sustc')) {
  console.error('Usage: node server.js [--stdio] [--sustc /absolute/path/to/sustc]');
  process.exit(2);
}
const file = args.length ? validatePath(args[1]) : undefined;
const documents = new Map();
const formatting = new Map();
let initialized = false, shutdown = false, exiting = false;

function send(message) {
  if (exiting) return;
  const body = JSON.stringify({ jsonrpc: '2.0', ...message });
  process.stdout.write(`Content-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`);
}
const fail = (id, code, message) => send({ id, error: { code, message } });
const publish = params => send({ method: 'textDocument/publishDiagnostics', params });
const checks = new Checks(publish);

function exit() {
  exiting = true;
  checks.dispose();
  process.exitCode = shutdown ? 0 : 1;
  // Let pending execFile callbacks finish cleaning up private temp directories.
  process.stdin.destroy();
}

function handle(message) {
  if (!message || message.jsonrpc !== '2.0' || typeof message.method !== 'string') {
    return fail(null, -32600, 'Invalid request');
  }
  const { id, method, params } = message;
  const request = id !== undefined;
  const reply = result => { if (request) send({ id, result }); };
  const error = (code, reason) => { if (request) fail(id, code, reason); };
  if (method === 'exit') return exit();
  if (shutdown) return error(-32600, 'Server has shut down');
  if (method === 'initialize' && !initialized && request) {
    initialized = true;
    return reply({
      capabilities: {
        positionEncoding: 'utf-16',
        textDocumentSync: { openClose: true, change: 1 },
        completionProvider: { triggerCharacters: ['.', ':'] },
        hoverProvider: true,
        documentFormattingProvider: Boolean(file)
      },
      serverInfo: { name: 'sust-lsp', version: require('./package.json').version }
    });
  }
  if (!initialized) return error(-32002, 'Server not initialized');
  if (method === 'shutdown') {
    shutdown = true;
    checks.dispose();
    documents.clear();
    return reply(null);
  }
  if (method === '$/cancelRequest') {
    formatting.delete(params?.id);
    return;
  }
  if (!method.startsWith('textDocument/')) return error(-32601, 'Method not found');

  const descriptor = params?.textDocument;
  const uri = descriptor?.uri;
  if (typeof uri !== 'string') return error(-32602, 'Missing document URI');
  const doc = documents.get(uri);
  switch (method) {
    case 'textDocument/didOpen':
    case 'textDocument/didChange': {
      const open = method === 'textDocument/didOpen';
      if (!open && (!doc || descriptor.version <= doc.version || !Array.isArray(params.contentChanges))) return;
      const change = open ? descriptor : params.contentChanges.at(-1);
      if (change?.range || typeof change?.text !== 'string') return;
      documents.set(uri, { version: descriptor.version, text: change.text });
      checks.update(uri, descriptor.version, change.text, file);
      return;
    }
    case 'textDocument/didClose':
      checks.close(uri);
      documents.delete(uri);
      publish({ uri, diagnostics: [] });
      return;
    case 'textDocument/completion':
    case 'textDocument/hover': {
      const pos = params.position;
      if (!doc || !Number.isInteger(pos?.line) || !Number.isInteger(pos?.character)
          || pos.line < 0 || pos.character < 0) return error(-32602, 'Invalid document or position');
      return reply(method === 'textDocument/hover'
        ? hover(doc.text, pos, checks.estimates(uri)) : complete(doc.text, pos));
    }
    case 'textDocument/formatting': {
      if (!doc || !request) return error(-32602, 'Document not open');
      formatting.set(id, doc);
      format(file, doc.text).then(edits => {
        if (!formatting.has(id)) return error(-32800, 'Request cancelled');
        if (documents.get(uri) !== doc) return error(-32801, 'Document changed');
        reply(edits);
      }, err => error(-32803, err.message)).finally(() => formatting.delete(id));
      return;
    }
    default: return error(-32601, 'Method not found');
  }
}

// Split by byte count, not JS string length. A chunk can contain part of a
// Unicode code point, part of a header, or several complete messages.
let buffer = Buffer.alloc(0), length = null;
process.stdin.on('data', chunk => {
  buffer = Buffer.concat([buffer, chunk]);
  while (!exiting) {
    if (length === null) {
      const end = buffer.indexOf('\r\n\r\n');
      if (end < 0 && buffer.length <= 8192) return;
      const header = buffer.toString('ascii', 0, end);
      const match = /^Content-Length:[ \t]*(\d+)[ \t]*$/im.exec(header);
      if (!match || end < 0 || end > 8192 || Number(match[1]) > 16 * 1024 * 1024) {
        fail(null, -32700, 'Invalid LSP header or oversized frame');
        return exit();
      }
      length = Number(match[1]);
      buffer = buffer.subarray(end + 4);
    }
    if (buffer.length < length) return;
    const body = buffer.toString('utf8', 0, length);
    buffer = buffer.subarray(length);
    length = null;
    let message;
    try { message = JSON.parse(body); }
    catch { fail(null, -32700, 'Parse error'); continue; }
    handle(message);
  }
});
process.stdin.on('end', exit);
