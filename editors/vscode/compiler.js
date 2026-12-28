'use strict';

const { promisify } = require('node:util');
const execFile = promisify(require('node:child_process').execFile);
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { localDiagnostics, position } = require('./language');

function validatePath(file) {
  if (typeof file !== 'string' || !path.isAbsolute(file) || /^[/\\]{2}/.test(file)
      || (process.platform === 'win32' && !/^[A-Za-z]:[/\\].+\.exe$/i.test(file))) {
    throw new Error('Set an absolute local path to the trusted sustc executable.');
  }
  return file;
}

async function run(file, command, text) {
  const executable = validatePath(await fs.realpath(validatePath(file)));
  const cwd = await fs.mkdtemp(path.join(os.tmpdir(), 'sust-'));
  try {
    const source = path.join(cwd, 'document.sust');
    await fs.writeFile(source, text, { mode: 0o600 });
    const { stdout } = await execFile(executable, [command, source], {
      cwd, windowsHide: true, timeout: 10000, maxBuffer: 4 * 1024 * 1024, shell: false
    });
    return stdout;
  } finally {
    await fs.rm(cwd, { recursive: true, force: true, maxRetries: 3 });
  }
}

function sourceRange(lines, row, column) {
  const line = Math.min(lines.length - 1, Math.max(0, Number(row) - 1 || 0));
  const content = lines[line];
  // sustc counts UTF-8 bytes. Editors count UTF-16 code units.
  let character = 0, bytes = 0;
  for (const c of content) {
    bytes += Buffer.byteLength(c);
    if (bytes >= column) break;
    character += c.length;
  }
  const width = content.slice(character).match(/^\w+|^./u)?.[0].length ?? 0;
  return { start: { line, character }, end: { line, character: character + width } };
}

async function audit(file, text) {
  if (!file) return { diagnostics: localDiagnostics(text) };
  const lines = text.split(/\r?\n/);
  try {
    const report = JSON.parse(await run(file, 'audit', text));
    const diagnostics = report.diagnostics.map(d => ({
      range: sourceRange(lines, d.line, d.column),
      severity: d.severity === 'warning' ? 2 : 3,
      code: d.code, source: 'sustc',
      message: d.message + (d.suggestion ? `\nSuggestion: ${d.suggestion}` : '')
    }));
    const estimates = new Map(report.functions.map(f => [f.name, f.estimatedCu]));
    return { diagnostics, estimates };
  } catch (error) {
    const match = error.stderr?.match(/^.+?:(\d+):(\d+): error: (.+)$/m);
    if (match) {
      return { diagnostics: [{
        range: sourceRange(lines, match[1], match[2]), severity: 1, source: 'sustc', message: match[3]
      }] };
    }
    const reason = error.stderr?.trim().split(/\r?\n/)[0] || error.message;
    return { diagnostics: [...localDiagnostics(text), {
      range: sourceRange(lines, 1, 1), severity: 2, source: 'Sust',
      message: `Cannot run sustc audit: ${reason}`
    }] };
  }
}

async function format(file, text) {
  if (!file) throw new Error('Formatting requires a trusted workspace and a configured sustc path.');
  const stdout = await run(file, 'fmt', text);
  if (text.trim() && !stdout.trim()) throw new Error('sustc fmt returned empty output.');
  const newText = stdout.replace(/\r?\n/g, text.includes('\r\n') ? '\r\n' : '\n');
  if (newText === text) return [];
  return [{ range: { start: { line: 0, character: 0 }, end: position(text, text.length) }, newText }];
}

// Keep one pending snapshot per URI. Even close/reopen with the same version
// invalidates an older in-flight result.
class Checks {
  constructor(publish) {
    this.publish = publish;
    this.pending = new Map();
  }

  update(uri, version, text, file) {
    this.close(uri);
    const entry = {};
    this.pending.set(uri, entry);
    entry.timer = setTimeout(async () => {
      const result = await audit(file, text);
      if (this.pending.get(uri) !== entry) return;
      entry.estimates = result.estimates;
      this.publish({ uri, version, diagnostics: result.diagnostics });
    }, 200);
  }

  estimates(uri) { return this.pending.get(uri)?.estimates; }

  close(uri) {
    clearTimeout(this.pending.get(uri)?.timer);
    this.pending.delete(uri);
  }

  dispose() {
    for (const uri of this.pending.keys()) this.close(uri);
  }
}

module.exports = { Checks, format, validatePath };
