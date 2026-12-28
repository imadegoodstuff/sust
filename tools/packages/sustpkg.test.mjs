import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, readdirSync,
  rmSync, statSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const base = fileURLToPath(new URL('.', import.meta.url));
const cli = join(base, 'sustpkg.mjs');
const lock = 'sust.lock.json';
const out = '.sust/program.sust';
const lib = '// sust-package cap@1.0.2\nconst CAP: u64 = 42\n';
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

function project(t, example = false) {
  const dir = mkdtempSync(join(base, '.test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 3 }));
  const path = name => join(dir, name);
  const write = (name, data) => writeFileSync(path(name), data);
  const read = name => readFileSync(path(name), 'utf8');
  const run = (...args) => {
    const result = spawnSync(process.execPath, [cli, ...args], { cwd: dir, encoding: 'utf8' });
    assert.ifError(result.error);
    assert.equal(result.signal, null);
    return result;
  };
  const ok = (...args) => {
    const r = run(...args);
    assert.equal(r.status, 0, r.stderr);
    return r.stdout;
  };
  const fail = (pattern, ...args) => {
    const r = run(...args);
    assert.notEqual(r.status, 0, args.join(' '));
    assert.match(r.stderr, pattern);
  };
  if (example) {
    mkdirSync(path('vendor'));
    for (const file of [lock, 'main.sust', 'vendor/limits.sust', 'vendor/reset.sust']) {
      write(file, readFileSync(join(base, 'example', file)));
    }
  }
  return { path, write, read, ok, fail };
}

test('example installs offline, in lock order, without scripts or stale output', t => {
  const { read, write, path, ok } = project(t, true);
  write('vendor/package.json', JSON.stringify({
    scripts: { postinstall: `node -e "require('fs').writeFileSync('ran','1')"` },
  }));
  const original = read(lock);
  ok('install');
  const first = read(out);
  assert.match(first, /vault Counter \{[^]*const MAX_COUNT[^]*guarded fn reset[^]*guarded fn increment/);
  write(out, 'stale');
  ok('install');
  assert.equal(read(out), first);
  assert.equal(read(lock), original);
  assert(!existsSync(path('vendor/ran')));
  assert(!existsSync(path('ran')));
});

test('init and explicit pins preserve exact bytes and isolate comments', t => {
  const { read, write, ok, fail } = project(t);
  write('app.sust', '// 🔒 } vault Bad {\nvault App { guarded fn test() { require CAP == 42 } } // }');
  ok('init', 'app.sust');
  fail(/already exists/, 'init');
  const bytes = lib.replaceAll('\n', '\r\n') + '// vault } state {';
  write('lib.sust', bytes);
  fail(/SHA-256 mismatch/, 'add', 'lib.sust', '--sha256', sha(lib));
  assert.deepEqual(JSON.parse(read(lock)).packages, []);
  ok('add', 'lib.sust', '--sha256', sha(bytes));
  assert.deepEqual(JSON.parse(read(lock)).packages, [
    { name: 'cap', version: '1.0.2', path: 'lib.sust', sha256: sha(bytes) },
  ]);
  fail(/already pinned/, 'add', 'lib.sust');
  ok('install');
  assert.match(read(out), /vault App \{\n\/\/ sust-package cap@1.0.2\nconst CAP[^]*state \{\n guarded/);
  ok('remove', 'cap');
  assert.deepEqual(JSON.parse(read(lock)).packages, []);
  assert.equal(read('lib.sust'), bytes);
});

test('modified packages never refresh pins or start a compiler', t => {
  const { read, write, ok, fail } = project(t, true);
  ok('install');
  const original = read(lock);
  const merged = read(out);
  write('vendor/reset.sust', read('vendor/reset.sust') + '// edit\n');
  write('lib.sust', lib);
  for (const cmd of ['install', 'check', 'build']) fail(/SHA-256 mismatch/, cmd);
  fail(/SHA-256 mismatch/, 'add', 'lib.sust');
  assert.equal(read(lock), original);
  assert.equal(read(out), merged);
});

test('missing, malformed, duplicate and mismatched pins fail closed', t => {
  const { read, write, ok, fail } = project(t);
  fail(/file not found/, 'install');
  ok('init');
  write('lib.sust', lib);
  ok('add', 'lib.sust');
  const data = JSON.parse(read(lock));
  const [pin] = data.packages;
  for (const [packages, error] of [
    [[pin, pin], /duplicate/],
    [[{ ...pin, version: '1.0.3' }], /expected cap@1.0.3/],
    [[{ ...pin, sha256: 'abc' }], /invalid pin/],
    [[{ ...pin, path: '../lib.sust' }], /invalid project-relative/],
    [[{ ...pin, postinstall: 'echo' }], /invalid pin/],
  ]) {
    write(lock, JSON.stringify({ ...data, packages }));
    fail(error, 'install');
  }
  write(lock, '{');
  fail(/sustpkg:/, 'install');
});

test('reject vault escapes, declarations of state, invalid versions and UTF-8', t => {
  const { write, ok, fail } = project(t);
  write('main.sust', 'vault A {} vault B {}');
  fail(/one vault/, 'init');
  write('main.sust', 'vault A {}');
  ok('init');
  for (const body of ['vault B {}', 'state {}', 'guarded fn f() {} state {}', 'const A: u64 = 1 } {', 'guarded fn f() {']) {
    write('bad.sust', `// sust-package bad@0.1.0\n${body}`);
    fail(/declarations|brace/, 'add', 'bad.sust');
  }
  write('bad.sust', lib.replace('1.0.2', '^1.0.2'));
  fail(/first line/, 'add', 'bad.sust');
  write('bad.sust', Buffer.from([0xff]));
  fail(/utf-8/i, 'add', 'bad.sust');
});

test('reject traversals, devices, linked inputs and redirected output', t => {
  const { path, write, ok, fail } = project(t);
  ok('init');
  for (const file of ['../x.sust', '/x.sust', 'C:/x.sust', 'dir\\x.sust', 'nul.sust', '.sust/program.sust', 'x:lib.sust']) {
    fail(/invalid project-relative/, 'add', file);
  }
  mkdirSync(path('real'));
  write('real/lib.sust', lib);
  symlinkSync(path('real'), path('alias'), 'junction');
  fail(/symlink/, 'add', 'alias/lib.sust');
  linkSync(path('real/lib.sust'), path('other.sust'));
  fail(/hard link/, 'add', 'other.sust');
  symlinkSync(path('real'), path('.sust'), 'junction');
  fail(/symlink/, 'install');
  assert(!existsSync(path('real/program.sust')));
});

test('real sustc validates the merged vault and reports duplicate declarations', {
  skip: !process.env.SUSTC && 'set SUSTC to an absolute compiler path',
}, t => {
  const { ok, fail, write, read } = project(t, true);
  assert.match(ok('check'), /ok: vault Counter, 2 guarded fn, 8 bytes of state/);
  write('main.sust', read('main.sust').replace('increment()', 'reset()'));
  fail(/declared twice/, 'check');
  fail(/declared twice/, 'build');
});

test('real Solana build produces a program and IDL', {
  skip: process.env.SUSTPKG_TEST_BUILD !== '1' && 'set SUSTPKG_TEST_BUILD=1 with cargo-build-sbf installed',
}, t => {
  const { ok, path, read } = project(t, true);
  ok('build');
  const build = readdirSync(path('.sust')).find(file => file.startsWith('build-'));
  assert(statSync(path(`.sust/${build}/counter.so`)).size > 0);
  assert.equal(JSON.parse(read(`.sust/${build}/counter.json`)).name, 'Counter');
});
