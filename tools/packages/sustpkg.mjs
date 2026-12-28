#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import {
  lstatSync, mkdirSync, mkdtempSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { delimiter, isAbsolute, join } from 'node:path';

const lockFile = 'sust.lock.json';
const output = '.sust/program.sust';
const usage = `Usage: node sustpkg.mjs <command> (run inside the project)
  init [entry.sust]                 initialize a lock for a vault (default: main.sust)
  add path/to/lib.sust [--sha256 HEX]  pin a local or vendored package
  remove NAME                       unpin a package
  install                           verify and assemble ${output}
  check | build                     install, then run sustc check or sustc build`;

function ensure(ok, message) {
  if (!ok) throw new Error(message);
}

// Use the same portable subset on Windows and Unix. All generated paths are
// fixed and start with a dot; they cannot also be package or entry paths.
function sourcePath(path) {
  ensure(typeof path === 'string' && path.endsWith('.sust') &&
    path.split('/').every(part => /^[A-Za-z0-9_-][A-Za-z0-9._-]*$/.test(part) &&
      !part.endsWith('.') && !/^(con|prn|aux|nul|com\d|lpt\d)(\.|$)/i.test(part)),
    `invalid project-relative .sust path: ${path}`);
  return path;
}

function inspect(path, directory = false) {
  const stat = lstatSync(path, { throwIfNoEntry: false });
  if (stat) {
    ensure(!stat.isSymbolicLink() && (directory ? stat.isDirectory() : stat.isFile() && stat.nlink === 1),
      `${path}: expected a ${directory ? 'directory' : 'regular file'} (no symlinks or hard links)`);
  }
  return stat;
}

function read(path) {
  for (let i = path.indexOf('/'); i !== -1; i = path.indexOf('/', i + 1)) {
    const parent = path.slice(0, i);
    ensure(inspect(parent, true), `${parent}: directory not found`);
  }
  const stat = inspect(path);
  ensure(stat, `${path}: file not found`);
  ensure(stat.size <= 1024 * 1024, `${path}: exceeds 1 MiB`);
  return readFileSync(path);
}

function text(bytes) {
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
    .decode(bytes).replaceAll('\r\n', '\n');
}

function replace(path, data) {
  inspect(path);
  const temp = `${path}.${randomUUID()}.tmp`;
  writeFileSync(temp, data, { flag: 'wx' });
  try {
    renameSync(temp, path);
  } catch (error) {
    unlinkSync(temp);
    throw error;
  }
}

// Match sustc's // comments (only LF terminates one). Preserve UTF-16
// offsets so even braces in non-ASCII comments cannot move the insertion.
function code(source) {
  return source.replace(/\/\/[^\n]*/g, comment => ' '.repeat(comment.length));
}

function balanced(body, path) {
  let depth = 0;
  for (const char of body) {
    if (char === '{') depth++;
    if (char === '}') ensure(--depth >= 0, `${path}: unexpected closing brace`);
  }
  ensure(depth === 0, `${path}: unclosed brace`);
}

function entryPoint(source, path) {
  const clean = code(source);
  const header = /^\s*vault\s+[A-Za-z_]\w*\s*\{/.exec(clean);
  ensure(header && clean.trimEnd().endsWith('}'), `${path}: expected one vault`);
  const start = header[0].length;
  const body = clean.slice(start, clean.lastIndexOf('}'));
  ensure(!/\bvault\b/.test(body), `${path}: expected one vault`);
  balanced(body, path);
  return start;
}

const digestPattern = /^[0-9a-f]{64}$/;
const packageHeader = /^\/\/ sust-package ([a-z][a-z0-9_-]{0,63})@((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))\n/;

function loadPackage(path, expected) {
  const bytes = read(sourcePath(path));
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  ensure(expected === undefined || expected === sha256, `${path}: SHA-256 mismatch (got ${sha256})`);
  const source = text(bytes);
  const header = packageHeader.exec(source);
  ensure(header, `${path}: first line must be // sust-package name@1.2.3`);
  const [, name, version] = header;
  const body = code(source);
  ensure(/^\s*(const\b|guarded\s+fn\b)/.test(body) && !/\b(vault|state)\b/.test(body),
    `${path}: expected const or guarded fn declarations, no vault or state`);
  balanced(body, path);
  return { pin: { name, version, path, sha256 }, source };
}

function fields(obj, keys) {
  return obj && typeof obj === 'object' && !Array.isArray(obj) &&
    Object.keys(obj).length === keys.length && keys.every(key => Object.hasOwn(obj, key));
}

function loadLock() {
  const lock = JSON.parse(text(read(lockFile)));
  ensure(fields(lock, ['format', 'entry', 'packages']) && lock.format === 1 &&
    Array.isArray(lock.packages) && lock.packages.length <= 64, `invalid ${lockFile}`);
  sourcePath(lock.entry);
  const names = new Set();
  for (const pin of lock.packages) {
    ensure(fields(pin, ['name', 'version', 'path', 'sha256']) &&
      typeof pin.name === 'string' && typeof pin.version === 'string' &&
      typeof pin.sha256 === 'string' && digestPattern.test(pin.sha256), `invalid pin in ${lockFile}`);
    ensure(!names.has(pin.name), `duplicate package: ${pin.name}`);
    names.add(pin.name);
    sourcePath(pin.path);
  }
  return lock;
}

function save(lock) {
  const data = JSON.stringify(lock, null, 2) + '\n';
  ensure(Buffer.byteLength(data) <= 1024 * 1024, `${lockFile}: exceeds 1 MiB`);
  replace(lockFile, data);
}

function verify(lock) {
  return lock.packages.map(({ name, version, path, sha256 }) => {
    const pkg = loadPackage(path, sha256);
    ensure(pkg.pin.name === name && pkg.pin.version === version,
      `${path}: expected ${name}@${version}, found ${pkg.pin.name}@${pkg.pin.version}`);
    return pkg.source;
  });
}

function install(lock) {
  const entry = text(read(lock.entry));
  const start = entryPoint(entry, lock.entry);
  const fragments = verify(lock);
  const merged = fragments.length
    ? [entry.slice(0, start), ...fragments, entry.slice(start)].join('\n')
    : entry;
  if (!inspect('.sust', true)) mkdirSync('.sust');
  replace(output, merged);
  console.log(`${output}: ${fragments.length} verified package(s)`);
}

function compilerPath() {
  if (process.env.SUSTC) {
    ensure(isAbsolute(process.env.SUSTC), 'SUSTC must be an absolute executable path');
    return process.env.SUSTC;
  }
  // In particular, do not let Windows implicitly search the working directory.
  const exe = process.platform === 'win32' ? 'sustc.exe' : 'sustc';
  for (const dir of (process.env.PATH ?? '').split(delimiter)) {
    if (!isAbsolute(dir)) continue;
    const file = join(dir, exe);
    if (statSync(file, { throwIfNoEntry: false })?.isFile()) return file;
  }
  throw new Error('sustc not found on PATH; set SUSTC to its absolute path');
}

function compile(command) {
  const compiler = compilerPath();
  const args = [command, output];
  // Never let the compiler follow an existing tree of generated files.
  if (command === 'build') args.push('--out', mkdtempSync('.sust/build-'));
  const result = spawnSync(compiler, args, { shell: false, stdio: 'inherit' });
  if (result.error) throw new Error(`${result.error.message}; install sustc or set SUSTC`);
  if (result.signal) throw new Error(`sustc terminated by ${result.signal}`);
  process.exitCode = result.status;
}

function main(command, ...args) {
  if (!command || command === '--help') return console.log(usage);
  if (command === 'init' && args.length <= 1) {
    ensure(!inspect(lockFile), `${lockFile} already exists`);
    const entry = sourcePath(args[0] ?? 'main.sust');
    if (!args.length && !inspect(entry)) {
      writeFileSync(entry, 'vault App {\n    guarded fn ping() {}\n}\n', { flag: 'wx' });
    }
    entryPoint(text(read(entry)), entry);
    save({ format: 1, entry, packages: [] });
    return console.log(`Initialized ${lockFile} for ${entry}`);
  }
  if (command === 'add' && (args.length === 1 || (args.length === 3 && args[1] === '--sha256'))) {
    const lock = loadLock();
    ensure(args[2] === undefined || digestPattern.test(args[2]), 'expected 64 lowercase SHA-256 hex digits');
    const { pin } = loadPackage(args[0], args[2]);
    ensure(lock.packages.length < 64, 'maximum 64 packages');
    ensure(!lock.packages.some(p => p.name === pin.name),
      `${pin.name} already pinned; remove it before changing versions`);
    verify(lock);
    lock.packages.push(pin);
    save(lock);
    return console.log(`Pinned ${pin.name}@${pin.version} sha256:${pin.sha256}`);
  }
  if (command === 'remove' && args.length === 1) {
    const lock = loadLock();
    const i = lock.packages.findIndex(pin => pin.name === args[0]);
    ensure(i !== -1, `not pinned: ${args[0]}`);
    lock.packages.splice(i, 1);
    verify(lock);
    save(lock);
    return console.log(`Removed ${args[0]}`);
  }
  ensure(['install', 'check', 'build'].includes(command) && !args.length, usage);
  install(loadLock());
  if (command !== 'install') compile(command);
}

try {
  main(...process.argv.slice(2));
} catch (error) {
  console.error(`sustpkg: ${error.message}`);
  process.exitCode = 1;
}
