# sustpkg — offline source packages for Sust

`sustpkg.mjs` uses Node.js 20+ and no npm dependencies. It pins local or
vendored third-party Sust declarations, then assembles one ordinary `.sust`
file. There is no new language syntax, runtime loader or package registry.

## Try the locked example

From the repository root, with just Node:

```sh
cd tools/packages/example
node ../sustpkg.mjs install
```

This verifies both vendored packages against `sust.lock.json` and produces
`.sust/program.sust`. The `Counter` vault now has the constant `MAX_COUNT`,
`reset(value: u64)` from `counter-reset`, and its own `increment()` function.
Running `install` again with the same inputs gives the same bytes.

With `sustc` on PATH or `SUSTC` set to its absolute executable path, run
`node ../sustpkg.mjs check` or `node ../sustpkg.mjs build` in the example.
Both commands reinstall from the lock before invoking the compiler, without a
shell. `check` performs the full syntax, name and type checks. `build` runs
`sustc build .sust/program.sust --out .sust/build-<unique>`; each run uses a
fresh directory. Failures return nonzero; never use a previous output as
evidence that the current inputs passed.

For a complete offline run from the repository root in a POSIX shell (including
WSL), with Rust dependencies and Solana platform tools already cached:

```sh
export CARGO_NET_OFFLINE=true
cargo build --locked -p sustc --target-dir tools/packages/.target
export SUSTC="$PWD/tools/packages/.target/debug/sustc"
export CARGO_TARGET_DIR="$PWD/tools/packages/.target/sbf"
cd tools/packages/example
node ../sustpkg.mjs check
node ../sustpkg.mjs build
```

Only `build` needs the Solana `cargo-build-sbf` toolchain and the runtime.
The source lock does not pin Rust dependencies or guarantee identical binaries.
Ignore `.sust/` in your own project: generated build files may include keypairs.

## Create a project

Run commands in the project root, using the path to this CLI. Start with a
single vault in `main.sust`, or pass an existing vault path to `init`.
`init` without arguments creates a minimal `main.sust` if absent. It never
reinitializes an existing lock.

Each package is exactly one UTF-8 `.sust` file. Copy a reviewed file into the
project, for example `vendor/limits.sust`:

```text
// sust-package limits@1.0.0
    const MAX_COUNT: u64 = 1_000
```

The first line is mandatory. Names start with a lowercase ASCII letter and
contain up to 64 lowercase letters, digits, `_` or `-`. Versions are exact
`major.minor.patch` numbers without leading zeroes. Use `const` and `guarded fn`
members, not a `vault`, `state`, or an import. See `example/vendor/reset.sust`
for a function that expects the host vault to supply `self.count: u64`.

```sh
pkg=/absolute/path/to/tools/packages/sustpkg.mjs
node "$pkg" init main.sust
node "$pkg" add vendor/limits.sust --sha256 339d39c285c75800c54c580e3b4c9e958ccba870a55a3f5d38c5812daf211b52
node "$pkg" add vendor/reset.sust
node "$pkg" install
node "$pkg" check
```

Use the example files **as bytes** for the hash above, including indentation
and final LF. Without `--sha256`, `add` trusts the local bytes on first use.
For third-party code compare against a trusted, independently obtained digest.
`node "$pkg" remove limits` removes the pin, not the file. To upgrade, remove
the old pin and add the replacement; review the resulting order and IDL.

## Lock and composition rules

- `sust.lock.json` is both manifest and lock. Commit it with the entry and
  all vendored files. Format 1 records the editable entry path and an ordered
  list of package names, versions, paths and SHA-256 digests of the entire
  raw files. Keep line endings stable (`*.sust text eol=lf` in `.gitattributes`).
  No registry, version ranges, downloads, implicit dependencies or scripts.
- `install`, `check` and `build` never change pins. They reject missing files,
  identity or digest mismatches, unknown fields and duplicate package names.
  Lock and source outputs are replaced by same-directory rename. Run one
  writer at a time in a trusted checkout; this is not a sandbox against
  concurrent changes, tampering with the lock itself or a hostile toolchain.
- Use project-relative paths with `/` and simple ASCII file names. Absolute
  paths, backslashes, hidden or traversal segments, device names, symlinks,
  junctions and hard-linked files are rejected. Limit: 64 packages and 1 MiB
  per input. Compiler selection is controlled by the environment, never a pin.
- Assembly normalizes CRLF to LF and inserts fragments in lock order just
  inside the opening vault brace. It checks comment-aware brace boundaries
  and member restrictions, not the whole grammar. Constants can use earlier
  constants. All declarations share one namespace per Sust's own rules.
  **Package functions are public guarded entry points, not helpers.** They
  can change state and transfer funds; adding or reordering them can change
  existing selectors. Review the code and generated IDL before use.

## Tests

From the repository root:

```sh
node --test tools/packages/sustpkg.test.mjs
# With SUSTC and Cargo settings from the offline run:
SUSTPKG_TEST_BUILD=1 node --test tools/packages/sustpkg.test.mjs
```

The Node-only tests run the CLI in temporary projects. `SUSTC` enables
real compiler checks, including a failing duplicate declaration.
`SUSTPKG_TEST_BUILD=1` additionally checks the emitted `.so` and IDL.
