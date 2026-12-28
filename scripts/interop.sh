#!/usr/bin/env bash
# Three-way interoperability: RustCrypto <-> noble <-> sust-slh.
#   scripts/interop.sh [rustcrypto-signatures] [noble-cases]
# (noble signs in JavaScript on one thread, so its count is kept smaller)
set -eo pipefail
cd "$(dirname "$0")/.."
COUNT=${1:-500}
NOBLE=${2:-100}
cargo build --release -p sust-difftest 2>&1 | tail -2
BIN="${CARGO_TARGET_DIR:-target}/release/sust-difftest"
TMP=$(mktemp -d)
{
  "$BIN" export "$COUNT" "$TMP/rustcrypto.json"
  (cd js && node interop.js verify "$TMP/rustcrypto.json")
  (cd js && node interop.js make "$NOBLE" "$TMP/noble.json")
  "$BIN" check "$TMP/noble.json"
} | tee difftest/interop-results.txt
rm -rf "$TMP"
