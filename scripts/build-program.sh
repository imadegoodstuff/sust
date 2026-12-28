#!/usr/bin/env bash
# Compile every .sust program to sBPF with sustc.
# Output: deploy/<name>.so and deploy/<name>.json (the interface).
set -e
cd "$(dirname "$0")/.."
cargo build --release -p sustc 2>&1 | tail -3
SUSTC="${CARGO_TARGET_DIR:-target}/release/sustc"
for src in examples/*.sust tests/*.sust; do
  "$SUSTC" build "$src" --out deploy 2>&1 | tail -${TAIL:-4}
done
ls -la deploy/*.so deploy/*.json
