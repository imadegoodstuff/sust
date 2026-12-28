#!/usr/bin/env bash
# Build and run the differential tests.
#   scripts/difftest.sh [signatures] [mutations-per-signature]
set -e
cd "$(dirname "$0")/.."
SIGS=${1:-200}
MUTS=${2:-64}
cargo build --release -p sust-difftest 2>&1 | tail -5
BIN="${CARGO_TARGET_DIR:-target}/release/sust-difftest"
bash scripts/fetch-acvp.sh >/dev/null
"$BIN" acvp difftest/vectors/SLH-DSA-sigVer-FIPS205.json difftest/vectors/SLH-DSA-sigGen-FIPS205.json
"$BIN" random "$SIGS" "$MUTS"
