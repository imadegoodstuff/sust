#!/usr/bin/env bash
# The long differential run. Its output is kept in difftest/results.txt,
# which js/build-results.js reads for the website.
#   scripts/difftest-big.sh [signatures] [mutations-per-signature]
set -eo pipefail
cd "$(dirname "$0")/.."
SIGS=${1:-20000}
MUTS=${2:-64}
cargo build --release -p sust-difftest 2>&1 | tail -2
BIN="${CARGO_TARGET_DIR:-target}/release/sust-difftest"
bash scripts/fetch-acvp.sh >/dev/null
{
  date -u +"%Y-%m-%dT%H:%M:%SZ"
  "$BIN" acvp difftest/vectors/SLH-DSA-sigVer-FIPS205.json difftest/vectors/SLH-DSA-sigGen-FIPS205.json
  "$BIN" random "$SIGS" "$MUTS"
} | tee difftest/results.txt
