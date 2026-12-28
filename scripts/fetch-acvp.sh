#!/usr/bin/env bash
# Download the NIST ACVP SLH-DSA vectors (FIPS 205) into difftest/vectors/.
set -e
cd "$(dirname "$0")/.."
mkdir -p difftest/vectors
BASE=https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files
for kind in sigVer sigGen; do
  out="difftest/vectors/SLH-DSA-$kind-FIPS205.json"
  if [ ! -s "$out" ]; then
    curl -fsSL "$BASE/SLH-DSA-$kind-FIPS205/internalProjection.json" -o "$out"
  fi
  ls -la "$out"
done
