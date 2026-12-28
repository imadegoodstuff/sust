#!/usr/bin/env bash
# Builds the proofs and lists the axioms behind each main theorem.
# Fails if any proof is incomplete.
set -euo pipefail
export PATH="$HOME/.elan/bin:$PATH"
cd "$(dirname "$0")/../proofs"
lake build
if grep -rn --include='*.lean' -E '\b(sorry|admit)\b|^\s*axiom\b' Sust Sust.lean; then
  echo "AUDIT-FAILED: incomplete proof or added axiom"
  exit 1
fi
out="$(lake env lean Audit.lean)"
echo "$out"
if echo "$out" | grep -q sorryAx; then
  echo "AUDIT-FAILED: sorryAx"
  exit 1
fi
echo "theorems: $(grep -rhc -E '^theorem ' Sust | paste -sd+ | bc)"
echo "lines: $(cat Sust/*.lean | wc -l)"
echo "AUDIT-OK"
