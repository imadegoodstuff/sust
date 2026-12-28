#!/usr/bin/env bash
# Builds the proofs and lists the axioms behind each main theorem.
# Fails if any proof is incomplete.
set -euo pipefail
export PATH="$HOME/.elan/bin:$PATH"
cd "$(dirname "$0")/../proofs"
lake build
if grep -rn --include='*.lean' -E '\b(sorry|admit|sorryAx|native_decide)\b|^\s*((private|protected)\s+)?axiom\b' Sust Sust.lean; then
  echo "AUDIT-FAILED: incomplete proof or added axiom"
  exit 1
fi
lake env lean Audit.lean
echo "theorems: $(grep -rhE --include='*.lean' '^theorem ' Sust | wc -l)"
echo "lines: $(cat Sust/*.lean | wc -l)"
echo "AUDIT-OK"
