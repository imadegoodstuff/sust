#!/usr/bin/env bash
# Install the Lean 4 toolchain (elan) if it is missing, then build the proofs.
#   scripts/lean-setup.sh
set -e
cd "$(dirname "$0")/../proofs"
export PATH="$HOME/.elan/bin:$PATH"
if ! command -v lake >/dev/null 2>&1; then
  curl -sSfL https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh -o /tmp/elan-init.sh
  sh /tmp/elan-init.sh -y --default-toolchain none
fi
lake --version
lake build 2>&1 | tail -${TAIL:-60}
