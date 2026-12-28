#!/usr/bin/env bash
# Everything that feeds the website and the README's "Measured" section: the
# compiler's tests, the on-chain runs, the command-line tool, the mainnet fork
# and the Lean proofs. About half an hour.
#   scripts/measure.sh [verifier-cases] [language-cases]      (default 200 150)
# The verifier's off-chain tests (difftest-big.sh, interop.sh) are separate;
# their last results are read from difftest/.
set -e -o pipefail
cd "$(dirname "$0")/.."
cargo test -p sustc 2>&1 | tail -3
bash scripts/build-program.sh
bash scripts/e2e.sh "${1:-200}" "${2:-150}"
bash scripts/cli-test.sh 2>&1 | tail -12 | tee js/cli-test.log
bash scripts/fork.sh
bash scripts/lean-audit.sh 2>&1 | tail -14 | tee proofs/audit.log
(cd js && node build-results.js)
