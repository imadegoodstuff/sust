#!/usr/bin/env bash
# Start a private test validator with the compiled .sust programs loaded, run
# js/e2e.js against it, then stop that validator (and only that one).
#   scripts/e2e.sh [verifier-differential-cases] [language-differential-cases]
set -e
cd "$(dirname "$0")/.."
RPC_PORT=18899
LEDGER="$HOME/sust-ledger"

PROGRAMS=()
for name in vault allowance_fast split checks token_fast; do
  PROGRAMS+=(--bpf-program "$(solana-keygen pubkey deploy/$name-keypair.json)" "deploy/$name.so")
done

solana-test-validator --ledger "$LEDGER" --reset --quiet \
  --rpc-port $RPC_PORT --faucet-port 19900 --gossip-port 18001 --dynamic-port-range 18002-18030 \
  "${PROGRAMS[@]}" > /tmp/sust-validator.log 2>&1 &
VPID=$!
trap 'kill $VPID 2>/dev/null; wait $VPID 2>/dev/null' EXIT

for i in $(seq 1 60); do
  if solana -u http://127.0.0.1:$RPC_PORT cluster-version >/dev/null 2>&1; then break; fi
  if ! kill -0 $VPID 2>/dev/null; then echo "validator exited:"; tail -20 /tmp/sust-validator.log; exit 1; fi
  sleep 1
done
echo "validator $(solana -u http://127.0.0.1:$RPC_PORT cluster-version)"

cd js
set +e
RPC_URL=http://127.0.0.1:$RPC_PORT node e2e.js "${1:-60}" "${2:-60}"
RC=$?
trap - EXIT
kill $VPID 2>/dev/null
wait $VPID 2>/dev/null
exit $RC
