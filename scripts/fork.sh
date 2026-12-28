#!/usr/bin/env bash
# examples/token_vault.sust on a local fork of mainnet: the USDC mint is
# cloned from mainnet, the SPL Token program is the real one, and the
# vault's treasury is given 1,000 USDC. Then: configure, pay 125, and a
# payment over the limit that must be refused. Writes js/public/fork.json.
#   scripts/fork.sh
set -e
cd "$(dirname "$0")/.."
RPC_PORT=18899
USDC=EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v
DIR="$(mktemp -d)"
(cd js && node live.js prep "$DIR")

solana-test-validator --ledger "$HOME/sust-fork-ledger" --reset --quiet \
  --rpc-port $RPC_PORT --faucet-port 19900 --gossip-port 18001 --dynamic-port-range 18002-18030 \
  --url "${MAINNET_URL:-https://api.mainnet-beta.solana.com}" --clone $USDC \
  --account "$(cat "$DIR/reserve.txt")" "$DIR/reserve.json" \
  --bpf-program "$(solana-keygen pubkey deploy/token_vault-keypair.json)" deploy/token_vault.so \
  > /tmp/sust-fork.log 2>&1 &
VPID=$!
trap 'kill $VPID 2>/dev/null; wait $VPID 2>/dev/null; rm -rf "$DIR"' EXIT

for i in $(seq 1 90); do
  if solana -u http://127.0.0.1:$RPC_PORT cluster-version >/dev/null 2>&1; then break; fi
  if ! kill -0 $VPID 2>/dev/null; then echo "validator exited:"; tail -20 /tmp/sust-fork.log; exit 1; fi
  sleep 1
done

cd js
set +e
MODE=fork RPC_URL=http://127.0.0.1:$RPC_PORT FORK_DIR="$DIR" node live.js run
RC=$?
trap - EXIT
kill $VPID 2>/dev/null
wait $VPID 2>/dev/null
rm -rf "$DIR"
exit $RC
