#!/usr/bin/env bash
# The command-line tool against a private validator: a key, a vault, a call
# that pays, a call that must be refused, and a byte comparison of the
# deployed program with the local build.
#   scripts/cli-test.sh
set -e
cd "$(dirname "$0")/.."
RPC_PORT=18899
URL=http://127.0.0.1:$RPC_PORT
DIR="$(mktemp -d)"
PROGRAM="$(solana-keygen pubkey deploy/vault-keypair.json)"

solana-test-validator --ledger "$HOME/sust-cli-ledger" --reset --quiet \
  --rpc-port $RPC_PORT --faucet-port 19900 --gossip-port 18001 --dynamic-port-range 18002-18030 \
  > /tmp/sust-cli.log 2>&1 &
VPID=$!
trap 'kill $VPID 2>/dev/null; wait $VPID 2>/dev/null; rm -rf "$DIR"' EXIT
for i in $(seq 1 60); do
  if solana -u $URL cluster-version >/dev/null 2>&1; then break; fi
  sleep 1
done

solana-keygen new -o "$DIR/payer.json" --no-bip39-passphrase --silent
solana airdrop 10 -u $URL -k "$DIR/payer.json" >/dev/null
# Deployed the way a user would, with the upgradeable loader.
solana program deploy -u $URL -k "$DIR/payer.json" --program-id deploy/vault-keypair.json deploy/vault.so | tail -1

cd js
sust() { node cli.js "$@" --url $URL --payer "$DIR/payer.json"; }
node cli.js keygen --out "$DIR/key.json" | tail -1
sust init --program $PROGRAM --key "$DIR/key.json"
TREASURY="$(sust init --program $PROGRAM --key "$DIR/key.json" | awk '/^treasury/ {print $2}')"
solana transfer -u $URL -k "$DIR/payer.json" --allow-unfunded-recipient "$TREASURY" 1 >/dev/null
solana-keygen new -o "$DIR/to.json" --no-bip39-passphrase --silent >/dev/null
TO="$(solana-keygen pubkey "$DIR/to.json")"

sust call --program $PROGRAM --idl ../deploy/vault.json --key "$DIR/key.json" pay to=$TO amount=250_000_000
test "$(solana balance -u $URL "$TO")" = "0.25 SOL"
if sust call --program $PROGRAM --idl ../deploy/vault.json --key "$DIR/key.json" pay to=$TO amount=0; then
  echo "a call that must be refused ran"; exit 1
fi
sust show --program $PROGRAM --idl ../deploy/vault.json --key "$DIR/key.json"
sust verify-build --program $PROGRAM --so ../deploy/vault.so
if sust verify-build --program $PROGRAM --so ../deploy/split.so >/dev/null 2>&1; then
  echo "verify-build accepted another program"; exit 1
fi
echo "CLI-OK"
set +e
trap - EXIT
kill $VPID 2>/dev/null
wait $VPID 2>/dev/null
rm -rf "$DIR"
exit 0
