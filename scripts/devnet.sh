#!/usr/bin/env bash
# Deploy examples/token_vault.sust to devnet and run real calls against it:
# a vault, a test mint, configure, pay, and a call that must be refused.
# Writes js/public/devnet.json with every address and transaction.
#   scripts/devnet.sh
# Needs a funded devnet key at ~/sust-devnet.json (about 1 SOL):
#   solana-keygen new -o ~/sust-devnet.json --no-bip39-passphrase
#   solana airdrop 2 -u devnet -k ~/sust-devnet.json      (or https://faucet.solana.com)
set -e
cd "$(dirname "$0")/.."
KEY="${DEVNET_KEY:-$HOME/sust-devnet.json}"
URL="${DEVNET_URL:-https://api.devnet.solana.com}"
echo "payer $(solana-keygen pubkey "$KEY"): $(solana balance -u "$URL" -k "$KEY")"
solana program deploy -u "$URL" -k "$KEY" --program-id deploy/token_vault-keypair.json deploy/token_vault.so
cd js
MODE=devnet RPC_URL="$URL" PAYER="$KEY" node live.js run
node cli.js verify-build --url "$URL" --program "$(solana-keygen pubkey ../deploy/token_vault-keypair.json)" --so ../deploy/token_vault.so
