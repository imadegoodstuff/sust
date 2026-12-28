#!/usr/bin/env bash
# Ask the public faucet for devnet SOL for ~/sust-devnet.json. The faucet
# limits requests; when it refuses, fund the address at https://faucet.solana.com.
KEY="${DEVNET_KEY:-$HOME/sust-devnet.json}"
test -f "$KEY" || solana-keygen new -o "$KEY" --no-bip39-passphrase --silent
echo "address $(solana-keygen pubkey "$KEY")"
for amount in 2 1 0.5; do
  solana airdrop "$amount" -u devnet -k "$KEY" 2>&1 | tail -1
done
echo "balance $(solana balance -u devnet -k "$KEY")"
