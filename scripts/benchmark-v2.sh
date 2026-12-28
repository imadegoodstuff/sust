#!/usr/bin/env bash
# Requires the toolchains and warmed dependencies in tools/release/README.md,
# npm ci --prefix js, and solana-test-validator. No external ledger or wallet.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.elan/bin:$PATH" PYTHONDONTWRITEBYTECODE=1
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
genesis=11111111111111111111111111111112
cargo build --release --locked -p sustc
cargo test --locked -p sustc -p sust-runtime
cargo test --locked -p sust-difftest --test slh_fast noble_deterministic -- --include-ignored
node --test js/*.test.js
python3 -m unittest discover -s tools/release
python3 tools/testing/sust-test test examples/split.sust tools/testing/split.py --seed 777 --cases 100
bash scripts/lean-audit.sh
python3 scripts/verify-artifact.py --self-test
target/release/sustc build examples/typed_vault.sust --strict --out "$tmp/typed"
node js/verify-typed.js "$tmp/typed"
for fixture in constrained associated; do
  target/release/sustc build "examples/$fixture.sust" --strict --out "$tmp/ata"
done
node js/verify-associated.js "$tmp/ata"
node js/verify-v2.js "$tmp/live" --agility
for action in create verify; do
  python3 tools/release/release.py "$action" examples/restricted.sust "$tmp/bundle" --genesis-hash "$genesis"
done
python3 tools/release/release.py create examples/restricted.sust "$tmp/v1"
python3 tools/release/trace.py record "$tmp/v1" "$tmp/trace.json"
python3 tools/release/trace.py replay "$tmp/v1" "$tmp/trace.json"
echo "SUST-V2-BENCHMARK-OK"
