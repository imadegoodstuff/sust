#!/usr/bin/env bash
# Run the website and the MCP server locally, with the compiler next to them,
# and smoke-test both MCP modes and the compile endpoint.
#   scripts/site-local.sh [port]        (default 18080; stops the server when done)
#   KEEP=1 scripts/site-local.sh        leave the server running
set -e
cd "$(dirname "$0")/.."
PORT=${1:-18080}
cargo build --release -p sustc 2>&1 | tail -1
mkdir -p js/bin js/public/examples
cp "${CARGO_TARGET_DIR:-target}/release/sustc" js/bin/sustc
cp examples/*.sust js/public/examples/

cd js
PORT=$PORT node server.js > /tmp/sust-site.log 2>&1 &
SPID=$!
trap 'kill $SPID 2>/dev/null' EXIT
for i in $(seq 1 30); do
  curl -sf http://127.0.0.1:$PORT/health >/dev/null && break
  sleep 0.3
done

node mcp-smoke.js http http://127.0.0.1:$PORT/mcp
node mcp-smoke.js stdio
echo "compile endpoint, a correct program:"
curl -s -X POST -H 'content-type: application/json' \
  --data '{"source":"vault V { guarded fn f(a: u64) { require a > 0 } }"}' http://127.0.0.1:$PORT/api/compile | head -c 300; echo
echo "compile endpoint, a wrong one:"
curl -s -X POST -H 'content-type: application/json' \
  --data '{"source":"vault V { guarded fn f(a: u64) { require a } }"}' http://127.0.0.1:$PORT/api/compile; echo

if [ -n "$KEEP" ]; then
  trap - EXIT
  echo "server left running on :$PORT, pid $SPID"
fi
