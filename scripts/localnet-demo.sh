#!/usr/bin/env bash
# Run the whole demo on a throwaway local validator: no devnet, no real SOL.
# Needs solana-test-validator and solana-keygen (Agave CLI) on PATH, and
# target/deploy/pq_multisig.so (scripts/build-sbf.sh).
#
#   scripts/localnet-demo.sh [extra pqms demo flags]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'kill "${VALIDATOR:-}" 2>/dev/null || true; rm -rf "$WORK"' EXIT

solana-keygen new --no-bip39-passphrase --silent -o "$WORK/program-id.json" >/dev/null
PROGRAM_ID="$(solana-keygen pubkey "$WORK/program-id.json")"
solana-test-validator --ledger "$WORK/ledger" --reset --quiet \
  --bpf-program "$PROGRAM_ID" "$ROOT/target/deploy/pq_multisig.so" >"$WORK/validator.log" 2>&1 &
VALIDATOR=$!

for _ in $(seq 60); do
  curl -sf http://127.0.0.1:8899 -H 'content-type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"getHealth"}' | grep -q '"ok"' && break
  sleep 2
done

cd "$ROOT"
cargo run -q -p pqms --release -- demo --program-id "$PROGRAM_ID" --url localhost --keys "$WORK/keys" "$@"
