#!/usr/bin/env bash
# Real UDP DHT: 3 nodes, put from a 4th, get from a 5th. No central registry.
set -euo pipefail
cd "$(dirname "$0")/.."
go build -o bin/dhtnode ./cmd/dhtnode
pids=()
cleanup() { for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT
PEERS=127.0.0.1:19001,127.0.0.1:19002,127.0.0.1:19003
for a in 19001 19002 19003; do
  bin/dhtnode -addr "127.0.0.1:$a" -peers "$PEERS" > "/tmp/dht-$a.log" 2>&1 &
  pids+=($!)
done
sleep 0.5
bin/dhtnode -addr 127.0.0.1:19004 -peers "$PEERS" -put relay:entry-0=10.0.0.1:9000
OUT=$(bin/dhtnode -addr 127.0.0.1:19005 -peers "$PEERS" -get relay:entry-0)
echo "$OUT"
grep -q '10.0.0.1:9000' <<<"$OUT" || { echo "DHT get failed"; exit 1; }
echo "OK: DHT put/get across nodes"
