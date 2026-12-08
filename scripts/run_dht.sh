#!/usr/bin/env bash
# Real UDP DHT: bootstrap + join, no static full peer list, no central registry.
set -euo pipefail
cd "$(dirname "$0")/.."
go build -o bin/dhtnode ./cmd/dhtnode
pids=()
cleanup() { for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT
bin/dhtnode -addr 127.0.0.1:19001 > /tmp/dht-19001.log 2>&1 & pids+=($!)
sleep 0.3
bin/dhtnode -addr 127.0.0.1:19002 -join 127.0.0.1:19001 > /tmp/dht-19002.log 2>&1 & pids+=($!)
bin/dhtnode -addr 127.0.0.1:19003 -join 127.0.0.1:19001 > /tmp/dht-19003.log 2>&1 & pids+=($!)
sleep 0.5
bin/dhtnode -addr 127.0.0.1:19004 -join 127.0.0.1:19003 -k 4 -put relay:entry-0=10.0.0.1:9000
OUT=$(bin/dhtnode -addr 127.0.0.1:19005 -join 127.0.0.1:19003 -k 4 -get relay:entry-0)
echo "$OUT"
grep -q '10.0.0.1:9000' <<<"$OUT" || { echo "DHT get failed"; exit 1; }
echo "OK: DHT bootstrap/join put/get across nodes"
