#!/usr/bin/env bash
# Real UDP matrix echo: client knows only entry + keys; no controller/registry.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p bin
go build -o bin/matrixlab ./cmd/matrixlab
rm -rf /tmp/dvpn-matrix
bin/matrixlab gen -out /tmp/dvpn-matrix >/dev/null
pids=()
cleanup() { for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT
for r in entry-0 middle-0 exit-0; do
  bin/matrixlab relay -file "/tmp/dvpn-matrix/$r.json" > "/tmp/matrix-$r.log" 2>&1 &
  pids+=($!)
done
sleep 0.5
OUT=$(bin/matrixlab client -file /tmp/dvpn-matrix/client.json -n 100)
echo "$OUT"
grep -q 'replies=[1-9]' <<<"$OUT" || { echo "no replies"; exit 1; }
echo "OK: matrix client only knows entry; relays only know neighbors"
