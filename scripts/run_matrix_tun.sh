#!/usr/bin/env bash
# TUN matrix: client TUN -> real UDP matrix -> exit TUN -> HTTP. No controller.
set -euo pipefail
if [[ "${DVPN_MTUN:-}" != "1" ]]; then
	exec unshare -Urnm env DVPN_MTUN=1 bash "$0" "$@"
fi
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
TMP=/tmp/dvpn-mtun
rm -rf "$TMP"; mkdir -p "$TMP" bin
NS=""; CPID=""; PIDS=()
cleanup(){ for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done; [[ -n "$CPID" ]] && kill -KILL "$CPID" 2>/dev/null || true; [[ -n "$NS" ]] && kill -TERM "$NS" 2>/dev/null || true; ip link del veth-h 2>/dev/null || true; }
trap cleanup EXIT
echo '== build =='
go build -o bin/matrixlab ./cmd/matrixlab
echo '== client netns =='
ip link set lo up
unshare -n sleep 300 & NS=$!
sleep .3
ip link add veth-c type veth peer name veth-h
ip link set veth-c netns "$NS"
ip addr add 10.200.0.1/24 dev veth-h
ip link set veth-h up
nsenter -t "$NS" -n ip link set lo up
nsenter -t "$NS" -n ip addr add 10.200.0.2/24 dev veth-c
nsenter -t "$NS" -n ip link set veth-c up
echo '== matrix package =='
bin/matrixlab gen -entry 10.200.0.1:18101 -middle 127.0.0.1:18102 -exit 127.0.0.1:18103 \
  -client-tun 10.99.0.2/24 -exit-tun 10.99.0.1/24 -out "$TMP" >/dev/null
echo '== relays =='
for r in entry-0 middle-0 exit-0; do
  if [[ "$r" == exit-0 ]]; then
    bin/matrixlab relay -file "$TMP/$r.json" -tun > "$TMP/$r.log" 2>&1 &
  else
    bin/matrixlab relay -file "$TMP/$r.json" > "$TMP/$r.log" 2>&1 &
  fi
  PIDS+=($!)
done
for _ in $(seq 1 50); do ip link show dvpn1 >/dev/null 2>&1 && break; sleep .1; done
ip -4 addr show dvpn1 | grep -q '10.99.0.1/24' || { echo 'exit TUN missing'; cat "$TMP"/*.log; exit 1; }
echo '== http =='
python3 -u -m http.server 8080 --bind 10.99.0.1 --directory "$ROOT" > "$TMP/http.log" 2>&1 & PIDS+=($!)
sleep .3
echo '== client =='
nsenter -t "$NS" -n bin/matrixlab client -file "$TMP/client.json" -tun > "$TMP/client.log" 2>&1 & CPID=$!
for _ in $(seq 1 50); do nsenter -t "$NS" -n ip link show dvpn0 >/dev/null 2>&1 && break; sleep .1; done
sleep .3
OUT=$(nsenter -t "$NS" -n curl -sS --max-time 5 http://10.99.0.1:8080/ 2>&1) || { echo "curl failed: $OUT"; cat "$TMP"/*.log; exit 1; }
echo "$OUT" | head -3
grep -q 'README.md' <<<"$OUT" || { echo 'bad body'; exit 1; }
echo 'OK: matrix TUN works (no controller/registry)'
