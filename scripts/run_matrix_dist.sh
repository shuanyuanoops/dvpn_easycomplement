#!/usr/bin/env bash
# Distributed setup + TUN: each participant generates its own temp key; AS
# publishes only public keys; each participant resolves only its own view.
set -euo pipefail
if [[ "${DVPN_MDIST:-}" != "1" ]]; then
	exec unshare -Urnm env DVPN_MDIST=1 bash "$0" "$@"
fi
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
TMP=/tmp/dvpn-mdist
rm -rf "$TMP"; mkdir -p "$TMP" bin
NS=""; CPID=""; PIDS=()
cleanup(){ for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done; [[ -n "$CPID" ]] && kill -KILL "$CPID" 2>/dev/null || true; [[ -n "$NS" ]] && kill -TERM "$NS" 2>/dev/null || true; ip link del veth-h 2>/dev/null || true; }
trap cleanup EXIT
echo '== build =='
go build -o bin/matrixlab ./cmd/matrixlab
go build -o bin/dhtnode ./cmd/dhtnode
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
echo '== DHT nodes =='
bin/dhtnode -addr 127.0.0.1:19301 > "$TMP/dht-1.log" 2>&1 & PIDS+=($!)
sleep .3
bin/dhtnode -addr 127.0.0.1:19302 -join 127.0.0.1:19301 > "$TMP/dht-2.log" 2>&1 & PIDS+=($!)
bin/dhtnode -addr 127.0.0.1:19303 -join 127.0.0.1:19301 > "$TMP/dht-3.log" 2>&1 & PIDS+=($!)
sleep .5
echo '== participant init (private local, public in DHT) =='
bin/matrixlab init -id client  -role client -ip 10.99.0.2       -tun-ip 10.99.0.2/24 -dht 127.0.0.1:19301 -out "$TMP" >/dev/null
bin/matrixlab init -id entry-0 -role entry  -ip 10.200.0.1:18101 -dht 127.0.0.1:19301 -out "$TMP" >/dev/null
bin/matrixlab init -id middle-0 -role middle -ip 127.0.0.1:18102 -dht 127.0.0.1:19301 -out "$TMP" >/dev/null
bin/matrixlab init -id exit-0  -role exit   -ip 127.0.0.1:18103 -tun-ip 10.99.0.1/24 -dht 127.0.0.1:19301 -out "$TMP" >/dev/null
echo '== 3 independent AS shares =='
for i in 0 1 2; do bin/matrixlab as-share -id "$i" -out "$TMP/share-$i.json" >/dev/null; done
echo '== AS publish (public keys from DHT + 3-of-3 shares) =='
bin/matrixlab publish -ids client,entry-0,middle-0,exit-0 -dht 127.0.0.1:19301 -shares "$TMP/share-0.json,$TMP/share-1.json,$TMP/share-2.json" -out "$TMP/matrix.json"
echo '== each participant publishes its encrypted-IP tuples =='
for id in client entry-0 middle-0 exit-0; do
  bin/matrixlab tuple -priv "$TMP/priv-$id.json" -dht 127.0.0.1:19301 -out "$TMP/tuple-$id.json" >/dev/null
done
echo '== each participant resolves only its own view =='
for id in client entry-0 middle-0 exit-0; do
  bin/matrixlab resolve -priv "$TMP/priv-$id.json" -dht 127.0.0.1:19301 -tuples "$TMP" -out "$TMP/runtime-$id.json" >/dev/null
done
cp "$TMP/runtime-client.json" "$TMP/client.json"
for id in entry-0 middle-0 exit-0; do cp "$TMP/runtime-$id.json" "$TMP/$id.json"; done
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
echo 'OK: distributed setup + matrix TUN works'
