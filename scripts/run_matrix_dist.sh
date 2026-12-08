#!/usr/bin/env bash
# Distributed setup + TUN, single-layer data plane:
#   - each participant generates its own temporary keypair;
#   - only a public key is submitted (random DHT token, no participant ID);
#   - the client encrypts each payload once to the exit temporary public key;
#   - first/second relays forward opaque bytes using next-hop from their own
#     runtime file; only the third (exit) position opens the payload/TUN.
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
echo '== Scheme C DKG (3 AS, threshold 2) =='
bin/matrixlab dkg -out "$TMP/dkg.json"
echo '== participant init (private local; pub submitted under random token) =='
bin/matrixlab init -label client  -kind client -ip 10.99.0.2       -tun-ip 10.99.0.2/24 -dht 127.0.0.1:19301 -dkg "$TMP/dkg.json" -out "$TMP" >/dev/null
bin/matrixlab init -label relay-a -kind relay  -ip 10.200.0.1:18101 -tun-ip 10.99.0.1/24 -dht 127.0.0.1:19301 -dkg "$TMP/dkg.json" -out "$TMP" >/dev/null
bin/matrixlab init -label relay-b -kind relay  -ip 10.200.0.1:18102 -tun-ip 10.99.0.1/24 -dht 127.0.0.1:19301 -dkg "$TMP/dkg.json" -out "$TMP" >/dev/null
bin/matrixlab init -label relay-c -kind relay  -ip 10.200.0.1:18103 -tun-ip 10.99.0.1/24 -dht 127.0.0.1:19301 -dkg "$TMP/dkg.json" -out "$TMP" >/dev/null
echo '== Scheme C publish: shuffle + verify + 2-of-3 decrypt =='
bin/matrixlab publish -dkg "$TMP/dkg.json" -dir "$TMP" -dht 127.0.0.1:19301 -out "$TMP/matrix.json"
echo '== each participant publishes its encrypted-IP tuples =='
for lbl in client relay-a relay-b relay-c; do
  bin/matrixlab tuple -priv "$TMP/priv-$lbl.json" -dht 127.0.0.1:19301 -out "$TMP/tuple-$lbl.json" >/dev/null
done
echo '== each participant resolves only its own view =='
for lbl in client relay-a relay-b relay-c; do
  bin/matrixlab resolve -priv "$TMP/priv-$lbl.json" -dht 127.0.0.1:19301 -tuples "$TMP" -out "$TMP/runtime-$lbl.json" >/dev/null
done
cp "$TMP/runtime-client.json" "$TMP/client.json"
for lbl in relay-a relay-b relay-c; do cp "$TMP/runtime-$lbl.json" "$TMP/$lbl.json"; done
echo '== verify runtime views: no IDs, position-only roles, exit-only payload key =='
python3 - "$TMP" <<'PY'
import base64, glob, json, sys
tmp = sys.argv[1]
def raw(v):
    return base64.b64decode(v) if isinstance(v, str) else b""
cf = json.load(open(tmp + "/client.json"))
assert cf.get("entry"), cf
assert len(raw(cf.get("exit_pub", ""))) == 32, cf
assert len(raw(cf.get("client_priv", ""))) == 32, cf
assert "keys" not in cf and "role" not in cf and "id" not in cf, cf
positions = []
for f in sorted(glob.glob(tmp + "/runtime-relay-*.json")):
    r = json.load(open(f))
    assert "id" not in r and "role" not in r, r
    assert r["position"] in (0, 1, 2), r
    positions.append(r["position"])
    if r["position"] == 2:
        assert len(raw(r.get("exit_priv", ""))) == 32, r
        assert r.get("tun_ip"), r
    else:
        assert not r.get("exit_priv"), r
        assert r.get("next") and r.get("prev"), r
assert sorted(positions) == [0, 1, 2], positions
print("views OK: positions=%s; only exit has a payload key" % positions)
PY
echo '== relays (all start with -tun; only position 2 creates the exit TUN) =='
for lbl in relay-a relay-b relay-c; do
  bin/matrixlab relay -file "$TMP/$lbl.json" -tun > "$TMP/$lbl.log" 2>&1 &
  PIDS+=($!)
done
for _ in $(seq 1 60); do
  ip -4 addr show dvpn1 2>/dev/null | grep -q '10.99.0.1/24' && break
  sleep .1
done
ip -4 addr show dvpn1 2>/dev/null | grep -q '10.99.0.1/24' || { echo 'exit TUN missing'; cat "$TMP"/*.log; exit 1; }
echo '== http on exit TUN =='
python3 -u -m http.server 8080 --bind 10.99.0.1 --directory "$ROOT" > "$TMP/http.log" 2>&1 & PIDS+=($!)
sleep .3
echo '== client (single-layer encrypt to exit; relays forward opaque) =='
nsenter -t "$NS" -n bin/matrixlab client -file "$TMP/client.json" -tun > "$TMP/client.log" 2>&1 & CPID=$!
for _ in $(seq 1 60); do
  nsenter -t "$NS" -n ip link show dvpn0 >/dev/null 2>&1 && break
  sleep .1
done
sleep .3
OUT=$(nsenter -t "$NS" -n curl -sS --max-time 5 http://10.99.0.1:8080/ 2>&1) || { echo "curl failed: $OUT"; cat "$TMP"/*.log; exit 1; }
echo "$OUT" | head -3
grep -q 'README.md' <<<"$OUT" || { echo 'bad body'; exit 1; }
echo '== relay positions =='
grep -H 'relay pos=' "$TMP"/relay-*.log || true
echo 'OK: single-layer payload to exit works: client TUN -> first/second relay -> exit TUN -> HTTP'
