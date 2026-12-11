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

# Stage-3 padding comparison mode. Run the same topology/test twice:
#   PADDING_MODE=fixed         bash scripts/run_matrix_dist.sh
#   PADDING_MODE=probabilistic bash scripts/run_matrix_dist.sh
# PADDING_SEED is for reproducible experiments only (0 = crypto/rand).
PADDING_MODE="${PADDING_MODE:-fixed}"
PADDING_SIZES="${PADDING_SIZES:-256,512,768,1024,1200}"
PADDING_PROB="${PADDING_PROB:-}"
PADDING_SEED="${PADDING_SEED:-0}"
CURL_REPEATS="${CURL_REPEATS:-1}"
case "$PADDING_MODE" in
  fixed|probabilistic) ;;
  *) echo "PADDING_MODE must be fixed or probabilistic (got $PADDING_MODE)" >&2; exit 2 ;;
esac
PADDING_ARGS=(-padding-mode "$PADDING_MODE" -padding-sizes "$PADDING_SIZES")
if [[ -n "$PADDING_PROB" ]]; then PADDING_ARGS+=(-padding-prob "$PADDING_PROB"); fi
if [[ "$PADDING_SEED" != "0" ]]; then PADDING_ARGS+=(-padding-seed "$PADDING_SEED"); fi
if [[ "$PADDING_MODE" == "fixed" ]]; then
  TLS_FRAMING=fixed
else
  TLS_FRAMING=length
fi

TMP="${DVPN_MDIST_TMP:-/tmp/dvpn-mdist-$PADDING_MODE}"
rm -rf "$TMP"; mkdir -p "$TMP" bin
NS=""; CPID=""; PIDS=()
USAGE_SESSION=matrix
USAGE_EPOCH=1
USAGE_INTERVAL=100ms
cleanup(){ for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done; [[ -n "$CPID" ]] && kill -KILL "$CPID" 2>/dev/null || true; [[ -n "$NS" ]] && kill -TERM "$NS" 2>/dev/null || true; ip link del veth-h 2>/dev/null || true; }
trap cleanup EXIT
echo '== build =='
go build -o bin/matrixlab ./cmd/matrixlab
go build -o bin/matrixgate ./cmd/matrixgate
go build -o bin/metercheck ./cmd/metercheck
go build -o bin/dhtnode ./cmd/dhtnode
go build -o bin/vca ./cmd/vca
go build -o bin/chaind ./cmd/chaind
go build -o bin/chainclient ./cmd/chainclient
go build -o bin/asnode ./cmd/asnode
go build -o bin/verifier ./cmd/verifier
go build -o bin/auditor ./cmd/auditor
go build -o bin/evidence-uploader ./cmd/evidence-uploader
go build -o bin/dkgd ./cmd/dkgd
go build -o bin/dkgctl ./cmd/dkgctl
go build -o bin/dkgexport ./cmd/dkgexport
echo '== local simulated chain + auditor key =='
bin/chainclient -cmd keygen -out "$TMP/auditor.key" >/dev/null
bin/chaind -listen 127.0.0.1:18080 -state "$TMP/chain-state.json" \
  -auditor-pub "$TMP/auditor.key.pub" > "$TMP/chaind.log" 2>&1 & PIDS+=($!)
sleep .6

echo '== virtual CA =='
bin/vca init -out "$TMP/vca" >/dev/null
LEAF_SHA=$(bin/vca issue -ca "$TMP/vca" -name dvpn.local -out "$TMP/vca" | sed -n 's/.*leaf sha256: //p')
[[ -n "$LEAF_SHA" ]] || { echo 'vca leaf fingerprint missing'; exit 1; }
echo "vca leaf sha256=$LEAF_SHA"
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
echo '== Scheme C network DKG (3 independent dkgd, threshold 2) =='
for i in 0 1 2; do
  bin/dkgd -index "$i" -listen "127.0.0.1:1735$i" -data "$TMP/dkgd/as$i" > "$TMP/dkgd-$i.log" 2>&1 & PIDS+=($!)
done
sleep .6
bin/dkgctl manifest -nodes "0=http://127.0.0.1:17350,1=http://127.0.0.1:17351,2=http://127.0.0.1:17352" \
  -threshold 2 -out "$TMP/dkg-manifest.json" >/dev/null
DKG_OUT=$(bin/dkgctl run -manifest "$TMP/dkg-manifest.json" -out "$TMP/dkg-report.json" 2>&1) || { echo "$DKG_OUT"; exit 1; }
echo "$DKG_OUT" | tail -4
DKG_SESSION=$(sed -n 's/.*session=\([0-9a-f]*\).*/\1/p' <<<"$DKG_OUT" | head -1)
[[ -n "$DKG_SESSION" ]] || { echo 'network DKG session missing'; exit 1; }
bin/dkgexport -data "$TMP/dkgd" -session "$DKG_SESSION" -out "$TMP" >/dev/null
for i in 0 1 2; do
  bin/asnode -share "$TMP/as-shares/as$i-share.json" -dkg "$TMP/dkg.json" -listen "127.0.0.1:1738$i" > "$TMP/as$i.log" 2>&1 & PIDS+=($!)
done
sleep .5
echo '== participant init (private local; pub submitted under random token) =='
bin/matrixlab init -label client  -kind client -ip 10.99.0.2       -tun-ip 10.99.0.2/24 -dht 127.0.0.1:19301 -dkg "$TMP/dkg.json" -out "$TMP" >/dev/null
bin/matrixlab init -label relay-a -kind relay  -ip 10.200.0.1:18101 -tun-ip 10.99.0.1/24 -as AS1 -dht 127.0.0.1:19301 -dkg "$TMP/dkg.json" -out "$TMP" >/dev/null
bin/matrixlab init -label relay-b -kind relay  -ip 10.200.0.1:18102 -tun-ip 10.99.0.1/24 -as AS2 -dht 127.0.0.1:19301 -dkg "$TMP/dkg.json" -out "$TMP" >/dev/null
bin/matrixlab init -label relay-c -kind relay  -ip 10.200.0.1:18103 -tun-ip 10.99.0.1/24 -as AS3 -dht 127.0.0.1:19301 -dkg "$TMP/dkg.json" -out "$TMP" >/dev/null
echo '== Scheme C publish: shuffle + verify + 2-of-3 decrypt =='
bin/matrixlab publish -dkg "$TMP/dkg.json" -dir "$TMP" -dht 127.0.0.1:19301 \
  -as0 http://127.0.0.1:17380 -as1 http://127.0.0.1:17381 \
  -out "$TMP/matrix.json" -publication "$TMP/publication.json"
bin/verifier -dkg "$TMP/dkg.json" -matrix "$TMP/matrix.json" -publication "$TMP/publication.json"
echo '== assign addresses by position (entry 18101, middle 18102, exit 18103) =='
POSITIONS=$(python3 - "$TMP" <<'PY'
import glob, json, os, sys
tmp = sys.argv[1]
m = json.load(open(tmp + "/matrix.json"))
assert len(m["Rows"]) == 1, m
row = m["Rows"][0]
pos_pub = {0: row["EntryPub"], 1: row["MiddlePub"], 2: row["ExitPub"]}
addrs = {0: "10.200.0.1:18101", 1: "10.200.0.1:18102", 2: "10.200.0.1:18103"}
pub2label = {}
for f in glob.glob(tmp + "/pub-relay-*.json"):
    label = os.path.basename(f)[len("pub-"):-len(".json")]
    pub2label[json.load(open(f))["pub"]] = label
assigned = {}
for p, pub in pos_pub.items():
    label = pub2label[pub]
    assigned[p] = label
    path = tmp + "/priv-" + label + ".json"
    d = json.load(open(path))
    d["ip"] = addrs[p]
    with open(path, "w") as fh:
        json.dump(d, fh, indent=2)
with open(tmp + "/positions.env", "w") as fh:
    for p in sorted(assigned):
        fh.write("POS%d_LABEL=%s\n" % (p, assigned[p]))
print("positions: " + ", ".join("pos%d=%s@%s" % (p, assigned[p], addrs[p]) for p in sorted(assigned)))
PY
)
echo "$POSITIONS"
# shellcheck disable=SC1090
source "$TMP/positions.env"
EXIT_LABEL="$POS2_LABEL"
[[ -n "$EXIT_LABEL" ]] || { echo "could not determine which relay is position 2"; exit 1; }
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
assert cf["entry"] == "10.200.0.1:18101", cf
assert len(raw(cf.get("exit_pub", ""))) == 32, cf
assert len(raw(cf.get("client_priv", ""))) == 32, cf
assert len(raw(cf.get("receipt_pub", ""))) == 32, cf
assert len(raw(cf.get("entry_receipt_pub", ""))) == 32, cf
assert "keys" not in cf and "role" not in cf and "id" not in cf, cf
# The public matrix publishes the Ed25519 receipt public keys next to the
# temporary X25519 keys. This is the documented public-metadata leak.
m = json.load(open(tmp + "/matrix.json"))
assert len(m.get("receipt_pubs", [])) == 4, m.keys()
for e in m["receipt_pubs"]:
    assert len(raw(e.get("pub", ""))) == 32, e
    assert len(raw(e.get("receipt_pub", ""))) == 32, e
positions = []
for f in sorted(glob.glob(tmp + "/runtime-relay-*.json")):
    r = json.load(open(f))
    assert "id" not in r and "role" not in r, r
    assert r["position"] in (0, 1, 2), r
    assert len(raw(r.get("receipt_pub", ""))) == 32, r
    assert len(raw(r.get("receipt_priv", ""))) == 32, r
    assert len(raw(r.get("prev_receipt_pub", ""))) == 32, r
    positions.append(r["position"])
    if r["position"] == 2:
        assert len(raw(r.get("exit_priv", ""))) == 32, r
        assert r.get("tun_ip"), r
        assert not r.get("next_receipt_pub"), r
    else:
        assert not r.get("exit_priv"), r
        assert r.get("next") and r.get("prev"), r
        assert len(raw(r.get("next_receipt_pub", ""))) == 32, r
assert sorted(positions) == [0, 1, 2], positions
print("views OK: positions=%s; only exit has a payload key; each relay has a receipt key" % positions)
PY
echo '== relays (all start with -tun; only position 2 creates the exit TUN and claims usage) =='
declare -A RELAY_PID=()
for lbl in relay-a relay-b relay-c; do
  if [[ "$lbl" == "$EXIT_LABEL" ]]; then
    bin/matrixlab relay -file "$TMP/$lbl.json" -tun "${PADDING_ARGS[@]}" \
      -session "$USAGE_SESSION" -receipt-out "$TMP/receipts-$lbl.jsonl" \
      -receipt-out-rev "$TMP/receipts-$lbl-rev.jsonl" \
      -claim-out "$TMP/claim.json" -usage-session "$USAGE_SESSION" \
      -usage-epoch "$USAGE_EPOCH" -usage-interval "$USAGE_INTERVAL" \
      -exit-meter-out "$TMP/exit-meter.json" \
      > "$TMP/$lbl.log" 2>&1 &
  else
    bin/matrixlab relay -file "$TMP/$lbl.json" -tun "${PADDING_ARGS[@]}" \
      -session "$USAGE_SESSION" -receipt-out "$TMP/receipts-$lbl.jsonl" \
      -receipt-out-rev "$TMP/receipts-$lbl-rev.jsonl" \
      -usage-epoch "$USAGE_EPOCH" \
      > "$TMP/$lbl.log" 2>&1 &
  fi
  RELAY_PID[$lbl]=$!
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
echo '== TLS 1.3 + ECH gateway in front of position 0 =='
ECH="$TMP/ech.bin"
bin/matrixgate -listen 10.200.0.1:17443 -entry 10.200.0.1:18101 -frame 1200 \
  -framing "$TLS_FRAMING" -max-frame 1200 \
  -cert "$TMP/vca/leaf.pem" -key "$TMP/vca/leaf-key.pem" \
  -tls-name dvpn.local -ech -ech-out "$ECH" > "$TMP/matrixgate.log" 2>&1 & PIDS+=($!)
for _ in $(seq 1 60); do
  [[ -s "$ECH" ]] && break
  sleep .1
done
[[ -s "$ECH" ]] || { echo 'gateway ECH config missing'; cat "$TMP/matrixgate.log"; exit 1; }
for _ in $(seq 1 60); do
  grep -q 'matrixgate listening on' "$TMP/matrixgate.log" && break
  sleep .1
done
grep -q 'matrixgate listening on' "$TMP/matrixgate.log" || { echo 'gateway did not listen'; cat "$TMP/matrixgate.log"; exit 1; }
echo '== client (single-layer encrypt to exit; relays forward opaque; TLS/ECH to gateway) =='
bin/chainclient -cmd keygen -out "$TMP/usage.key" >/dev/null
USAGE_KEY=$(cat "$TMP/usage.key")
CLIENT_START_NS=$(date +%s%N)
nsenter -t "$NS" -n bin/matrixlab client -file "$TMP/client.json" -tun "${PADDING_ARGS[@]}" \
  -tls-framing auto \
  -tls -tls-gate 10.200.0.1:17443 -tls-name dvpn.local -tls-pin "$LEAF_SHA" \
  -ech-config "$ECH" -usage-key "$USAGE_KEY" \
  -session "$USAGE_SESSION" -receipt-out "$TMP/receipts-client.jsonl" \
  -usage-out "$TMP/grant.json" -usage-session "$USAGE_SESSION" \
  -usage-epoch "$USAGE_EPOCH" -usage-client client -usage-interval "$USAGE_INTERVAL" \
  > "$TMP/client.log" 2>&1 & CPID=$!
for _ in $(seq 1 60); do
  nsenter -t "$NS" -n ip link show dvpn0 >/dev/null 2>&1 && break
  sleep .1
done
sleep .3
CURL_START_NS=$(date +%s%N)
for _ in $(seq 1 "$CURL_REPEATS"); do
  OUT=$(nsenter -t "$NS" -n curl -sS --max-time 5 http://10.99.0.1:8080/ 2>&1) || { echo "curl failed: $OUT"; cat "$TMP"/*.log; exit 1; }
done
CURL_END_NS=$(date +%s%N)
CURL_TOTAL_MS=$(( (CURL_END_NS-CURL_START_NS)/1000000 ))
echo "curl requests=$CURL_REPEATS total_ms=$CURL_TOTAL_MS avg_ms=$(( CURL_TOTAL_MS/CURL_REPEATS ))"
echo "$OUT" | head -3
grep -q 'README.md' <<<"$OUT" || { echo 'bad body'; exit 1; }
echo '== gateway TLS/ECH (actual handshake state) =='
grep -H 'matrixgate' "$TMP/matrixgate.log" || cat "$TMP/matrixgate.log"
grep -q 'version=0x0304' "$TMP/matrixgate.log" || { echo 'gateway did not negotiate TLS 1.3'; cat "$TMP/matrixgate.log"; exit 1; }
grep -q 'ech_accepted=true' "$TMP/matrixgate.log" || { echo 'ECH was not accepted by the gateway'; cat "$TMP/matrixgate.log"; exit 1; }
grep -q "leaf sha256=$LEAF_SHA" "$TMP/matrixgate.log" || { echo 'gateway did not load VCA leaf'; cat "$TMP/matrixgate.log"; exit 1; }
echo '== relay positions =='
grep -H 'relay pos=' "$TMP"/relay-*.log || true
echo '== usage: client-signed grant + exit-signed claim =='
for _ in $(seq 1 60); do
  [[ -s "$TMP/grant.json" && -s "$TMP/claim.json" ]] && break
  sleep .1
done
[[ -s "$TMP/grant.json" ]] || { echo 'client grant missing'; cat "$TMP/client.log"; exit 1; }
[[ -s "$TMP/claim.json" ]] || { echo 'exit claim missing'; cat "$TMP/$EXIT_LABEL.log"; exit 1; }
# Let the last TCP ACKs drain, then stop the client with SIGTERM (not SIGKILL)
# so its TUN loop exits normally and writes the final grant. SIGKILL would
# leave only the most recent periodic grant on disk.
sleep .3
kill -TERM "$CPID" 2>/dev/null || true
for _ in $(seq 1 50); do kill -0 "$CPID" 2>/dev/null || break; sleep .1; done
if kill -0 "$CPID" 2>/dev/null; then
  echo 'client did not exit after SIGTERM'
  kill -KILL "$CPID" 2>/dev/null || true
  CPID=""
  exit 1
fi
wait "$CPID" 2>/dev/null || true
CPID=""
CLIENT_END_NS=$(date +%s%N)
echo "client wall_ms=$(( (CLIENT_END_NS-CLIENT_START_NS)/1000000 ))"
grep -q 'usage final grant' "$TMP/client.log" || { echo 'client did not write a final grant on SIGTERM'; cat "$TMP/client.log"; exit 1; }
# The client drains L0 receipts before it exits. Assert the sender-side final
# state, not just that a ledger file exists.
grep -Eq 'matrix client receipts link=matrix/0 sent=[1-9][0-9]* confirmed=[1-9][0-9]* bytes=[1-9][0-9]* packets=[1-9][0-9]* pending=0 complete=true' "$TMP/client.log" \
  || { echo 'L0 receipts incomplete on the client'; grep 'matrix client receipts' "$TMP/client.log"; exit 1; }
# L1/L2 are verified by the relays. Wait while the exit is still alive to answer
# L2 receipt queries, then stop the exit and the two forwarding relays.
relay_link_complete() {
  local log="$1" link="$2"
  grep -Eq "receipts link=${link} sent=[1-9][0-9]* confirmed=[1-9][0-9]* bytes=[1-9][0-9]* packets=[1-9][0-9]* pending=0 complete=true" "$log" 2>/dev/null
}
for _ in $(seq 1 100); do
  if relay_link_complete "$TMP/$POS0_LABEL.log" matrix/1 && relay_link_complete "$TMP/$POS1_LABEL.log" matrix/2; then
    break
  fi
  sleep .05
done
relay_link_complete "$TMP/$POS0_LABEL.log" matrix/1 \
  || { echo 'L1 receipts incomplete at position 0'; grep 'receipts link=' "$TMP/$POS0_LABEL.log"; exit 1; }
relay_link_complete "$TMP/$POS1_LABEL.log" matrix/2 \
  || { echo 'L2 receipts incomplete at position 1'; grep 'receipts link=' "$TMP/$POS1_LABEL.log"; exit 1; }
# Reverse direction must also be complete before the exit is stopped: the exit
# is the sender of L2 reverse, pos1 of L1 reverse, pos0 of L0 reverse.
reverse_link_complete() {
  local log="$1" link="$2"
  grep -Eq "receipts link=${link} sent=[1-9][0-9]* confirmed=[1-9][0-9]* bytes=[1-9][0-9]* packets=[1-9][0-9]* pending=0 complete=true" "$log" 2>/dev/null
}
for _ in $(seq 1 120); do
  if reverse_link_complete "$TMP/$EXIT_LABEL.log" matrix/2/reverse \
    && reverse_link_complete "$TMP/$POS1_LABEL.log" matrix/1/reverse \
    && reverse_link_complete "$TMP/$POS0_LABEL.log" matrix/0/reverse; then
    break
  fi
  sleep .05
done
reverse_link_complete "$TMP/$EXIT_LABEL.log" matrix/2/reverse \
  || { echo 'L2 reverse receipts incomplete at the exit'; grep 'receipts link=' "$TMP/$EXIT_LABEL.log"; exit 1; }
reverse_link_complete "$TMP/$POS1_LABEL.log" matrix/1/reverse \
  || { echo 'L1 reverse receipts incomplete at position 1'; grep 'receipts link=' "$TMP/$POS1_LABEL.log"; exit 1; }
reverse_link_complete "$TMP/$POS0_LABEL.log" matrix/0/reverse \
  || { echo 'L0 reverse receipts incomplete at position 0'; grep 'receipts link=' "$TMP/$POS0_LABEL.log"; exit 1; }
# The exit position also flushes a final claim on SIGTERM.
EXIT_PID="${RELAY_PID[$EXIT_LABEL]}"
kill -TERM "$EXIT_PID" 2>/dev/null || true
wait "$EXIT_PID" 2>/dev/null || true
grep -q 'usage final claim' "$TMP/$EXIT_LABEL.log" || { echo 'exit did not write a final claim on SIGTERM'; cat "$TMP/$EXIT_LABEL.log"; exit 1; }
[[ -s "$TMP/exit-meter.json" ]] || { echo 'exit meter file missing'; cat "$TMP/$EXIT_LABEL.log"; exit 1; }
grep -q 'exit meter accepted_ip_forward=' "$TMP/$EXIT_LABEL.log" \
  || { echo 'exit did not log final exit meter counters'; cat "$TMP/$EXIT_LABEL.log"; exit 1; }
# Stop the two forwarding relays after their downstream receipt work is done.
for lbl in "$POS0_LABEL" "$POS1_LABEL"; do
  pid="${RELAY_PID[$lbl]:-}"
  if [[ -n "$pid" ]]; then
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
done
echo '== per-link receipts: L0 client->pos0, L1 pos0->pos1, L2 pos1->pos2 =='
# Record the final sender-side status after the relays stopped.
grep -E 'receipts link=matrix/0 ' "$TMP/client.log" | tail -1
grep -E 'receipts link=matrix/1 ' "$TMP/$POS0_LABEL.log" | tail -1
grep -E 'receipts link=matrix/2 ' "$TMP/$POS1_LABEL.log" | tail -1
echo '== reverse batch receipts: L2 exit->pos1, L1 pos1->pos0, L0 pos0->client =='
grep -E 'receipts link=matrix/2/reverse' "$TMP/$EXIT_LABEL.log" | tail -1
grep -E 'receipts link=matrix/1/reverse' "$TMP/$POS1_LABEL.log" | tail -1
grep -E 'receipts link=matrix/0/reverse' "$TMP/$POS0_LABEL.log" | tail -1
bin/metercheck -session "$USAGE_SESSION" -epoch "$USAGE_EPOCH" \
  -grant "$TMP/grant.json" -claim "$TMP/claim.json" \
  -l0 "$TMP/receipts-client.jsonl" \
  -l1 "$TMP/receipts-$POS0_LABEL.jsonl" \
  -l2 "$TMP/receipts-$POS1_LABEL.jsonl" \
  -r0 "$TMP/receipts-$POS0_LABEL-rev.jsonl" \
  -r1 "$TMP/receipts-$POS1_LABEL-rev.jsonl" \
  -r2 "$TMP/receipts-$EXIT_LABEL-rev.jsonl" | tee "$TMP/metercheck.out"
python3 - "$TMP/metercheck.out" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
fwd, rev = {}, {}
for line in text.splitlines():
    m = re.match(r'link=(matrix/\d) direction=FORWARD batches=(\d+) packets=(\d+) bytes=(\d+)', line)
    if m:
        fwd[m.group(1)] = (int(m.group(2)), int(m.group(3)), int(m.group(4)))
        continue
    m = re.match(r'reverse link=(matrix/\d+)/reverse direction=REVERSE batches=(\d+) packets=(\d+) bytes=(\d+)', line)
    if m:
        rev[m.group(1)] = (int(m.group(2)), int(m.group(3)), int(m.group(4)))
assert sorted(fwd) == ["matrix/0", "matrix/1", "matrix/2"], fwd
assert sorted(rev) == ["matrix/0", "matrix/1", "matrix/2"], rev
assert all(b > 0 and p > 0 and by > 0 for b, p, by in fwd.values()), fwd
assert all(b > 0 and p > 0 and by > 0 for b, p, by in rev.values()), rev
assert fwd["matrix/0"][1] == fwd["matrix/1"][1] == fwd["matrix/2"][1], fwd
assert fwd["matrix/0"][2] == fwd["matrix/1"][2] == fwd["matrix/2"][2], fwd
assert rev["matrix/0"][1] == rev["matrix/1"][1] == rev["matrix/2"][1], rev
assert rev["matrix/0"][2] == rev["matrix/1"][2] == rev["matrix/2"][2], rev
assert "metercheck: 3 links OK" in text and "metercheck: reverse 3 links OK" in text, text
print("metercheck: forward links OK: %s" % fwd)
print("metercheck: reverse links OK: %s" % rev)
PY
python3 - "$TMP" <<'PY'
import json, sys
tmp = sys.argv[1]
g = json.load(open(tmp + "/grant.json"))
c = json.load(open(tmp + "/claim.json"))
import base64
print("grant: session=%s client=%s node=%s epoch=%d bytes=%d packets=%d" % (
    g["session"], g["client"], g["node"], g["epoch"], g["bytes"], g["packets"]))
print("claim: session=%s node=%s epoch=%d bytes=%d packets=%d" % (
    c["session"], c["node"], c["epoch"], c["bytes"], c["packets"]))
assert g["session"] == c["session"] and g["epoch"] == c["epoch"], (g, c)
assert g["node"] == c["node"], (g["node"], c["node"])
# The settlement metric is wire ciphertext bytes on every link, so the client
# grant and the exit claim must agree exactly. A prefix on either side is a
# truncated run, not a discount.
assert g["bytes"] == c["bytes"] and g["packets"] == c["packets"], (g, c)
assert g["bytes"] > 0 and g["packets"] > 0, (g, c)
assert len(base64.b64decode(g["receipt_pub"])) == 32, g
assert len(base64.b64decode(c["receipt_pub"])) == 32, c
assert g["receipt_pub"] != c["receipt_pub"], (g["receipt_pub"], c["receipt_pub"])
PY
SETTLE_OUT="$(go run ./cmd/settle -grant "$TMP/grant.json" -claim "$TMP/claim.json" 2>&1)" || { echo "settle failed: $SETTLE_OUT"; exit 1; }
echo "$SETTLE_OUT"
grep -q 'paid_bytes=[1-9][0-9]*' <<<"$SETTLE_OUT" || { echo 'settle paid nothing'; exit 1; }
if grep -qiE 'signature|mismatch|no claim' <<<"$SETTLE_OUT"; then
  echo 'settle reported a signature/mismatch problem'
  exit 1
fi
echo '== chain: register exit node and settle usage =='
NODE=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["node"])' "$TMP/claim.json")
bin/chainclient -url http://127.0.0.1:18080 -cmd keygen -out "$TMP/exit-chain.key" >/dev/null
bin/chainclient -url http://127.0.0.1:18080 -cmd register -key "$TMP/exit-chain.key" \
  -node "$NODE" -endpoint "10.200.0.1:18103" -region r1 -stake 500 -price 1
# ---- Stage-1 evidence collection (auditor-internal module) ----
# The data plane never imports internal/evidence; the uploader is a separate
# process. DVPN_EVIDENCE=0 skips only this stage.
EVIDENCE_ARGS=()
EVIDENCE_DIR="$TMP/evidence"
if [[ "${DVPN_EVIDENCE:-1}" == "1" ]]; then
  echo '== evidence collection: collector, signed manifests, best-effort uploads =='
  EVIDENCE_PORT="${DVPN_EVIDENCE_PORT:-19190}"
  rm -rf "$EVIDENCE_DIR"; mkdir -p "$EVIDENCE_DIR/data"
  bin/evidence-uploader registry -out "$EVIDENCE_DIR/nodes.json" \
    -participant "client:$TMP/client.json" \
    -participant "relay:$TMP/$POS0_LABEL.json" \
    -participant "relay:$TMP/$POS1_LABEL.json" \
    -participant "exit:$TMP/$EXIT_LABEL.json"
  bin/auditor serve -listen "127.0.0.1:$EVIDENCE_PORT" -data "$EVIDENCE_DIR/data" \
    -nodes "$EVIDENCE_DIR/nodes.json" > "$EVIDENCE_DIR/collector.log" 2>&1 & PIDS+=($!)
  for _ in $(seq 1 50); do
    curl -sf "http://127.0.0.1:$EVIDENCE_PORT/healthz" >/dev/null 2>&1 && break
    sleep .1
  done
  curl -sf "http://127.0.0.1:$EVIDENCE_PORT/healthz" >/dev/null \
    || { echo 'evidence collector did not start'; cat "$EVIDENCE_DIR/collector.log"; exit 1; }
  cat "$EVIDENCE_DIR/collector.log"
  # Open manifest: expected nodes/links/directions and a deadline, no invented
  # batch count. Final manifest: actual sequence ranges registered at close.
  bin/matrixlab evidence-manifest -priv "$TMP/client.json" -matrix "$TMP/matrix.json" -row 0 \
    -session "$USAGE_SESSION" -flow "$USAGE_SESSION" -epoch "$USAGE_EPOCH" \
    -grant "$TMP/grant.json" -claim "$TMP/claim.json" \
    -mode open -ttl 30m -out "$EVIDENCE_DIR/open-manifest.json"
  bin/matrixlab evidence-manifest -priv "$TMP/client.json" -matrix "$TMP/matrix.json" -row 0 \
    -session "$USAGE_SESSION" -flow "$USAGE_SESSION" -epoch "$USAGE_EPOCH" \
    -grant "$TMP/grant.json" -claim "$TMP/claim.json" \
    -mode final -ttl 30m \
    -l0 "$TMP/receipts-client.jsonl" -l1 "$TMP/receipts-$POS0_LABEL.jsonl" -l2 "$TMP/receipts-$POS1_LABEL.jsonl" \
    -r0 "$TMP/receipts-$POS0_LABEL-rev.jsonl" -r1 "$TMP/receipts-$POS1_LABEL-rev.jsonl" -r2 "$TMP/receipts-$EXIT_LABEL-rev.jsonl" \
    -out "$EVIDENCE_DIR/final-manifest.json"
  bin/evidence-uploader upload -server "http://127.0.0.1:$EVIDENCE_PORT" -participant "$TMP/client.json" \
    -kind manifest -file "$EVIDENCE_DIR/open-manifest.json" -require-all
  bin/evidence-uploader event -server "http://127.0.0.1:$EVIDENCE_PORT" -participant "$TMP/client.json" \
    -session "$USAGE_SESSION" -flow "$USAGE_SESSION" -epoch "$USAGE_EPOCH" -event START \
    -out "$EVIDENCE_DIR/session-start.json"
  bin/evidence-uploader event -server "http://127.0.0.1:$EVIDENCE_PORT" -participant "$TMP/client.json" \
    -session "$USAGE_SESSION" -flow "$USAGE_SESSION" -epoch "$USAGE_EPOCH" -event CLOSE \
    -out "$EVIDENCE_DIR/session-close.json"
  bin/evidence-uploader upload -server "http://127.0.0.1:$EVIDENCE_PORT" -participant "$TMP/client.json" \
    -kind receipt -file "$TMP/receipts-client.jsonl" -require-all
  bin/evidence-uploader upload -server "http://127.0.0.1:$EVIDENCE_PORT" -participant "$TMP/$POS0_LABEL.json" \
    -kind receipt -file "$TMP/receipts-$POS0_LABEL.jsonl" -file "$TMP/receipts-$POS0_LABEL-rev.jsonl" -require-all
  bin/evidence-uploader upload -server "http://127.0.0.1:$EVIDENCE_PORT" -participant "$TMP/$POS1_LABEL.json" \
    -kind receipt -file "$TMP/receipts-$POS1_LABEL.jsonl" -file "$TMP/receipts-$POS1_LABEL-rev.jsonl" -require-all
  bin/evidence-uploader upload -server "http://127.0.0.1:$EVIDENCE_PORT" -participant "$TMP/$EXIT_LABEL.json" \
    -kind receipt -file "$TMP/receipts-$EXIT_LABEL-rev.jsonl" -require-all
  bin/evidence-uploader upload -server "http://127.0.0.1:$EVIDENCE_PORT" -participant "$TMP/$EXIT_LABEL.json" \
    -kind exit-meter -file "$TMP/exit-meter.json" -require-all
  bin/evidence-uploader upload -server "http://127.0.0.1:$EVIDENCE_PORT" -participant "$TMP/client.json" \
    -kind manifest -file "$EVIDENCE_DIR/final-manifest.json" -require-all
  bin/evidence-uploader query -server "http://127.0.0.1:$EVIDENCE_PORT" -participant "$TMP/client.json" \
    -session "$USAGE_SESSION" -out "$EVIDENCE_DIR/view.json"
  python3 - "$EVIDENCE_DIR/view.json" <<'PYEVID'
import json, sys
v = json.load(open(sys.argv[1]))
print("evidence query: counts=%s conflicts=%d" % (v["counts"], len(v.get("conflicts", []))))
assert v["counts"]["receipts"] > 0, v
assert v["counts"]["exit_meters"] == 1, v
assert v["counts"]["session_events"] == 2, v
assert v["counts"]["manifests"] == 2, v
assert not v.get("conflicts"), v
PYEVID
  EVIDENCE_ARGS=(-evidence-dir "$EVIDENCE_DIR/data" -manifest "$EVIDENCE_DIR/final-manifest.json" \
    -evidence-out "$EVIDENCE_DIR/evidence-audit.json" -evidence-require-final)
fi
bin/auditor -session "$USAGE_SESSION" \
  -grant "$TMP/grant.json" -claim "$TMP/claim.json" \
  -l0 "$TMP/receipts-client.jsonl" -l1 "$TMP/receipts-$POS0_LABEL.jsonl" -l2 "$TMP/receipts-$POS1_LABEL.jsonl" \
  -r0 "$TMP/receipts-$POS0_LABEL-rev.jsonl" -r1 "$TMP/receipts-$POS1_LABEL-rev.jsonl" -r2 "$TMP/receipts-$EXIT_LABEL-rev.jsonl" -reverse \
  -exit-meter "$TMP/exit-meter.json" \
  -key "$TMP/auditor.key" -out "$TMP/audit.json" "${EVIDENCE_ARGS[@]}"
if [[ "${DVPN_EVIDENCE:-1}" == "1" ]]; then
  python3 - "$EVIDENCE_DIR/evidence-audit.json" <<'PYEVID2'
import json, sys
r = json.load(open(sys.argv[1]))
print("evidence audit: status=%s expected=%d received=%d missing=%d late=%d conflicts=%d settlement_eligible=%s" % (
    r["status"], r["expected_evidence_count"], r["received_evidence_count"],
    r["missing_evidence_count"], r["late_evidence_count"], r["conflict_count"],
    r["settlement_eligible"]))
assert r["status"] == "CONSISTENT", r
assert r["settlement_eligible"] is False, r
assert r["missing_evidence_count"] == 0, r
assert r["late_evidence_count"] == 0, r
assert r["conflict_count"] == 0, r
assert r["receipt_batches"] >= 6, r
assert r["exit_meters"] == 1, r
assert r["session_events"] == 2, r
assert r["auditor_sig"], r
PYEVID2
fi
bin/chainclient -url http://127.0.0.1:18080 -cmd settle -key "$TMP/usage.key" \
  -grant "$TMP/grant.json" -claim "$TMP/claim.json" -price 1 \
  -audit "$TMP/audit.json" -auditor-pub "$TMP/auditor.key.pub"
echo '== reverse settlement: explicit direction + client-signed reverse authorization =='
REV_BYTES=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["reverse_totals"]["bytes"])' "$TMP/audit.json")
REV_PACKETS=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["reverse_totals"]["packets"])' "$TMP/audit.json")
[[ "$REV_BYTES" -gt 0 && "$REV_PACKETS" -gt 0 ]] || { echo 'reverse totals missing'; exit 1; }
# Without an authorization the client must say NOT SETTLED, not submit a
# reverse settlement that the chain cannot properly authorize.
set +e
bin/chainclient -url http://127.0.0.1:18080 -cmd settle -direction reverse -key "$TMP/usage.key" \
  -grant "$TMP/grant.json" -claim "$TMP/claim.json" -price 1 \
  -audit "$TMP/audit.json" -auditor-pub "$TMP/auditor.key.pub" \
  > "$TMP/reverse-noauth.out" 2>&1
REV_NOAUTH_RC=$?
set -e
[[ $REV_NOAUTH_RC -eq 3 ]] || { echo "reverse without authorization exit=$REV_NOAUTH_RC, want 3"; cat "$TMP/reverse-noauth.out"; exit 1; }
grep -q 'NOT SETTLED' "$TMP/reverse-noauth.out" \
  || { echo 'reverse no-auth path did not report NOT SETTLED'; cat "$TMP/reverse-noauth.out"; exit 1; }
cat "$TMP/reverse-noauth.out"
bin/chainclient -url http://127.0.0.1:18080 -cmd reverse-grant -key "$TMP/usage.key" \
  -session "$USAGE_SESSION" -client client -node "$NODE" -epoch "$USAGE_EPOCH" \
  -bytes "$REV_BYTES" -packets "$REV_PACKETS" -out "$TMP/reverse-grant.json"
bin/chainclient -url http://127.0.0.1:18080 -cmd settle -direction reverse -key "$TMP/usage.key" \
  -grant "$TMP/grant.json" -claim "$TMP/claim.json" -price 1 \
  -audit "$TMP/audit.json" -auditor-pub "$TMP/auditor.key.pub" \
  -reverse-grant "$TMP/reverse-grant.json"
bin/chainclient -url http://127.0.0.1:18080 -cmd state > "$TMP/chain-state.json"
python3 - "$TMP/audit.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
assert r["status"] == "PASS", r
assert len(r["links"]) == 3 and len(r.get("reverse_links", [])) == 3, r
assert r["reverse_totals"]["match"] is True, r
ev = r.get("exit_evidence", [])
assert len(ev) == 1, ev
assert ev[0]["status"] == "PASS", ev
c = ev[0]["counters"]
assert c["accepted_ip_forward"] > 0, ev
assert c["accepted_ip_reverse"] > 0, ev
assert c["ingress_bytes"] >= c["accepted_ip_reverse"], ev
assert c["egress_bytes"] <= c["accepted_ip_forward"], ev
# Exit evidence is separate: L1 totals must remain the wire-byte totals.
assert r["totals"]["bytes"] == r["paid_bytes"], r
print("audit: forward batches=%s reverse batches=%s reverse_bytes=%d exit_ip_fwd=%d exit_egress=%d exit_ip_rev=%d exit_ingress=%d" % (
    [l["batches"] for l in r["links"]],
    [l["batches"] for l in r["reverse_links"]],
    r["reverse_totals"]["bytes"],
    c["accepted_ip_forward"], c["egress_bytes"],
    c["accepted_ip_reverse"], c["ingress_bytes"]))
PY
python3 - "$TMP/chain-state.json" "$NODE" <<'PY'
import json,sys
st=json.load(open(sys.argv[1])); node=sys.argv[2]
assert st["paid"] > 0, st
assert node in st["nodes"], st
assert any(s["node"]==node for s in st["settlements"]), st
dirs = {s.get("direction") for s in st["settlements"] if s["node"] == node}
assert dirs >= {"FORWARD", "REVERSE"}, dirs
# The chain stores reduced settlements, never raw receipts, audit bodies or
# reverse authorizations.
for s in st["settlements"]:
    assert "audit" not in s and "reverse_grant" not in s and "payload" not in s, s
forward = [s for s in st["settlements"] if s.get("direction") == "FORWARD"]
reverse = [s for s in st["settlements"] if s.get("direction") == "REVERSE"]
assert sum(s["amount"] for s in forward) == sum(s["bytes"] for s in forward), forward
assert sum(s["amount"] for s in reverse) == sum(s["bytes"] for s in reverse), reverse
print("chain: node=%s paid=%d settlements=%d directions=%s" % (node, st["paid"], len(st["settlements"]), sorted(dirs)))
PY
echo '== padding/frame byte summary (Stage 3) =='
grep -h 'matrix client stats:' "$TMP/client.log" | tail -1
grep -h 'matrix client frame stats: dir=forward_sent' "$TMP/client.log" | tail -1
grep -h 'padding policy:' "$TMP/client.log" | tail -1
grep -h 'frame stats: dir=forward_sent' "$TMP/$POS0_LABEL.log" | tail -1 || true
grep -h 'frame stats: dir=forward_sent' "$TMP/$POS1_LABEL.log" | tail -1 || true
grep -h "relay pos=2 frame stats: dir=reverse_sent" "$TMP/$EXIT_LABEL.log" | tail -1 || true
python3 - "$TMP" "$PADDING_MODE" <<'PY'
import re, sys
tmp, mode = sys.argv[1], sys.argv[2]
text = open(tmp + "/client.log").read()
lines = [l for l in text.splitlines() if "matrix client frame stats:" in l]
fwd = [l for l in lines if "dir=forward_sent" in l]
assert fwd, "no client forward_sent frame stats line"
line = fwd[-1]
def grab(k):
    m = re.search(rf"(?:^| ){k}=(\d+)", line)
    return int(m.group(1)) if m else None
frames = grab("frames"); inner = grab("inner_bytes"); pad = grab("padding_bytes")
padded = grab("padded_frames"); frame = grab("frame_bytes")
assert frames and frames > 0, line
assert inner and inner > 0, line
assert pad is not None and padded is not None and frame is not None, line
# frame = inner + 51-byte authenticated header + zero padding, exactly once.
assert frame == inner + 51 * frames + pad, (line, frame, inner, pad, frames)
assert 0 <= padded <= frames, line
hist = re.search(r"frame_hist=([^ ]+)", line).group(1)
sizes = sorted(int(x.split(":")[0]) for x in hist.split(",") if x != "-")
if mode == "fixed":
    assert frame == 1200 * frames, (frame, frames)
    assert sizes == [1200], sizes
    print("fixed: frames=%d inner_bytes=%d frame_bytes=%d padding_bytes=%d histogram=%s" % (frames, inner, frame, pad, hist))
else:
    # Probabilistic mode must actually reduce full-frame bytes relative to the
    # fixed fallback for the same frame sequence, and must use more than one
    # target size (overlap, not a single nearest bucket).
    assert frame < 1200 * frames, (frame, frames)
    assert pad < (1200 - 51) * frames - inner, (pad, inner, frames)
    assert len(sizes) >= 2, sizes
    print("probabilistic: frames=%d inner_bytes=%d frame_bytes=%d padding_bytes=%d histogram=%s" % (frames, inner, frame, pad, hist))
PY
echo 'OK: TLS1.3+ECH gateway works: client TUN -> gateway -> first/second relay -> exit TUN -> HTTP'
echo "OK: usage settled: paid_bytes>0 from client-signed grant and exit-signed claim"
echo "OK: chaind registered exit and recorded settlement"
echo "OK: per-link metering: metercheck confirmed the same >0 wire bytes/packets on forward L0/L1/L2 and on independent reverse L0/L1/L2 batches, anchored to grant/claim and auditor report"
