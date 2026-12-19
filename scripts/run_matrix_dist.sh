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
# Client-side randomized audit is opt-in: the client writes the candidate set
# and commitment at shutdown; the auditor verifies them after the run.
AUDIT_ENABLED="${AUDIT_ENABLED:-0}"
AUDIT_TIER="${AUDIT_TIER:-basic}"
AUDIT_SEED="${AUDIT_SEED:-00112233445566778899aabbccddeeff}"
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
AS_TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
for i in 0 1 2; do
  bin/asnode -share "$TMP/as-shares/as$i-share.json" -dkg "$TMP/dkg.json" -listen "127.0.0.1:1738$i" \
    -auth-token "$AS_TOKEN" -require-shuffle > "$TMP/as$i.log" 2>&1 & PIDS+=($!)
done
sleep .5
echo '== participant init (private local; pub submitted under random token) =='
bin/matrixlab init -label client  -kind client -ip 10.99.0.2       -tun-ip 10.99.0.2/24 -dht 127.0.0.1:19301 -dkg "$TMP/dkg.json" -out "$TMP" >/dev/null
bin/matrixlab init -label relay-a -kind relay  -ip 10.200.0.1:18101 -tun-ip 10.99.0.1/24 -as AS1 -dht 127.0.0.1:19301 -dkg "$TMP/dkg.json" -out "$TMP" >/dev/null
bin/matrixlab init -label relay-b -kind relay  -ip 10.200.0.1:18102 -tun-ip 10.99.0.1/24 -as AS2 -dht 127.0.0.1:19301 -dkg "$TMP/dkg.json" -out "$TMP" >/dev/null
bin/matrixlab init -label relay-c -kind relay  -ip 10.200.0.1:18103 -tun-ip 10.99.0.1/24 -as AS3 -dht 127.0.0.1:19301 -dkg "$TMP/dkg.json" -out "$TMP" >/dev/null
echo '== Scheme C publish: shuffle + verify + 2-of-3 decrypt =='
bin/matrixlab publish -dkg "$TMP/dkg.json" -dir "$TMP" -dht 127.0.0.1:19301 \
  -as0 http://127.0.0.1:17380 -as1 http://127.0.0.1:17381 -as-token "$AS_TOKEN" \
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
assert len(raw(cf.get("exit_receipt_pub", ""))) == 32, cf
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
# ---- Stage-1 evidence collector ----
# The data plane never imports internal/evidence; the uploader is a separate
# process. The collector is started here, before the client sends anything, so
# the open manifest and Session START can be registered before the first
# request. DVPN_EVIDENCE=0 skips evidence.
EVIDENCE_ARGS=()
AUDIT_SUMMARY_ARGS=()
EVIDENCE_DIR="$TMP/evidence"
EVIDENCE_PORT="${DVPN_EVIDENCE_PORT:-19190}"
EVIDENCE_ENABLED=0
OPEN_MANIFEST_AT_NS=0
if [[ "${DVPN_EVIDENCE:-1}" == "1" ]]; then
  EVIDENCE_ENABLED=1
  echo '== evidence collector (started before any client data/curl) =='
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
fi
echo '== pre-session chain identity, grants, and node registration =='
# Every client-signed grant exists before any relay or the client starts. The
# chain identities come from the public matrix / relay runtime files; the
# grant binds session/node/link/direction/epoch/cap/price/expiry/nonce.
bin/chainclient -cmd keygen -out "$TMP/usage.key" >/dev/null
USAGE_KEY=$(cat "$TMP/usage.key")
CLIENT_RECEIPT_PUB=$(python3 - "$TMP/client.json" <<'PY'
import base64, json, sys
print(base64.b64decode(json.load(open(sys.argv[1]))["receipt_pub"]).hex())
PY
)
extract_relay() {
  local label="$1"
  python3 - "$TMP/$label.json" "$TMP/$label.chain.key" <<'PY'
import base64, json, sys
p = json.load(open(sys.argv[1]))
seed = base64.b64decode(p["receipt_priv"])
pub = base64.b64decode(p["receipt_pub"])
assert len(seed) == 32 and len(pub) == 32, (len(seed), len(pub))
open(sys.argv[2], "w").write(seed.hex())
print(pub.hex())
PY
}
POS0_NODE=$(extract_relay "$POS0_LABEL")
POS1_NODE=$(extract_relay "$POS1_LABEL")
# The canonical chain NodeID is the Ed25519 receipt public key for every
# position, including the exit; X25519 ExitPub is only the payload key.
EXIT_NODE=$(extract_relay "$EXIT_LABEL")
bin/chainclient -url http://127.0.0.1:18080 -cmd register -key "$TMP/$EXIT_LABEL.chain.key" \
  -node "$EXIT_NODE" -endpoint "10.200.0.1:18103" -region r1 -stake 500 -price 1
bin/chainclient -url http://127.0.0.1:18080 -cmd register -key "$TMP/$POS0_LABEL.chain.key" \
  -node "$POS0_NODE" -endpoint "10.200.0.1:18101" -region r1 -stake 500 -price 1
bin/chainclient -url http://127.0.0.1:18080 -cmd register -key "$TMP/$POS1_LABEL.chain.key" \
  -node "$POS1_NODE" -endpoint "10.200.0.1:18102" -region r1 -stake 500 -price 1
NODE="$EXIT_NODE"
GRANT_MAX_BYTES="${GRANT_MAX_BYTES:-100000000}"
GRANT_MAX_PACKETS="${GRANT_MAX_PACKETS:-10000000}"
GRANT_EXPIRY="${GRANT_EXPIRY:-$(( $(date +%s) + 3600 ))}"
make_grant() {
  local out="$1" node="$2" link="$3" direction="$4"
  bin/chainclient -url http://127.0.0.1:18080 -cmd grant -key "$TMP/usage.key" \
    -receipt-pub "$CLIENT_RECEIPT_PUB" -session "$USAGE_SESSION" -client client \
    -node "$node" -link "$link" -direction "$direction" -epoch "$USAGE_EPOCH" \
    -bytes "$GRANT_MAX_BYTES" -packets "$GRANT_MAX_PACKETS" -price 1 \
    -budget-subject client-budget -grant-version 1 -expiry "$GRANT_EXPIRY" \
    -out "$out"
  bin/chainclient -url http://127.0.0.1:18080 -cmd grant-register -grant "$out"
}
GRANT_POS0_FWD="$TMP/grant-pos0-fwd.json"
GRANT_POS0_REV="$TMP/grant-pos0-rev.json"
GRANT_POS1_FWD="$TMP/grant-pos1-fwd.json"
GRANT_POS1_REV="$TMP/grant-pos1-rev.json"
GRANT_EXIT_FWD="$TMP/grant-exit-fwd.json"
GRANT_EXIT_REV="$TMP/grant-exit-rev.json"
make_grant "$GRANT_POS0_FWD" "$POS0_NODE" "$USAGE_SESSION/1" forward
make_grant "$GRANT_POS0_REV" "$POS0_NODE" "$USAGE_SESSION/0/reverse" reverse
make_grant "$GRANT_POS1_FWD" "$POS1_NODE" "$USAGE_SESSION/2" forward
make_grant "$GRANT_POS1_REV" "$POS1_NODE" "$USAGE_SESSION/1/reverse" reverse
make_grant "$GRANT_EXIT_FWD" "$EXIT_NODE" "$USAGE_SESSION/2" forward
make_grant "$GRANT_EXIT_REV" "$EXIT_NODE" "$USAGE_SESSION/2/reverse" reverse
GRANT_REF_ARGS=(-grant-ref "$GRANT_POS0_FWD" -grant-ref "$GRANT_POS0_REV" \
  -grant-ref "$GRANT_POS1_FWD" -grant-ref "$GRANT_POS1_REV" \
  -grant-ref "$GRANT_EXIT_FWD" -grant-ref "$GRANT_EXIT_REV")
echo "pre-session grants: pos0=$POS0_NODE pos1=$POS1_NODE exit=$EXIT_NODE cap_bytes=$GRANT_MAX_BYTES cap_packets=$GRANT_MAX_PACKETS"

echo '== relays (all start with -tun; only position 2 creates the exit TUN and claims usage) =='
declare -A RELAY_PID=()
for lbl in relay-a relay-b relay-c; do
  case "$lbl" in
    "$POS0_LABEL") GF="$GRANT_POS0_FWD"; GR="$GRANT_POS0_REV" ;;
    "$POS1_LABEL") GF="$GRANT_POS1_FWD"; GR="$GRANT_POS1_REV" ;;
    "$EXIT_LABEL") GF="$GRANT_EXIT_FWD"; GR="$GRANT_EXIT_REV" ;;
    *) echo "unknown relay label $lbl"; exit 1 ;;
  esac
  HALF_ARGS=(-half-out "$TMP/half-$lbl-fwd.jsonl")
  if [[ "$lbl" != "$EXIT_LABEL" ]]; then
    HALF_ARGS+=(-half-out-rev "$TMP/half-$lbl-rev.jsonl")
  fi
  if [[ "$lbl" == "$EXIT_LABEL" ]]; then
    bin/matrixlab relay -file "$TMP/$lbl.json" -tun "${PADDING_ARGS[@]}" \
      -session "$USAGE_SESSION" -receipt-out "$TMP/receipts-$lbl.jsonl" \
      -receipt-out-rev "$TMP/receipts-$lbl-rev.jsonl" \
      -grant-fwd "$GF" -grant-rev "$GR" "${HALF_ARGS[@]}" \
      -claim-out "$TMP/claim.json" \
      -node-claim-out-rev "$TMP/node-claim-$lbl-rev.json" \
      -usage-session "$USAGE_SESSION" \
      -usage-epoch "$USAGE_EPOCH" -usage-interval "$USAGE_INTERVAL" \
      > "$TMP/$lbl.log" 2>&1 &
  else
    bin/matrixlab relay -file "$TMP/$lbl.json" -tun "${PADDING_ARGS[@]}" \
      -session "$USAGE_SESSION" -receipt-out "$TMP/receipts-$lbl.jsonl" \
      -receipt-out-rev "$TMP/receipts-$lbl-rev.jsonl" \
      -grant-fwd "$GF" -grant-rev "$GR" "${HALF_ARGS[@]}" \
      -node-claim-out "$TMP/node-claim-$lbl-fwd.json" \
      -node-claim-out-rev "$TMP/node-claim-$lbl-rev.json" \
      -usage-session "$USAGE_SESSION" -usage-epoch "$USAGE_EPOCH" \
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
AUDIT_ARGS=()
if [[ "$AUDIT_ENABLED" == "1" ]]; then
  AUDIT_ARGS+=(-audit-candidates-out "$TMP/audit-candidates.json" \
    -audit-commitment-out "$TMP/audit-commitment.json" \
    -audit-tier "$AUDIT_TIER")
fi
CLIENT_START_NS=$(date +%s%N)
nsenter -t "$NS" -n bin/matrixlab client -file "$TMP/client.json" -tun "${PADDING_ARGS[@]}" \
  -tls-framing auto \
  -tls -tls-gate 10.200.0.1:17443 -tls-name dvpn.local -tls-pin "$LEAF_SHA" \
  -ech-config "$ECH" -usage-key "$USAGE_KEY" "${AUDIT_ARGS[@]}" \
  -session "$USAGE_SESSION" -receipt-out "$TMP/receipts-client.jsonl" \
  -half-out "$TMP/half-client-rev.jsonl" \
  -usage-out "$TMP/grant.json" -usage-session "$USAGE_SESSION" \
  -usage-epoch "$USAGE_EPOCH" -usage-client client -usage-interval "$USAGE_INTERVAL" \
  > "$TMP/client.log" 2>&1 & CPID=$!
for _ in $(seq 1 60); do
  nsenter -t "$NS" -n ip link show dvpn0 >/dev/null 2>&1 && break
  sleep .1
done
echo '== wait for the initial client-signed grant (before any user data) =='
for _ in $(seq 1 100); do
  [[ -s "$TMP/grant.json" ]] && break
  sleep .05
done
[[ -s "$TMP/grant.json" ]] || { echo 'initial client grant missing'; cat "$TMP/client.log"; exit 1; }
# grant.json is replaced atomically, so a non-empty file is a complete signed
# document. It must still report zero user bytes before the first request.
python3 - "$TMP/grant.json" <<'PYGRANT'
import base64, json, sys
g = json.load(open(sys.argv[1]))
assert g["session"] == "matrix" and g["epoch"] == 1, g
assert len(base64.b64decode(g["receipt_pub"])) == 32, g
assert len(base64.b64decode(g["pub"])) == 32, g
assert len(base64.b64decode(g["sig"])) == 64, g
assert g["max_bytes"] == 0 and g["max_packets"] == 0, g
print("grant@open: session=%s epoch=%d bytes=%d packets=%d" % (
    g["session"], g["epoch"], g["max_bytes"], g["max_packets"]))
PYGRANT
if [[ "$EVIDENCE_ENABLED" == "1" ]]; then
  echo '== open manifest + Session START registered before any data =='
  # No -claim here: the exit claim does not exist yet, and the open manifest
  # must not invent a claim hash. It carries the grant hash, expected nodes,
  # six directed links, the sender/receiver mapping and a deadline.
  bin/matrixlab evidence-manifest -priv "$TMP/client.json" -matrix "$TMP/matrix.json" -row 0 \
    -session "$USAGE_SESSION" -flow "$USAGE_SESSION" -epoch "$USAGE_EPOCH" \
    -grant "$GRANT_EXIT_FWD" "${GRANT_REF_ARGS[@]}" -mode open -ttl 30m -out "$EVIDENCE_DIR/open-manifest.json"
  OPEN_MANIFEST_AT_NS=$(date +%s%N)
  python3 - "$EVIDENCE_DIR/open-manifest.json" <<'PYOPEN'
import json, sys
m = json.load(open(sys.argv[1]))
assert m["final"] is False, m
assert m["claim_hash"] == "", m
assert len(m["expected_nodes"]) == 4, m
assert len(m.get("grant_refs", [])) == 6, m
assert len(m["expected_links"]) == 6, m
assert len(m["sender_receiver_mapping"]) == 6, m
assert m["evidence_deadline"], m
assert m["grant_hash"], m
print("open manifest: created_at=%s grant_hash=%s claim_hash=%r nodes=%d links=%d mapping=%d deadline=%s" % (
    m["created_at"], m["grant_hash"], m["claim_hash"], len(m["expected_nodes"]),
    len(m["expected_links"]), len(m["sender_receiver_mapping"]), m["evidence_deadline"]))
PYOPEN
  bin/evidence-uploader upload -server "http://127.0.0.1:$EVIDENCE_PORT" -participant "$TMP/client.json" \
    -kind manifest -file "$EVIDENCE_DIR/open-manifest.json" -require-all
  bin/evidence-uploader event -server "http://127.0.0.1:$EVIDENCE_PORT" -participant "$TMP/client.json" \
    -session "$USAGE_SESSION" -flow "$USAGE_SESSION" -epoch "$USAGE_EPOCH" -event START \
    -out "$EVIDENCE_DIR/session-start.json"
  bin/evidence-uploader query -server "http://127.0.0.1:$EVIDENCE_PORT" -participant "$TMP/client.json" \
    -session "$USAGE_SESSION" -out "$EVIDENCE_DIR/pre-data-view.json"
  python3 - "$EVIDENCE_DIR/pre-data-view.json" <<'PYPREDATA'
import json, sys
v = json.load(open(sys.argv[1]))
assert v["counts"]["manifests"] == 1, v["counts"]
assert v["counts"]["session_events"] == 1, v["counts"]
assert not v.get("conflicts"), v.get("conflicts")
print("pre-data collector view: manifests=%d session_events=%d receipts=%d conflicts=0" % (
    v["counts"]["manifests"], v["counts"]["session_events"],
    v["counts"]["receipts"]))
PYPREDATA
fi
sleep .1
CURL_START_NS=$(date +%s%N)
for _ in $(seq 1 "$CURL_REPEATS"); do
  OUT=$(nsenter -t "$NS" -n curl --noproxy '*' -sS --max-time 5 http://10.99.0.1:8080/ 2>&1) || { echo "curl failed: $OUT"; cat "$TMP"/*.log; exit 1; }
done
CURL_END_NS=$(date +%s%N)
CURL_TOTAL_MS=$(( (CURL_END_NS-CURL_START_NS)/1000000 ))
echo "curl requests=$CURL_REPEATS total_ms=$CURL_TOTAL_MS avg_ms=$(( CURL_TOTAL_MS/CURL_REPEATS ))"
echo "$OUT" | head -3
grep -q 'README.md' <<<"$OUT" || { echo 'bad body'; exit 1; }
if [[ "$EVIDENCE_ENABLED" == "1" ]]; then
  # Proof of ordering, not just intent: the signed open manifest's created_at
  # and the collector's received_at, plus the signed START event, must all
  # precede the first request.
  python3 - "$EVIDENCE_DIR/open-manifest.json" "$EVIDENCE_DIR/pre-data-view.json" \
    "$EVIDENCE_DIR/session-start.json" "$CURL_START_NS" <<'PYORDER'
import datetime, json, sys
def ns(s):
    return int(datetime.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp() * 1_000_000_000)
m = json.load(open(sys.argv[1]))
view = json.load(open(sys.argv[2]))
start = json.load(open(sys.argv[3]))
first_data = int(sys.argv[4])
created = ns(m["created_at"])
start_at = ns(start["at"])
recs = [r for r in view["records"] if r["evidence_type"] == "SessionManifest"]
assert len(recs) == 1, recs
received = ns(recs[0]["received_at"])
assert created < first_data, (created, first_data)
assert received < first_data, (received, first_data)
assert start_at < first_data, (start_at, first_data)
print("ordering: open_manifest_created_at=%s open_manifest_received_at=%s start_event_at=%s first_data_at=%s open_before_data=true" % (
    m["created_at"], recs[0]["received_at"], start["at"], sys.argv[4]))
PYORDER
fi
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
if [[ "$AUDIT_ENABLED" == "1" ]]; then
  echo '== client-side randomized audit =='
  [[ -s "$TMP/audit-candidates.json" ]] || { echo 'audit candidates missing'; cat "$TMP/client.log"; exit 1; }
  [[ -s "$TMP/audit-commitment.json" ]] || { echo 'audit commitment missing'; cat "$TMP/client.log"; exit 1; }
  CLIENT_PUB=$(python3 - "$TMP/grant.json" <<'PYAUDITPUB'
import base64, json, sys
g = json.load(open(sys.argv[1]))
print(base64.b64decode(g["pub"]).hex())
PYAUDITPUB
)
  set +e
  bin/auditor audit-samples \
    -candidates "$TMP/audit-candidates.json" \
    -commitment "$TMP/audit-commitment.json" \
    -seed "$AUDIT_SEED" -tier "$AUDIT_TIER" \
    -client-pub "$CLIENT_PUB" \
    -out "$TMP/audit-samples.json" \
    -history-out "$TMP/audit-history.json" \
    -status-out "$TMP/audit-status.json" \
    > "$TMP/audit-samples.log" 2>&1
  AUDIT_RC=$?
  set -e
  cat "$TMP/audit-samples.log"
  [[ "$AUDIT_RC" -eq 0 ]] || { echo "sampling audit rc=$AUDIT_RC"; exit 1; }
  python3 - "$TMP/audit-samples.json" <<'PYAUDITCHECK'
import json, sys
r = json.load(open(sys.argv[1]))
assert r["status"] == "NORMAL", r
assert r["selected"] >= 1, r
assert r["stats"]["success"] >= 1, r
assert r["trust_anchor"] == "pinned", r
print("sampling audit: status=%s selected=%d/%d success=%d no_response=%d rate=%.4f root=%s" % (
    r["status"], r["selected"], r["commitment_count"],
    r["stats"]["success"], r["stats"]["no_response"], r["stats"]["failure_rate"],
    r["commitment_root"]))
PYAUDITCHECK
  [[ -s "$TMP/audit-status.json" ]] || { echo 'audit status file missing'; exit 1; }
  AUDIT_EXIT_ID=$(python3 - "$TMP/audit-status.json" <<'PYAUDITID'
import json, sys
m = json.load(open(sys.argv[1]))
assert len(m) == 1, m
print(next(iter(m)))
PYAUDITID
)
  bin/matrixlab admit -exit-id "$AUDIT_EXIT_ID" -exit-tier basic \
    -status-file "$TMP/audit-status.json" -required-tier basic
fi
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
# ---- evidence close-out while the exit TUN still exists ----
# The exit writes a signed claim periodically. Once the client has stopped no
# more user data arrives, so wait until the claim equals the final grant, sign
# the final manifest with the actual ranges, and register CLOSE/receipts before
# the exit (and dvpn1) is stopped.
if [[ "$EVIDENCE_ENABLED" == "1" ]]; then
  echo '== wait for the exit claim to equal the final grant =='
  CLAIM_MATCH=0
  for _ in $(seq 1 100); do
    if python3 - "$TMP/grant.json" "$TMP/claim.json" <<'PYCLAIM'
import json, sys
g = json.load(open(sys.argv[1]))
c = json.load(open(sys.argv[2]))
assert g["max_bytes"] == c["bytes"] and g["max_packets"] == c["packets"], (
    g["max_bytes"], g["max_packets"], c["bytes"], c["packets"])
PYCLAIM
    then CLAIM_MATCH=1; break; fi
    sleep .05
  done
  [[ "$CLAIM_MATCH" == "1" ]] || { echo 'exit claim never matched the final grant'; cat "$TMP/$EXIT_LABEL.log"; exit 1; }
  cp "$TMP/claim.json" "$EVIDENCE_DIR/claim-at-final.json"
  echo '== evidence close-out: final manifest + CLOSE + receipts =='
  bin/matrixlab evidence-manifest -priv "$TMP/client.json" -matrix "$TMP/matrix.json" -row 0 \
    -session "$USAGE_SESSION" -flow "$USAGE_SESSION" -epoch "$USAGE_EPOCH" \
    -grant "$GRANT_EXIT_FWD" "${GRANT_REF_ARGS[@]}" -claim "$TMP/claim.json" \
    -mode final -ttl 30m \
    -l0 "$TMP/receipts-client.jsonl" -l1 "$TMP/receipts-$POS0_LABEL.jsonl" -l2 "$TMP/receipts-$POS1_LABEL.jsonl" \
    -r0 "$TMP/receipts-$POS0_LABEL-rev.jsonl" -r1 "$TMP/receipts-$POS1_LABEL-rev.jsonl" -r2 "$TMP/receipts-$EXIT_LABEL-rev.jsonl" \
    -out "$EVIDENCE_DIR/final-manifest.json"
  python3 - "$EVIDENCE_DIR/final-manifest.json" <<'PYFINAL'
import json, sys
m = json.load(open(sys.argv[1]))
assert m["final"] is True, m
assert m["claim_hash"], m
assert len(m["actual_ranges"]) == 6, m
assert len(m.get("grant_refs", [])) == 6, m
print("final manifest: created_at=%s claim_hash=%s ranges=%d" % (
    m["created_at"], m["claim_hash"], len(m["actual_ranges"])))
PYFINAL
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
  bin/evidence-uploader upload -server "http://127.0.0.1:$EVIDENCE_PORT" -participant "$TMP/client.json" \
    -kind manifest -file "$EVIDENCE_DIR/final-manifest.json" -require-all
  # Offline coverage is measured from the same signed manifest and the local
  # ledgers; it does not need the collector. Every relay's receipt ledger is an
  # input, so a run where a relay never uploaded its receipts cannot show full
  # per-node coverage.
  echo '== evidence coverage (offline: node x link x direction) =='
  bin/auditor coverage \
    -open-manifest "$EVIDENCE_DIR/open-manifest.json" \
    -final-manifest "$EVIDENCE_DIR/final-manifest.json" \
    -ledger "$TMP/receipts-client.jsonl" \
    -ledger "$TMP/receipts-$POS0_LABEL.jsonl" \
    -ledger "$TMP/receipts-$POS1_LABEL.jsonl" \
    -ledger "$TMP/receipts-$POS0_LABEL-rev.jsonl" \
    -ledger "$TMP/receipts-$POS1_LABEL-rev.jsonl" \
    -ledger "$TMP/receipts-$EXIT_LABEL-rev.jsonl" \
    -session "$USAGE_SESSION" -epoch "$USAGE_EPOCH" \
    -out "$EVIDENCE_DIR/coverage.json"
  python3 - "$EVIDENCE_DIR/coverage.json" <<'PYCOV'
import json, sys
r = json.load(open(sys.argv[1]))
assert r["status"] == "EVIDENCE_COMPLETE", r
assert r["overall"]["expected_count"] > 0, r
assert r["overall"]["valid_count"] == r["overall"]["expected_count"], r
assert r["overall"]["invalid_count"] == 0, r
fwd = [c for c in r["cells"] if c["direction"] == "FORWARD"]
rev = [c for c in r["cells"] if c["direction"] == "REVERSE"]
assert fwd and rev, r
assert all(c["valid_count"] > 0 for c in fwd + rev), r
assert all(n["forward"]["verified_service_volume"] > 0 for n in r["nodes"]), r
assert all(n["reverse"]["verified_service_volume"] > 0 for n in r["nodes"]), r
print("coverage: status=%s expected=%d valid=%d missing=%d invalid=%d cells=%d nodes=%d" % (
    r["status"], r["overall"]["expected_count"], r["overall"]["valid_count"],
    r["overall"]["missing_count"], r["overall"]["invalid_count"],
    len(r["cells"]), len(r["nodes"])))
PYCOV
  EVIDENCE_ARGS=(-evidence-dir "$EVIDENCE_DIR/data" -manifest "$EVIDENCE_DIR/final-manifest.json" \
    -evidence-out "$EVIDENCE_DIR/evidence-audit.json" -evidence-require-final)
  AUDIT_SUMMARY_ARGS=(-audit-summary-file "$EVIDENCE_DIR/evidence-audit.json")
fi
# The exit position also flushes a final claim on SIGTERM.
EXIT_PID="${RELAY_PID[$EXIT_LABEL]}"
kill -TERM "$EXIT_PID" 2>/dev/null || true
wait "$EXIT_PID" 2>/dev/null || true
grep -q 'usage final claim' "$TMP/$EXIT_LABEL.log" || { echo 'exit did not write a final claim on SIGTERM'; cat "$TMP/$EXIT_LABEL.log"; exit 1; }
if [[ "$EVIDENCE_ENABLED" == "1" ]]; then
  # The final claim must not have changed after the final manifest was signed;
  # the final manifest registered this claim hash before the exit stopped.
  cmp -s "$EVIDENCE_DIR/claim-at-final.json" "$TMP/claim.json" \
    || { echo 'final claim changed after the final manifest was signed'; exit 1; }
  bin/evidence-uploader query -server "http://127.0.0.1:$EVIDENCE_PORT" -participant "$TMP/client.json" \
    -session "$USAGE_SESSION" -out "$EVIDENCE_DIR/view.json"
  python3 - "$EVIDENCE_DIR/view.json" <<'PYEVID'
import json, sys
v = json.load(open(sys.argv[1]))
print("evidence query: counts=%s conflicts=%d" % (v["counts"], len(v.get("conflicts", []))))
assert v["counts"]["receipts"] > 0, v
assert v["counts"]["session_events"] == 2, v
assert v["counts"]["manifests"] == 2, v
assert not v.get("conflicts"), v
# The client only uploads L0 FORWARD. The other six directed links can only be
# present if pos0/pos1/exit uploaded their own receipt ledgers.
sources = {r["source_node_id"] for r in v["records"] if r["evidence_type"] == "BatchReceipt"}
assert len(sources) == 4, sources
print("receipt submitters: %d distinct participants (client + two relays + exit)" % len(sources))
PYEVID
fi
# Stop the two forwarding relays after their downstream receipt work is done.
for lbl in "$POS0_LABEL" "$POS1_LABEL"; do
  pid="${RELAY_PID[$lbl]:-}"
  if [[ -n "$pid" ]]; then
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
done
if [[ "$EVIDENCE_ENABLED" == "1" ]]; then
  echo '== P2 receipt states: one state per link/direction/sequence range =='
  # Half-signed ledgers are written by the receiving side. They let the auditor
  # distinguish MISSING_RECEIVER (no receiver signature) from UNCOUNTERSIGNED
  # (receiver signed, sender did not countersign) without treating either as
  # verified service.
  HALF_ARGS=()
  for f in "$TMP/half-client-rev.jsonl" \
    "$TMP/half-$POS0_LABEL-fwd.jsonl" "$TMP/half-$POS0_LABEL-rev.jsonl" \
    "$TMP/half-$POS1_LABEL-fwd.jsonl" "$TMP/half-$POS1_LABEL-rev.jsonl" \
    "$TMP/half-$EXIT_LABEL-fwd.jsonl"; do
    [[ -s "$f" ]] && HALF_ARGS+=(-half-ledger "$f")
  done
  bin/auditor receipt-state \
    -open-manifest "$EVIDENCE_DIR/open-manifest.json" \
    -final-manifest "$EVIDENCE_DIR/final-manifest.json" \
    -ledger "$TMP/receipts-client.jsonl" \
    -ledger "$TMP/receipts-$POS0_LABEL.jsonl" \
    -ledger "$TMP/receipts-$POS1_LABEL.jsonl" \
    -ledger "$TMP/receipts-$POS0_LABEL-rev.jsonl" \
    -ledger "$TMP/receipts-$POS1_LABEL-rev.jsonl" \
    -ledger "$TMP/receipts-$EXIT_LABEL-rev.jsonl" \
    "${HALF_ARGS[@]}" \
    -out "$EVIDENCE_DIR/receipt-state.json"
  python3 - "$EVIDENCE_DIR/receipt-state.json" <<'PYRSTATE'
import json, sys
r = json.load(open(sys.argv[1]))
print("receipt-state: status=%s expected=%d confirmed=%d missing_receiver=%d uncountersigned=%d conflict=%d late=%d verified_bytes=%d unconfirmed_bytes=%d" % (
    r["status"], r["expected_sequences"], r["counts"]["CONFIRMED"],
    r["counts"]["MISSING_RECEIVER"], r["counts"]["UNCOUNTERSIGNED"],
    r["counts"]["CONFLICT"], r["counts"]["LATE"],
    r["verified_bytes"], r["unconfirmed_bytes"]))
assert r["status"] == "RECEIPT_STATE_COMPLETE", r
assert r["counts"]["CONFIRMED"] > 0, r
for k in ("MISSING_RECEIVER", "UNCOUNTERSIGNED", "CONFLICT", "LATE"):
    assert r["counts"][k] == 0, (k, r["counts"])
assert r["verified_bytes"] > 0, r
assert r["unconfirmed_bytes"] == 0, r
PYRSTATE
fi

if [[ "$EVIDENCE_ENABLED" != "1" ]]; then
  # Offline settlement evidence is still required for the exit reverse
  # NodeReport even when the collector/upload path is disabled.
  mkdir -p "$EVIDENCE_DIR"
  bin/matrixlab evidence-manifest -priv "$TMP/client.json" -matrix "$TMP/matrix.json" -row 0 \
    -session "$USAGE_SESSION" -flow "$USAGE_SESSION" -epoch "$USAGE_EPOCH" \
    -grant "$GRANT_EXIT_FWD" "${GRANT_REF_ARGS[@]}" -mode open -ttl 30m \
    -out "$EVIDENCE_DIR/open-manifest.json"
  bin/matrixlab evidence-manifest -priv "$TMP/client.json" -matrix "$TMP/matrix.json" -row 0 \
    -session "$USAGE_SESSION" -flow "$USAGE_SESSION" -epoch "$USAGE_EPOCH" \
    -grant "$GRANT_EXIT_FWD" "${GRANT_REF_ARGS[@]}" -claim "$TMP/claim.json" \
    -mode final -ttl 30m \
    -l0 "$TMP/receipts-client.jsonl" -l1 "$TMP/receipts-$POS0_LABEL.jsonl" -l2 "$TMP/receipts-$POS1_LABEL.jsonl" \
    -r0 "$TMP/receipts-$POS0_LABEL-rev.jsonl" -r1 "$TMP/receipts-$POS1_LABEL-rev.jsonl" -r2 "$TMP/receipts-$EXIT_LABEL-rev.jsonl" \
    -out "$EVIDENCE_DIR/final-manifest.json"
  bin/auditor coverage \
    -open-manifest "$EVIDENCE_DIR/open-manifest.json" \
    -final-manifest "$EVIDENCE_DIR/final-manifest.json" \
    -ledger "$TMP/receipts-client.jsonl" \
    -ledger "$TMP/receipts-$POS0_LABEL.jsonl" \
    -ledger "$TMP/receipts-$POS1_LABEL.jsonl" \
    -ledger "$TMP/receipts-$POS0_LABEL-rev.jsonl" \
    -ledger "$TMP/receipts-$POS1_LABEL-rev.jsonl" \
    -ledger "$TMP/receipts-$EXIT_LABEL-rev.jsonl" \
    -session "$USAGE_SESSION" -epoch "$USAGE_EPOCH" \
    -out "$EVIDENCE_DIR/coverage.json"
fi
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
  -grant "$GRANT_EXIT_FWD" -claim "$TMP/claim.json" \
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
    g["session"], g["client"], g["node"], g["epoch"], g["max_bytes"], g["max_packets"]))
print("claim: session=%s node=%s epoch=%d bytes=%d packets=%d" % (
    c["session"], c["node"], c["epoch"], c["bytes"], c["packets"]))
assert g["session"] == c["session"] and g["epoch"] == c["epoch"], (g, c)
assert g["node"] == c["node"], (g["node"], c["node"])
# The settlement metric is wire ciphertext bytes on every link, so the client
# grant and the exit claim must agree exactly. A prefix on either side is a
# truncated run, not a discount.
assert g["max_bytes"] == c["bytes"] and g["max_packets"] == c["packets"], (g, c)
assert g["max_bytes"] > 0 and g["max_packets"] > 0, (g, c)
assert len(base64.b64decode(g["receipt_pub"])) == 32, g
assert len(base64.b64decode(c["receipt_pub"])) == 32, c
assert g["receipt_pub"] != c["receipt_pub"], (g["receipt_pub"], c["receipt_pub"])
# Exit node identity: chain NodeID == receipt_pub == claim signer key.
assert c["node"] == base64.b64decode(c["receipt_pub"]).hex(), (c["node"], c["receipt_pub"])
assert c["pub"] == c["receipt_pub"], "exit claim signer must be the exit receipt key"
PY
SETTLE_OUT="$(go run ./cmd/settle -grant "$GRANT_EXIT_FWD" -claim "$TMP/claim.json" 2>&1)" || { echo "settle failed: $SETTLE_OUT"; exit 1; }
echo "$SETTLE_OUT"
grep -q 'paid_bytes=[1-9][0-9]*' <<<"$SETTLE_OUT" || { echo 'settle paid nothing'; exit 1; }
if grep -qiE 'signature|mismatch|no claim' <<<"$SETTLE_OUT"; then
  echo 'settle reported a signature/mismatch problem'
  exit 1
fi
echo '== chain: settle exit usage (nodes were registered before the session) =='
bin/auditor -session "$USAGE_SESSION" \
  -grant "$GRANT_EXIT_FWD" -claim "$TMP/claim.json" \
  -l0 "$TMP/receipts-client.jsonl" -l1 "$TMP/receipts-$POS0_LABEL.jsonl" -l2 "$TMP/receipts-$POS1_LABEL.jsonl" \
  -r0 "$TMP/receipts-$POS0_LABEL-rev.jsonl" -r1 "$TMP/receipts-$POS1_LABEL-rev.jsonl" -r2 "$TMP/receipts-$EXIT_LABEL-rev.jsonl" -reverse \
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
assert r["session_events"] == 2, r
assert r["auditor_sig"], r
PYEVID2
fi
bin/chainclient -url http://127.0.0.1:18080 -cmd settle -key "$TMP/usage.key" \
  -grant "$GRANT_EXIT_FWD" -claim "$TMP/claim.json" -price 1 \
  -audit "$TMP/audit.json" -auditor-pub "$TMP/auditor.key.pub" "${AUDIT_SUMMARY_ARGS[@]}"
echo '== reverse settlement: explicit direction + client-signed reverse authorization =='
REV_BYTES=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["reverse_totals"]["bytes"])' "$TMP/audit.json")
REV_PACKETS=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["reverse_totals"]["packets"])' "$TMP/audit.json")
[[ "$REV_BYTES" -gt 0 && "$REV_PACKETS" -gt 0 ]] || { echo 'reverse totals missing'; exit 1; }
# Without an authorization the client must say NOT SETTLED, not submit a
# reverse settlement that the chain cannot properly authorize.
set +e
bin/chainclient -url http://127.0.0.1:18080 -cmd settle -direction reverse -key "$TMP/usage.key" \
  -grant "$GRANT_EXIT_FWD" -claim "$TMP/claim.json" -price 1 \
  -audit "$TMP/audit.json" -auditor-pub "$TMP/auditor.key.pub" \
  > "$TMP/reverse-noauth.out" 2>&1
REV_NOAUTH_RC=$?
set -e
[[ $REV_NOAUTH_RC -eq 3 ]] || { echo "reverse without authorization exit=$REV_NOAUTH_RC, want 3"; cat "$TMP/reverse-noauth.out"; exit 1; }
grep -q 'NOT SETTLED' "$TMP/reverse-noauth.out" \
  || { echo 'reverse no-auth path did not report NOT SETTLED'; cat "$TMP/reverse-noauth.out"; exit 1; }
cat "$TMP/reverse-noauth.out"
echo '== per-node settlement: permissionless, using pre-session grants =='
# The node id is the relay's self-certifying receipt public key. The relay's
# claim is signed with the receipt key it already owns; the client signed the
# grant once before the session and does not sign the settlement.
settle_node_report() {
  local label="$1" node="$2" direction="$3" suffix="$4" tag="$5" grant="$6" claim="$7"
  shift 7
  local report="$TMP/node-report-$tag.json"
  local bytes
  bytes=$(python3 - "$EVIDENCE_DIR/coverage.json" "$node" "$direction" <<'PY'
import json, sys
cov = json.load(open(sys.argv[1]))
node, direction = sys.argv[2], sys.argv[3].upper()
for n in cov.get("nodes", []):
    if n.get("node_id") == node:
        d = n["forward"] if direction == "FORWARD" else n["reverse"]
        print(d.get("verified_service_volume", 0))
        break
else:
    raise SystemExit("node %s not found in coverage" % node)
PY
)
  [[ "$bytes" =~ ^[0-9]+$ && "$bytes" -gt 0 ]] \
    || { echo "coverage volume missing for $node $direction"; exit 1; }
  [[ -s "$claim" ]] || { echo "node claim missing: $claim"; cat "$TMP/$label.log"; exit 1; }
  [[ -s "$grant" ]] || { echo "pre-session grant missing: $grant"; exit 1; }
  local ledger_args=()
  local ledger
  for ledger in "$@"; do
    [[ -s "$ledger" ]] || { echo "ledger missing for $label $direction: $ledger"; exit 1; }
    ledger_args+=(-ledger "$ledger")
  done
  bin/auditor node-settle-report -coverage "$EVIDENCE_DIR/coverage.json" \
    -grant "$grant" -claim "$claim" "${ledger_args[@]}" \
    -node "$node" -direction "$direction" -session "$USAGE_SESSION" \
    -key "$TMP/auditor.key" -out "$report"
  bin/chainclient -url http://127.0.0.1:18080 -cmd settle-node -permissionless \
    -grant "$grant" -claim "$claim" -node-report "$report" \
    -auditor-pub "$TMP/auditor.key.pub" -price 1 -direction "$direction" \
    -node "$node" -session "$USAGE_SESSION" "${AUDIT_SUMMARY_ARGS[@]}" \
    | tee "$TMP/node-settle-$tag.out"
  grep -q 'settle-node: direction=' "$TMP/node-settle-$tag.out" \
    || { echo "node settlement failed for $tag"; cat "$TMP/node-settle-$tag.out"; exit 1; }
}
settle_relay_node() {
  local label="$1" node="$2" direction="$3" suffix="$4" tag="$5" grant="$6"
  settle_node_report "$label" "$node" "$direction" "$suffix" "$tag" "$grant" \
    "$TMP/node-claim-$label-$suffix.json" \
    "$TMP/receipts-$label.jsonl" "$TMP/receipts-$label-rev.jsonl"
}
if [[ "$EVIDENCE_ENABLED" == "1" ]]; then
  settle_relay_node "$POS0_LABEL" "$POS0_NODE" forward fwd pos0-fwd "$GRANT_POS0_FWD"
  settle_relay_node "$POS0_LABEL" "$POS0_NODE" reverse rev pos0-rev "$GRANT_POS0_REV"
  settle_relay_node "$POS1_LABEL" "$POS1_NODE" forward fwd pos1-fwd "$GRANT_POS1_FWD"
  settle_relay_node "$POS1_LABEL" "$POS1_NODE" reverse rev pos1-rev "$GRANT_POS1_REV"

  echo '== duplicate node settlement must be rejected =='
  set +e
  bin/chainclient -url http://127.0.0.1:18080 -cmd settle-node -permissionless \
    -grant "$GRANT_POS0_FWD" -claim "$TMP/node-claim-$POS0_LABEL-fwd.json" \
    -node-report "$TMP/node-report-pos0-fwd.json" -auditor-pub "$TMP/auditor.key.pub" \
    -price 1 -direction forward -node "$POS0_NODE" -session "$USAGE_SESSION" \
    > "$TMP/node-resettle.out" 2>&1
  RESETTLE_RC=$?
  set -e
  cat "$TMP/node-resettle.out"
  [[ $RESETTLE_RC -ne 0 ]] || { echo 'duplicate node settlement was accepted'; exit 1; }
  grep -qE 'already used|duplicate|reused|chain rejected|status=failed' "$TMP/node-resettle.out" \
    || { echo 'duplicate node settlement failed for an unexpected reason'; cat "$TMP/node-resettle.out"; exit 1; }
fi
# Exit reverse settles through the NodeReport path with the pre-session reverse
# grant and the exit receipt-key-signed reverse claim; legacy reverse-grant
# submission is no longer a settlement bypass.
settle_node_report "$EXIT_LABEL" "$EXIT_NODE" reverse rev exit-rev "$GRANT_EXIT_REV" \
  "$TMP/node-claim-$EXIT_LABEL-rev.json" "$TMP/receipts-$EXIT_LABEL-rev.jsonl"

bin/chainclient -url http://127.0.0.1:18080 -cmd state > "$TMP/chain-state.json"
python3 - "$TMP/audit.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
assert r["status"] == "PASS", r
assert len(r["links"]) == 3 and len(r.get("reverse_links", [])) == 3, r
assert r["reverse_totals"]["match"] is True, r
# L1 totals must remain the wire-byte totals.
assert r["totals"]["bytes"] == r["paid_bytes"], r
print("audit: forward batches=%s reverse batches=%s reverse_bytes=%d" % (
    [l["batches"] for l in r["links"]],
    [l["batches"] for l in r["reverse_links"]],
    r["reverse_totals"]["bytes"]))
PY
python3 - "$TMP/chain-state.json" "$NODE" "${POS0_NODE:-}" "${POS1_NODE:-}" "$EVIDENCE_ENABLED" <<'PY'
import json,sys
st=json.load(open(sys.argv[1])); node=sys.argv[2]; pos0=sys.argv[3]; pos1=sys.argv[4]
evidence = sys.argv[5] == "1"
assert st["paid"] > 0, st
assert node in st["nodes"], st
assert any(s["node"]==node for s in st["settlements"]), st
dirs = {s.get("direction") for s in st["settlements"] if s["node"] == node}
assert dirs >= {"FORWARD", "REVERSE"}, dirs
summaries = {s.get("audit_summary_hash") for s in st["settlements"] if s["node"] == node}
if evidence:
    assert summaries and all(isinstance(x, str) and len(x) == 64 for x in summaries), summaries
else:
    assert all(not x for x in summaries), summaries
# The chain stores reduced settlements, never raw receipts, audit bodies or
# reverse authorizations.
for s in st["settlements"]:
    assert "audit" not in s and "reverse_grant" not in s and "payload" not in s, s

# Per-node relay settlements: pos0/pos1 each have forward + reverse, both paid
# at the registered price (1), and both bind a node report hash. This block is
# only present when the evidence/coverage path ran.
if evidence:
    for relay in (pos0, pos1):
        assert relay in st["nodes"], st["nodes"]
        rows = [s for s in st["settlements"] if s["node"] == relay]
        assert {s.get("direction") for s in rows} == {"FORWARD", "REVERSE"}, rows
        assert all(s["amount"] == s["bytes"] * 1 for s in rows), rows
        assert all(s["bytes"] > 0 and s["packets"] > 0 for s in rows), rows
        # P1: these relay settlements were submitted without a second client
        # signature, against grants registered before the session.
        assert all(s.get("permissionless") is True for s in rows), rows
        assert all(s.get("grant_version") == 1 for s in rows), rows
        assert all(s.get("client_pub") for s in rows), rows
        assert all(isinstance(s.get("audit_hash"), str) and len(s["audit_hash"]) == 64 for s in rows), rows
    # The path has four participants: the client is the payer named in every
    # settlement's client field, and pos0/pos1/exit are the three service nodes.
    participants = {s["client"] for s in st["settlements"]} | {s["node"] for s in st["settlements"]}
    assert participants == {"client", node, pos0, pos1}, participants
    assert len(st["settlements"]) == 6, st["settlements"]
else:
    participants = {s["client"] for s in st["settlements"]} | {s["node"] for s in st["settlements"]}
    assert participants == {"client", node}, participants
forward = [s for s in st["settlements"] if s.get("direction") == "FORWARD"]
reverse = [s for s in st["settlements"] if s.get("direction") == "REVERSE"]
assert sum(s["amount"] for s in forward) == sum(s["bytes"] for s in forward), forward
assert sum(s["amount"] for s in reverse) == sum(s["bytes"] for s in reverse), reverse
print("chain: participants=%s paid=%d settlements=%d directions=%s" % (
    sorted(participants), st["paid"], len(st["settlements"]), sorted({s.get("direction") for s in st["settlements"]})))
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
if [[ "$EVIDENCE_ENABLED" == "1" ]]; then
  echo "OK: per-node settlement: pos0/pos1 and exit reverse settled from signed nodesettle.Report, amount=bytes*price"
fi
echo "OK: per-link metering: metercheck confirmed the same >0 wire bytes/packets on forward L0/L1/L2 and on independent reverse L0/L1/L2 batches, anchored to grant/claim and auditor report"
