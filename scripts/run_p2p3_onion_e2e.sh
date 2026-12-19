#!/usr/bin/env bash
set -euo pipefail

# Full Stage P1 + P2 + P3 End-to-End Privacy Verification (real Linux netns + TUN + TLS 1.3 ECH + HTTP):
#   Phase 0 safety guarantees:
#     - Unique isolated run directory under ${DVPN_LAB_ROOT:-${XDG_RUNTIME_DIR:-/tmp}}/dvpn-lab-<run-id>/ (mode 0700)
#     - Explicit .dvpn-lab-run-marker + manifest.json + report.json
#     - Binaries built strictly into $RUN_DIR/bin/ (NEVER overwrites repository bin/)
#     - Preflight checks for /dev/net/tun, unshare, tools, and ports before launching anything
#     - Reverse-order bounded shutdown of ONLY this run's recorded PIDs (NEVER pkill)
#     - Preserves run directory & report on exit; --clean-run <run-id> verifies marker & prompts

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUN_ROOT="${DVPN_LAB_ROOT:-${XDG_RUNTIME_DIR:-/tmp}}"
MARKER_NAME=".dvpn-lab-run-marker"
MARKER_MAGIC="dvpn-sim:lab-run:v1"
SCRIPT_TAG="run_p2p3_onion_e2e.sh"

CLEAN_RUN_ID=""
CLEAN_YES=0
PADDING_MODE="${PADDING_MODE:-fixed}"

usage() {
  cat <<'EOF'
Usage: bash scripts/run_p2p3_onion_e2e.sh [options]

Options:
  --padding-mode <fixed|probabilistic>  Cell padding mode (default: $PADDING_MODE or fixed)
  --clean-run <run-id>                  Safely delete a marker-verified run directory under run root
  --yes                                 Skip interactive confirmation for --clean-run
  -h, --help                            Show this help
EOF
}

ORIG_ARGS=("$@")
while [[ $# -gt 0 ]]; do
  case "$1" in
    --padding-mode) PADDING_MODE="${2:?missing value for --padding-mode}"; shift 2 ;;
    --clean-run)    CLEAN_RUN_ID="${2:?missing value for --clean-run}"; shift 2 ;;
    --yes)          CLEAN_YES=1; shift ;;
    -h|--help)      usage; exit 0 ;;
    *)              echo "FAIL: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

clean_verified_run() {
  local rid="$1"
  if ! [[ "$rid" =~ ^[a-zA-Z0-9._-]+$ ]]; then
    echo "FAIL: invalid run-id: $rid" >&2
    exit 2
  fi
  local root_real target_dir target_real
  root_real="$(python3 -c 'import os,sys; print(os.path.realpath(os.path.abspath(sys.argv[1])))' "$RUN_ROOT")"
  target_dir="${root_real}/dvpn-lab-${rid}"
  if [[ ! -d "$target_dir" || -L "$target_dir" ]]; then
    echo "FAIL: run directory not found or is a symlink: $target_dir" >&2
    exit 1
  fi
  target_real="$(python3 -c 'import os,sys; print(os.path.realpath(os.path.abspath(sys.argv[1])))' "$target_dir")"
  if [[ "$(dirname "$target_real")" != "$root_real" ]]; then
    echo "FAIL: refusing to clean path outside run root ($root_real): $target_real" >&2
    exit 1
  fi
  local mf="$target_real/$MARKER_NAME"
  if [[ ! -f "$mf" ]]; then
    echo "FAIL: missing $MARKER_NAME in $target_real; refusing to delete" >&2
    exit 1
  fi
  if ! grep -qx "magic=${MARKER_MAGIC}" "$mf" || ! grep -qx "run_id=${rid}" "$mf"; then
    echo "FAIL: $MARKER_NAME mismatch in $target_real; refusing to delete" >&2
    exit 1
  fi
  echo "Target verified run directory to remove:"
  echo "  $target_real"
  if (( CLEAN_YES != 1 )); then
    read -r -p "Confirm deletion of this run directory? [y/N] " ans
    if [[ "$ans" != "y" && "$ans" != "Y" ]]; then
      echo "Aborted."
      exit 0
    fi
  fi
  rm -rf -- "$target_real"
  echo "Removed verified run directory: $target_real"
}

if [[ -n "$CLEAN_RUN_ID" ]]; then
  clean_verified_run "$CLEAN_RUN_ID"
  exit 0
fi

unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY
export NO_PROXY="*"

for tool in go python3 ip nsenter curl unshare; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "FAIL: missing required dependency: $tool" >&2
    exit 1
  fi
done
if [[ ! -c /dev/net/tun ]]; then
  echo "FAIL: /dev/net/tun is unavailable (real Linux TUN device required for 3-hop onion E2E)" >&2
  exit 1
fi
if [[ "$PADDING_MODE" != "fixed" && "$PADDING_MODE" != "probabilistic" ]]; then
  echo "FAIL: unsupported PADDING_MODE=$PADDING_MODE (want fixed or probabilistic)" >&2
  exit 2
fi

if [[ "${DVPN_P2P3:-}" != "1" ]]; then
  if ! unshare -Urnm true 2>/dev/null; then
    echo "FAIL: unshare -Urnm failed (Linux user/network namespace permission required)" >&2
    exit 1
  fi
  exec unshare -Urnm env DVPN_P2P3=1 PADDING_MODE="$PADDING_MODE" DVPN_LAB_ROOT="$RUN_ROOT" bash "$0" "${ORIG_ARGS[@]}"
fi

cd "$ROOT"
umask 0077

RUN_BASE="onion-$(date -u +%Y%m%dT%H%M%SZ)-$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
RUN_ROOT_REAL="$(python3 -c 'import os,sys; print(os.path.realpath(os.path.abspath(sys.argv[1])))' "$RUN_ROOT")"
mkdir -p "$RUN_ROOT_REAL"
# Keep the atomic mktemp -d directory directly (never mv -n into a pre-existing directory).
RUN_DIR="$(mktemp -d "${RUN_ROOT_REAL}/dvpn-lab-${RUN_BASE}.XXXXXX")"
RUN_ID="$(basename "$RUN_DIR" | sed 's/^dvpn-lab-//')"
chmod 0700 "$RUN_DIR"

BIN_DIR="$RUN_DIR/bin"
LOGS_DIR="$RUN_DIR/logs"
ARTIFACTS_DIR="$RUN_DIR/artifacts"
TMP="$RUN_DIR/work"
MANIFEST_FILE="$RUN_DIR/manifest.json"
REPORT_FILE="$RUN_DIR/report.json"

mkdir -p "$BIN_DIR" "$LOGS_DIR" "$ARTIFACTS_DIR" "$TMP"
chmod 0700 "$TMP"

cat > "$RUN_DIR/$MARKER_NAME" <<EOF
magic=${MARKER_MAGIC}
run_id=${RUN_ID}
script=${SCRIPT_TAG}
created_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF
chmod 0600 "$RUN_DIR/$MARKER_NAME"

GATE_PORT=17543
HTTP_PORT=18980
for p in 17550 17551 17552 17580 17581 17582 "$GATE_PORT" "$HTTP_PORT"; do
  python3 - "$p" <<'PY'
import socket, sys
port = int(sys.argv[1])
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    if s.connect_ex(("127.0.0.1", port)) == 0:
        sys.stderr.write(f"FAIL: TCP port 127.0.0.1:{port} is already in use\n")
        sys.exit(1)
PY
done

PIDS=()
register_pid() { PIDS+=("$1"); }
stop_pid() {
  local pid="$1"
  local max_tenths="${2:-40}"
  if [[ -z "$pid" ]] || ! kill -0 "$pid" 2>/dev/null; then
    return 0
  fi
  kill -TERM "$pid" 2>/dev/null || true
  local i=0
  while kill -0 "$pid" 2>/dev/null; do
    if (( i >= max_tenths )); then
      kill -KILL "$pid" 2>/dev/null || true
      break
    fi
    sleep 0.1
    i=$((i + 1))
  done
  wait "$pid" 2>/dev/null || true
}

STOPPING=0
cleanup() {
  local rc=$?
  if (( STOPPING == 1 )); then
    return
  fi
  STOPPING=1
  local idx
  for (( idx=${#PIDS[@]}-1; idx>=0; idx-- )); do
    stop_pid "${PIDS[$idx]}" 30
  done
  ip link del veth-p3-host 2>/dev/null || true
  if [[ "$rc" -ne 0 && ! -s "$REPORT_FILE" ]]; then
    python3 - "$REPORT_FILE" "$RUN_ID" "$RUN_DIR" "$PADDING_MODE" "$rc" <<'PY'
import datetime, json, sys
out, rid, rdir, pad, rc = sys.argv[1:]
rep = {
    "run_id": rid,
    "run_dir": rdir,
    "profile": "onion-local",
    "test_category": "tun-3hop-onion-local",
    "padding_mode": pad,
    "passed": False,
    "exit_code": int(rc),
    "finished_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
with open(out, "w", encoding="utf-8") as f:
    json.dump(rep, f, indent=2)
    f.write("\n")
PY
  fi
  echo "Run artifacts preserved at: $RUN_DIR"
}
trap cleanup EXIT

python3 - "$MANIFEST_FILE" "$RUN_ID" "$RUN_DIR" "$PADDING_MODE" "$GATE_PORT" "$HTTP_PORT" <<'PY'
import datetime, json, os, sys
out, rid, rdir, pad, gp, hp = sys.argv[1:]
m = {
    "schema": "dvpn-lab-manifest/v1",
    "run_id": rid,
    "script": "run_p2p3_onion_e2e.sh",
    "profile": "onion-local",
    "test_category": "tun-3hop-onion-local",
    "padding_mode": pad,
    "run_dir": rdir,
    "created_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "ports": {
        "matrixgate": int(gp),
        "http_target": int(hp),
        "dht": [19501, 19502, 19503],
        "dkgd": [17550, 17551, 17552],
        "asnode": [17580, 17581, 17582],
        "relays": [18301, 18302, 18303],
    },
}
with open(out, "w", encoding="utf-8") as f:
    json.dump(m, f, indent=2)
    f.write("\n")
os.chmod(out, 0o600)
PY

echo "== Run ID: $RUN_ID (dir=$RUN_DIR, padding=$PADDING_MODE) =="
echo "== build binaries into isolated $BIN_DIR =="
(
  umask 0022
  go build -o "$BIN_DIR/dhtnode" ./cmd/dhtnode
  go build -o "$BIN_DIR/dkgd" ./cmd/dkgd
  go build -o "$BIN_DIR/dkgctl" ./cmd/dkgctl
  go build -o "$BIN_DIR/dkgexport" ./cmd/dkgexport
  go build -o "$BIN_DIR/asnode" ./cmd/asnode
  go build -o "$BIN_DIR/vca" ./cmd/vca
  go build -o "$BIN_DIR/matrixgate" ./cmd/matrixgate
  go build -o "$BIN_DIR/matrixlab" ./cmd/matrixlab
)

echo '== virtual CA =='
"$BIN_DIR/vca" init -out "$TMP/vca" >/dev/null
LEAF_SHA=$("$BIN_DIR/vca" issue -ca "$TMP/vca" -name dvpn.local -out "$TMP/vca" | sed -n 's/.*leaf sha256: //p')
[[ -n "$LEAF_SHA" ]] || { echo 'missing leaf pin'; exit 1; }
echo "vca leaf sha256=$LEAF_SHA"

echo '== client netns =='
ip link set lo up
unshare -n sleep 300 &
C_NS=$!
register_pid "$C_NS"
sleep .3
ip link del veth-p3-host 2>/dev/null || true
ip link add veth-p3-host type veth peer name veth-p3-cli
ip link set veth-p3-cli netns "$C_NS"
ip addr add 10.201.0.1/24 dev veth-p3-host
ip link set veth-p3-host up
nsenter -t "$C_NS" -n ip link set lo up
nsenter -t "$C_NS" -n ip addr add 10.201.0.2/24 dev veth-p3-cli
nsenter -t "$C_NS" -n ip link set veth-p3-cli up

echo '== DHT + 2-of-3 network DKG + authenticated asnodes =='
"$BIN_DIR/dhtnode" -addr 127.0.0.1:19501 > "$LOGS_DIR/dht-1.log" 2>&1 & register_pid "$!"
sleep .2
"$BIN_DIR/dhtnode" -addr 127.0.0.1:19502 -join 127.0.0.1:19501 > "$LOGS_DIR/dht-2.log" 2>&1 & register_pid "$!"
sleep .2
"$BIN_DIR/dhtnode" -addr 127.0.0.1:19503 -join 127.0.0.1:19501 > "$LOGS_DIR/dht-3.log" 2>&1 & register_pid "$!"
sleep .4

for i in 0 1 2; do
  "$BIN_DIR/dkgd" -index "$i" -listen "127.0.0.1:1755$i" -data "$TMP/dkgd/as$i" > "$LOGS_DIR/dkgd-$i.log" 2>&1 & register_pid "$!"
done
sleep .5
"$BIN_DIR/dkgctl" manifest -nodes "0=http://127.0.0.1:17550,1=http://127.0.0.1:17551,2=http://127.0.0.1:17552" \
  -threshold 2 -out "$TMP/dkg-manifest.json" >/dev/null
DKG_OUT=$("$BIN_DIR/dkgctl" run -manifest "$TMP/dkg-manifest.json" -out "$TMP/dkg-report.json" 2>&1) || { echo "$DKG_OUT"; exit 1; }
DKG_SESSION=$(sed -n 's/.*session=\([0-9a-f]*\).*/\1/p' <<<"$DKG_OUT" | head -1)
"$BIN_DIR/dkgexport" -data "$TMP/dkgd" -session "$DKG_SESSION" -out "$TMP" >/dev/null

AS_TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
for i in 0 1 2; do
  "$BIN_DIR/asnode" -share "$TMP/as-shares/as$i-share.json" -dkg "$TMP/dkg.json" -listen "127.0.0.1:1758$i" \
    -auth-token "$AS_TOKEN" -require-shuffle > "$LOGS_DIR/as$i.log" 2>&1 & register_pid "$!"
done
sleep .4

echo '== Stage P1: private init, 2-of-3 signed directory, cascaded shuffle & encrypted route assignment =='
"$BIN_DIR/matrixlab" init -private -label relay-1 -kind relay -ip 10.201.0.1:18301 -tun-ip 10.98.0.1/24 -as AS1 -operator-id op-1 -tier standard -stake 2000 -out "$TMP" >/dev/null
"$BIN_DIR/matrixlab" init -private -label relay-2 -kind relay -ip 10.201.0.1:18302 -tun-ip 10.98.0.1/24 -as AS2 -operator-id op-2 -tier standard -stake 2000 -out "$TMP" >/dev/null
"$BIN_DIR/matrixlab" init -private -label relay-3 -kind relay -ip 10.201.0.1:18303 -tun-ip 10.98.0.1/24 -as AS3 -operator-id op-3 -tier high_assurance -stake 3000 -out "$TMP" >/dev/null
"$BIN_DIR/matrixlab" init -private -label relay-bad -kind relay -ip 10.201.0.1:18304 -tun-ip 10.98.0.1/24 -as AS4 -operator-id op-bad -tier standard -stake 2000 -out "$TMP" >/dev/null

"$BIN_DIR/matrixlab" init -private -label client-1 -kind client -ip 10.98.0.2 -tun-ip 10.98.0.2/24 -dht 127.0.0.1:19501 -dkg "$TMP/dkg.json" -out "$TMP" >/dev/null
"$BIN_DIR/matrixlab" init -private -label client-2 -kind client -ip 10.98.0.3 -tun-ip 10.98.0.3/24 -dht 127.0.0.1:19501 -dkg "$TMP/dkg.json" -out "$TMP" >/dev/null

echo '{"op-bad":"RESTRICTED"}' > "$TMP/status.json"

"$BIN_DIR/matrixlab" sign-directory -dir "$TMP" -dkg "$TMP/dkg.json" \
  -as0 http://127.0.0.1:17580 -as1 http://127.0.0.1:17581 -as-token "$AS_TOKEN" \
  -epoch 1 -ttl 30m -status-file "$TMP/status.json" -dht 127.0.0.1:19501 \
  -out "$TMP/directory.json"

"$BIN_DIR/matrixlab" assign-private -dir "$TMP" -dkg "$TMP/dkg.json" -directory "$TMP/directory.json" \
  -dht 127.0.0.1:19501 -as0 http://127.0.0.1:17580 -as1 http://127.0.0.1:17581 -as-token "$AS_TOKEN"

[[ ! -e "$TMP/matrix.json" ]] || { echo 'FAIL: plaintext matrix.json must not exist'; exit 1; }

"$BIN_DIR/matrixlab" fetch-route -priv "$TMP/priv-client-1.json" -dkg "$TMP/dkg.json" \
  -dht 127.0.0.1:19501 -out "$TMP/route-client-1.json"

ENTRY_ADDR=$(python3 -c "import json; print(json.load(open('$TMP/route-client-1.json'))['hops'][0]['addr'])")
echo "client-1 entry (known only to client-1): $ENTRY_ADDR"

echo '== Stage P2+P3+P4: start 3 generic onion-relays (dynamic roles, persistent replay log, P4 bilateral metering) =='
RELAY_PIDS=()
for r in relay-1 relay-2 relay-3; do
  "$BIN_DIR/matrixlab" onion-relay -priv "$TMP/priv-$r.json" -dkg "$TMP/dkg.json" \
    -tun -tun-name dvpn-p3 -tun-ip 10.98.0.1/24 -mtu 800 -padding-mode "$PADDING_MODE" -frame 1200 \
    -replay-log "$TMP/$r-replay.jsonl" \
    -meter -directory "$TMP/directory.json" -meter-price 3 -meter-ack-interval 2400 \
    -grants-out "$ARTIFACTS_DIR/grants-$r.json" \
    -receipts-out "$ARTIFACTS_DIR/receipts-$r.json" \
    > "$LOGS_DIR/$r.log" 2>&1 &
  rp=$!
  RELAY_PIDS+=("$rp")
  register_pid "$rp"
done
sleep .4

GATE_FRAMING=fixed
if [[ "$PADDING_MODE" == "probabilistic" ]]; then
  GATE_FRAMING=length
fi

echo "== TLS 1.3 + ECH matrixgate (framing=$GATE_FRAMING) in front of entry $ENTRY_ADDR =="
ECH="$TMP/ech.bin"
"$BIN_DIR/matrixgate" -listen "10.201.0.1:${GATE_PORT}" -entry "$ENTRY_ADDR" -frame 1200 -framing "$GATE_FRAMING" -max-frame 1200 \
  -cert "$TMP/vca/leaf.pem" -key "$TMP/vca/leaf-key.pem" \
  -tls-name dvpn.local -ech -ech-out "$ECH" > "$LOGS_DIR/matrixgate.log" 2>&1 &
GATE_PID=$!
register_pid "$GATE_PID"
for _ in $(seq 1 20); do
  grep -q 'matrixgate listening on' "$LOGS_DIR/matrixgate.log" && [[ -s "$ECH" ]] && break
  sleep .1
done

echo '== Stage P2+P3+P4: client establishes 3-hop PFS onion circuit with P4 metering over TLS 1.3 + ECH =='
nsenter -t "$C_NS" -n "$BIN_DIR/matrixlab" onion-client \
  -route "$TMP/route-client-1.json" -tun dvpn0 -tun-ip 10.98.0.2/24 -mtu 800 \
  -tls -gateway "10.201.0.1:${GATE_PORT}" -tls-name dvpn.local -pin "$LEAF_SHA" -ech-config "$ECH" \
  -padding-mode "$PADDING_MODE" -frame 1200 \
  -meter -meter-price 3 -meter-ack-interval 2400 \
  -grants-out "$ARTIFACTS_DIR/grants-client.json" -receipts-out "$ARTIFACTS_DIR/receipts-client.json" \
  > "$LOGS_DIR/client.log" 2>&1 &
CLI_PID=$!
register_pid "$CLI_PID"

for _ in $(seq 1 30); do
  grep -q 'TUN dvpn0 ready' "$LOGS_DIR/client.log" && break
  sleep .1
done
grep -q '3-hop PFS circuit established' "$LOGS_DIR/client.log" || { echo 'FAIL: P2 handshake did not complete'; cat "$LOGS_DIR/client.log"; exit 1; }
cat "$LOGS_DIR/client.log"

echo '== trigger exit TUN on first packet & start HTTP server on exit TUN =='
python3 - "$HTTP_PORT" <<'PY' > "$LOGS_DIR/http.log" 2>&1 &
import http.server, socketserver, sys
port = int(sys.argv[1])
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"P1-P2-P3-ONION-ECH-PFS-OK\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args): pass
socketserver.TCPServer.allow_reuse_address = True
with socketserver.TCPServer(("0.0.0.0", port), H) as srv:
    srv.serve_forever()
PY
HTTP_PID=$!
register_pid "$HTTP_PID"
sleep .3

echo '== HTTP over real 3-hop PFS onion tunnel (client TUN -> ECH -> Entry -> Middle -> Exit -> HTTP) =='
nsenter -t "$C_NS" -n ping -c 1 -W 1 10.98.0.1 >/dev/null 2>&1 || true
sleep .3
BODY=$(nsenter -t "$C_NS" -n curl --noproxy '*' -sS --max-time 8 "http://10.98.0.1:${HTTP_PORT}/")
echo "HTTP response: $BODY"
[[ "$BODY" == "P1-P2-P3-ONION-ECH-PFS-OK" ]] || { echo "FAIL: unexpected HTTP body: $BODY"; exit 1; }

# Stop client first so it flushes final Stage P4 receipts down the 3-hop chain before relays exit!
stop_pid "$CLI_PID" 40
for rp in "${RELAY_PIDS[@]}"; do
  stop_pid "$rp" 40
done
stop_pid "$HTTP_PID" 20
stop_pid "$GATE_PID" 20

grep -q 'ech_accepted=true' "$LOGS_DIR/matrixgate.log" || { echo 'FAIL: ECH not accepted'; cat "$LOGS_DIR/matrixgate.log"; exit 1; }

echo '== relay & client stats =='
cat "$LOGS_DIR/client.log"
for r in relay-1 relay-2 relay-3; do
  cat "$LOGS_DIR/$r.log"
  grep -q 'fwd_frames=[1-9]' "$LOGS_DIR/$r.log" || { echo "FAIL: $r did not forward any onion frames"; exit 1; }
  grep -q 'rev_frames=[1-9]' "$LOGS_DIR/$r.log" || { echo "FAIL: $r did not wrap any reverse onion frames"; exit 1; }
done

echo '== Stage P4 + Stage A-C: Grant-priced persistent settlement & idempotent replay verification =='
SETTLE1=$("$BIN_DIR/matrixlab" settle-onion -grants "$ARTIFACTS_DIR/grants-relay-*.json,$ARTIFACTS_DIR/grants-client.json" -receipts "$ARTIFACTS_DIR/receipts-relay-*.json" -ledger "$ARTIFACTS_DIR/ledger.json" -out "$ARTIFACTS_DIR/settlement.json")
echo "$SETTLE1"
SETTLE2=$("$BIN_DIR/matrixlab" settle-onion -grants "$ARTIFACTS_DIR/grants-relay-*.json,$ARTIFACTS_DIR/grants-client.json" -receipts "$ARTIFACTS_DIR/receipts-relay-*.json" -ledger "$ARTIFACTS_DIR/ledger.json" -out "$ARTIFACTS_DIR/settlement-replay.json")
echo "$SETTLE2"
grep -q 'receipts_new=0 receipts_idempotent=5 delta_bytes=0 delta_amount=0' <<<"$SETTLE2" || { echo "FAIL: persistent ledger replay was not idempotent: $SETTLE2"; exit 1; }

python3 - "$RUN_DIR" "$RUN_ID" "$PADDING_MODE" <<'PY'
import base64, datetime, json, os, sys
run_dir, run_id, pad_mode = sys.argv[1:]
tmp = os.path.join(run_dir, "work")
art = os.path.join(run_dir, "artifacts")

s = json.load(open(f"{art}/settlement.json"))
s2 = json.load(open(f"{art}/settlement-replay.json"))
assert s == s2, "persistent ledger state mutated on idempotent replay"
assert len(s["links"]) == 5, f"want 5 relay link receipts (Entry FWD+REV, Middle FWD+REV, Exit REV), got {len(s['links'])}: {s}"
assert len(s["payout_by_sender"]) == 3, f"want all 3 relays paid, got {s['payout_by_sender']}"
assert s["total_bytes"] > 0 and s["total_amount"] == s["total_bytes"] * 3, f"expected Grant-locked price=3: {s}"
for gh, st in s["links"].items():
    assert st["grant_hash"] == gh and st["price_per_byte"] == 3 and st["byte_unit"] == "onion_cell_wire_bytes", st

cli_pub_hex = base64.b64decode(json.load(open(f"{tmp}/pub-client-1.json"))["pub"]).hex()
raw_settle = open(f"{art}/settlement.json").read()
assert cli_pub_hex not in raw_settle, "settlement leaked client X25519 pub"

fwd_cids = {v["circ_id"] for v in s["links"].values() if v["direction"] == "FORWARD"}
rev_cids = {v["circ_id"] for v in s["links"].values() if v["direction"] == "REVERSE"}
assert len(fwd_cids) == 2, f"forward links must have distinct hop-local CircIDs: {fwd_cids}"
assert len(rev_cids) == 3, f"reverse links must have distinct hop-local CircIDs: {rev_cids}"
cli_rcpts = json.load(open(f"{art}/receipts-client.json"))
assert len(cli_rcpts) == 1 and cli_rcpts[0]["cum_bytes"] > 0, cli_rcpts
assert cli_rcpts[0]["circ_id"] not in fwd_cids, "client Link-0 CircID collided with inter-relay CircID"

report = {
    "run_id": run_id,
    "run_dir": run_dir,
    "profile": "onion-local",
    "test_category": "tun-3hop-onion-local",
    "padding_mode": pad_mode,
    "passed": True,
    "finished_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "metrics": {
        "links_settled": len(s["links"]),
        "relays_paid": len(s["payout_by_sender"]),
        "total_wire_bytes": s["total_bytes"],
        "byte_unit": "onion_cell_wire_bytes",
        "total_amount": s["total_amount"],
    },
}
with open(os.path.join(run_dir, "report.json"), "w", encoding="utf-8") as f:
    json.dump(report, f, indent=2)
    f.write("\n")

print(f"Stage A-C Grant-priced persistent settlement verified: run_id={run_id} links={len(s['links'])} relays_paid={len(s['payout_by_sender'])} total_bytes={s['total_bytes']} total_amount={s['total_amount']} (grant_price=3) scope={s['scope']!r}")
PY

echo "OK: Full Stage P1 + P2 + P3 + P4 E2E passed (run_id=$RUN_ID, padding=$PADDING_MODE, report=$REPORT_FILE)"
