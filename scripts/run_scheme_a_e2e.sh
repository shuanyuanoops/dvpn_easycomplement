#!/usr/bin/env bash
set -euo pipefail

# Full Scheme A End-to-End Verification (real Linux netns + TUN + TLS 1.3 ECH + 3-hop PFS Onion + escrowd):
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
SCRIPT_TAG="run_scheme_a_e2e.sh"

CLEAN_RUN_ID=""
CLEAN_YES=0
PADDING_MODE="${PADDING_MODE:-fixed}"

usage() {
  cat <<'EOF'
Usage: bash scripts/run_scheme_a_e2e.sh [options]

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

# Clear ambient proxy env vars so local loopback/netns HTTP is never hijacked.
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY
export NO_PROXY="*"

# Preflight checks BEFORE entering unshare or building anything.
for tool in go python3 ip nsenter curl unshare; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "FAIL: missing required dependency: $tool" >&2
    exit 1
  fi
done
if [[ ! -c /dev/net/tun ]]; then
  echo "FAIL: /dev/net/tun is unavailable (real Linux TUN device required for 3-hop Scheme A E2E)" >&2
  exit 1
fi
if [[ "$PADDING_MODE" != "fixed" && "$PADDING_MODE" != "probabilistic" ]]; then
  echo "FAIL: unsupported PADDING_MODE=$PADDING_MODE (want fixed or probabilistic)" >&2
  exit 2
fi

if [[ "${DVPN_SCHEMEA:-}" != "1" ]]; then
  if ! unshare -Urnm true 2>/dev/null; then
    echo "FAIL: unshare -Urnm failed (Linux user/network namespace permission required)" >&2
    exit 1
  fi
  exec unshare -Urnm env DVPN_SCHEMEA=1 PADDING_MODE="$PADDING_MODE" DVPN_LAB_ROOT="$RUN_ROOT" bash "$0" "${ORIG_ARGS[@]}"
fi

cd "$ROOT"
umask 0077

RUN_BASE="scheme-a-$(date -u +%Y%m%dT%H%M%SZ)-$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
RUN_ROOT_REAL="$(python3 -c 'import os,sys; print(os.path.realpath(os.path.abspath(sys.argv[1])))' "$RUN_ROOT")"
mkdir -p "$RUN_ROOT_REAL"
# Keep the atomic mktemp -d directory directly (never mv -n into a pre-existing directory).
RUN_DIR="$(mktemp -d "${RUN_ROOT_REAL}/dvpn-lab-${RUN_BASE}.XXXXXX")"
RUN_ID="$(basename "$RUN_DIR" | sed 's/^dvpn-lab-//')"
chmod 0700 "$RUN_DIR"

BIN_DIR="$RUN_DIR/bin"
KEYS_DIR="$RUN_DIR/keys"
LOGS_DIR="$RUN_DIR/logs"
ARTIFACTS_DIR="$RUN_DIR/artifacts"
TMP="$RUN_DIR/work"
MANIFEST_FILE="$RUN_DIR/manifest.json"
REPORT_FILE="$RUN_DIR/report.json"

mkdir -p "$BIN_DIR" "$KEYS_DIR" "$LOGS_DIR" "$ARTIFACTS_DIR" "$TMP"
chmod 0700 "$KEYS_DIR" "$TMP"

cat > "$RUN_DIR/$MARKER_NAME" <<EOF
magic=${MARKER_MAGIC}
run_id=${RUN_ID}
script=${SCRIPT_TAG}
created_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF
chmod 0600 "$RUN_DIR/$MARKER_NAME"

# Port table (verified free inside netns before launching).
ESCROW_PORT=17610
DHT_PORTS=(19601 19602 19603)
DKG_PORTS=(17650 17651 17652)
AS_PORTS=(17680 17681 17682)
RELAY_PORTS=(18401 18402 18403)
GATE_PORT=17643
HTTP_PORT=18981

check_tcp_free() {
  local port="$1"
  python3 - "$port" <<'PY'
import socket, sys
p = int(sys.argv[1])
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    if s.connect_ex(("127.0.0.1", p)) == 0:
        sys.stderr.write(f"FAIL: TCP port 127.0.0.1:{p} is already in use\n")
        sys.exit(1)
PY
}
for p in "$ESCROW_PORT" "${DKG_PORTS[@]}" "${AS_PORTS[@]}" "$GATE_PORT" "$HTTP_PORT"; do
  check_tcp_free "$p"
done

PIDS=()
PID_NAMES=()
register_pid() {
  PIDS+=("$1")
  PID_NAMES+=("$2")
}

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
  # Stop ONLY processes started by this run, in reverse startup order.
  local idx
  for (( idx=${#PIDS[@]}-1; idx>=0; idx-- )); do
    stop_pid "${PIDS[$idx]}" 30
  done
  ip link del veth-sa-host 2>/dev/null || true
  if [[ "$rc" -ne 0 && ! -s "$REPORT_FILE" ]]; then
    python3 - "$REPORT_FILE" "$RUN_ID" "$RUN_DIR" "$PADDING_MODE" "$rc" <<'PY'
import datetime, json, sys
out, rid, rdir, pad, rc = sys.argv[1:]
rep = {
    "run_id": rid,
    "run_dir": rdir,
    "profile": "scheme-a-local",
    "test_category": "tun-3hop-scheme-a-local",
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

python3 - "$MANIFEST_FILE" "$RUN_ID" "$RUN_DIR" "$PADDING_MODE" "$ESCROW_PORT" "$GATE_PORT" "$HTTP_PORT" <<'PY'
import datetime, json, os, sys
out, rid, rdir, pad, ep, gp, hp = sys.argv[1:]
m = {
    "schema": "dvpn-lab-manifest/v1",
    "run_id": rid,
    "script": "run_scheme_a_e2e.sh",
    "profile": "scheme-a-local",
    "test_category": "tun-3hop-scheme-a-local",
    "padding_mode": pad,
    "run_dir": rdir,
    "created_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "ports": {
        "escrowd": int(ep),
        "matrixgate": int(gp),
        "http_target": int(hp),
        "dht": [19601, 19602, 19603],
        "dkgd": [17650, 17651, 17652],
        "asnode": [17680, 17681, 17682],
        "relays": [18401, 18402, 18403],
    },
}
with open(out, "w", encoding="utf-8") as f:
    json.dump(m, f, indent=2)
    f.write("\n")
os.chmod(out, 0o600)
PY

echo "== Run ID: $RUN_ID (dir=$RUN_DIR, padding=$PADDING_MODE) =="
echo "== build Scheme A binaries into isolated $BIN_DIR =="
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
  go build -o "$BIN_DIR/escrowd" ./cmd/escrowd
)

echo '== virtual CA =='
"$BIN_DIR/vca" init -out "$TMP/vca" >/dev/null
LEAF_SHA=$("$BIN_DIR/vca" issue -ca "$TMP/vca" -name dvpn.local -out "$TMP/vca" | sed -n 's/.*leaf sha256: //p')
[[ -n "$LEAF_SHA" ]] || { echo 'missing leaf pin'; exit 1; }

echo '== client netns =='
ip link set lo up
unshare -n sleep 300 &
C_NS=$!
register_pid "$C_NS" "client-netns"
sleep .3
ip link del veth-sa-host 2>/dev/null || true
ip link add veth-sa-host type veth peer name veth-sa-cli
ip link set veth-sa-cli netns "$C_NS"
ip addr add 10.202.0.1/24 dev veth-sa-host
ip link set veth-sa-host up
nsenter -t "$C_NS" -n ip link set lo up
nsenter -t "$C_NS" -n ip addr add 10.202.0.2/24 dev veth-sa-cli
nsenter -t "$C_NS" -n ip link set veth-sa-cli up

echo '== Phase 1: start Scheme A escrowd (external -key-dir + VVA auth boundaries) & mint 10 RFC 9474 blind vouchers offline =='
ESCROW_URL="http://127.0.0.1:${ESCROW_PORT}"
VVA_ADMIN_TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
VVA_USER_TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
DVPN_VVA_ADMIN_TOKEN="$VVA_ADMIN_TOKEN" \
DVPN_VVA_USER_TOKEN="$VVA_USER_TOKEN" \
  "$BIN_DIR/escrowd" -listen "127.0.0.1:${ESCROW_PORT}" -state "$TMP/escrow-state.json" -key-dir "$KEYS_DIR/escrow-keys" \
  -denomination 60000 -key-ttl 1h -grace 1s -pub-out "$TMP/escrow.pub" \
  > "$LOGS_DIR/escrowd.log" 2>&1 &
ESCROW_PID=$!
register_pid "$ESCROW_PID" "escrowd"
for _ in $(seq 1 30); do
  grep -q 'escrowd listening on' "$LOGS_DIR/escrowd.log" && [[ -s "$TMP/escrow.pub" ]] && break
  sleep .1
done
cat "$LOGS_DIR/escrowd.log"
ESCROW_PUB=$(tr -d ' \n\r' < "$TMP/escrow.pub")
[[ -n "$ESCROW_PUB" ]] || { echo 'FAIL: missing escrow pub'; exit 1; }

# Verify D-7 API boundaries before minting:
UNAUTH_DEP_CODE=$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{"account":"alice","amount":1}' "$ESCROW_URL/v1/credits/deposit")
[[ "$UNAUTH_DEP_CODE" == "401" ]] || { echo "FAIL: unauthenticated deposit expected 401, got $UNAUTH_DEP_CODE"; exit 1; }
UNAUTH_ADM_CODE=$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' "$ESCROW_URL/v1/admin/status")
[[ "$UNAUTH_ADM_CODE" == "401" ]] || { echo "FAIL: unauthenticated admin status expected 401, got $UNAUTH_ADM_CODE"; exit 1; }

DVPN_VVA_USER_TOKEN="$VVA_USER_TOKEN" \
  "$BIN_DIR/matrixlab" buy-vouchers -escrow "$ESCROW_URL" -account alice -deposit 600000 -count 10 -out "$KEYS_DIR/wallet-alice.json"

echo '== DHT + 2-of-3 network DKG + authenticated asnodes =='
"$BIN_DIR/dhtnode" -addr 127.0.0.1:19601 > "$LOGS_DIR/dht-1.log" 2>&1 & register_pid "$!" "dht-1"
sleep .2
"$BIN_DIR/dhtnode" -addr 127.0.0.1:19602 -join 127.0.0.1:19601 > "$LOGS_DIR/dht-2.log" 2>&1 & register_pid "$!" "dht-2"
sleep .2
"$BIN_DIR/dhtnode" -addr 127.0.0.1:19603 -join 127.0.0.1:19601 > "$LOGS_DIR/dht-3.log" 2>&1 & register_pid "$!" "dht-3"
sleep .4

for i in 0 1 2; do
  "$BIN_DIR/dkgd" -index "$i" -listen "127.0.0.1:1765$i" -data "$TMP/dkgd/as$i" > "$LOGS_DIR/dkgd-$i.log" 2>&1 & register_pid "$!" "dkgd-$i"
done
sleep .5
"$BIN_DIR/dkgctl" manifest -nodes "0=http://127.0.0.1:17650,1=http://127.0.0.1:17651,2=http://127.0.0.1:17652" \
  -threshold 2 -out "$TMP/dkg-manifest.json" >/dev/null
DKG_OUT=$("$BIN_DIR/dkgctl" run -manifest "$TMP/dkg-manifest.json" -out "$TMP/dkg-report.json" 2>&1) || { echo "$DKG_OUT"; exit 1; }
DKG_SESSION=$(sed -n 's/.*session=\([0-9a-f]*\).*/\1/p' <<<"$DKG_OUT" | head -1)
"$BIN_DIR/dkgexport" -data "$TMP/dkgd" -session "$DKG_SESSION" -out "$TMP" >/dev/null

AS_TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
for i in 0 1 2; do
  "$BIN_DIR/asnode" -share "$TMP/as-shares/as$i-share.json" -dkg "$TMP/dkg.json" -listen "127.0.0.1:1768$i" \
    -auth-token "$AS_TOKEN" -require-shuffle > "$LOGS_DIR/as$i.log" 2>&1 & register_pid "$!" "as$i"
done
sleep .4

echo '== Stage P1: private init, signed directory & cascaded shuffle =='
"$BIN_DIR/matrixlab" init -private -label relay-1 -kind relay -ip 10.202.0.1:18401 -tun-ip 10.97.0.1/24 -as AS1 -operator-id op-1 -tier standard -stake 2000 -out "$TMP" >/dev/null
"$BIN_DIR/matrixlab" init -private -label relay-2 -kind relay -ip 10.202.0.1:18402 -tun-ip 10.97.0.1/24 -as AS2 -operator-id op-2 -tier standard -stake 2000 -out "$TMP" >/dev/null
"$BIN_DIR/matrixlab" init -private -label relay-3 -kind relay -ip 10.202.0.1:18403 -tun-ip 10.97.0.1/24 -as AS3 -operator-id op-3 -tier high_assurance -stake 3000 -out "$TMP" >/dev/null
"$BIN_DIR/matrixlab" init -private -label client-1 -kind client -ip 10.97.0.2 -tun-ip 10.97.0.2/24 -dht 127.0.0.1:19601 -dkg "$TMP/dkg.json" -out "$TMP" >/dev/null
"$BIN_DIR/matrixlab" init -private -label client-2 -kind client -ip 10.97.0.3 -tun-ip 10.97.0.3/24 -dht 127.0.0.1:19601 -dkg "$TMP/dkg.json" -out "$TMP" >/dev/null

"$BIN_DIR/matrixlab" sign-directory -dir "$TMP" -dkg "$TMP/dkg.json" \
  -as0 http://127.0.0.1:17680 -as1 http://127.0.0.1:17681 -as-token "$AS_TOKEN" \
  -epoch 1 -ttl 30m -dht 127.0.0.1:19601 -out "$TMP/directory.json"
"$BIN_DIR/matrixlab" assign-private -dir "$TMP" -dkg "$TMP/dkg.json" -directory "$TMP/directory.json" \
  -dht 127.0.0.1:19601 -as0 http://127.0.0.1:17680 -as1 http://127.0.0.1:17681 -as-token "$AS_TOKEN"
[[ ! -e "$TMP/matrix.json" ]] || { echo 'FAIL: plaintext matrix.json must not exist'; exit 1; }
"$BIN_DIR/matrixlab" fetch-route -priv "$TMP/priv-client-1.json" -dkg "$TMP/dkg.json" \
  -dht 127.0.0.1:19601 -out "$TMP/route-client-1.json"

ENTRY_ADDR=$(python3 -c "import json; print(json.load(open('$TMP/route-client-1.json'))['hops'][0]['addr'])")

echo '== Phase 2: start 3 generic onion-relays enforcing -require-escrow =='
RELAY_PIDS=()
for r in relay-1 relay-2 relay-3; do
  "$BIN_DIR/matrixlab" onion-relay -priv "$TMP/priv-$r.json" -dkg "$TMP/dkg.json" \
    -tun -tun-name dvpn-sa -tun-ip 10.97.0.1/24 -mtu 800 -padding-mode "$PADDING_MODE" -frame 1200 \
    -replay-log "$TMP/$r-replay.jsonl" \
    -meter -directory "$TMP/directory.json" -meter-price 3 -meter-ack-interval 2400 \
    -require-escrow -escrow-url "$ESCROW_URL" -escrow-pub "$ESCROW_PUB" \
    -grants-out "$ARTIFACTS_DIR/grants-$r.json" -receipts-out "$ARTIFACTS_DIR/receipts-$r.json" -receipt-wal "$ARTIFACTS_DIR/receipts-$r.wal.jsonl" \
    > "$LOGS_DIR/$r.log" 2>&1 &
  rp=$!
  RELAY_PIDS+=("$rp")
  register_pid "$rp" "$r"
done
sleep .4

GATE_FRAMING=fixed
if [[ "$PADDING_MODE" == "probabilistic" ]]; then
  GATE_FRAMING=length
fi
ECH="$TMP/ech.bin"
"$BIN_DIR/matrixgate" -listen "10.202.0.1:${GATE_PORT}" -entry "$ENTRY_ADDR" -frame 1200 -framing "$GATE_FRAMING" -max-frame 1200 \
  -cert "$TMP/vca/leaf.pem" -key "$TMP/vca/leaf-key.pem" \
  -tls-name dvpn.local -ech -ech-out "$ECH" > "$LOGS_DIR/matrixgate.log" 2>&1 &
GATE_PID=$!
register_pid "$GATE_PID" "matrixgate"
for _ in $(seq 1 20); do
  grep -q 'matrixgate listening on' "$LOGS_DIR/matrixgate.log" && [[ -s "$ECH" ]] && break
  sleep .1
done

echo '== Client dials 3-hop onion using ONLY offline blind-voucher wallet (zero client->escrow calls!) =='
nsenter -t "$C_NS" -n "$BIN_DIR/matrixlab" onion-client \
  -route "$TMP/route-client-1.json" -tun dvpn0 -tun-ip 10.97.0.2/24 -mtu 800 \
  -tls -gateway "10.202.0.1:${GATE_PORT}" -tls-name dvpn.local -pin "$LEAF_SHA" -ech-config "$ECH" \
  -padding-mode "$PADDING_MODE" -frame 1200 \
  -meter -require-escrow -auto-renew -vouchers "$KEYS_DIR/wallet-alice.json" -journal "$KEYS_DIR/journal-alice.json" \
  -meter-max-bytes 9600 -meter-price 3 -meter-grant-ttl 4s -meter-ack-interval 2400 \
  -funded-grants-out "$KEYS_DIR/funded-grants.json" \
  -grants-out "$ARTIFACTS_DIR/grants-client.json" -receipts-out "$ARTIFACTS_DIR/receipts-client.json" -receipt-wal "$ARTIFACTS_DIR/receipts-client.wal.jsonl" \
  > "$LOGS_DIR/client.log" 2>&1 &
CLI_PID=$!
register_pid "$CLI_PID" "onion-client"

for _ in $(seq 1 35); do
  grep -q 'TUN dvpn0 ready' "$LOGS_DIR/client.log" && break
  sleep .1
done
grep -q '3-hop PFS circuit established' "$LOGS_DIR/client.log" || { echo 'FAIL: Scheme A dial failed'; cat "$LOGS_DIR/client.log"; for r in relay-1 relay-2 relay-3; do echo "--- $r ---"; cat "$LOGS_DIR/$r.log"; done; exit 1; }
cat "$LOGS_DIR/client.log"

echo '== HTTP multi-KB transfer over Scheme A Escrow-backed 3-hop onion tunnel (triggers live AutoRenew!) =='
python3 - "$HTTP_PORT" <<'PY' > "$LOGS_DIR/http.log" 2>&1 &
import http.server, socketserver, sys
port = int(sys.argv[1])
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"SCHEME-A-BLIND-VOUCHER-ESCROW-OK:" + (b"0123456789abcdef" * 400) + b"\n"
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
register_pid "$HTTP_PID" "http-target"
sleep .3

nsenter -t "$C_NS" -n ping -c 1 -W 1 10.97.0.1 >/dev/null 2>&1 || true
sleep .3
BODY=$(nsenter -t "$C_NS" -n curl --noproxy '*' -sS --max-time 10 "http://10.97.0.1:${HTTP_PORT}/")
BODY_LEN=${#BODY}
echo "HTTP response prefix=${BODY:0:32} len=$BODY_LEN"
[[ "${BODY:0:33}" == "SCHEME-A-BLIND-VOUCHER-ESCROW-OK:" && "$BODY_LEN" -eq 6433 ]] || { echo "FAIL: unexpected HTTP body len=$BODY_LEN"; exit 1; }

# Flush receipts cleanly and stop client + relays (keep escrowd alive for settlement + refund!).
stop_pid "$CLI_PID" 40
for rp in "${RELAY_PIDS[@]}"; do
  stop_pid "$rp" 40
done
stop_pid "$HTTP_PID" 20
stop_pid "$GATE_PID" 20

for r in relay-1 relay-2 relay-3; do
  cat "$LOGS_DIR/$r.log"
  grep -q 'dropped_auth=0' "$LOGS_DIR/$r.log" || { echo "FAIL: $r had non-zero dropped_auth"; exit 1; }
done

echo '== Phase 3: Escrow-backed settlement (run TWICE to prove idempotency & locked price=3) =='
S1=$(DVPN_VVA_ADMIN_TOKEN="$VVA_ADMIN_TOKEN" "$BIN_DIR/matrixlab" settle-escrow -escrow "$ESCROW_URL" -receipts "$ARTIFACTS_DIR/receipts-relay-*.json" -out "$ARTIFACTS_DIR/escrow-settled.json")
echo "$S1"
S2=$(DVPN_VVA_ADMIN_TOKEN="$VVA_ADMIN_TOKEN" "$BIN_DIR/matrixlab" settle-escrow -escrow "$ESCROW_URL" -receipts "$ARTIFACTS_DIR/receipts-relay-*.json" -out "$ARTIFACTS_DIR/escrow-settled-replay.json")
echo "$S2"
grep -q 'receipts_new=0' <<<"$S2" && grep -q 'delta_bytes=0 delta_amount=0' <<<"$S2" || { echo "FAIL: Escrow replay not idempotent: $S2"; exit 1; }

echo '== Phase 4: reconcile any in-flight renewal journal, wait for Grant expiry (4s) + grace (1s) and reclaim unused Grant balance =='
"$BIN_DIR/matrixlab" recover-wallet -escrow "$ESCROW_URL" -journal "$KEYS_DIR/journal-alice.json" -wallet "$KEYS_DIR/wallet-alice.json" -funded-grants-out "$KEYS_DIR/funded-grants.json"
sleep 5.5
DVPN_VVA_ADMIN_TOKEN="$VVA_ADMIN_TOKEN" "$BIN_DIR/matrixlab" refund-escrow -escrow "$ESCROW_URL" -funded-grants "$KEYS_DIR/funded-grants.json" -dest alice-refund -out "$ARTIFACTS_DIR/escrow-final.json"

echo '== Phase 5: restart escrowd from persisted state + external key-dir & verify conservation + security + privacy invariants =='
stop_pid "$ESCROW_PID" 40
DVPN_VVA_ADMIN_TOKEN="$VVA_ADMIN_TOKEN" \
DVPN_VVA_USER_TOKEN="$VVA_USER_TOKEN" \
  "$BIN_DIR/escrowd" -listen "127.0.0.1:${ESCROW_PORT}" -state "$TMP/escrow-state.json" -key-dir "$KEYS_DIR/escrow-keys" \
  -grace 1s > "$LOGS_DIR/escrowd-restart.log" 2>&1 &
ESCROW_PID2=$!
register_pid "$ESCROW_PID2" "escrowd-restart"
for _ in $(seq 1 25); do
  grep -q 'escrowd listening on' "$LOGS_DIR/escrowd-restart.log" && break
  sleep .1
done
curl --noproxy '*' -sS "$ESCROW_URL/status" > "$ARTIFACTS_DIR/escrow-public-status.json"
curl --noproxy '*' -sS -H "Authorization: Bearer $VVA_ADMIN_TOKEN" "$ESCROW_URL/v1/admin/status" > "$ARTIFACTS_DIR/escrow-after-restart.json"

python3 - "$RUN_DIR" "$RUN_ID" "$PADDING_MODE" <<'PY'
import base64, datetime, glob, json, os, sys
run_dir, run_id, pad_mode = sys.argv[1:]
tmp = os.path.join(run_dir, "work")
keys_dir = os.path.join(run_dir, "keys")
art = os.path.join(run_dir, "artifacts")

st1 = json.load(open(f"{art}/escrow-settled.json"))
st2 = json.load(open(f"{art}/escrow-settled-replay.json"))
final = json.load(open(f"{art}/escrow-final.json"))
restarted = json.load(open(f"{art}/escrow-after-restart.json"))

assert st1 == st2, "Escrow status mutated on idempotent settlement replay"
assert final == restarted, "Escrow status diverged across disk restart!"

c = restarted["conservation"]
assert c["conserved"] is True, f"conservation violated: {c}"
assert c["total_deposited"] == 600000, c
assert c["funded_grants"] > 5, f"expected live AutoRenew to fund > 5 Grants during multi-KB HTTP transfer, got {c}"
assert c["spent_nullifiers"] == c["funded_grants"], c
assert c["grant_locked_total"] == 0, c
assert len(restarted["relay_balances"]) == 3, f"expected all 3 relays paid: {restarted['relay_balances']}"
paid_bytes = restarted["total_paid_bytes"]
paid_amt = restarted["total_paid_amount"]
assert paid_bytes > 0 and paid_amt == paid_bytes * 3, f"expected price=3: bytes={paid_bytes} amt={paid_amt}"
assert c["relay_balance_total"] == paid_amt, c
assert restarted["account_balances"].get("alice", 0) == 0, restarted["account_balances"]
expected_refund = c["funded_grants"] * 60000 - paid_amt
assert restarted["account_balances"].get("alice-refund", 0) == expected_refund, (restarted["account_balances"], expected_refund)
assert c["issuer_reserve"] == (10 - c["funded_grants"]) * 60000, c

# Security & crash-journal audit (D-5, D-7):
pub_st = json.load(open(f"{art}/escrow-public-status.json"))
assert "account_balances" not in pub_st and "relay_balances" not in pub_st, f"public /status leaked balances: {pub_st.keys()}"
escrow_state_obj = json.load(open(f"{tmp}/escrow-state.json"))
assert not escrow_state_obj.get("escrow_priv"), "escrow-state.json must not contain escrow_priv when -key-dir is enabled"
for kid, ks in escrow_state_obj.get("key_sets", {}).items():
    assert not ks.get("key_set", {}).get("priv_der"), f"escrow-state.json leaked RSA priv_der for {kid}"
journal_obj = json.load(open(f"{keys_dir}/journal-alice.json"))
j_entries = journal_obj.get("entries", {})
confirmed_j = [e for e in j_entries.values() if e["status"] == "CONFIRMED"]
pending_j = [e for e in j_entries.values() if e["status"] == "PENDING"]
assert len(pending_j) == 0, f"unexpected PENDING journal entries after recover-wallet: {pending_j}"
assert len(confirmed_j) == c["funded_grants"], f"confirmed journal count {len(confirmed_j)} != funded_grants {c['funded_grants']}"
wal_lines = 0
for wpath in glob.glob(f"{art}/receipts-*.wal.jsonl"):
    for line in open(wpath):
        if line.strip():
            obj = json.loads(line)
            assert obj.get("grant_hash") and obj.get("sender_sig") and obj.get("receiver_sig"), f"invalid WAL line in {wpath}"
            wal_lines += 1
assert wal_lines >= 6, f"expected >=6 dual-signed WAL JSONL lines across relays+client, got {wal_lines}"

# Privacy audit:
cli_pub_hex = base64.b64decode(json.load(open(f"{tmp}/pub-client-1.json"))["pub"]).hex()
escrow_state_raw = open(f"{tmp}/escrow-state.json").read()
assert cli_pub_hex not in escrow_state_raw, "escrow state leaked client X25519 pub"
for path in glob.glob(f"{art}/receipts-relay-*.json") + glob.glob(f"{art}/grants-relay-*.json"):
    raw = open(path).read()
    assert cli_pub_hex not in raw, f"{path} leaked client X25519 pub"
    assert "alice" not in raw, f"{path} leaked buyer account name"

report = {
    "run_id": run_id,
    "run_dir": run_dir,
    "profile": "scheme-a-local",
    "test_category": "tun-3hop-scheme-a-local",
    "ledger_mode": "local-go-json",
    "padding_mode": pad_mode,
    "passed": True,
    "finished_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "metrics": {
        "total_deposited": c["total_deposited"],
        "funded_grants": c["funded_grants"],
        "relays_paid": len(restarted["relay_balances"]),
        "paid_wire_bytes": paid_bytes,
        "byte_unit": "onion_cell_wire_bytes",
        "paid_amount": paid_amt,
        "refunded_amount": expected_refund,
        "unused_voucher_reserve": c["issuer_reserve"],
        "wal_receipt_lines": wal_lines,
        "conserved": c["conserved"],
    },
}
report_path = os.path.join(run_dir, "report.json")
with open(report_path, "w", encoding="utf-8") as f:
    json.dump(report, f, indent=2)
    f.write("\n")

print(f"OK Scheme A E2E verified: run_id={run_id} deposited=600000 funded_grants={c['funded_grants']} (auto-renewed!) relays_paid=3 paid_bytes={paid_bytes} paid_amount={paid_amt} refunded={expected_refund} unused_voucher_reserve={c['issuer_reserve']} conserved=True")
PY

echo "OK: Full Scheme A E2E passed (run_id=$RUN_ID, padding=$PADDING_MODE, report=$REPORT_FILE)"
