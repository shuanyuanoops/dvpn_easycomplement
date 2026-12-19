#!/usr/bin/env bash
set -euo pipefail

# Local Anvil + DVPNVoucherTreasury + EVM escrowd one-click development runner.
#
# Local development ONLY (Chain ID 31337):
#   - Uses Anvil's well-known deterministic test accounts (zero real ETH, zero external RPC).
#   - Never writes private keys into env.sh or into the Git repository.
#   - Protects arbitrary directories from accidental deletion via an explicit marker file.

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="$HOME/.foundry/bin:$PATH"
umask 0077

# Clear proxy env vars so local 127.0.0.1 RPC / HTTP traffic is never hijacked.
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY
export NO_PROXY="*"

MARKER_NAME=".dvpn-dev-evm-local-marker"
MARKER_MAGIC="dvpn-sim:dev_evm_local:v1"

ANVIL_PORT="${ANVIL_PORT:-18545}"
ESCROW_PORT="${ESCROW_PORT:-17600}"
STATE_DIR="${DEV_STATE_DIR:-/tmp/dvpn-dev-evm}"
KEEP_STATE=0
SEED_ALICE="${SEED_ALICE:-0}"
GRACE_SEC="${SETTLEMENT_GRACE_SEC:-60}"
DENOMINATION="${VOUCHER_DENOMINATION:-60000}"
KEY_TTL="${VOUCHER_KEY_TTL:-24h}"
ADMIN_TOKEN="${DVPN_VVA_ADMIN_TOKEN:-dev-local-admin-token}"
USER_TOKEN="${DVPN_VVA_USER_TOKEN:-dev-local-user-token}"

usage() {
  cat <<'EOF'
Usage: bash scripts/dev_evm_local.sh [options]

Starts a complete local EVM development environment:
  Anvil (chain_id=31337) + DVPNVoucherTreasury + escrowd (EVM mode)

Options:
  --anvil-port <port>     Anvil JSON-RPC port (default: 18545, env: ANVIL_PORT)
  --escrow-port <port>    escrowd HTTP port (default: 17600, env: ESCROW_PORT)
  --state-dir <dir>       Runtime state/keys/logs directory outside repo (default: /tmp/dvpn-dev-evm)
  --keep-state            Persist & reload Anvil chain state (--state) plus keys/data/manifest
  --seed-alice <amount>   Deposit initial test credits to Alice via Admin API after ready (default: 0)
  --grace <seconds>       Contract settlementGrace in seconds on fresh deploy (default: 60)
  --denomination <units>  Initial blind-voucher denomination on fresh bootstrap (default: 60000)
  -h, --help              Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --anvil-port)   ANVIL_PORT="${2:?missing value for --anvil-port}"; shift 2 ;;
    --escrow-port)  ESCROW_PORT="${2:?missing value for --escrow-port}"; shift 2 ;;
    --state-dir)    STATE_DIR="${2:?missing value for --state-dir}"; shift 2 ;;
    --keep-state)   KEEP_STATE=1; shift ;;
    --seed-alice)   SEED_ALICE="${2:?missing value for --seed-alice}"; shift 2 ;;
    --grace)        GRACE_SEC="${2:?missing value for --grace}"; shift 2 ;;
    --denomination) DENOMINATION="${2:?missing value for --denomination}"; shift 2 ;;
    -h|--help)      usage; exit 0 ;;
    *)              echo "FAIL: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

for num_var in ANVIL_PORT ESCROW_PORT SEED_ALICE GRACE_SEC DENOMINATION; do
  val="${!num_var}"
  if ! [[ "$val" =~ ^[0-9]+$ ]]; then
    echo "FAIL: $num_var must be a non-negative integer, got: $val" >&2
    exit 2
  fi
done
if (( ANVIL_PORT == ESCROW_PORT )); then
  echo "FAIL: --anvil-port and --escrow-port must be different ($ANVIL_PORT)" >&2
  exit 2
fi

for bin in anvil forge cast go python3 curl; do
  command -v "$bin" >/dev/null 2>&1 || { echo "FAIL: missing required tool: $bin" >&2; exit 1; }
done

# Resolve canonical STATE_DIR and refuse dangerous paths or paths inside the Git repo.
STATE_DIR="$(python3 -c 'import os, sys; print(os.path.realpath(os.path.abspath(sys.argv[1])))' "$STATE_DIR")"
ROOT_REAL="$(python3 -c 'import os, sys; print(os.path.realpath(os.path.abspath(sys.argv[1])))' "$ROOT")"
HOME_REAL="$(python3 -c 'import os, sys; print(os.path.realpath(os.path.abspath(sys.argv[1])))' "$HOME")"

case "$STATE_DIR" in
  ""|"/"|"/tmp"|"/var"|"/etc"|"/usr"|"/bin"|"/opt"|"$HOME_REAL"|"$ROOT_REAL")
    echo "FAIL: refusing unsafe --state-dir: $STATE_DIR" >&2
    exit 1
    ;;
esac
if [[ "$STATE_DIR" == "$ROOT_REAL/"* ]]; then
  echo "FAIL: refusing --state-dir inside Git repository ($STATE_DIR); pick a path outside $ROOT_REAL (e.g. /tmp/dvpn-dev-evm)" >&2
  exit 1
fi

check_port_free() {
  local port="$1"
  local label="$2"
  python3 - "$port" "$label" <<'PY'
import socket, sys
port, label = int(sys.argv[1]), sys.argv[2]
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    if s.connect_ex(("127.0.0.1", port)) == 0:
        sys.stderr.write(f"FAIL: port 127.0.0.1:{port} ({label}) is already in use\n")
        sys.exit(1)
PY
}

check_port_free "$ANVIL_PORT" "Anvil"
check_port_free "$ESCROW_PORT" "escrowd"

has_valid_marker() {
  local mf="$STATE_DIR/$MARKER_NAME"
  [[ -f "$mf" ]] && [[ "$(cat "$mf" 2>/dev/null || true)" == "$MARKER_MAGIC" ]]
}

dir_is_empty() {
  [[ -d "$STATE_DIR" ]] && [[ -z "$(ls -A "$STATE_DIR" 2>/dev/null || true)" ]]
}

ANVIL_STATE_FILE="$STATE_DIR/anvil-state.json"
MANIFEST_FILE="$STATE_DIR/deployment-manifest.json"
KEYS_DIR="$STATE_DIR/keys"
DATA_DIR="$STATE_DIR/data"
BIN_DIR="$STATE_DIR/bin"
ENV_FILE="$STATE_DIR/env.sh"
ANVIL_LOG="$STATE_DIR/anvil.log"
ESCROW_LOG="$STATE_DIR/escrowd.log"
PUB_OUT="$STATE_DIR/escrowd.pub"

RESUMING_STATE=0

if (( KEEP_STATE == 1 )); then
  if [[ -e "$STATE_DIR" ]]; then
    if [[ ! -d "$STATE_DIR" ]]; then
      echo "FAIL: --state-dir exists and is not a directory: $STATE_DIR" >&2
      exit 1
    fi
    if dir_is_empty; then
      chmod 0700 "$STATE_DIR"
      printf '%s\n' "$MARKER_MAGIC" > "$STATE_DIR/$MARKER_NAME"
    else
      if ! has_valid_marker; then
        echo "FAIL: refusing to reuse unmarked non-empty directory: $STATE_DIR" >&2
        echo "      (Missing $MARKER_NAME; refusing to touch or overwrite unknown files.)" >&2
        exit 1
      fi
      # Check completeness of persisted state: either all 4 core artifacts exist (resume),
      # or none exist (fresh start inside prepared dir). Partial state MUST fail closed!
      present=()
      missing=()
      [[ -s "$ANVIL_STATE_FILE" ]] && present+=("anvil-state.json") || missing+=("anvil-state.json")
      [[ -s "$MANIFEST_FILE" ]] && present+=("deployment-manifest.json") || missing+=("deployment-manifest.json")
      [[ -d "$KEYS_DIR" ]] && present+=("keys/") || missing+=("keys/")
      [[ -d "$DATA_DIR" ]] && present+=("data/") || missing+=("data/")

      if (( ${#present[@]} == 4 )); then
        RESUMING_STATE=1
      elif (( ${#present[@]} == 0 )); then
        RESUMING_STATE=0
      else
        echo "FAIL: incomplete persisted state in $STATE_DIR; refusing to start or delete!" >&2
        echo "      present: ${present[*]}" >&2
        echo "      missing: ${missing[*]}" >&2
        echo "      Inspect the directory manually, or pass a fresh --state-dir." >&2
        exit 1
      fi
    fi
  else
    mkdir -p "$STATE_DIR"
    chmod 0700 "$STATE_DIR"
    printf '%s\n' "$MARKER_MAGIC" > "$STATE_DIR/$MARKER_NAME"
  fi
else
  # Fresh mode: ONLY clean known script-owned artifacts inside a marked directory.
  if [[ -e "$STATE_DIR" ]]; then
    if [[ ! -d "$STATE_DIR" ]]; then
      echo "FAIL: --state-dir exists and is not a directory: $STATE_DIR" >&2
      exit 1
    fi
    if ! dir_is_empty && ! has_valid_marker; then
      echo "FAIL: refusing to clean unmarked non-empty directory: $STATE_DIR" >&2
      echo "      (Missing $MARKER_NAME; refusing to delete unknown files.)" >&2
      exit 1
    fi
    # Remove ONLY known script-managed artifacts, never arbitrary files.
    rm -rf \
      "$KEYS_DIR" \
      "$DATA_DIR" \
      "$BIN_DIR" \
      "$ANVIL_STATE_FILE" \
      "$MANIFEST_FILE" \
      "$ENV_FILE" \
      "$ANVIL_LOG" \
      "$ESCROW_LOG" \
      "$PUB_OUT"
  else
    mkdir -p "$STATE_DIR"
  fi
  chmod 0700 "$STATE_DIR"
  printf '%s\n' "$MARKER_MAGIC" > "$STATE_DIR/$MARKER_NAME"
fi

mkdir -p "$KEYS_DIR" "$DATA_DIR" "$BIN_DIR"
chmod 0700 "$KEYS_DIR" "$DATA_DIR" "$BIN_DIR"

# Standard Anvil deterministic local-dev accounts (test-only keys, NEVER mainnet/testnet).
# Kept strictly inside process env, NEVER written into env.sh or repository files.
ADMIN_ADDR="0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
ADMIN_KEY="0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
VVA_ADDR="0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
VVA_KEY="0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
ALICE_ADDR="0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
REFUND_ADDR="0x90F79bf6EB2c4f870365E785982E1f101E93b906"

RPC_URL="http://127.0.0.1:${ANVIL_PORT}"
ESCROW_URL="http://127.0.0.1:${ESCROW_PORT}"

ANVIL_PID=""
ESCROW_PID=""
STOPPING=0

wait_pid_exit() {
  local pid="$1"
  local max_tenths="$2"
  local i=0
  while kill -0 "$pid" 2>/dev/null; do
    if (( i >= max_tenths )); then
      return 1
    fi
    sleep 0.1
    i=$((i + 1))
  done
  return 0
}

cleanup() {
  local rc="${1:-$?}"
  if (( STOPPING == 1 )); then
    return
  fi
  STOPPING=1
  trap - INT TERM EXIT

  echo ""
  echo "== Stopping local EVM dev environment =="
  if [[ -n "$ESCROW_PID" ]] && kill -0 "$ESCROW_PID" 2>/dev/null; then
    echo "Stopping escrowd (pid=$ESCROW_PID)..."
    kill -TERM "$ESCROW_PID" 2>/dev/null || true
    if ! wait_pid_exit "$ESCROW_PID" 50; then
      kill -KILL "$ESCROW_PID" 2>/dev/null || true
    fi
    wait "$ESCROW_PID" 2>/dev/null || true
  fi

  if [[ -n "$ANVIL_PID" ]] && kill -0 "$ANVIL_PID" 2>/dev/null; then
    echo "Stopping Anvil (pid=$ANVIL_PID)..."
    # Send SIGTERM so anvil --state cleanly flushes chain state to anvil-state.json before exit.
    kill -TERM "$ANVIL_PID" 2>/dev/null || true
    if ! wait_pid_exit "$ANVIL_PID" 100; then
      kill -KILL "$ANVIL_PID" 2>/dev/null || true
    fi
    wait "$ANVIL_PID" 2>/dev/null || true
  fi

  if (( KEEP_STATE == 1 )); then
    if [[ -s "$ANVIL_STATE_FILE" ]]; then
      echo "Saved Anvil chain state: $ANVIL_STATE_FILE"
    else
      echo "WARNING: Anvil state file missing or empty: $ANVIL_STATE_FILE" >&2
    fi
  fi
  echo "Stopped cleanly."
  exit "$rc"
}
trap 'cleanup 0' INT TERM
trap 'cleanup $?' EXIT

echo "== 1. Build escrowd binary =="
(cd "$ROOT" && umask 0022 && go build -o "$BIN_DIR/escrowd" ./cmd/escrowd)

echo "== 2. Start local Anvil (chain_id=31337, port=$ANVIL_PORT) =="
ANVIL_ARGS=(
  --host 127.0.0.1
  --port "$ANVIL_PORT"
  --chain-id 31337
  --preserve-historical-states
)
if (( KEEP_STATE == 1 )); then
  ANVIL_ARGS+=(--state "$ANVIL_STATE_FILE" --state-interval 2)
  if (( RESUMING_STATE == 1 )); then
    echo "Resuming Anvil chain state from $ANVIL_STATE_FILE"
  else
    echo "Persisting Anvil chain state to $ANVIL_STATE_FILE"
  fi
fi

anvil "${ANVIL_ARGS[@]}" > "$ANVIL_LOG" 2>&1 &
ANVIL_PID=$!

READY=0
for _ in $(seq 1 50); do
  if ! kill -0 "$ANVIL_PID" 2>/dev/null; then
    echo "FAIL: Anvil exited early; log:" >&2
    tail -n 30 "$ANVIL_LOG" >&2 || true
    exit 1
  fi
  if cast chain-id --rpc-url "$RPC_URL" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 0.1
done
if (( READY != 1 )); then
  echo "FAIL: Anvil did not become ready at $RPC_URL" >&2
  tail -n 30 "$ANVIL_LOG" >&2 || true
  exit 1
fi
CHAIN_ID="$(cast chain-id --rpc-url "$RPC_URL")"
if [[ "$CHAIN_ID" != "31337" ]]; then
  echo "FAIL: unexpected chain_id=$CHAIN_ID (want 31337)" >&2
  exit 1
fi
echo "Anvil ready: rpc=$RPC_URL chain_id=$CHAIN_ID"

if (( RESUMING_STATE == 1 )); then
  echo "== 3. Verify existing DVPNVoucherTreasury deployment from manifest =="
  readarray -t MANIFEST_INFO < <(python3 - "$MANIFEST_FILE" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    m = json.load(f)
for k in ("contract_address", "runtime_code_hash", "deploy_block", "scope", "admin", "vva"):
    v = m.get(k)
    if v in (None, ""):
        sys.stderr.write(f"FAIL: manifest missing required field: {k}\n")
        sys.exit(1)
    print(v)
PY
  )
  CONTRACT_ADDR="${MANIFEST_INFO[0]}"
  RUNTIME_CODE_HASH="${MANIFEST_INFO[1]}"
  DEPLOY_BLOCK="${MANIFEST_INFO[2]}"

  ONCHAIN_CODE="$(cast code "$CONTRACT_ADDR" --rpc-url "$RPC_URL")"
  if [[ -z "$ONCHAIN_CODE" || "$ONCHAIN_CODE" == "0x" ]]; then
    echo "FAIL: contract $CONTRACT_ADDR has no bytecode in reloaded Anvil state!" >&2
    echo "      Your anvil-state.json does not match deployment-manifest.json." >&2
    exit 1
  fi
  GOT_CODE_HASH="$(cast keccak "$ONCHAIN_CODE")"
  if [[ "${GOT_CODE_HASH,,}" != "${RUNTIME_CODE_HASH,,}" ]]; then
    echo "FAIL: on-chain code hash $GOT_CODE_HASH != manifest $RUNTIME_CODE_HASH" >&2
    exit 1
  fi
  echo "Verified existing contract: $CONTRACT_ADDR (deploy_block=$DEPLOY_BLOCK, code_hash=$RUNTIME_CODE_HASH)"
else
  echo "== 3. Deploy DVPNVoucherTreasury (grace=${GRACE_SEC}s) and write full manifest =="
  # Use forge create so we NEVER write into or clean contracts/broadcast/.
  CREATE_OUT="$(
    cd "$ROOT/contracts" && \
    forge create src/DVPNVoucherTreasury.sol:DVPNVoucherTreasury \
      --rpc-url "$RPC_URL" \
      --private-key "$ADMIN_KEY" \
      --broadcast \
      --json \
      --constructor-args "$ADMIN_ADDR" "$VVA_ADDR" "$GRACE_SEC" 2>&1
  )" || { echo "FAIL: forge create failed:" >&2; echo "$CREATE_OUT" >&2; exit 1; }

  readarray -t DEPLOY_OUT < <(python3 - "$CREATE_OUT" <<'PY'
import json, sys
text = sys.argv[1]
for line in reversed(text.splitlines()):
    line = line.strip()
    if not line.startswith("{"):
        continue
    try:
        obj = json.loads(line)
    except Exception:
        continue
    addr = obj.get("deployedTo")
    txh = obj.get("transactionHash")
    if addr and txh:
        print(addr)
        print(txh)
        sys.exit(0)
# Fallback: parse whole JSON block if pretty-printed
start = text.find("{")
if start >= 0:
    try:
        obj = json.loads(text[start:])
        addr = obj.get("deployedTo")
        txh = obj.get("transactionHash")
        if addr and txh:
            print(addr)
            print(txh)
            sys.exit(0)
    except Exception:
        pass
sys.stderr.write("FAIL: could not parse deployedTo/transactionHash from forge create output\n")
sys.exit(1)
PY
  )
  CONTRACT_ADDR="${DEPLOY_OUT[0]}"
  DEPLOY_TX_HASH="${DEPLOY_OUT[1]}"

  RCPT_JSON="$(cast receipt "$DEPLOY_TX_HASH" --rpc-url "$RPC_URL" --json)"
  readarray -t RCPT_INFO < <(python3 - "$RCPT_JSON" <<'PY'
import json, sys
r = json.loads(sys.argv[1])
bn = r.get("blockNumber")
bh = r.get("blockHash")
if isinstance(bn, str):
    bn = int(bn, 16) if bn.startswith("0x") else int(bn)
if bn is None or not bh:
    sys.stderr.write("FAIL: missing blockNumber/blockHash in deploy receipt\n")
    sys.exit(1)
print(bn)
print(bh)
PY
  )
  DEPLOY_BLOCK="${RCPT_INFO[0]}"
  DEPLOY_BLOCK_HASH="${RCPT_INFO[1]}"

  ONCHAIN_CODE="$(cast code "$CONTRACT_ADDR" --rpc-url "$RPC_URL")"
  RUNTIME_CODE_HASH="$(cast keccak "$ONCHAIN_CODE")"
  ONCHAIN_SCOPE="$(cast call "$CONTRACT_ADDR" "SCOPE()(string)" --rpc-url "$RPC_URL")"
  ONCHAIN_ADMIN="$(cast call "$CONTRACT_ADDR" "admin()(address)" --rpc-url "$RPC_URL")"
  ONCHAIN_VVA="$(cast call "$CONTRACT_ADDR" "vva()(address)" --rpc-url "$RPC_URL")"

  python3 - "$MANIFEST_FILE" \
    "$CHAIN_ID" "$CONTRACT_ADDR" "$RUNTIME_CODE_HASH" "$ONCHAIN_SCOPE" \
    "$ONCHAIN_ADMIN" "$ONCHAIN_VVA" "$ADMIN_ADDR" "$DEPLOY_TX_HASH" \
    "$DEPLOY_BLOCK" "$DEPLOY_BLOCK_HASH" "$GRACE_SEC" <<'PY'
import datetime, json, os, sys
(
    out_path, chain_id, addr, code_hash, scope_raw,
    admin_addr, vva_addr, deployer_addr, tx_hash,
    deploy_block, deploy_block_hash, grace_sec
) = sys.argv[1:]

scope = scope_raw.strip()
if len(scope) >= 2 and scope[0] == '"' and scope[-1] == '"':
    scope = json.loads(scope)

manifest = {
    "chain_id": int(chain_id),
    "contract_address": addr.strip(),
    "runtime_code_hash": code_hash.strip(),
    "scope": scope,
    "solc_version": "0.8.24",
    "optimizer": True,
    "optimizer_runs": 200,
    "admin": admin_addr.strip(),
    "vva": vva_addr.strip(),
    "deployer": deployer_addr.strip(),
    "deploy_tx_hash": tx_hash.strip(),
    "deploy_block": int(deploy_block),
    "deploy_block_hash": deploy_block_hash.strip(),
    "confirmations": 1,
    "settlement_grace_sec": int(grace_sec),
    "deployed_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
tmp_path = out_path + ".tmp"
with open(tmp_path, "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)
    f.write("\n")
os.chmod(tmp_path, 0o600)
os.replace(tmp_path, out_path)
PY
  echo "Deployed DVPNVoucherTreasury: $CONTRACT_ADDR (block=$DEPLOY_BLOCK, code_hash=$RUNTIME_CODE_HASH)"
fi

echo "== 4. Start escrowd (EVM mode, port=$ESCROW_PORT) =="
ESCROW_ARGS=(
  -listen "127.0.0.1:${ESCROW_PORT}"
  -evm-rpc "$RPC_URL"
  -evm-manifest "$MANIFEST_FILE"
  -key-dir "$KEYS_DIR"
  -evm-data-dir "$DATA_DIR"
  -denomination "$DENOMINATION"
  -key-ttl "$KEY_TTL"
  -grace "${GRACE_SEC}s"
  -pub-out "$PUB_OUT"
)
if (( RESUMING_STATE == 0 )); then
  ESCROW_ARGS+=(-evm-init-keyset)
fi

DVPN_EVM_VVA_KEY="$VVA_KEY" \
DVPN_EVM_ADMIN_KEY="$ADMIN_KEY" \
DVPN_VVA_ADMIN_TOKEN="$ADMIN_TOKEN" \
DVPN_VVA_USER_TOKEN="$USER_TOKEN" \
  "$BIN_DIR/escrowd" "${ESCROW_ARGS[@]}" > "$ESCROW_LOG" 2>&1 &
ESCROW_PID=$!

ESCROW_READY=0
for _ in $(seq 1 100); do
  if ! kill -0 "$ESCROW_PID" 2>/dev/null; then
    echo "FAIL: escrowd exited early; log:" >&2
    cat "$ESCROW_LOG" >&2 || true
    exit 1
  fi
  if curl -sf "${ESCROW_URL}/v1/offerings" >/dev/null 2>&1; then
    ESCROW_READY=1
    break
  fi
  sleep 0.1
done
if (( ESCROW_READY != 1 )); then
  echo "FAIL: escrowd did not become ready at $ESCROW_URL; log:" >&2
  cat "$ESCROW_LOG" >&2 || true
  exit 1
fi

OFFERINGS_JSON="$(curl -sf "${ESCROW_URL}/v1/offerings")"
ACTIVE_KEY_ID="$(python3 - "$OFFERINGS_JSON" <<'PY'
import json, sys
obj = json.loads(sys.argv[1])
for ks in obj.get("key_sets") or []:
    if ks.get("status") == "ACTIVE":
        print(ks.get("key_id", ""))
        sys.exit(0)
print("")
PY
)"
if [[ -z "$ACTIVE_KEY_ID" ]]; then
  echo "FAIL: escrowd ready but no ACTIVE KeySet found in /v1/offerings" >&2
  exit 1
fi

# Optional initial seed deposit for Alice (only on fresh deploy, idempotent key).
if (( SEED_ALICE > 0 && RESUMING_STATE == 0 )); then
  echo "== 5. Seed Alice test balance ($SEED_ALICE) via Admin API =="
  SEED_RESP="$(curl -sf -X POST "${ESCROW_URL}/v1/admin/credits/issue" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${ADMIN_TOKEN}" \
    -H "Idempotency-Key: dev-seed-alice-${DEPLOY_BLOCK}" \
    -d "{\"account\":\"${ALICE_ADDR}\",\"amount\":${SEED_ALICE}}")"
  echo "Seeded Alice balance: $SEED_RESP"
fi

# Write env.sh with addresses and local dev API tokens ONLY (strictly NO private keys!).
cat > "$ENV_FILE" <<EOF
# Local EVM development environment metadata (generated by scripts/dev_evm_local.sh).
# Contains local addresses and dev HTTP tokens ONLY — NO private keys are stored here.
export DEV_STATE_DIR="$STATE_DIR"
export ANVIL_RPC_URL="$RPC_URL"
export EVM_CHAIN_ID="31337"
export ESCROWD_URL="$ESCROW_URL"
export MANIFEST_PATH="$MANIFEST_FILE"
export CONTRACT_ADDRESS="$CONTRACT_ADDR"
export RUNTIME_CODE_HASH="$RUNTIME_CODE_HASH"
export DEPLOY_BLOCK="$DEPLOY_BLOCK"
export ACTIVE_KEY_ID="$ACTIVE_KEY_ID"
export ADMIN_ADDRESS="$ADMIN_ADDR"
export VVA_ADDRESS="$VVA_ADDR"
export ALICE_ADDRESS="$ALICE_ADDR"
export REFUND_ADDRESS="$REFUND_ADDR"
export DVPN_VVA_ADMIN_TOKEN="$ADMIN_TOKEN"
export DVPN_VVA_USER_TOKEN="$USER_TOKEN"
EOF
chmod 0600 "$ENV_FILE"

echo ""
echo "========================================================================"
if (( RESUMING_STATE == 1 )); then
  echo "Local EVM dev environment RESUMED (existing chain + keys + journal)"
else
  echo "Local EVM dev environment READY (fresh local Anvil 31337)"
fi
echo "========================================================================"
echo "  Anvil RPC      : $RPC_URL (chain_id=31337)"
echo "  Treasury       : $CONTRACT_ADDR (deploy_block=$DEPLOY_BLOCK)"
echo "  escrowd HTTP   : $ESCROW_URL"
echo "  Active KeySet  : $ACTIVE_KEY_ID (denom=$DENOMINATION)"
echo "  State Dir      : $STATE_DIR (keep_state=$KEEP_STATE)"
echo "  Manifest       : $MANIFEST_FILE"
echo "  Env Helper     : source $ENV_FILE   (no private keys inside)"
echo "  Logs           : $ANVIL_LOG | $ESCROW_LOG"
echo ""
echo "  Local test accounts (Anvil dev-only, NOT real assets):"
echo "    Admin  : $ADMIN_ADDR"
echo "    VVA    : $VVA_ADDR"
echo "    Alice  : $ALICE_ADDR"
echo "    Refund : $REFUND_ADDR"
echo ""
echo "  Quick checks (in another terminal):"
echo "    source $ENV_FILE"
echo "    curl -s \"\$ESCROWD_URL/v1/offerings\" | python3 -m json.tool"
echo "    curl -s -H \"Authorization: Bearer \$DVPN_VVA_ADMIN_TOKEN\" \"\$ESCROWD_URL/v1/admin/status\" | python3 -m json.tool"
echo "    curl -s -X POST \"\$ESCROWD_URL/v1/admin/credits/issue\" \\"
echo "      -H 'Content-Type: application/json' \\"
echo "      -H \"Authorization: Bearer \$DVPN_VVA_ADMIN_TOKEN\" \\"
echo "      -H 'Idempotency-Key: demo-deposit-1' \\"
echo "      -d '{\"account\":\"$ALICE_ADDR\",\"amount\":300000}'"
echo "========================================================================"
echo "escrowd startup output:"
cat "$ESCROW_LOG"
echo "Press Ctrl-C to stop cleanly."

# Stay in foreground until either process dies or user sends Ctrl-C / SIGTERM.
while kill -0 "$ANVIL_PID" 2>/dev/null && kill -0 "$ESCROW_PID" 2>/dev/null; do
  sleep 0.5
done

if ! kill -0 "$ESCROW_PID" 2>/dev/null; then
  echo "FAIL: escrowd exited unexpectedly; tail of $ESCROW_LOG:" >&2
  tail -n 30 "$ESCROW_LOG" >&2 || true
  exit 1
fi
if ! kill -0 "$ANVIL_PID" 2>/dev/null; then
  echo "FAIL: Anvil exited unexpectedly; tail of $ANVIL_LOG:" >&2
  tail -n 30 "$ANVIL_LOG" >&2 || true
  exit 1
fi
