#!/usr/bin/env bash
set -euo pipefail

# One-click launcher for dVPN-sim Lab Supervisor, Client UI, Relay UIs (1/2/3),
# Lab Console, and automated end-to-end profile verification.
#
# Safety guarantees:
#   - NEVER writes to a fixed shared launcher path (e.g. ${RUN_ROOT}/dvpn-lab-launcher/dvpn-lab)
#     and NEVER touches repository bin/.
#   - Handles --clean-run directly with zero Go build side effects and strict marker verification.
#   - Builds dvpn-lab into a per-invocation mktemp -d directory (mode 0700, marker-tagged) and
#     cleans ONLY that ephemeral build directory on exit while preserving <run-dir> & report.json.
#   - Binds strictly to 127.0.0.1 (never 0.0.0.0).

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="$HOME/.foundry/bin:$PATH"
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY
export NO_PROXY="*"

RUN_ROOT="${DVPN_LAB_ROOT:-${XDG_RUNTIME_DIR:-/tmp}}"
MARKER_NAME=".dvpn-lab-run-marker"
MARKER_MAGIC="dvpn-sim:lab-run:v1"
LAUNCHER_MARKER=".dvpn-lab-launcher-marker"
LAUNCHER_MAGIC="dvpn-sim:lab-launcher:v1"

LISTEN="127.0.0.1:17800"
PROFILE="scheme-a-evm-local"
PADDING_MODE="${PADDING_MODE:-fixed}"
EXTRA=()
AUTO_BUY=0
AUTO_CONNECT=0
RUN_ONCE=0
MEASURE=0
STRICT_AUTH=0
NO_AUTOSTART=0
CLEAN_RUN=""
CLEAN_YES=0

usage() {
  cat <<'EOF'
Usage: bash scripts/run_lab_e2e.sh [options]

Starts the dVPN-sim Lab Supervisor + Web UI (Lab Console / Client UI / Relay 1-3 UIs)
or runs a one-shot automated E2E profile and preserves report.json.

Options:
  --profile <name>         Profile: component | evm-local | onion-local | scheme-a-local | scheme-a-evm-local
                           (default: scheme-a-evm-local)
  --no-autostart           Start the Web UI without launching a profile yet (pick Profile in Lab Console)
  --padding-mode <mode>    fixed | probabilistic (default: fixed)
  --listen <addr>          Loopback HTTP address (default: 127.0.0.1:17800; auto-picks free port if busy)
  --mode <mode>            demo (default), stream (adaptive), control (static). Last two require fixed Scheme A
  --double-buffer          stream only: fund next Grants before activation
  --reverse-cap <limit>    stream reverse prediction ceiling: third (default) | half
  --grant-ttl <sec>        Grant TTL (stream/control defaults Go 12 s, EVM 300 s)
  --grace <sec>            Settlement grace (stream/control default 4 s)
  --stream-vouchers <n>    One-shot purchase count (default 40, max 50)
  --stream-denom <n>       Virtual credits per voucher (120000), default budget = count * denomination
  --stream-grant <bytes>   Per directed Grant (33600, multiple of 1200)
  --stream-window <bytes>  Independent per-link unconfirmed ceiling (7200)
  --stream-bytes <bytes>   One-shot net payload (65536)
  --stream-pace-ms <ms>    Pause after each 4096 B HTTP chunk (0 = unpaced)
  --seed-alice <amount>    Initial virtual budget (demo 600000, stream/control defaults to purchase cost)
  --auto-buy <count>       Automatically buy <count> blind vouchers on startup (interactive demo shortcut)
  --auto-connect           Automatically establish 3-hop onion circuit on startup (requires --auto-buy >= 5 on Escrow profiles)
  --run-once               Run full automated scenario for --profile, print report.json, stop cleanly, and exit
  --measure                Scheme A --run-once: 3072 B transfer with 20000 B Grants
  --strict-auth            Require explicit role token login instead of loopback demo cookie auto-issue
  --run-root <dir>         Parent directory for isolated dvpn-lab-<run-id> runs (default: $XDG_RUNTIME_DIR or /tmp)
  --clean-run <run-id>     Safely delete a marker-verified run directory without building anything
  --yes                    Skip confirmation prompt for --clean-run
  -h, --help               Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile)      PROFILE="${2:?missing value for --profile}"; shift 2 ;;
    --no-autostart) NO_AUTOSTART=1; shift ;;
    --padding-mode) PADDING_MODE="${2:?missing value for --padding-mode}"; shift 2 ;;
    --listen)       LISTEN="${2:?missing value for --listen}"; shift 2 ;;
    --double-buffer) EXTRA+=("$1"); shift ;;
    --reverse-cap|--grant-ttl|--seed-alice|--grace|--mode|--stream-vouchers|--stream-denom|--stream-grant|--stream-window|--stream-bytes|--stream-pace-ms)
      EXTRA+=("$1" "${2:?missing option value}"); shift 2 ;;
    --auto-buy)     AUTO_BUY="${2:?missing value for --auto-buy}"; shift 2 ;;
    --auto-connect) AUTO_CONNECT=1; shift ;;
    --run-once)     RUN_ONCE=1; shift ;;
    --measure)      MEASURE=1; shift ;;
    --strict-auth)  STRICT_AUTH=1; shift ;;
    --run-root)     RUN_ROOT="${2:?missing value for --run-root}"; shift 2 ;;
    --clean-run)    CLEAN_RUN="${2:?missing value for --clean-run}"; shift 2 ;;
    --yes)          CLEAN_YES=1; shift ;;
    -h|--help)      usage; exit 0 ;;
    *)              echo "FAIL: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

clean_verified_run() {
  local rid="$1"
  if ! [[ "$rid" =~ ^[a-zA-Z0-9._-]+$ ]] || [[ "$rid" == *".."* ]]; then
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
  local mf="${target_real}/${MARKER_NAME}"
  if [[ ! -f "$mf" ]]; then
    echo "FAIL: missing ${MARKER_NAME} in ${target_real}; refusing to delete" >&2
    exit 1
  fi
  if ! grep -qx "magic=${MARKER_MAGIC}" "$mf" || ! grep -qx "run_id=${rid}" "$mf"; then
    echo "FAIL: ${MARKER_NAME} mismatch in ${target_real}; refusing to delete" >&2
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

# Handle --clean-run immediately with ZERO Go build or launcher file side effects.
if [[ -n "$CLEAN_RUN" ]]; then
  command -v python3 >/dev/null 2>&1 || { echo "FAIL: missing python3 for canonical path verification" >&2; exit 1; }
  clean_verified_run "$CLEAN_RUN"
  exit 0
fi

command -v go >/dev/null 2>&1 || { echo "FAIL: missing required tool: go" >&2; exit 1; }

if [[ ! "$AUTO_BUY" =~ ^([0-9]|[1-4][0-9]|50)$ ]]; then
  echo "FAIL: --auto-buy must be a decimal count from 0 to 50." >&2
  exit 2
fi
if (( MEASURE )) && { (( ! RUN_ONCE )) || [[ "$PROFILE" != scheme-a-local && "$PROFILE" != scheme-a-evm-local ]]; }; then
  echo "FAIL: --measure requires a Scheme A --run-once." >&2
  exit 2
fi
if (( RUN_ONCE && (AUTO_BUY || AUTO_CONNECT || NO_AUTOSTART) )); then
  echo "FAIL: --run-once requires a fresh run. Omit --auto-buy, --auto-connect and --no-autostart." >&2
  exit 2
fi

# Fast shell-level preflight BEFORE compiling any launcher binary when auto-starting a profile.
if (( NO_AUTOSTART == 0 )); then
  case "$PROFILE" in
    component|evm-local|onion-local|scheme-a-local|scheme-a-evm-local) ;;
    *) echo "FAIL: unsupported --profile: $PROFILE" >&2; exit 2 ;;
  esac
  if [[ "$PROFILE" == "evm-local" || "$PROFILE" == "scheme-a-evm-local" ]]; then
    for tool in anvil forge; do
      command -v "$tool" >/dev/null 2>&1 || { echo "FAIL: EVM profile '$PROFILE' requires Foundry tool: $tool" >&2; exit 1; }
    done
  fi
  if [[ "$PROFILE" == "onion-local" || "$PROFILE" == "scheme-a-local" || "$PROFILE" == "scheme-a-evm-local" ]]; then
    if [[ ! -c /dev/net/tun ]]; then
      echo "FAIL: profile '$PROFILE' requires /dev/net/tun (real Linux TUN device unavailable)" >&2
      exit 1
    fi
    for tool in ip nsenter unshare; do
      command -v "$tool" >/dev/null 2>&1 || { echo "FAIL: data-plane profile '$PROFILE' requires tool: $tool" >&2; exit 1; }
    done
    if ! unshare -Urnm true 2>/dev/null; then
      echo "FAIL: unshare -Urnm failed (Linux user/network namespace permission required)" >&2
      exit 1
    fi
  fi
fi

mkdir -p "$RUN_ROOT"
RUN_ROOT_REAL="$(python3 -c 'import os,sys; print(os.path.realpath(os.path.abspath(sys.argv[1])))' "$RUN_ROOT")"
umask 0077

# Per-invocation unique launcher directory (NEVER a shared fixed path; safe for parallel starts).
LAUNCHER_DIR="$(mktemp -d "${RUN_ROOT_REAL}/dvpn-lab-launcher-XXXXXX")"
chmod 0700 "$LAUNCHER_DIR"
printf 'magic=%s\npid=%s\ncreated_at=%s\n' "$LAUNCHER_MAGIC" "$$" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "${LAUNCHER_DIR}/${LAUNCHER_MARKER}"
chmod 0600 "${LAUNCHER_DIR}/${LAUNCHER_MARKER}"
LAUNCHER_BIN="${LAUNCHER_DIR}/dvpn-lab"

CHILD_PID=""
cleanup_launcher() {
  local rc=$?
  if [[ -n "$CHILD_PID" ]] && kill -0 "$CHILD_PID" 2>/dev/null; then
    kill -TERM "$CHILD_PID" 2>/dev/null || true
    wait "$CHILD_PID" 2>/dev/null || true
  fi
  # Remove ONLY this invocation's verified mktemp launcher directory (never RunDir/reports).
  if [[ -n "${LAUNCHER_DIR:-}" && -d "$LAUNCHER_DIR" && ! -L "$LAUNCHER_DIR" && -f "${LAUNCHER_DIR}/${LAUNCHER_MARKER}" ]]; then
    if grep -qx "magic=${LAUNCHER_MAGIC}" "${LAUNCHER_DIR}/${LAUNCHER_MARKER}" && grep -qx "pid=$$" "${LAUNCHER_DIR}/${LAUNCHER_MARKER}"; then
      rm -rf -- "$LAUNCHER_DIR"
    fi
  fi
  exit "$rc"
}
forward_sig() {
  if [[ -n "$CHILD_PID" ]] && kill -0 "$CHILD_PID" 2>/dev/null; then
    kill -TERM "$CHILD_PID" 2>/dev/null || true
    wait "$CHILD_PID" 2>/dev/null || true
  fi
  exit 0
}
trap forward_sig INT TERM
trap cleanup_launcher EXIT

echo "== Building dvpn-lab into per-invocation isolated $LAUNCHER_BIN (repo bin/ untouched) =="
(cd "$ROOT" && umask 0022 && go build -o "$LAUNCHER_BIN" ./cmd/dvpn-lab)
chmod 0700 "$LAUNCHER_BIN"

ARGS=(-repo-root "$ROOT" -run-root "$RUN_ROOT_REAL" -listen "$LISTEN" -padding-mode "$PADDING_MODE" "${EXTRA[@]}")

if (( NO_AUTOSTART == 0 )); then
  ARGS+=(-profile "$PROFILE")
fi
if (( AUTO_BUY > 0 )); then
  ARGS+=(-auto-buy "$AUTO_BUY")
fi
if (( AUTO_CONNECT == 1 )); then
  ARGS+=(-auto-connect)
fi
if (( RUN_ONCE == 1 )); then
  ARGS+=(-run-once)
fi
if (( MEASURE == 1 )); then
  ARGS+=(-measure)
fi
if (( STRICT_AUTH == 1 )); then
  ARGS+=(-strict-auth)
fi

"$LAUNCHER_BIN" "${ARGS[@]}" &
CHILD_PID=$!
wait "$CHILD_PID"
RC=$?
CHILD_PID=""
exit "$RC"
