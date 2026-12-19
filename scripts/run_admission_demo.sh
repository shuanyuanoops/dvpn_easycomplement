#!/usr/bin/env bash
# Admission-policy demo: a RESTRICTED exit cannot receive a new session, and a
# client can require a minimum service tier.
#
# This is the last leg of accountability: sampling detects, reputation labels,
# and client admission refuses. It does not slash automatically.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
TMP="${ADMISSION_DEMO_TMP:-/tmp/dvpn-admission-demo}"
rm -rf "$TMP"; mkdir -p "$TMP" bin
SEED="${AUDIT_SEED:-00112233445566778899aabbccddeeff}"

echo '== build =='
go build -o bin/samplinglab ./cmd/samplinglab
go build -o bin/auditor ./cmd/auditor
go build -o bin/matrixlab ./cmd/matrixlab

status_of() {
  python3 - "$1" <<'PY'
import json, sys
print(json.load(open(sys.argv[1]))["status"])
PY
}

run_audit() {
  local dir="$1" history="$2" history_out="$3" out="$4" status_out="$5"
  local args=(
    -candidates "$dir/candidates.json"
    -commitment "$dir/commitment.json"
    -seed "$SEED" -tier standard
    -client-pub "$(cat "$dir/client.pub")"
    -out "$out" -status-out "$status_out"
  )
  if [[ -n "$history" ]]; then args+=(-history "$history"); fi
  if [[ -n "$history_out" ]]; then args+=(-history-out "$history_out"); fi
  bin/auditor audit-samples "${args[@]}" > "$dir/audit.log" 2>&1
  return $?
}

echo '== honest exit -> NORMAL status =='
bin/samplinglab -n 200 -drop-ratio 0 -tier standard -out-dir "$TMP/honest"
set +e
run_audit "$TMP/honest" "" "" "$TMP/honest/report.json" "$TMP/honest/status.json"
HONEST_RC=$?
set -e
[[ "$HONEST_RC" -eq 0 ]] || { echo "honest audit rc=$HONEST_RC"; exit 1; }
[[ "$(status_of "$TMP/honest/report.json")" == "NORMAL" ]] || { echo 'honest audit not NORMAL'; exit 1; }

echo '== malicious exit: 3 anomalous windows -> RESTRICTED status =='
bin/samplinglab -n 200 -drop-ratio 0.30 -tier standard -out-dir "$TMP/drop"
HIST="$TMP/drop/history.json"
for window in 1 2 3; do
  PREV="$HIST"; [[ -s "$PREV" ]] || PREV=""
  OUT_HIST="$TMP/drop/history-$window.json"
  set +e
  run_audit "$TMP/drop" "$PREV" "$OUT_HIST" "$TMP/drop/report-$window.json" "$TMP/drop/status-$window.json"
  RC=$?
  set -e
  STATUS=$(status_of "$TMP/drop/report-$window.json")
  echo "window=$window status=$STATUS rc=$RC"
  cp "$OUT_HIST" "$HIST"
done
[[ "$STATUS" == "RESTRICTED" ]] || { echo "final status=$STATUS, want RESTRICTED"; exit 1; }

echo '== client admission gate =='
set +e
bin/matrixlab admit -exit-id exit-demo -exit-tier standard -required-tier standard \
  -status-file "$TMP/drop/status-3.json"
DENY_RC=$?
set -e
echo "restricted exit: rc=$DENY_RC (want 3)"
[[ "$DENY_RC" -eq 3 ]] || { echo 'restricted exit was admitted'; exit 1; }

bin/matrixlab admit -exit-id exit-demo -exit-tier standard -required-tier standard \
  -status-file "$TMP/honest/status.json"
echo "honest exit: rc=0 (admitted)"

set +e
bin/matrixlab admit -exit-id exit-demo -exit-tier basic -required-tier standard \
  -status-file "$TMP/honest/status.json"
TIER_RC=$?
set -e
echo "tier too low: rc=$TIER_RC (want 3)"
[[ "$TIER_RC" -eq 3 ]] || { echo 'low-tier exit was admitted'; exit 1; }

echo '== summary =='
echo "detection -> NORMAL/WATCH/RESTRICTED"
echo "admission -> RESTRICTED refused; tier requirement enforced"
echo "no automatic slashing"
echo 'OK: restrictive admission closes the accountability loop'
