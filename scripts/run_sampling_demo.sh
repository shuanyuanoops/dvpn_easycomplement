#!/usr/bin/env bash
# Randomized-audit accountability demo.
#
# This is a policy/simulation demo, not a data-plane replacement: it generates
# the same candidate/commitment JSON the real client writes
# (cmd/matrixlab -audit-candidates-out), then runs `auditor audit-samples`.
#
# Scenarios:
#   1. honest Exit: 0% dropped flows  -> NORMAL
#   2. malicious Exit: 30% dropped flows -> WATCH on the first window
#   3. the same anomaly for three consecutive windows -> RESTRICTED
#
# The auditor never slashes; RESTRICTED is a policy/admission state.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
TMP="${SAMPLING_DEMO_TMP:-/tmp/dvpn-sampling-demo}"
rm -rf "$TMP"; mkdir -p "$TMP" bin
SEED="${AUDIT_SEED:-00112233445566778899aabbccddeeff}"

echo '== build =='
go build -o bin/samplinglab ./cmd/samplinglab
go build -o bin/auditor ./cmd/auditor

status_of() {
  python3 - "$1" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
print(r["status"])
PY
}

audit_once() {
  local dir="$1" history="$2" history_out="$3" out="$4"
  local args=(
    -candidates "$dir/candidates.json"
    -commitment "$dir/commitment.json"
    -seed "$SEED"
    -tier standard
    -client-pub "$(cat "$dir/client.pub")"
    -out "$out"
  )
  if [[ -n "$history" ]]; then args+=(-history "$history"); fi
  if [[ -n "$history_out" ]]; then args+=(-history-out "$history_out"); fi
  bin/auditor audit-samples "${args[@]}" 2>&1 | tee "$dir/audit.log"
  return "${PIPESTATUS[0]}"
}

echo '== honest exit: 0% dropped =='
bin/samplinglab -n 200 -drop-ratio 0 -tier standard -out-dir "$TMP/honest"
set +e
audit_once "$TMP/honest" "" "" "$TMP/honest/report.json"
HONEST_RC=$?
set -e
HONEST_STATUS=$(status_of "$TMP/honest/report.json")
[[ "$HONEST_STATUS" == "NORMAL" ]] || { echo "honest status=$HONEST_STATUS, want NORMAL"; exit 1; }
echo "honest: status=$HONEST_STATUS rc=$HONEST_RC"

echo '== malicious exit: 30% dropped =='
bin/samplinglab -n 200 -drop-ratio 0.30 -tier standard -out-dir "$TMP/drop"
HIST="$TMP/drop/history.json"
for window in 1 2 3; do
  PREV="$HIST"
  if [[ ! -s "$PREV" ]]; then PREV=""; fi
  OUT_HIST="$TMP/drop/history-$window.json"
  set +e
  audit_once "$TMP/drop" "$PREV" "$OUT_HIST" "$TMP/drop/report-$window.json"
  RC=$?
  set -e
  STATUS=$(status_of "$TMP/drop/report-$window.json")
  echo "malicious window=$window status=$STATUS rc=$RC"
  if [[ "$window" -eq 1 ]]; then
    [[ "$STATUS" == "WATCH" ]] || { echo "window 1 status=$STATUS, want WATCH"; exit 1; }
  fi
  if [[ "$window" -eq 3 ]]; then
    [[ "$STATUS" == "RESTRICTED" ]] || { echo "window 3 status=$STATUS, want RESTRICTED"; exit 1; }
    [[ "$RC" -eq 3 ]] || { echo "window 3 rc=$RC, want 3"; exit 1; }
  fi
  cp "$OUT_HIST" "$HIST"
done

echo '== summary =='
echo "honest: NORMAL"
echo "malicious: WATCH -> WATCH -> RESTRICTED (never auto-slashed)"
echo "audit reports: $TMP/honest/report.json $TMP/drop/report-1.json $TMP/drop/report-2.json $TMP/drop/report-3.json"
echo 'OK: randomized audit detects persistent drop and escalates gradually'
