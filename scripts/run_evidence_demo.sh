#!/usr/bin/env bash
# End-to-end Stage-1 evidence demo against an existing run_matrix_dist.sh
# result directory. It does not generate data-plane traffic: it starts the
# Auditor's evidence collector, produces signed open/final manifests with
# matrixlab, uploads the real ledgers / exit meter / session events with
# standalone uploaders, queries the collector, and runs the evidence audit.
#
# Usage:
#   bash scripts/run_evidence_demo.sh
#   DVPN_EVIDENCE_TMP=/tmp/dvpn-mdist-fixed DVPN_EVIDENCE_PORT=19190 \
#     bash scripts/run_evidence_demo.sh
#
# The demo is deliberately separate from forwarding: the uploader is a separate
# process and the collector being offline would only drop evidence copies.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

TMP="${DVPN_EVIDENCE_TMP:-/tmp/dvpn-mdist-fixed}"
EV="${DVPN_EVIDENCE_DIR:-$TMP/evidence-demo}"
PORT="${DVPN_EVIDENCE_PORT:-19190}"
NO_AUDIT="${DVPN_EVIDENCE_NO_AUDIT:-0}"
SESSION="${DVPN_EVIDENCE_SESSION:-matrix}"
EPOCH="${DVPN_EVIDENCE_EPOCH:-1}"

[[ -s "$TMP/grant.json" && -s "$TMP/claim.json" ]] || { echo "evidence demo: missing grant/claim in $TMP" >&2; exit 1; }
[[ -s "$TMP/matrix.json" && -s "$TMP/client.json" ]] || { echo "evidence demo: missing matrix/client in $TMP" >&2; exit 1; }
[[ -s "$TMP/positions.env" ]] || { echo "evidence demo: missing $TMP/positions.env" >&2; exit 1; }
# shellcheck disable=SC1090
source "$TMP/positions.env"
: "${POS0_LABEL:?}" "${POS1_LABEL:?}" "${POS2_LABEL:?}"
EXIT_LABEL="$POS2_LABEL"

for p in \
  "$TMP/receipts-client.jsonl" \
  "$TMP/receipts-$POS0_LABEL.jsonl" "$TMP/receipts-$POS1_LABEL.jsonl" \
  "$TMP/receipts-$POS0_LABEL-rev.jsonl" "$TMP/receipts-$POS1_LABEL-rev.jsonl" "$TMP/receipts-$EXIT_LABEL-rev.jsonl" \
  "$TMP/exit-meter.json"; do
  [[ -s "$p" ]] || { echo "evidence demo: missing $p" >&2; exit 1; }
done

rm -rf "$EV"
mkdir -p "$EV/data" bin

echo '== build (evidence demo) =='
go build -o bin/matrixlab ./cmd/matrixlab
go build -o bin/auditor ./cmd/auditor
go build -o bin/evidence-uploader ./cmd/evidence-uploader

echo '== registered node identities =='
bin/evidence-uploader registry -out "$EV/nodes.json" \
  -participant "client:$TMP/client.json" \
  -participant "relay:$TMP/$POS0_LABEL.json" \
  -participant "relay:$TMP/$POS1_LABEL.json" \
  -participant "exit:$TMP/$EXIT_LABEL.json"

echo '== collector (auditor serve, internal evidence module) =='
bin/auditor serve -listen "127.0.0.1:$PORT" -data "$EV/data" -nodes "$EV/nodes.json" \
  > "$EV/collector.log" 2>&1 &
SPID=$!
cleanup() {
  kill "$SPID" 2>/dev/null || true
  wait "$SPID" 2>/dev/null || true
}
trap cleanup EXIT
for _ in $(seq 1 50); do
  curl -sf "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 && break
  sleep .1
done
curl -sf "http://127.0.0.1:$PORT/healthz" >/dev/null || { echo 'evidence demo: collector did not start' >&2; cat "$EV/collector.log"; exit 1; }
cat "$EV/collector.log"

echo '== signed session evidence manifests (client = trusted producer) =='
bin/matrixlab evidence-manifest -priv "$TMP/client.json" -matrix "$TMP/matrix.json" -row 0 \
  -session "$SESSION" -flow "$SESSION" -epoch "$EPOCH" \
  -grant "$TMP/grant.json" -claim "$TMP/claim.json" \
  -mode open -ttl 30m -evidence-types BatchReceipt,ExitMeter,SessionEvent \
  -out "$EV/open-manifest.json"
bin/matrixlab evidence-manifest -priv "$TMP/client.json" -matrix "$TMP/matrix.json" -row 0 \
  -session "$SESSION" -flow "$SESSION" -epoch "$EPOCH" \
  -grant "$TMP/grant.json" -claim "$TMP/claim.json" \
  -mode final -ttl 30m -evidence-types BatchReceipt,ExitMeter,SessionEvent \
  -l0 "$TMP/receipts-client.jsonl" \
  -l1 "$TMP/receipts-$POS0_LABEL.jsonl" -l2 "$TMP/receipts-$POS1_LABEL.jsonl" \
  -r0 "$TMP/receipts-$POS0_LABEL-rev.jsonl" -r1 "$TMP/receipts-$POS1_LABEL-rev.jsonl" \
  -r2 "$TMP/receipts-$EXIT_LABEL-rev.jsonl" \
  -out "$EV/final-manifest.json"

echo '== upload evidence copies (application-layer Ed25519 request signatures) =='
bin/evidence-uploader upload -server "http://127.0.0.1:$PORT" -participant "$TMP/client.json" \
  -kind manifest -file "$EV/open-manifest.json" -require-all
bin/evidence-uploader event -server "http://127.0.0.1:$PORT" -participant "$TMP/client.json" \
  -session "$SESSION" -flow "$SESSION" -epoch "$EPOCH" -event START -out "$EV/session-start.json"
bin/evidence-uploader event -server "http://127.0.0.1:$PORT" -participant "$TMP/client.json" \
  -session "$SESSION" -flow "$SESSION" -epoch "$EPOCH" -event CLOSE -out "$EV/session-close.json"
bin/evidence-uploader upload -server "http://127.0.0.1:$PORT" -participant "$TMP/client.json" \
  -kind receipt -file "$TMP/receipts-client.jsonl" -require-all
bin/evidence-uploader upload -server "http://127.0.0.1:$PORT" -participant "$TMP/$POS0_LABEL.json" \
  -kind receipt -file "$TMP/receipts-$POS0_LABEL.jsonl" -file "$TMP/receipts-$POS0_LABEL-rev.jsonl" -require-all
bin/evidence-uploader upload -server "http://127.0.0.1:$PORT" -participant "$TMP/$POS1_LABEL.json" \
  -kind receipt -file "$TMP/receipts-$POS1_LABEL.jsonl" -file "$TMP/receipts-$POS1_LABEL-rev.jsonl" -require-all
bin/evidence-uploader upload -server "http://127.0.0.1:$PORT" -participant "$TMP/$EXIT_LABEL.json" \
  -kind receipt -file "$TMP/receipts-$EXIT_LABEL-rev.jsonl" -require-all
bin/evidence-uploader upload -server "http://127.0.0.1:$PORT" -participant "$TMP/$EXIT_LABEL.json" \
  -kind exit-meter -file "$TMP/exit-meter.json" -require-all
bin/evidence-uploader upload -server "http://127.0.0.1:$PORT" -participant "$TMP/client.json" \
  -kind manifest -file "$EV/final-manifest.json" -require-all

# A second upload of the same receipt is idempotent, not a conflict.
bin/evidence-uploader upload -server "http://127.0.0.1:$PORT" -participant "$TMP/client.json" \
  -kind receipt -file "$TMP/receipts-client.jsonl" -require-all | tee "$EV/idempotent.out"
grep -q 'duplicates=[1-9]' "$EV/idempotent.out" \
  || { echo 'evidence demo: duplicate upload was not reported as idempotent' >&2; exit 1; }

echo '== signed session query =='
bin/evidence-uploader query -server "http://127.0.0.1:$PORT" -participant "$TMP/client.json" \
  -session "$SESSION" -out "$EV/view.json"
python3 - "$EV/view.json" <<'PY'
import json, sys
v = json.load(open(sys.argv[1]))
print("evidence query: session=%s counts=%s epochs=%s conflicts=%d" % (
    v["session"], v["counts"], v.get("epochs"), len(v.get("conflicts", []))))
assert v["counts"]["receipts"] > 0, v
assert v["counts"]["exit_meters"] == 1, v
assert v["counts"]["session_events"] == 2, v
assert v["counts"]["manifests"] == 2, v
assert not v.get("conflicts"), v
PY

# The standalone audit is optional when the caller will run the integrated
# auditor immediately afterwards.
if [[ "$NO_AUDIT" == "1" ]]; then
  echo "evidence demo: collector/store ready in $EV/data (audit skipped)"
  exit 0
fi

echo '== evidence audit (CONSISTENT means evidence+manifest agree, not physical delivery) =='
FWD=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["totals"]["bytes"])' "$TMP/audit.json")
REV=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["reverse_totals"]["bytes"])' "$TMP/audit.json")
bin/auditor audit-evidence -session "$SESSION" -epoch "$EPOCH" \
  -evidence-dir "$EV/data" -manifest "$EV/final-manifest.json" \
  -grant "$TMP/grant.json" -claim "$TMP/claim.json" \
  -key "$TMP/auditor.key" -out "$EV/evidence-audit.json" -require-final \
  -forward-l1-bytes "$FWD" -reverse-l1-bytes "$REV" -reverse-checked
python3 - "$EV/evidence-audit.json" <<'PY'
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
assert r["manifest_hash"], r
assert r["auditor_sig"], r
PY
echo "OK: evidence collector accepted signed receipts/exit-meter/events/manifests; auditor status=CONSISTENT (scope: collector evidence, not physical delivery)"
