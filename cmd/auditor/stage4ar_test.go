package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/coverage"
	"dvpn-sim/internal/evidence"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/nodesettle"
)

func writeEvidenceStoreFromLedger(t *testing.T, ledgerPath string, receivedAt time.Time) string {
	t.Helper()
	b, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	var line string
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l != "" {
			line = l
			break
		}
	}
	if line == "" {
		t.Fatalf("ledger %s has no receipt", ledgerPath)
	}
	parsed, err := evidence.ParseEvidence(evidence.TypeBatchReceipt, []byte(line))
	if err != nil {
		t.Fatalf("parse fixture receipt: %v", err)
	}
	rec := evidence.Record{
		Version:    evidence.Version,
		EvidenceID: strings.Repeat("1", 64),
		Identity:   "fixture-receipt",
		Type:       parsed.Type,
		Session:    parsed.Session,
		FlowID:     parsed.FlowID,
		LinkID:     parsed.LinkID,
		Direction:  parsed.Direction,
		Epoch:      parsed.Epoch,
		BatchID:    parsed.BatchID,
		BodyHash:   parsed.BodyHash,
		ReceivedAt: evidence.FormatTime(receivedAt),
		Signature:  parsed.Signature,
		Body:       parsed.Body,
	}
	dir := t.TempDir()
	data, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "evidence.jsonl"), append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestCoverageCLIV2ProvenanceRawAndCollectorTime(t *testing.T) {
	f := writeCoverageFixture(t)
	rawOut := filepath.Join(t.TempDir(), "coverage-raw.json")
	code, stdout, stderr := runCoverageArgs(t,
		"-open-manifest", f.open, "-final-manifest", f.final,
		"-ledger", f.ledger, "-session", "matrix", "-epoch", "1",
		"-now", coverageBase.Add(time.Hour).Format(time.RFC3339Nano), "-out", rawOut)
	if code != 0 {
		t.Fatalf("raw coverage code=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "time_source=receipt_created_at") {
		t.Fatalf("raw summary=%q", stdout)
	}
	var rawRep coverage.Report
	body, err := os.ReadFile(rawOut)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(body, &rawRep); err != nil {
		t.Fatal(err)
	}
	if rawRep.Version != coverage.Version || coverage.Version != 2 {
		t.Fatalf("version=%d want 2", rawRep.Version)
	}
	if len(rawRep.Provenance) != 1 {
		t.Fatalf("raw provenance pairs=%d, want 1: %+v", len(rawRep.Provenance), rawRep.Provenance)
	}
	p := rawRep.Provenance[0]
	if p.LinkID != "matrix/0" || p.Direction != "FORWARD" || p.ExpectedCount != 6 ||
		len(p.ExpectedRanges) != 1 || p.ExpectedRanges[0].First != 1 || p.ExpectedRanges[0].Last != 6 ||
		len(p.Receipts) != 1 {
		t.Fatalf("raw provenance=%+v", p)
	}
	if p.Receipts[0].TimeSource != coverage.TimeSourceReceiptCreatedAt || p.Receipts[0].SubmittedAt != "" {
		t.Fatalf("raw receipt time provenance=%+v", p.Receipts[0])
	}
	// Both endpoint cells exist, but provenance is pair-level once.
	if len(rawRep.Cells) != 2 {
		t.Fatalf("cells=%d, want 2", len(rawRep.Cells))
	}

	// Collector evidence-dir input: ReceivedAt inside deadline drives
	// provenance source and is preserved in SubmittedAt.
	dir := writeEvidenceStoreFromLedger(t, f.ledger, coverageBase.Add(2*time.Minute))
	collectorOut := filepath.Join(t.TempDir(), "coverage-collector.json")
	code, stdout, stderr = runCoverageArgs(t,
		"-open-manifest", f.open, "-final-manifest", f.final,
		"-evidence-dir", dir, "-session", "matrix", "-epoch", "1",
		"-now", coverageBase.Add(time.Hour).Format(time.RFC3339Nano), "-out", collectorOut)
	if code != 0 {
		t.Fatalf("collector coverage code=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "time_source=collector_received_at") {
		t.Fatalf("collector summary=%q", stdout)
	}
	body, err = os.ReadFile(collectorOut)
	if err != nil {
		t.Fatal(err)
	}
	var collectorRep coverage.Report
	if err := json.Unmarshal(body, &collectorRep); err != nil {
		t.Fatal(err)
	}
	if collectorRep.Version != coverage.Version || len(collectorRep.Provenance) != 1 ||
		len(collectorRep.Provenance[0].Receipts) != 1 {
		t.Fatalf("collector report provenance=%+v", collectorRep.Provenance)
	}
	cr := collectorRep.Provenance[0].Receipts[0]
	if cr.TimeSource != coverage.TimeSourceCollectorReceivedAt ||
		cr.SubmittedAt != coverageBase.Add(2*time.Minute).UTC().Format(time.RFC3339Nano) {
		t.Fatalf("collector receipt provenance=%+v", cr)
	}

	// Collector ReceivedAt after deadline but signed CreatedAt before it:
	// Coverage must exclude it and not list it in provenance.
	lateDir := writeEvidenceStoreFromLedger(t, f.ledger, coverageBase.Add(31*time.Minute))
	lateOut := filepath.Join(t.TempDir(), "coverage-collector-late.json")
	code, _, stderr = runCoverageArgs(t,
		"-open-manifest", f.open, "-final-manifest", f.final,
		"-evidence-dir", lateDir, "-session", "matrix", "-epoch", "1",
		"-now", coverageBase.Add(time.Hour).Format(time.RFC3339Nano), "-out", lateOut)
	if code != 0 {
		t.Fatalf("late collector coverage code=%d stderr=%s", code, stderr)
	}
	body, err = os.ReadFile(lateOut)
	if err != nil {
		t.Fatal(err)
	}
	var lateRep coverage.Report
	if err := json.Unmarshal(body, &lateRep); err != nil {
		t.Fatal(err)
	}
	if len(lateRep.Provenance) != 1 || len(lateRep.Provenance[0].Receipts) != 0 {
		t.Fatalf("late collector receipt leaked into provenance: %+v", lateRep.Provenance)
	}
	for _, c := range lateRep.Cells {
		if c.LinkID == "matrix/0" && (c.Status != coverage.StatusInvalid || c.LateCount != 1) {
			t.Fatalf("late collector cell=%+v", c)
		}
	}
}

func TestNodeSettleCLICollectorTimeCrossCheckAndV1Reject(t *testing.T) {
	f := writeNodeSettleFixture(t)
	dir := writeEvidenceStoreFromLedger(t, f.ledger, nodeSettleBase.Add(2*time.Minute))

	// Rewrite coverage provenance time to collector_received_at.
	cb, err := os.ReadFile(f.coverage)
	if err != nil {
		t.Fatal(err)
	}
	var cov coverage.Report
	if err := json.Unmarshal(cb, &cov); err != nil {
		t.Fatal(err)
	}
	if len(cov.Provenance) != 1 || len(cov.Provenance[0].Receipts) != 1 {
		t.Fatalf("fixture provenance=%+v", cov.Provenance)
	}
	cov.Provenance[0].Receipts[0].TimeSource = coverage.TimeSourceCollectorReceivedAt
	cov.Provenance[0].Receipts[0].SubmittedAt = nodeSettleBase.Add(2 * time.Minute).UTC().Format(time.RFC3339Nano)
	collectorCov := filepath.Join(t.TempDir(), "coverage-collector.json")
	encoded, err := json.MarshalIndent(cov, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(collectorCov, append(encoded, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := runNodeSettleReport([]string{
		"-coverage", collectorCov, "-grant", f.grant, "-claim", f.claim,
		"-ledger", f.ledger, "-node", f.nodeID, "-direction", "forward",
		"-key", f.key, "-out", f.out,
	}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "time_source") {
		t.Fatalf("raw ledger with collector provenance: code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	// Same provenance with the matching Collector record passes.
	stdout.Reset()
	stderr.Reset()
	code = runNodeSettleReport([]string{
		"-coverage", collectorCov, "-grant", f.grant, "-claim", f.claim,
		"-evidence-dir", dir, "-node", f.nodeID, "-direction", "forward",
		"-key", f.key, "-now", nodeSettleBase.Add(time.Hour).Format(time.RFC3339Nano), "-out", f.out,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("collector record node-settle: code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	rb, err := os.ReadFile(f.out)
	if err != nil {
		t.Fatal(err)
	}
	var report nodesettle.Report
	if err := json.Unmarshal(rb, &report); err != nil {
		t.Fatal(err)
	}
	if report.VerifiedBytes != 600 || report.VerifiedPackets != 6 {
		t.Fatalf("report=%+v", report)
	}

	// v1 coverage without provenance fails closed with a clear regeneration
	// message.
	v1 := cov
	v1.Version = 1
	v1.Provenance = nil
	v1Path := filepath.Join(t.TempDir(), "coverage-v1.json")
	encoded, err = json.MarshalIndent(v1, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v1Path, append(encoded, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = runNodeSettleReport([]string{
		"-coverage", v1Path, "-grant", f.grant, "-claim", f.claim,
		"-ledger", f.ledger, "-node", f.nodeID, "-direction", "forward",
		"-key", f.key, "-out", f.out,
	}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "coverage version") {
		t.Fatalf("v1 coverage: code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	// Raw receipt hash and canonical shared hash agree for the fixture.
	line := strings.Split(strings.TrimSpace(string(mustRead(t, f.ledger))), "\n")[0]
	var receipt linkmeter.BatchReceipt
	if err := json.Unmarshal([]byte(line), &receipt); err != nil {
		t.Fatal(err)
	}
	rh, err := linkmeter.ReceiptHash(receipt)
	if err != nil || rh != cov.Provenance[0].Receipts[0].Hash {
		t.Fatalf("fixture canonical hash=%s provenance=%s err=%v", rh, cov.Provenance[0].Receipts[0].Hash, err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
