package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"dvpn-sim/internal/evidence"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/observer"
	"dvpn-sim/internal/usage"
)

// writeObserverEvidenceStore builds the smallest evidence set that the existing
// evidence audit can call CONSISTENT: one FORWARD batch receipt and one START
// session event for a two-node (client -> exit) manifest. It lets the Auditor
// integration tests exercise observer evidence without changing any other
// package.
func (f *auditorFixture) writeObserverEvidenceStore(t *testing.T) (dataDir, manifestPath string) {
	t.Helper()
	session, flow := "matrix", "matrix"
	epoch := int64(1)
	client, exit := f.keys[0], f.keys[3]

	dataDir = filepath.Join(f.dir, "evidence-data")
	manifestPath = filepath.Join(f.dir, "evidence-manifest.json")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}

	spec := linkmeter.LinkSpec{Session: session, FlowID: flow, Epoch: epoch, Position: 0, Direction: linkmeter.Forward}
	linkID := spec.LinkID()
	batchID, err := linkmeter.MakeBatchID(epoch, 1)
	if err != nil {
		t.Fatal(err)
	}
	bitmap := make([]byte, 1)
	for seq := uint64(1); seq <= 3; seq++ {
		if err := linkmeter.BitmapSet(bitmap, 1, seq); err != nil {
			t.Fatal(err)
		}
	}
	batch := linkmeter.BatchReceipt{
		Version:        linkmeter.BatchVersion,
		Tag:            linkmeter.TagBytes(7),
		Epoch:          epoch,
		BatchID:        batchID,
		Direction:      linkmeter.Forward,
		Session:        session,
		FlowID:         flow,
		LinkID:         linkID,
		Sender:         client.Pub,
		Receiver:       exit.Pub,
		FirstSeq:       1,
		LastSeq:        3,
		AcceptedFrames: 3,
		AcceptedBytes:  300,
		AcceptedBitmap: bitmap,
		PayloadHash:    make([]byte, 32),
		CreatedAt:      time.Now().Unix(),
	}
	if err := linkmeter.SignBatchReceipt(&batch, exit.Priv); err != nil {
		t.Fatal(err)
	}
	if err := linkmeter.SignBatchSender(&batch, client.Priv); err != nil {
		t.Fatal(err)
	}

	event := evidence.SessionEvent{
		Version: evidence.Version,
		EventID: "observer-integration-start",
		Session: session,
		FlowID:  flow,
		Epoch:   epoch,
		Event:   evidence.EventStart,
		At:      evidence.FormatTime(time.Now().Add(-time.Minute)),
	}
	if err := event.Sign(client.Priv); err != nil {
		t.Fatal(err)
	}

	batchBody, err := json.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	eventBody, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	records := []evidence.Record{
		{
			Version: evidence.Version, EvidenceID: "observer-test-batch", Identity: "observer-test-batch",
			Type: evidence.TypeBatchReceipt, SourceNodeID: "client", Session: session, FlowID: flow,
			LinkID: linkID, Direction: evidence.DirectionForward, Epoch: epoch, BatchID: batchID,
			BodyHash: evidence.HashBytes(batchBody), ReceivedAt: evidence.FormatTime(time.Now()),
			RequestID: "observer-test-batch-request", Body: batchBody,
		},
		{
			Version: evidence.Version, EvidenceID: "observer-test-event", Identity: "observer-test-event",
			Type: evidence.TypeSessionEvent, SourceNodeID: "client", Session: session, FlowID: flow,
			Epoch: epoch, BodyHash: evidence.HashBytes(eventBody), ReceivedAt: evidence.FormatTime(time.Now()),
			RequestID: "observer-test-event-request", Body: eventBody,
		},
	}
	var lines bytes.Buffer
	for _, rec := range records {
		b, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		lines.Write(b)
		lines.WriteByte('\n')
	}
	if err := os.WriteFile(filepath.Join(dataDir, "evidence.jsonl"), lines.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	grantHash, err := usage.GrantHash(f.grant)
	if err != nil {
		t.Fatal(err)
	}
	claimHash, err := usage.ClaimHash(f.claim)
	if err != nil {
		t.Fatal(err)
	}
	clientID := evidence.EncodeKey(client.Pub)
	exitID := evidence.EncodeKey(exit.Pub)
	manifest := evidence.Manifest{
		Version:    evidence.ManifestVersion,
		ManifestID: "matrix-1-observer-open",
		SessionID:  session,
		FlowID:     flow,
		Epoch:      epoch,
		Final:      false,
		ExpectedNodes: []evidence.NodeRef{
			{NodeID: clientID, Role: "client", Pub: clientID},
			{NodeID: exitID, Role: "exit", Pub: exitID},
		},
		ExpectedLinks:      []string{linkID},
		ExpectedDirections: []string{evidence.DirectionForward},
		SenderReceiverMapping: []evidence.LinkMapping{
			{LinkID: linkID, Direction: evidence.DirectionForward, SenderNodeID: clientID, ReceiverNodeID: exitID},
		},
		SequencePolicy:        evidence.SequencePolicy{StartSeq: 1},
		ExpectedEvidenceTypes: []evidence.EvidenceType{evidence.TypeBatchReceipt, evidence.TypeSessionEvent},
		GrantHash:             grantHash,
		ClaimHash:             claimHash,
		EvidenceDeadline:      evidence.FormatTime(time.Now().Add(time.Hour)),
		ProducerNodeID:        clientID,
		CreatedAt:             evidence.FormatTime(time.Now().Add(-time.Hour)),
	}
	if err := manifest.Sign(client.Priv); err != nil {
		t.Fatal(err)
	}
	body, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, append(body, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	return dataDir, manifestPath
}

type observerSampleSpec struct {
	id        string
	point     observer.ObservationPoint
	direction observer.Direction
	counter   observer.Counter
	status    observer.Status
	coverage  float64
	bytes     uint64
	reason    string
}

func writeObserverReport(t *testing.T, path string, key observer.Key, spec observerSampleSpec) (observer.Report, string) {
	t.Helper()
	iface := "dvpn0"
	if spec.point == observer.PointExitPublic {
		iface = "eth0"
	}
	sample := observer.Sample{
		EvidenceLevel:    observer.EvidenceSysfsCounters,
		Sampling:         observer.SamplingFullInterfaceCounters,
		Scope:            observer.ScopeInterfaceWide,
		ObservationPoint: spec.point,
		InterfaceID:      iface,
		WindowStart:      time.Now().Add(-10 * time.Second).UnixNano(),
		WindowEnd:        time.Now().UnixNano(),
		Direction:        spec.direction,
		Counter:          spec.counter,
		PacketsSeen:      3,
		BytesSeen:        spec.bytes,
		Coverage:         spec.coverage,
		Status:           spec.status,
		Reason:           spec.reason,
		Boundary:         observer.Target{Point: spec.point, Interface: iface}.Boundary(),
	}
	report, err := sample.BuildReport(spec.id)
	if err != nil {
		t.Fatal(err)
	}
	if err := report.Sign(key.Private); err != nil {
		t.Fatal(err)
	}
	body, err := observer.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(body, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	hash, err := report.Hash()
	if err != nil {
		t.Fatal(err)
	}
	return report, hash
}

func writeObserverPub(t *testing.T, path string, key observer.Key) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(hex.EncodeToString(key.Public)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func readLinkmeterReport(t *testing.T, path string) linkmeter.AuditReport {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var report linkmeter.AuditReport
	if err := json.Unmarshal(b, &report); err != nil {
		t.Fatal(err)
	}
	return report
}

func readEvidenceReport(t *testing.T, path string) evidence.AuditReport {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var report evidence.AuditReport
	if err := json.Unmarshal(b, &report); err != nil {
		t.Fatal(err)
	}
	return report
}

func observerFinding(rep evidence.AuditReport, code string) (evidence.Finding, bool) {
	for _, f := range rep.Findings {
		if f.Code == code {
			return f, true
		}
	}
	return evidence.Finding{}, false
}

func TestAuditorObserverEvidenceValidIsAdvisoryOnly(t *testing.T) {
	f := newAuditorFixture(t, 5, 120)
	dataDir, manifestPath := f.writeObserverEvidenceStore(t)
	auditor, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := writeAuditorKey(t, f.dir, auditor)
	obsKey, err := observer.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	reportPath := filepath.Join(f.dir, "observer-report.json")
	report, reportHash := writeObserverReport(t, reportPath, obsKey, observerSampleSpec{
		id: "exit-observer", point: observer.PointExitTUN, direction: observer.Forward,
		counter: observer.RX, status: observer.StatusObserved, coverage: 1, bytes: 999_999,
	})
	out := filepath.Join(f.dir, "audit.json")
	evidenceOut := filepath.Join(f.dir, "evidence-audit.json")
	pinPath := writeObserverPub(t, filepath.Join(f.dir, "observer.pub"), obsKey)

	var stdout, stderr bytes.Buffer
	code := run(f.args(
		"-key", keyPath, "-out", out,
		"-evidence-dir", dataDir, "-manifest", manifestPath, "-evidence-out", evidenceOut,
		"-observer-report", reportPath, "-observer-pub", pinPath,
	), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	// The observer's BytesSeen (999999) is deliberately different from the L1
	// total; it must not be compared, min()'d or used to change the audit.
	l1 := readLinkmeterReport(t, out)
	if l1.Status != linkmeter.AuditPass || l1.Totals.Bytes != 600 || l1.PaidBytes != 600 {
		t.Fatalf("observer evidence changed the L1 report: status=%s totals=%+v paid=%d",
			l1.Status, l1.Totals, l1.PaidBytes)
	}
	if l1.PaidPackets != 5 {
		t.Fatalf("observer evidence changed paid packets: %d", l1.PaidPackets)
	}

	ev := readEvidenceReport(t, evidenceOut)
	if ev.Status != evidence.StatusConsistent {
		t.Fatalf("evidence status=%s findings=%v", ev.Status, ev.FindingLines())
	}
	if ev.SettlementEligible {
		t.Fatal("observer evidence made the evidence report settlement eligible")
	}
	if ev.ObserverStatus != evidence.ObserverStatusObserved {
		t.Fatalf("observer status=%q, want OBSERVED", ev.ObserverStatus)
	}
	if len(ev.ObserverReports) != 1 {
		t.Fatalf("observer reports=%d", len(ev.ObserverReports))
	}
	got := ev.ObserverReports[0]
	if !got.Valid || got.ObserverID != "exit-observer" || got.ObservationPoint != "exit_tun" ||
		got.Direction != "FORWARD" || got.Status != "OBSERVED" || got.ReportHash != reportHash ||
		got.EvidenceLevel != observer.EvidenceSysfsCounters {
		t.Fatalf("observer evidence = %+v", got)
	}
	if len(ev.ObserverReportHashes) != 1 || ev.ObserverReportHashes[0] != reportHash {
		t.Fatalf("observer hashes=%v, want %s", ev.ObserverReportHashes, reportHash)
	}
	if len(ev.ObserverIDs) != 1 || ev.ObserverIDs[0] != "exit-observer" {
		t.Fatalf("observer ids=%v", ev.ObserverIDs)
	}
	if len(ev.ObserverObservationPoints) != 1 || ev.ObserverObservationPoints[0] != "exit_tun" {
		t.Fatalf("observer points=%v", ev.ObserverObservationPoints)
	}
	finding, ok := observerFinding(ev, "observer_report_observed")
	if !ok || finding.Severity != "INFO" {
		t.Fatalf("missing INFO observer finding: %v", ev.FindingLines())
	}
	// The signed report's own hash must match the one we computed (the report
	// path is the only observer input).
	if h, err := report.Hash(); err != nil || h != reportHash {
		t.Fatalf("report hash mismatch: %v %s", err, h)
	}
}

func TestAuditorObserverReportTamperedIsConflict(t *testing.T) {
	f := newAuditorFixture(t, 5, 120)
	dataDir, manifestPath := f.writeObserverEvidenceStore(t)
	auditor, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := writeAuditorKey(t, f.dir, auditor)
	obsKey, err := observer.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	reportPath := filepath.Join(f.dir, "observer-report.json")
	writeObserverReport(t, reportPath, obsKey, observerSampleSpec{
		id: "exit-observer", point: observer.PointExitTUN, direction: observer.Forward,
		counter: observer.RX, status: observer.StatusObserved, coverage: 1, bytes: 300,
	})
	// Tamper with the signed body without re-signing.
	var tampered observer.Report
	b, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &tampered); err != nil {
		t.Fatal(err)
	}
	tampered.BytesSeen++
	body, err := observer.Marshal(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(reportPath, append(body, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(f.dir, "audit.json")
	evidenceOut := filepath.Join(f.dir, "evidence-audit.json")
	var stdout, stderr bytes.Buffer
	code := run(f.args(
		"-key", keyPath, "-out", out,
		"-evidence-dir", dataDir, "-manifest", manifestPath, "-evidence-out", evidenceOut,
		"-observer-report", reportPath, "-observer-pub", hex.EncodeToString(obsKey.Public),
	), &stdout, &stderr)
	if code != 3 {
		t.Fatalf("run exit=%d, want 3; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	l1 := readLinkmeterReport(t, out)
	if l1.Status != linkmeter.AuditPass || l1.Totals.Bytes != 600 || l1.PaidBytes != 600 {
		t.Fatalf("tampered observer report changed the L1 report: %+v", l1)
	}
	ev := readEvidenceReport(t, evidenceOut)
	if ev.Status != evidence.StatusConflict {
		t.Fatalf("evidence status=%s, want CONFLICT; %v", ev.Status, ev.FindingLines())
	}
	if ev.SettlementEligible {
		t.Fatal("tampered observer report made the evidence report settlement eligible")
	}
	if ev.ObserverStatus != evidence.ObserverStatusInvalid || len(ev.ObserverReports) != 1 || ev.ObserverReports[0].Valid {
		t.Fatalf("tampered report was accepted: %+v", ev.ObserverReports)
	}
	finding, ok := observerFinding(ev, "observer_report_invalid")
	if !ok || finding.Severity != "ERROR" {
		t.Fatalf("missing ERROR observer finding: %v", ev.FindingLines())
	}
}

func TestAuditorObserverWrongPinRejected(t *testing.T) {
	f := newAuditorFixture(t, 5, 120)
	dataDir, manifestPath := f.writeObserverEvidenceStore(t)
	auditor, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := writeAuditorKey(t, f.dir, auditor)
	obsKey, err := observer.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	wrongKey, err := observer.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	reportPath := filepath.Join(f.dir, "observer-report.json")
	writeObserverReport(t, reportPath, obsKey, observerSampleSpec{
		id: "exit-observer", point: observer.PointExitTUN, direction: observer.Forward,
		counter: observer.RX, status: observer.StatusObserved, coverage: 1, bytes: 300,
	})
	out := filepath.Join(f.dir, "audit.json")
	evidenceOut := filepath.Join(f.dir, "evidence-audit.json")
	var stdout, stderr bytes.Buffer
	code := run(f.args(
		"-key", keyPath, "-out", out,
		"-evidence-dir", dataDir, "-manifest", manifestPath, "-evidence-out", evidenceOut,
		"-observer-report", reportPath, "-observer-pub", hex.EncodeToString(wrongKey.Public),
	), &stdout, &stderr)
	if code != 3 {
		t.Fatalf("run exit=%d, want 3; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	ev := readEvidenceReport(t, evidenceOut)
	if ev.Status != evidence.StatusConflict || ev.ObserverStatus != evidence.ObserverStatusInvalid {
		t.Fatalf("wrong pin accepted: status=%s observer=%s findings=%v", ev.Status, ev.ObserverStatus, ev.FindingLines())
	}
	if len(ev.ObserverReports) != 1 || ev.ObserverReports[0].Valid {
		t.Fatalf("wrong-pin report marked valid: %+v", ev.ObserverReports)
	}
	if !bytes.Contains([]byte(ev.ObserverReports[0].Reason), []byte("pinned key")) {
		t.Fatalf("wrong-pin reason=%q does not name the pinned key", ev.ObserverReports[0].Reason)
	}
}

func TestAuditorObserverReportsRequirePinnedKey(t *testing.T) {
	f := newAuditorFixture(t, 5, 120)
	dataDir, manifestPath := f.writeObserverEvidenceStore(t)
	auditor, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := writeAuditorKey(t, f.dir, auditor)
	obsKey, err := observer.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	reportPath := filepath.Join(f.dir, "observer-report.json")
	writeObserverReport(t, reportPath, obsKey, observerSampleSpec{
		id: "exit-observer", point: observer.PointExitTUN, direction: observer.Forward,
		counter: observer.RX, status: observer.StatusObserved, coverage: 1, bytes: 300,
	})
	out := filepath.Join(f.dir, "audit.json")
	evidenceOut := filepath.Join(f.dir, "evidence-audit.json")
	var stdout, stderr bytes.Buffer
	code := run(f.args(
		"-key", keyPath, "-out", out,
		"-evidence-dir", dataDir, "-manifest", manifestPath, "-evidence-out", evidenceOut,
		"-observer-report", reportPath,
	), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("run exit=%d, want 2; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if !bytes.Contains(stderr.Bytes(), []byte("trust anchor")) {
		t.Fatalf("stderr %q does not explain the missing pin", stderr.String())
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("auditor wrote a report without an observer pin: %v", err)
	}
}

func TestAuditorObserverIncompleteUnavailableAreWarnings(t *testing.T) {
	f := newAuditorFixture(t, 5, 120)
	dataDir, manifestPath := f.writeObserverEvidenceStore(t)
	auditor, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := writeAuditorKey(t, f.dir, auditor)
	obsKey, err := observer.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	obs2, err := observer.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	incompletePath := filepath.Join(f.dir, "observer-incomplete.json")
	writeObserverReport(t, incompletePath, obsKey, observerSampleSpec{
		id: "observer-tun", point: observer.PointExitTUN, direction: observer.Forward,
		counter: observer.RX, status: observer.StatusIncomplete, coverage: 0.5,
		bytes: 100, reason: "counter reset",
	})
	unavailablePath := filepath.Join(f.dir, "observer-unavailable.json")
	writeObserverReport(t, unavailablePath, obs2, observerSampleSpec{
		id: "observer-public", point: observer.PointExitPublic, direction: observer.Reverse,
		counter: observer.RX, status: observer.StatusUnavailable, coverage: 0,
		reason: "interface unavailable",
	})
	out := filepath.Join(f.dir, "audit.json")
	evidenceOut := filepath.Join(f.dir, "evidence-audit.json")
	var stdout, stderr bytes.Buffer
	code := run(f.args(
		"-key", keyPath, "-out", out,
		"-evidence-dir", dataDir, "-manifest", manifestPath, "-evidence-out", evidenceOut,
		"-observer-report", incompletePath, "-observer-report", unavailablePath,
		"-observer-pub", hex.EncodeToString(obsKey.Public),
		"-observer-pub", hex.EncodeToString(obs2.Public),
	), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	ev := readEvidenceReport(t, evidenceOut)
	if ev.Status != evidence.StatusConsistent {
		t.Fatalf("WARN observer reports changed evidence status: %s %v", ev.Status, ev.FindingLines())
	}
	if ev.ObserverStatus != evidence.ObserverStatusIncomplete {
		t.Fatalf("observer status=%q, want INCOMPLETE", ev.ObserverStatus)
	}
	if len(ev.ObserverReports) != 2 || len(ev.ObserverIDs) != 2 {
		t.Fatalf("multiple observer reports=%d ids=%v", len(ev.ObserverReports), ev.ObserverIDs)
	}
	for _, code := range []string{"observer_report_incomplete", "observer_report_unavailable"} {
		finding, ok := observerFinding(ev, code)
		if !ok || finding.Severity != "WARN" {
			t.Fatalf("missing WARN finding %s: %v", code, ev.FindingLines())
		}
	}
	if ev.ConflictCount != 0 || ev.SettlementEligible {
		t.Fatalf("WARN observer evidence became a conflict/settlement input: conflicts=%d eligible=%v",
			ev.ConflictCount, ev.SettlementEligible)
	}
	l1 := readLinkmeterReport(t, out)
	if l1.Totals.Bytes != 600 || l1.PaidBytes != 600 || l1.PaidPackets != 5 {
		t.Fatalf("observer warnings changed L1: %+v", l1)
	}
}

func TestAuditorObserverMultipleReportsAndFilePin(t *testing.T) {
	f := newAuditorFixture(t, 5, 120)
	dataDir, manifestPath := f.writeObserverEvidenceStore(t)
	auditor, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := writeAuditorKey(t, f.dir, auditor)
	obs1, err := observer.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	obs2, err := observer.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	report1 := filepath.Join(f.dir, "observer-1.json")
	_, hash1 := writeObserverReport(t, report1, obs1, observerSampleSpec{
		id: "observer-1", point: observer.PointExitTUN, direction: observer.Forward,
		counter: observer.RX, status: observer.StatusObserved, coverage: 1, bytes: 300,
	})
	report2 := filepath.Join(f.dir, "observer-2.json")
	_, hash2 := writeObserverReport(t, report2, obs2, observerSampleSpec{
		id: "observer-2", point: observer.PointExitPublic, direction: observer.Forward,
		counter: observer.TX, status: observer.StatusObserved, coverage: 1, bytes: 400,
	})
	pin1 := writeObserverPub(t, filepath.Join(f.dir, "observer-1.pub"), obs1)
	pin2 := writeObserverPub(t, filepath.Join(f.dir, "observer-2.pub"), obs2)
	out := filepath.Join(f.dir, "audit.json")
	evidenceOut := filepath.Join(f.dir, "evidence-audit.json")
	var stdout, stderr bytes.Buffer
	if code := run(f.args(
		"-key", keyPath, "-out", out,
		"-evidence-dir", dataDir, "-manifest", manifestPath, "-evidence-out", evidenceOut,
		"-observer-report", report1, "-observer-report", report2,
		"-observer-pub", pin1, "-observer-pub", pin2,
	), &stdout, &stderr); code != 0 {
		t.Fatalf("run exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	ev := readEvidenceReport(t, evidenceOut)
	if len(ev.ObserverReports) != 2 || len(ev.ObserverReportHashes) != 2 {
		t.Fatalf("reports=%d hashes=%v", len(ev.ObserverReports), ev.ObserverReportHashes)
	}
	if len(ev.ObserverIDs) != 2 || ev.ObserverIDs[0] != "observer-1" || ev.ObserverIDs[1] != "observer-2" {
		t.Fatalf("observer ids=%v", ev.ObserverIDs)
	}
	if len(ev.ObserverObservationPoints) != 2 {
		t.Fatalf("observer points=%v", ev.ObserverObservationPoints)
	}
	want := map[string]bool{hash1: true, hash2: true}
	for _, h := range ev.ObserverReportHashes {
		if !want[h] {
			t.Fatalf("unexpected observer hash %s in %v", h, ev.ObserverReportHashes)
		}
	}
	if ev.SettlementEligible {
		t.Fatal("settlement eligibility changed")
	}
}

func TestAuditorObserverMalformedReportIsConflict(t *testing.T) {
	f := newAuditorFixture(t, 5, 120)
	dataDir, manifestPath := f.writeObserverEvidenceStore(t)
	auditor, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := writeAuditorKey(t, f.dir, auditor)
	obsKey, err := observer.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	reportPath := filepath.Join(f.dir, "observer-bad.json")
	if err := os.WriteFile(reportPath, []byte("{not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(f.dir, "audit.json")
	evidenceOut := filepath.Join(f.dir, "evidence-audit.json")
	var stdout, stderr bytes.Buffer
	code := run(f.args(
		"-key", keyPath, "-out", out,
		"-evidence-dir", dataDir, "-manifest", manifestPath, "-evidence-out", evidenceOut,
		"-observer-report", reportPath, "-observer-pub", hex.EncodeToString(obsKey.Public),
	), &stdout, &stderr)
	if code != 3 {
		t.Fatalf("run exit=%d, want 3; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	ev := readEvidenceReport(t, evidenceOut)
	if ev.Status != evidence.StatusConflict || ev.ObserverStatus != evidence.ObserverStatusInvalid {
		t.Fatalf("malformed report accepted: status=%s observer=%s", ev.Status, ev.ObserverStatus)
	}
	if len(ev.ObserverReports) != 1 || ev.ObserverReports[0].Valid {
		t.Fatalf("malformed report entry = %+v", ev.ObserverReports)
	}
	if _, ok := observerFinding(ev, "observer_report_invalid"); !ok {
		t.Fatalf("missing observer_report_invalid finding: %v", ev.FindingLines())
	}
}

func TestAuditorNoObserverReportsNotAFailure(t *testing.T) {
	f := newAuditorFixture(t, 5, 120)
	dataDir, manifestPath := f.writeObserverEvidenceStore(t)
	auditor, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := writeAuditorKey(t, f.dir, auditor)
	out := filepath.Join(f.dir, "audit.json")
	evidenceOut := filepath.Join(f.dir, "evidence-audit.json")
	var stdout, stderr bytes.Buffer
	if code := run(f.args(
		"-key", keyPath, "-out", out,
		"-evidence-dir", dataDir, "-manifest", manifestPath, "-evidence-out", evidenceOut,
	), &stdout, &stderr); code != 0 {
		t.Fatalf("run exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	ev := readEvidenceReport(t, evidenceOut)
	if ev.Status != evidence.StatusConsistent {
		t.Fatalf("status=%s", ev.Status)
	}
	if ev.ObserverStatus != evidence.ObserverStatusNotProvided || len(ev.ObserverReports) != 0 {
		t.Fatalf("no-report observer state = %s/%d", ev.ObserverStatus, len(ev.ObserverReports))
	}
	if ev.SettlementEligible {
		t.Fatal("evidence report became settlement eligible")
	}
}

func TestAuditEvidenceSubcommandAcceptsObserverFlags(t *testing.T) {
	f := newAuditorFixture(t, 5, 120)
	dataDir, manifestPath := f.writeObserverEvidenceStore(t)
	obsKey, err := observer.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	reportPath := filepath.Join(f.dir, "observer-report.json")
	writeObserverReport(t, reportPath, obsKey, observerSampleSpec{
		id: "exit-observer", point: observer.PointExitTUN, direction: observer.Forward,
		counter: observer.RX, status: observer.StatusObserved, coverage: 1, bytes: 300,
	})
	out := filepath.Join(f.dir, "evidence-audit.json")
	var stdout, stderr bytes.Buffer
	code := runAuditEvidence([]string{
		"-session", "matrix", "-epoch", "1",
		"-evidence-dir", dataDir, "-manifest", manifestPath, "-out", out,
		"-grant", f.grantPath, "-claim", f.claimPath,
		"-observer-report", reportPath, "-observer-pub", hex.EncodeToString(obsKey.Public),
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("audit-evidence exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	ev := readEvidenceReport(t, out)
	if ev.Status != evidence.StatusConsistent || ev.ObserverStatus != evidence.ObserverStatusObserved {
		t.Fatalf("standalone evidence audit status=%s observer=%s", ev.Status, ev.ObserverStatus)
	}
	if len(ev.ObserverReports) != 1 || ev.ObserverReports[0].ObserverID != "exit-observer" {
		t.Fatalf("standalone observer evidence = %+v", ev.ObserverReports)
	}
	if !bytes.Contains(stdout.Bytes(), []byte("observer_report id=exit-observer")) {
		t.Fatalf("stdout missing observer_report line: %s", stdout.String())
	}
}
