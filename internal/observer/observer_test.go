package observer_test

import (
	"crypto/ed25519"
	"reflect"
	"strings"
	"testing"

	"dvpn-sim/internal/observer"
)

func testKey(t *testing.T) observer.Key {
	t.Helper()
	key, err := observer.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func testSample() observer.Sample {
	return observer.Sample{
		EvidenceLevel:    observer.EvidenceSysfsCounters,
		Sampling:         observer.SamplingFullInterfaceCounters,
		Scope:            observer.ScopeInterfaceWide,
		ObservationPoint: observer.PointExitTUN,
		InterfaceID:      "tun0",
		InterfaceIndex:   7,
		WindowStart:      1_000,
		WindowEnd:        2_000,
		Direction:        observer.Forward,
		Counter:          observer.TX,
		PacketsSeen:      10,
		BytesSeen:        1000,
		Coverage:         1,
		Status:           observer.StatusObserved,
		Boundary:         "test boundary: interface-wide kernel counters",
	}
}

func signedTestReport(t *testing.T, key observer.Key) observer.Report {
	t.Helper()
	report, err := testSample().BuildReport("obs-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := report.Sign(key.Private); err != nil {
		t.Fatal(err)
	}
	return report
}

func TestReportSignVerifyAndTamper(t *testing.T) {
	key := testKey(t)
	report := signedTestReport(t, key)

	if report.ReportHash == "" || report.SampleHash == "" {
		t.Fatal("signed report is missing hashes")
	}
	if len(report.ObserverPub) != ed25519.PublicKeySize {
		t.Fatalf("observer_pub is %d bytes", len(report.ObserverPub))
	}
	if len(report.Signature) != ed25519.SignatureSize {
		t.Fatalf("signature is %d bytes", len(report.Signature))
	}
	if err := report.Verify(key.Public); err != nil {
		t.Fatalf("verify: %v", err)
	}
	hash, err := report.Hash()
	if err != nil {
		t.Fatal(err)
	}
	if hash != report.ReportHash {
		t.Fatalf("Hash()=%s, ReportHash=%s", hash, report.ReportHash)
	}
	if report.SettlementEligible() {
		t.Fatal("observer report claims settlement eligibility")
	}
	if !observer.AdvisoryOnly {
		t.Fatal("observer package no longer marks itself advisory-only")
	}

	tampered := report
	tampered.BytesSeen++
	if err := tampered.Verify(key.Public); err == nil {
		t.Fatal("tampered byte count verified")
	}
	newHash, err := tampered.Hash()
	if err != nil {
		t.Fatal(err)
	}
	if newHash == report.ReportHash {
		t.Fatal("tampered report kept the same report hash")
	}

	tampered = report
	tampered.SampleHash = strings.Repeat("a", 64)
	if err := tampered.Verify(key.Public); err == nil {
		t.Fatal("tampered sample hash verified")
	}

	tampered = report
	tampered.ReportHash = strings.Repeat("b", 64)
	if err := tampered.Verify(key.Public); err == nil {
		t.Fatal("tampered report hash verified")
	}

	tampered = report
	tampered.ObserverID = "other"
	if err := tampered.Verify(key.Public); err == nil {
		t.Fatal("tampered observer id verified")
	}

	other := testKey(t)
	if err := report.Verify(other.Public); err == nil {
		t.Fatal("report verified under the wrong key")
	}
}

func TestReportHashesAreStableAndRecomputable(t *testing.T) {
	key := testKey(t)
	report := signedTestReport(t, key)

	sampleHash, err := report.ComputeSampleHash()
	if err != nil {
		t.Fatal(err)
	}
	if sampleHash != report.SampleHash {
		t.Fatalf("recomputed sample hash %s, want %s", sampleHash, report.SampleHash)
	}
	reportHash, err := report.ComputeReportHash()
	if err != nil {
		t.Fatal(err)
	}
	if reportHash != report.ReportHash {
		t.Fatalf("recomputed report hash %s, want %s", reportHash, report.ReportHash)
	}

	// Signing the same body again is deterministic and does not change either
	// hash.
	again := report
	if err := again.Sign(key.Private); err != nil {
		t.Fatal(err)
	}
	if again.ReportHash != report.ReportHash || again.SampleHash != report.SampleHash {
		t.Fatal("re-signing changed a content hash")
	}
}

func TestObserverReportHasNoSettlementOrPayloadFields(t *testing.T) {
	typ := reflect.TypeOf(observer.Report{})
	forbidden := map[string]bool{
		"Amount": true, "Price": true, "Eligible": true, "Settlement": true,
		"Credits": true, "Payload": true, "Destination": true, "DstAddr": true,
		"SrcAddr": true, "Session": true,
	}
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Name
		if forbidden[name] {
			t.Fatalf("observer report grew field %q", name)
		}
	}
}

func TestUnavailableReportIsSignedButNotObserved(t *testing.T) {
	key := testKey(t)
	sample := observer.UnavailableSample(observer.Target{
		Point:     observer.PointExitPublic,
		Interface: "eth0",
	}, observer.Reverse, observer.RX, 100, 200, "interface counters unavailable")
	if sample.Status != observer.StatusUnavailable {
		t.Fatalf("status=%s", sample.Status)
	}
	report, err := sample.BuildReport("obs-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := report.Sign(key.Private); err != nil {
		t.Fatal(err)
	}
	if err := report.Verify(key.Public); err != nil {
		t.Fatal(err)
	}
	if report.CaptureDropsAvailable || report.CaptureDrops != nil {
		t.Fatal("unavailable sysfs report claims capture drop accounting")
	}
	if report.EvidenceLevel != observer.EvidenceSysfsCounters {
		t.Fatalf("evidence level=%q", report.EvidenceLevel)
	}
}

func TestReportValidateRejectsInconsistentCaptureMetadata(t *testing.T) {
	key := testKey(t)
	report := signedTestReport(t, key)

	bad := report
	bad.CaptureDropsAvailable = true
	if err := bad.Validate(); err == nil {
		t.Fatal("capture_drops_available without drops passed validation")
	}
	zero := uint64(0)
	bad = report
	bad.CaptureDrops = &zero
	if err := bad.Validate(); err == nil {
		t.Fatal("capture_drops without availability passed validation")
	}
	bad = report
	bad.Coverage = 0.5
	bad.Status = observer.StatusObserved
	if err := bad.Validate(); err == nil {
		t.Fatal("OBSERVED report with partial coverage passed validation")
	}
}
