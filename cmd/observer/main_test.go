package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dvpn-sim/internal/observer"
)

func testSignedReport(t *testing.T, key observer.Key, status observer.Status, bytesSeen uint64) observer.Report {
	t.Helper()
	coverage := 1.0
	if status != observer.StatusObserved {
		coverage = 0
	}
	sample := observer.Sample{
		EvidenceLevel:    observer.EvidenceSysfsCounters,
		Sampling:         observer.SamplingFullInterfaceCounters,
		Scope:            observer.ScopeInterfaceWide,
		ObservationPoint: observer.PointExitTUN,
		InterfaceID:      "dvpn1",
		InterfaceIndex:   7,
		WindowStart:      1_000,
		WindowEnd:        2_000,
		Direction:        observer.Forward,
		Counter:          observer.RX,
		PacketsSeen:      bytesSeen / 100,
		BytesSeen:        bytesSeen,
		Coverage:         coverage,
		Status:           status,
		Boundary:         "interface-wide kernel counters",
	}
	report, err := sample.BuildReport("exit-observer")
	if err != nil {
		t.Fatal(err)
	}
	if err := report.Sign(key.Private); err != nil {
		t.Fatal(err)
	}
	return report
}

func writeReportJSONL(t *testing.T, path string, reports []observer.Report) {
	t.Helper()
	var b bytes.Buffer
	for _, report := range reports {
		body, err := observer.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(body)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRunVersionAndUsage(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"-version"}, &out, &errOut); code != 0 {
		t.Fatalf("-version exit=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "report_version=2") {
		t.Fatalf("-version output=%q", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run(nil, &out, &errOut); code != 2 {
		t.Fatalf("missing flags exit=%d, want 2", code)
	}
	if !strings.Contains(errOut.String(), "-tun is required") {
		t.Fatalf("missing flags stderr=%q", errOut.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"-tun", "same0", "-public", "same0"}, &out, &errOut); code != 2 {
		t.Fatalf("same interface exit=%d, want 2", code)
	}
	if !strings.Contains(errOut.String(), "different interfaces") {
		t.Fatalf("same interface stderr=%q", errOut.String())
	}
}

func TestEmitSignsAndStoresReports(t *testing.T) {
	key, err := observer.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	store, err := observer.OpenStore(filepath.Join(t.TempDir(), "reports.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	sample := observer.Sample{
		EvidenceLevel:    observer.EvidenceSysfsCounters,
		Sampling:         observer.SamplingFullInterfaceCounters,
		Scope:            observer.ScopeInterfaceWide,
		ObservationPoint: observer.PointExitPublic,
		InterfaceID:      "eth0",
		InterfaceIndex:   2,
		WindowStart:      1_000,
		WindowEnd:        2_000,
		Direction:        observer.Reverse,
		Counter:          observer.RX,
		PacketsSeen:      4,
		BytesSeen:        400,
		Coverage:         1,
		Status:           observer.StatusObserved,
		Boundary:         "interface-wide kernel counters",
	}
	var log bytes.Buffer
	emit(&log, "obs-1", key, store, []observer.Sample{sample})
	if store.Len() != 1 {
		t.Fatalf("stored=%d, want 1; log=%s", store.Len(), log.String())
	}
	reports := store.List(observer.Filter{})
	if len(reports) != 1 {
		t.Fatalf("listed=%d", len(reports))
	}
	if err := reports[0].Verify(key.Public); err != nil {
		t.Fatalf("stored report does not verify: %v", err)
	}
	if reports[0].SettlementEligible() {
		t.Fatal("stored report is settlement eligible")
	}
}

// TestReportPubDerivesKeyFromSignedJSONL proves the E2E pin comes from the
// signed report bytes, not from the observer's private-key file: the helper
// reads just the JSONL and prints the key that actually signed it.
func TestReportPubDerivesKeyFromSignedJSONL(t *testing.T) {
	key, err := observer.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "observer-reports.jsonl")
	writeReportJSONL(t, path, []observer.Report{
		testSignedReport(t, key, observer.StatusObserved, 1200),
		testSignedReport(t, key, observer.StatusObserved, 0),
	})
	var stdout, stderr bytes.Buffer
	if code := run([]string{"report-pub", "-jsonl", path}, &stdout, &stderr); code != 0 {
		t.Fatalf("report-pub exit=%d stderr=%s", code, stderr.String())
	}
	want := "pub=" + hex.EncodeToString(key.Public)
	if !strings.Contains(stdout.String(), want) {
		t.Fatalf("report-pub output %q does not contain %q", stdout.String(), want)
	}
	if !strings.Contains(stdout.String(), "observed=2") {
		t.Fatalf("report-pub output %q does not count observed reports", stdout.String())
	}
}

// TestReportPubRejectsTamperedAndNonObserved is the negative side: a report
// whose signed body was changed without re-signing must not supply a pin, and
// a file with no valid OBSERVED window must fail instead of silently pinning an
// identity. The auditor independently repeats the signature check.
func TestReportPubRejectsTamperedAndNonObserved(t *testing.T) {
	key, err := observer.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()

	tampered := testSignedReport(t, key, observer.StatusObserved, 1200)
	tampered.BytesSeen++
	tamperedPath := filepath.Join(dir, "tampered.jsonl")
	writeReportJSONL(t, tamperedPath, []observer.Report{tampered})
	var stdout, stderr bytes.Buffer
	if code := run([]string{"report-pub", "-jsonl", tamperedPath}, &stdout, &stderr); code == 0 {
		t.Fatalf("tampered report supplied a pin: stdout=%s", stdout.String())
	}
	if !strings.Contains(stderr.String(), "does not verify") {
		t.Fatalf("tampered report stderr=%q", stderr.String())
	}

	unavailablePath := filepath.Join(dir, "unavailable.jsonl")
	writeReportJSONL(t, unavailablePath, []observer.Report{
		testSignedReport(t, key, observer.StatusUnavailable, 0),
	})
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"report-pub", "-jsonl", unavailablePath}, &stdout, &stderr); code == 0 {
		t.Fatalf("non-OBSERVED report supplied a pin: stdout=%s", stdout.String())
	}
	if !strings.Contains(stderr.String(), "no valid OBSERVED report") {
		t.Fatalf("non-OBSERVED stderr=%q", stderr.String())
	}

	emptyPath := filepath.Join(dir, "empty.jsonl")
	if err := os.WriteFile(emptyPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"report-pub", "-jsonl", emptyPath}, &stdout, &stderr); code == 0 {
		t.Fatal("empty report file supplied a pin")
	}
}
