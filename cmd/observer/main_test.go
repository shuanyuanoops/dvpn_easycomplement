package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"dvpn-sim/internal/observer"
)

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
