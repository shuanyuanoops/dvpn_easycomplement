package observer_test

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"dvpn-sim/internal/observer"
)

type scriptedStep struct {
	snap observer.Snapshot
	err  error
}

type scriptedReader struct {
	mu    sync.Mutex
	steps map[string][]scriptedStep
}

func newScriptedReader() *scriptedReader {
	return &scriptedReader{steps: map[string][]scriptedStep{}}
}

func (r *scriptedReader) push(iface string, step scriptedStep) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.steps[iface] = append(r.steps[iface], step)
}

func (r *scriptedReader) Snapshot(iface string) (observer.Snapshot, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	list := r.steps[iface]
	if len(list) == 0 {
		return observer.Snapshot{}, fmt.Errorf("no scripted snapshot for %s", iface)
	}
	step := list[0]
	r.steps[iface] = list[1:]
	return step.snap, step.err
}

func scriptedSnapshot(iface string, index int, at int64, c observer.Counters) observer.Snapshot {
	return observer.Snapshot{Interface: iface, InterfaceIndex: index, ReadAt: at, Counters: c}
}

func sampleMap(samples []observer.Sample) map[string]observer.Sample {
	out := make(map[string]observer.Sample, len(samples))
	for _, s := range samples {
		out[string(s.ObservationPoint)+"/"+string(s.Counter)] = s
	}
	return out
}

func TestCollectorKeepsObservationPointsSeparate(t *testing.T) {
	reader := newScriptedReader()
	reader.push("tun0", scriptedStep{snap: scriptedSnapshot("tun0", 7, 1_000, observer.Counters{
		TXPackets: 100, TXBytes: 10_000, RXPackets: 50, RXBytes: 5_000,
	})})
	reader.push("tun0", scriptedStep{snap: scriptedSnapshot("tun0", 7, 2_000, observer.Counters{
		TXPackets: 110, TXBytes: 11_000, RXPackets: 60, RXBytes: 6_000,
	})})
	reader.push("eth0", scriptedStep{snap: scriptedSnapshot("eth0", 2, 1_000, observer.Counters{
		TXPackets: 1_000, TXBytes: 100_000, RXPackets: 2_000, RXBytes: 200_000,
	})})
	reader.push("eth0", scriptedStep{snap: scriptedSnapshot("eth0", 2, 2_000, observer.Counters{
		TXPackets: 1_050, TXBytes: 105_000, RXPackets: 2_100, RXBytes: 210_000,
	})})

	collector, err := observer.NewCollector("obs-1", reader, []observer.Target{
		{Point: observer.PointExitTUN, Interface: "tun0"},
		{Point: observer.PointExitPublic, Interface: "eth0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := collector.Collect(0); len(got) != 0 {
		t.Fatalf("baseline emitted %d reports", len(got))
	}
	samples := collector.Collect(0)
	if len(samples) != 4 {
		t.Fatalf("got %d samples, want 4", len(samples))
	}
	byKey := sampleMap(samples)

	tunRX := byKey["exit_tun/RX"]
	if tunRX.InterfaceID != "tun0" || tunRX.InterfaceIndex != 7 {
		t.Fatalf("tun RX interface=%+v", tunRX)
	}
	// The exit's TUN write is kernel TUN RX, so it is FORWARD.
	if tunRX.Direction != observer.Forward || tunRX.PacketsSeen != 10 || tunRX.BytesSeen != 1_000 {
		t.Fatalf("tun RX=%+v", tunRX)
	}
	tunTX := byKey["exit_tun/TX"]
	// The exit's TUN read is kernel TUN TX, so it is REVERSE.
	if tunTX.Direction != observer.Reverse || tunTX.PacketsSeen != 10 || tunTX.BytesSeen != 1_000 {
		t.Fatalf("tun TX=%+v", tunTX)
	}
	pubTX := byKey["exit_public/TX"]
	if pubTX.InterfaceID != "eth0" || pubTX.Direction != observer.Forward || pubTX.PacketsSeen != 50 || pubTX.BytesSeen != 5_000 {
		t.Fatalf("public TX=%+v", pubTX)
	}
	pubRX := byKey["exit_public/RX"]
	if pubRX.Direction != observer.Reverse || pubRX.PacketsSeen != 100 || pubRX.BytesSeen != 10_000 {
		t.Fatalf("public RX=%+v", pubRX)
	}
	for _, s := range samples {
		if s.WindowStart != 1_000 || s.WindowEnd != 2_000 {
			t.Fatalf("window %s: %d..%d", s.ObservationPoint, s.WindowStart, s.WindowEnd)
		}
		if s.Status != observer.StatusObserved {
			t.Fatalf("%s/%s status=%s reason=%s", s.ObservationPoint, s.Counter, s.Status, s.Reason)
		}
		if s.CaptureDropsAvailable || s.CaptureDrops != nil {
			t.Fatalf("%s/%s claims capture accounting", s.ObservationPoint, s.Counter)
		}
		if s.EvidenceLevel != observer.EvidenceSysfsCounters {
			t.Fatalf("evidence=%s", s.EvidenceLevel)
		}
	}

	// The two points must not be merged: a report names exactly one interface
	// and one point, and the public counters are not added to the TUN ones.
	if tunTX.InterfaceID == pubTX.InterfaceID {
		t.Fatal("tun and public reports share an interface")
	}
	if tunRX.PacketsSeen == pubTX.PacketsSeen {
		t.Fatalf("test data unexpectedly equal: %d", tunRX.PacketsSeen)
	}
}

func TestCollectorCounterResetIsIncomplete(t *testing.T) {
	reader := newScriptedReader()
	reader.push("tun0", scriptedStep{snap: scriptedSnapshot("tun0", 7, 1_000, observer.Counters{
		TXPackets: 100, TXBytes: 10_000, RXPackets: 50, RXBytes: 5_000,
	})})
	reader.push("tun0", scriptedStep{snap: scriptedSnapshot("tun0", 7, 2_000, observer.Counters{
		TXPackets: 10, TXBytes: 1_000, RXPackets: 60, RXBytes: 6_000,
	})})
	reader.push("eth0", scriptedStep{snap: scriptedSnapshot("eth0", 2, 1_000, observer.Counters{
		TXPackets: 100, TXBytes: 10_000, RXPackets: 200, RXBytes: 20_000,
	})})
	reader.push("eth0", scriptedStep{snap: scriptedSnapshot("eth0", 2, 2_000, observer.Counters{
		TXPackets: 110, TXBytes: 11_000, RXPackets: 220, RXBytes: 22_000,
	})})
	collector, err := observer.NewCollector("obs-1", reader, []observer.Target{
		{Point: observer.PointExitTUN, Interface: "tun0"},
		{Point: observer.PointExitPublic, Interface: "eth0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	collector.Collect(0) // baseline
	byKey := sampleMap(collector.Collect(0))

	tunTX := byKey["exit_tun/TX"]
	if tunTX.Status != observer.StatusIncomplete {
		t.Fatalf("reset TX status=%s", tunTX.Status)
	}
	if tunTX.PacketsSeen != 0 || tunTX.BytesSeen != 0 {
		t.Fatalf("reset TX fabricated a delta: %d/%d", tunTX.PacketsSeen, tunTX.BytesSeen)
	}
	if tunTX.Reason == "" {
		t.Fatal("reset TX has no reason")
	}
	if got := byKey["exit_tun/RX"]; got.Status != observer.StatusObserved {
		t.Fatalf("independent RX status=%s", got.Status)
	}
	if got := byKey["exit_public/TX"]; got.Status != observer.StatusObserved {
		t.Fatalf("public TX status=%s", got.Status)
	}
}

func TestCollectorUnavailableAndRecovery(t *testing.T) {
	reader := newScriptedReader()
	reader.push("tun0", scriptedStep{snap: scriptedSnapshot("tun0", 7, 1_000, observer.Counters{TXPackets: 100, TXBytes: 10_000})})
	reader.push("tun0", scriptedStep{err: errors.New("permission denied")})
	reader.push("tun0", scriptedStep{snap: scriptedSnapshot("tun0", 7, 3_000, observer.Counters{TXPackets: 120, TXBytes: 12_000})})
	reader.push("eth0", scriptedStep{snap: scriptedSnapshot("eth0", 2, 1_000, observer.Counters{TXPackets: 1, TXBytes: 1})})
	reader.push("eth0", scriptedStep{snap: scriptedSnapshot("eth0", 2, 2_500, observer.Counters{TXPackets: 2, TXBytes: 2})})
	reader.push("eth0", scriptedStep{snap: scriptedSnapshot("eth0", 2, 3_000, observer.Counters{TXPackets: 3, TXBytes: 3})})

	collector, err := observer.NewCollector("obs-1", reader, []observer.Target{
		{Point: observer.PointExitTUN, Interface: "tun0"},
		{Point: observer.PointExitPublic, Interface: "eth0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	collector.Collect(0) // baseline
	byKey := sampleMap(collector.Collect(2_500))
	tunTX := byKey["exit_tun/TX"]
	if tunTX.Status != observer.StatusUnavailable {
		t.Fatalf("failed read status=%s", tunTX.Status)
	}
	if tunTX.WindowStart != 1_000 || tunTX.WindowEnd != 2_500 {
		t.Fatalf("failed window=%d..%d", tunTX.WindowStart, tunTX.WindowEnd)
	}
	if tunTX.PacketsSeen != 0 || tunTX.BytesSeen != 0 {
		t.Fatal("unavailable report invented counters")
	}
	if collector.LastError() == "" {
		t.Fatal("collector did not record the read failure")
	}

	// Recovery spans the original baseline, so no counter interval is lost.
	byKey = sampleMap(collector.Collect(0))
	tunTX = byKey["exit_tun/TX"]
	if tunTX.Status != observer.StatusObserved || tunTX.PacketsSeen != 20 || tunTX.BytesSeen != 2_000 {
		t.Fatalf("recovered tun TX=%+v", tunTX)
	}
	if tunTX.WindowStart != 1_000 || tunTX.WindowEnd != 3_000 {
		t.Fatalf("recovered window=%d..%d", tunTX.WindowStart, tunTX.WindowEnd)
	}
	if collector.LastError() != "" {
		t.Fatalf("last error not cleared: %q", collector.LastError())
	}
}

func TestClassifyCaptureDropsAndCoverage(t *testing.T) {
	drops := uint64(3)
	cases := []struct {
		name    string
		err     error
		drops   *uint64
		cover   float64
		status  observer.Status
		reasons bool
	}{
		{"full kernel counters", nil, nil, 1, observer.StatusObserved, false},
		{"capture drops", nil, &drops, 1, observer.StatusIncomplete, true},
		{"partial coverage", nil, nil, 0.9, observer.StatusIncomplete, true},
		{"zero coverage", nil, nil, 0, observer.StatusUnavailable, true},
		{"counter reset", observer.ErrCounterReset, nil, 1, observer.StatusIncomplete, true},
		{"other delta error", errors.New("bad"), nil, 1, observer.StatusUnavailable, true},
	}
	for _, tc := range cases {
		status, reason := observer.Classify(tc.err, tc.drops, tc.cover)
		if status != tc.status {
			t.Fatalf("%s: status=%s, want %s", tc.name, status, tc.status)
		}
		if tc.reasons && reason == "" {
			t.Fatalf("%s: missing reason", tc.name)
		}
	}
}

func TestCaptureDropsRenderIncompleteReport(t *testing.T) {
	// This observer has no capture backend, but a future AF_PACKET observer
	// must be able to express drops honestly. Build that report shape directly
	// and check that it signs, verifies and keeps its evidence level distinct
	// from sysfs counters.
	drops := uint64(3)
	sample := observer.Sample{
		EvidenceLevel:         observer.EvidenceAFPacketCapture,
		Sampling:              observer.SamplingSampledPackets,
		Scope:                 observer.ScopeInterfaceWide,
		ObservationPoint:      observer.PointExitPublic,
		InterfaceID:           "eth0",
		InterfaceIndex:        2,
		WindowStart:           1_000,
		WindowEnd:             2_000,
		Direction:             observer.Forward,
		Counter:               observer.TX,
		PacketsSeen:           10,
		BytesSeen:             100,
		CaptureDrops:          &drops,
		CaptureDropsAvailable: true,
		Coverage:              0.9,
		Status:                observer.StatusIncomplete,
		Reason:                "packet capture reported 3 drops",
		Boundary:              "sampled AF_PACKET capture; interface-wide",
	}
	report, err := sample.BuildReport("obs-1")
	if err != nil {
		t.Fatal(err)
	}
	key := testKey(t)
	if err := report.Sign(key.Private); err != nil {
		t.Fatal(err)
	}
	if err := report.Verify(key.Public); err != nil {
		t.Fatal(err)
	}
	if report.Status != observer.StatusIncomplete {
		t.Fatalf("report status=%s", report.Status)
	}
	if report.EvidenceLevel != observer.EvidenceAFPacketCapture || !report.CaptureDropsAvailable {
		t.Fatalf("capture evidence lost: %+v", report)
	}
}

// TestForwardingHelperContinuesWhileObserverFails is a helper-level test only.
// The observer is a separate process and is not integrated into the forwarding
// path; this asserts that a forwarding loop sharing no state with an always-
// failing collector keeps making progress.
func TestForwardingHelperContinuesWhileObserverFails(t *testing.T) {
	reader := newScriptedReader()
	for i := 0; i < 3; i++ {
		reader.push("tun0", scriptedStep{err: errors.New("observer offline")})
		reader.push("eth0", scriptedStep{err: errors.New("observer offline")})
	}
	collector, err := observer.NewCollector("obs-1", reader, []observer.Target{
		{Point: observer.PointExitTUN, Interface: "tun0"},
		{Point: observer.PointExitPublic, Interface: "eth0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	collectorDone := make(chan struct{})
	go func() {
		defer close(collectorDone)
		for {
			select {
			case <-stop:
				return
			default:
				collector.Collect(time.Now().UnixNano())
			}
		}
	}()

	src := make(chan int)
	dst := make(chan int)
	go func() {
		for v := range src {
			dst <- v
		}
	}()
	const n = 100
	go func() {
		for i := 0; i < n; i++ {
			src <- i
		}
		close(src)
	}()
	for i := 0; i < n; i++ {
		select {
		case got := <-dst:
			if got != i {
				t.Fatalf("forwarded %d, want %d", got, i)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("forwarding stalled while observer was failing")
		}
	}
	close(stop)
	<-collectorDone
}

func TestCollectorRequiresTwoSeparateObservationPoints(t *testing.T) {
	reader := newScriptedReader()
	if _, err := observer.NewCollector("obs-1", reader, []observer.Target{
		{Point: observer.PointExitTUN, Interface: "tun0"},
	}); err == nil {
		t.Fatal("collector accepted a missing public target")
	}
	if _, err := observer.NewCollector("obs-1", reader, []observer.Target{
		{Point: observer.PointExitTUN, Interface: "same0"},
		{Point: observer.PointExitPublic, Interface: "same0"},
	}); err == nil {
		t.Fatal("collector accepted the same interface for both points")
	}
	if _, err := observer.NewCollector("obs-1", reader, []observer.Target{
		{Point: observer.PointExitTUN, Interface: "tun0"},
		{Point: observer.PointExitTUN, Interface: "tun1"},
	}); err == nil {
		t.Fatal("collector accepted duplicate observation points")
	}
	if _, err := observer.NewCollector("", reader, nil); err == nil {
		t.Fatal("collector accepted an empty observer id")
	}
}
