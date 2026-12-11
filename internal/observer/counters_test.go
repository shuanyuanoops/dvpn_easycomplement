package observer_test

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"dvpn-sim/internal/observer"
)

func writeFakeSysfs(t *testing.T, root, iface string, counters observer.Counters, index int) {
	t.Helper()
	stats := filepath.Join(root, iface, "statistics")
	if err := os.MkdirAll(stats, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name string, v uint64) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(stats, name), []byte(strconv.FormatUint(v, 10)+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("rx_packets", counters.RXPackets)
	write("tx_packets", counters.TXPackets)
	write("rx_bytes", counters.RXBytes)
	write("tx_bytes", counters.TXBytes)
	if index > 0 {
		if err := os.WriteFile(filepath.Join(root, iface, "ifindex"), []byte(strconv.Itoa(index)+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSysfsReaderReadsKernelCounters(t *testing.T) {
	root := t.TempDir()
	want := observer.Counters{RXPackets: 11, TXPackets: 12, RXBytes: 1100, TXBytes: 1200}
	writeFakeSysfs(t, root, "tun0", want, 7)

	reader := observer.SysfsReader{Root: root}
	snap, err := reader.Snapshot("tun0")
	if err != nil {
		t.Fatal(err)
	}
	if snap.Interface != "tun0" || snap.InterfaceIndex != 7 {
		t.Fatalf("snapshot identity: %+v", snap)
	}
	if snap.Counters != want {
		t.Fatalf("counters=%+v, want %+v", snap.Counters, want)
	}
	if snap.ReadAt <= 0 {
		t.Fatalf("read_at=%d", snap.ReadAt)
	}
}

func TestSysfsReaderRejectsMissingCounterAndBadValues(t *testing.T) {
	root := t.TempDir()
	writeFakeSysfs(t, root, "tun0", observer.Counters{}, 0)
	reader := observer.SysfsReader{Root: root}
	if err := os.Remove(filepath.Join(root, "tun0", "statistics", "tx_bytes")); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.Snapshot("tun0"); err == nil {
		t.Fatal("missing tx_bytes counter did not fail")
	}

	root = t.TempDir()
	writeFakeSysfs(t, root, "tun0", observer.Counters{}, 0)
	if err := os.WriteFile(filepath.Join(root, "tun0", "statistics", "rx_packets"), []byte("not-a-number\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	reader = observer.SysfsReader{Root: root}
	if _, err := reader.Snapshot("tun0"); err == nil {
		t.Fatal("invalid rx_packets did not fail")
	}
}

func TestSysfsReaderRealLoopback(t *testing.T) {
	// This environment exposes Linux sysfs; the test is skipped on hosts that
	// do not. It proves the real source, not just the fake-root parser.
	if _, err := os.Stat("/sys/class/net/lo/statistics/rx_packets"); err != nil {
		t.Skip("sysfs network counters not available")
	}
	snap, err := (observer.SysfsReader{}).Snapshot("lo")
	if err != nil {
		t.Fatalf("read real loopback counters: %v", err)
	}
	if snap.Interface != "lo" || snap.InterfaceIndex <= 0 || snap.ReadAt <= 0 {
		t.Fatalf("real snapshot identity: %+v", snap)
	}
}

func TestSysfsReaderRejectsPathEscapes(t *testing.T) {
	reader := observer.SysfsReader{Root: t.TempDir()}
	for _, name := range []string{"", ".", "..", "../etc", "a/b", `a\b`} {
		if _, err := reader.Snapshot(name); err == nil {
			t.Fatalf("interface name %q was accepted", name)
		}
	}
}

func TestWindowDeltas(t *testing.T) {
	start := observer.Snapshot{
		Interface: "tun0",
		Counters:  observer.Counters{RXPackets: 100, TXPackets: 200, RXBytes: 1000, TXBytes: 2000},
		ReadAt:    1_000,
	}
	end := observer.Snapshot{
		Interface: "tun0",
		Counters:  observer.Counters{RXPackets: 140, TXPackets: 230, RXBytes: 1500, TXBytes: 2400},
		ReadAt:    2_000,
	}
	w := observer.NewWindow(start, end)

	packets, bytes, err := w.Delta(observer.TX)
	if err != nil {
		t.Fatal(err)
	}
	if packets != 30 || bytes != 400 {
		t.Fatalf("TX delta packets=%d bytes=%d, want 30/400", packets, bytes)
	}
	packets, bytes, err = w.Delta(observer.RX)
	if err != nil {
		t.Fatal(err)
	}
	if packets != 40 || bytes != 500 {
		t.Fatalf("RX delta packets=%d bytes=%d, want 40/500", packets, bytes)
	}
}

func TestWindowDeltaDetectsCounterReset(t *testing.T) {
	start := observer.Snapshot{
		Interface: "tun0",
		Counters:  observer.Counters{TXPackets: 100, TXBytes: 1000, RXPackets: 50, RXBytes: 500},
		ReadAt:    1_000,
	}
	end := observer.Snapshot{
		Interface: "tun0",
		Counters:  observer.Counters{TXPackets: 10, TXBytes: 100, RXPackets: 60, RXBytes: 600},
		ReadAt:    2_000,
	}
	w := observer.NewWindow(start, end)
	if _, _, err := w.Delta(observer.TX); !errors.Is(err, observer.ErrCounterReset) {
		t.Fatalf("TX reset error=%v", err)
	}
	// A reset in TX must not corrupt the independent RX counter.
	if packets, bytes, err := w.Delta(observer.RX); err != nil || packets != 10 || bytes != 100 {
		t.Fatalf("RX delta=%d/%d err=%v", packets, bytes, err)
	}

	other := observer.Snapshot{Interface: "eth0", ReadAt: 2_000}
	if _, _, err := observer.NewWindow(start, other).Delta(observer.TX); err == nil {
		t.Fatal("window mixing interfaces did not fail")
	}
}
