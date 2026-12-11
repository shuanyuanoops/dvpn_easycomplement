package observer

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// DefaultSysfsRoot is the Linux kernel network-device class directory.
const DefaultSysfsRoot = "/sys/class/net"

// Counters is one complete snapshot of the four kernel interface counters.
// They are kept together so a window is always built from two coherent reads.
type Counters struct {
	RXPackets uint64 `json:"rx_packets"`
	TXPackets uint64 `json:"tx_packets"`
	RXBytes   uint64 `json:"rx_bytes"`
	TXBytes   uint64 `json:"tx_bytes"`
}

// Value returns the packet and byte value for a counter direction.
func (c Counters) Value(counter Counter) (packets, bytes uint64, err error) {
	switch counter {
	case TX:
		return c.TXPackets, c.TXBytes, nil
	case RX:
		return c.RXPackets, c.RXBytes, nil
	default:
		return 0, 0, fmt.Errorf("observer: unknown counter %q", counter)
	}
}

// Snapshot is an interface counter reading with its own timestamp and ifindex.
type Snapshot struct {
	Interface      string
	InterfaceIndex int
	Counters       Counters
	ReadAt         int64 // UnixNano
}

// CounterReader reads one interface's counters. SysfsReader is the production
// implementation; tests use deterministic fakes.
type CounterReader interface {
	Snapshot(iface string) (Snapshot, error)
}

// SysfsReader reads /sys/class/net/<iface>/statistics counters. Root may be
// overridden in tests. It performs no packet capture and cannot report
// capture drops.
type SysfsReader struct {
	Root string
}

// Snapshot reads and parses the four counters plus the optional ifindex.
func (r SysfsReader) Snapshot(iface string) (Snapshot, error) {
	if !validInterfaceName(iface) {
		return Snapshot{}, fmt.Errorf("observer: invalid interface name %q", iface)
	}
	root := r.Root
	if root == "" {
		root = DefaultSysfsRoot
	}
	dir := filepath.Join(root, iface)
	stats := filepath.Join(dir, "statistics")

	rxPackets, err := readCounter(stats, "rx_packets")
	if err != nil {
		return Snapshot{}, err
	}
	txPackets, err := readCounter(stats, "tx_packets")
	if err != nil {
		return Snapshot{}, err
	}
	rxBytes, err := readCounter(stats, "rx_bytes")
	if err != nil {
		return Snapshot{}, err
	}
	txBytes, err := readCounter(stats, "tx_bytes")
	if err != nil {
		return Snapshot{}, err
	}

	index := 0
	if b, err := os.ReadFile(filepath.Join(dir, "ifindex")); err == nil {
		if n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 31); err == nil {
			index = int(n)
		}
	}

	return Snapshot{
		Interface:      iface,
		InterfaceIndex: index,
		Counters: Counters{
			RXPackets: rxPackets,
			TXPackets: txPackets,
			RXBytes:   rxBytes,
			TXBytes:   txBytes,
		},
		ReadAt: time.Now().UnixNano(),
	}, nil
}

// ReadCounters is a convenience wrapper around the default sysfs location.
func ReadCounters(iface string) (Counters, error) {
	s, err := (SysfsReader{}).Snapshot(iface)
	return s.Counters, err
}

func readCounter(dir, name string) (uint64, error) {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return 0, fmt.Errorf("observer: read interface counter %s: %w", name, err)
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("observer: parse interface counter %s: %w", name, err)
	}
	return n, nil
}

// validInterfaceName rejects values that could escape the sysfs class
// directory. Dots are allowed because VLAN names such as eth0.100 are valid.
func validInterfaceName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, "/\\\x00") {
		return false
	}
	return filepath.Base(name) == name
}

// ErrCounterReset means a counter moved backwards between two snapshots,
// usually because the interface was recreated. The delta is not meaningful.
var ErrCounterReset = errors.New("observer: interface counter reset")

// Window is two snapshots of the same interface.
type Window struct {
	Start Snapshot
	End   Snapshot
}

// NewWindow returns a window. It does not validate that both snapshots name
// the same interface; Delta does.
func NewWindow(start, end Snapshot) Window { return Window{Start: start, End: end} }

// Delta returns the packet and byte difference for one counter direction.
func (w Window) Delta(counter Counter) (packets, bytes uint64, err error) {
	if w.Start.Interface != "" && w.End.Interface != "" && w.Start.Interface != w.End.Interface {
		return 0, 0, fmt.Errorf("observer: window mixes interfaces %q and %q",
			w.Start.Interface, w.End.Interface)
	}
	prevP, prevB, err := w.Start.Counters.Value(counter)
	if err != nil {
		return 0, 0, err
	}
	curP, curB, err := w.End.Counters.Value(counter)
	if err != nil {
		return 0, 0, err
	}
	if curP < prevP || curB < prevB {
		return 0, 0, fmt.Errorf("%w: %s %s", ErrCounterReset, w.End.Interface, counter)
	}
	return curP - prevP, curB - prevB, nil
}
