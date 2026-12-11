package observer

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

// Target is one observation point bound to one interface. The two required
// points are exit_tun and exit_public; they must be different interfaces so
// the counters cannot be accidentally conflated.
type Target struct {
	Point     ObservationPoint
	Interface string
}

// Boundary returns the report text that makes the measurement boundary
// explicit for this observation point.
func (t Target) Boundary() string {
	switch t.Point {
	case PointExitTUN:
		return "exit TUN interface kernel counters, interface-wide; TUN has no link-layer header so packets are logical IP packets; the exit's writes are kernel TUN RX and map to FORWARD, the exit's reads are kernel TUN TX and map to REVERSE; no payload, no address, no session correlation"
	case PointExitPublic:
		return "exit public interface kernel counters, interface-wide; includes unrelated host traffic and post-NAT/encapsulation bytes; TX maps to FORWARD and RX maps to REVERSE; no payload, no address, no session correlation"
	default:
		return "interface-wide kernel counters; no payload, no address, no session correlation"
	}
}

// Sample is one unsigned observation window for one point, direction and
// counter. It is converted to a Report with BuildReport and then signed.
type Sample struct {
	EvidenceLevel         string
	Sampling              string
	Scope                 string
	ObservationPoint      ObservationPoint
	InterfaceID           string
	InterfaceIndex        int
	WindowStart           int64
	WindowEnd             int64
	Direction             Direction
	Counter               Counter
	PacketsSeen           uint64
	BytesSeen             uint64
	CaptureDrops          *uint64
	CaptureDropsAvailable bool
	Coverage              float64
	Status                Status
	Reason                string
	Boundary              string
}

// BuildReport converts a sample into an unsigned report. Sign must be called
// before the report is stored or served.
func (s Sample) BuildReport(observerID string) (Report, error) {
	r := Report{
		Version:               Version,
		ObserverID:            observerID,
		EvidenceLevel:         s.EvidenceLevel,
		Sampling:              s.Sampling,
		Scope:                 s.Scope,
		ObservationPoint:      s.ObservationPoint,
		InterfaceID:           s.InterfaceID,
		InterfaceIndex:        s.InterfaceIndex,
		WindowStart:           s.WindowStart,
		WindowEnd:             s.WindowEnd,
		Direction:             s.Direction,
		Counter:               s.Counter,
		PacketsSeen:           s.PacketsSeen,
		BytesSeen:             s.BytesSeen,
		CaptureDrops:          s.CaptureDrops,
		CaptureDropsAvailable: s.CaptureDropsAvailable,
		Coverage:              s.Coverage,
		Status:                s.Status,
		Reason:                s.Reason,
		Boundary:              s.Boundary,
	}
	h, err := r.ComputeSampleHash()
	if err != nil {
		return Report{}, err
	}
	r.SampleHash = h
	return r, nil
}

// Classify turns a delta read plus optional capture coverage into a status.
// Kernel counter windows have coverage 1 and nil drops and are OBSERVED.
func Classify(deltaErr error, captureDrops *uint64, coverage float64) (Status, string) {
	if deltaErr != nil {
		if errors.Is(deltaErr, ErrCounterReset) {
			return StatusIncomplete, "interface counter reset or wrapped inside the window"
		}
		return StatusUnavailable, "interface counter window invalid"
	}
	if coverage <= 0 {
		return StatusUnavailable, "observation coverage is zero"
	}
	if captureDrops != nil && *captureDrops > 0 {
		return StatusIncomplete, fmt.Sprintf("packet capture reported %d drops", *captureDrops)
	}
	if coverage < 1 {
		return StatusIncomplete, "observation coverage is below 1"
	}
	return StatusObserved, ""
}

// BuildSample computes one sysfs counter delta and classifies it. A counter
// reset yields zero deltas and INCOMPLETE status rather than a huge or negative
// number. This implementation has no packet-capture backend, so capture drops
// are always unavailable here.
func BuildSample(w Window, target Target, direction Direction, counter Counter) Sample {
	packets, bytes, err := w.Delta(counter)
	status, reason := Classify(err, nil, 1)
	coverage := 1.0
	if err != nil {
		packets, bytes = 0, 0
		coverage = 0
	}
	start, end := w.Start, w.End
	if start.ReadAt <= 0 {
		start.ReadAt = end.ReadAt
	}
	if end.ReadAt <= 0 {
		end.ReadAt = start.ReadAt
	}
	if end.ReadAt < start.ReadAt {
		end.ReadAt = start.ReadAt
	}
	iface := end.Interface
	if iface == "" {
		iface = target.Interface
	}
	return Sample{
		EvidenceLevel:         EvidenceSysfsCounters,
		Sampling:              SamplingFullInterfaceCounters,
		Scope:                 ScopeInterfaceWide,
		ObservationPoint:      target.Point,
		InterfaceID:           iface,
		InterfaceIndex:        end.InterfaceIndex,
		WindowStart:           start.ReadAt,
		WindowEnd:             end.ReadAt,
		Direction:             direction,
		Counter:               counter,
		PacketsSeen:           packets,
		BytesSeen:             bytes,
		CaptureDrops:          nil,
		CaptureDropsAvailable: false,
		Coverage:              coverage,
		Status:                status,
		Reason:                reason,
		Boundary:              target.Boundary(),
	}
}

// UnavailableSample records a failed observation for one direction without
// inventing a counter delta.
func UnavailableSample(target Target, direction Direction, counter Counter, start, end int64, reason string) Sample {
	if start <= 0 {
		start = end
	}
	if end < start {
		end = start
	}
	return Sample{
		EvidenceLevel:    EvidenceSysfsCounters,
		Sampling:         SamplingFullInterfaceCounters,
		Scope:            ScopeInterfaceWide,
		ObservationPoint: target.Point,
		InterfaceID:      target.Interface,
		WindowStart:      start,
		WindowEnd:        end,
		Direction:        direction,
		Counter:          counter,
		Coverage:         0,
		Status:           StatusUnavailable,
		Reason:           reason,
		Boundary:         target.Boundary(),
	}
}

// Collector owns the baseline snapshots for the two observation points. It is
// intentionally not connected to the forwarding path or to ExitMeter.
type Collector struct {
	mu         sync.Mutex
	observerID string
	reader     CounterReader
	targets    []Target
	prev       map[string]Snapshot
	lastErr    string
}

// NewCollector validates the targets and returns a collector. It requires at
// least one exit_tun target and one exit_public target, and rejects duplicate
// interfaces so the two observation points stay separate.
func NewCollector(observerID string, reader CounterReader, targets []Target) (*Collector, error) {
	if observerID == "" {
		return nil, errors.New("observer: collector has no observer id")
	}
	if reader == nil {
		return nil, errors.New("observer: collector has no counter reader")
	}
	if len(targets) == 0 {
		return nil, errors.New("observer: collector has no targets")
	}
	seenPoint := map[ObservationPoint]bool{}
	seenIface := map[string]bool{}
	for _, t := range targets {
		if t.Point != PointExitTUN && t.Point != PointExitPublic {
			return nil, fmt.Errorf("observer: invalid target point %q", t.Point)
		}
		if !validInterfaceName(t.Interface) {
			return nil, fmt.Errorf("observer: invalid target interface %q", t.Interface)
		}
		if seenPoint[t.Point] {
			return nil, fmt.Errorf("observer: duplicate target point %q", t.Point)
		}
		if seenIface[t.Interface] {
			return nil, fmt.Errorf("observer: interface %q used for more than one point", t.Interface)
		}
		seenPoint[t.Point] = true
		seenIface[t.Interface] = true
	}
	if !seenPoint[PointExitTUN] || !seenPoint[PointExitPublic] {
		return nil, errors.New("observer: both exit_tun and exit_public targets are required")
	}
	return &Collector{
		observerID: observerID,
		reader:     reader,
		targets:    append([]Target(nil), targets...),
		prev:       map[string]Snapshot{},
	}, nil
}

// Collect reads all targets once. The first successful read of an interface
// establishes a baseline and emits no report for it. Every later read emits two
// samples per target (FORWARD/TX and REVERSE/RX). A read failure emits
// UNAVAILABLE samples and keeps the old baseline, so recovery still covers the
// full counter interval.
func (c *Collector) Collect(now int64) []Sample {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now <= 0 {
		now = time.Now().UnixNano()
	}
	if len(c.targets) == 0 {
		return nil
	}
	// Keep output order deterministic regardless of map iteration.
	targets := append([]Target(nil), c.targets...)
	sort.SliceStable(targets, func(i, j int) bool {
		if targets[i].Point != targets[j].Point {
			return targets[i].Point < targets[j].Point
		}
		return targets[i].Interface < targets[j].Interface
	})

	var out []Sample
	var firstErr error
	for _, target := range targets {
		key := string(target.Point) + "\x00" + target.Interface
		cur, err := c.reader.Snapshot(target.Interface)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			start := now
			if prev, ok := c.prev[key]; ok && prev.ReadAt > 0 {
				start = prev.ReadAt
			}
			reason := "interface counters unavailable"
			if errors.Is(err, ErrCounterReset) {
				reason = "interface counter reset"
			}
			for _, dc := range directionCounters(target.Point) {
				out = append(out, UnavailableSample(target, dc.direction, dc.counter, start, now, reason))
			}
			continue
		}
		if cur.ReadAt <= 0 {
			cur.ReadAt = now
		}
		if cur.Interface == "" {
			cur.Interface = target.Interface
		}
		prev, ok := c.prev[key]
		c.prev[key] = cur
		if !ok {
			continue // baseline only
		}
		w := NewWindow(prev, cur)
		for _, dc := range directionCounters(target.Point) {
			out = append(out, BuildSample(w, target, dc.direction, dc.counter))
		}
	}
	if firstErr != nil {
		// Do not put a sysfs path or other local detail into the report/health
		// surface; the command logs the detailed error to stderr.
		c.lastErr = "interface counter read failed"
	} else {
		c.lastErr = ""
	}
	return out
}

type directionCounter struct {
	direction Direction
	counter   Counter
}

// directionCounters returns the point-specific counter-to-direction mapping.
// TUN counters are named from the kernel's viewpoint: userspace writes (exit
// forward traffic) are TUN RX, userspace reads (exit reverse traffic) are TUN
// TX. The public interface uses normal host TX/RX naming.
func directionCounters(point ObservationPoint) []directionCounter {
	if point == PointExitTUN {
		return []directionCounter{
			{direction: Forward, counter: RX},
			{direction: Reverse, counter: TX},
		}
	}
	return []directionCounter{
		{direction: Forward, counter: TX},
		{direction: Reverse, counter: RX},
	}
}

// LastError returns a generic, path-free summary of the most recent collect.
func (c *Collector) LastError() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastErr
}
