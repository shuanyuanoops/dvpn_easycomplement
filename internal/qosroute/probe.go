// Package qosroute monitors link health and coordinates circuit replacement.
// It has no authority to issue tickets, settle grants or change relay status.
package qosroute

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"syscall"
	"time"
)

type LinkQualitySample struct {
	RelayPubHex               string
	Reachable                 bool
	RTTMs, JitterMs, LossRate float64
	BandwidthBps              uint64
	LoadRatio                 float64
	SampledAt                 time.Time
	ConsecutiveFails          int
}

type ProbeResult struct {
	Reachable    bool
	RTT          time.Duration
	BandwidthBps uint64
	LoadRatio    float64
}

// A missed response is Reachable=false. A local configuration error or
// cancellation returns an error and must never count as a failed probe.
// Implementations must return on context cancellation. SimProber scripts
// run synchronously and must be finite and nonblocking.
type Prober interface {
	Probe(context.Context, string) (ProbeResult, error)
}

type SimProber struct {
	NowFn  func() time.Time
	Script func(string, time.Time) ProbeResult
}

func (s SimProber) Probe(ctx context.Context, id string) (ProbeResult, error) {
	if s.Script == nil {
		return ProbeResult{}, errors.New("qosroute: no probe script")
	}
	if err := ctx.Err(); err != nil {
		return ProbeResult{}, err
	}
	return s.Script(id, clock(s.NowFn)()), ctx.Err()
}

func clock(f func() time.Time) func() time.Time {
	if f == nil {
		return time.Now
	}
	return f
}

// UDPHealthProber targets a separate loopback health endpoint, never the
// onion data socket. Endpoints are a read-only map. Only a fresh 16-byte
// challenge travels in the request. The reply echoes it and appends an
// unsigned bandwidth hint and IEEE-754 load (both 64-bit big endian).
type UDPHealthProber struct {
	Endpoints map[string]netip.AddrPort
	Timeout   time.Duration
}

func (p UDPHealthProber) Probe(ctx context.Context, id string) (ProbeResult, error) {
	if err := ctx.Err(); err != nil {
		return ProbeResult{}, err
	}
	addr := p.Endpoints[id]
	if !addr.Addr().IsLoopback() || addr.Port() == 0 {
		return ProbeResult{}, errors.New("qosroute: missing local health endpoint")
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 300 * time.Millisecond
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return ProbeResult{}, err
	}
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return ProbeResult{}, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	start := time.Now()
	if err := conn.SetDeadline(start.Add(timeout)); err != nil {
		return ProbeResult{}, err
	}
	if _, err := conn.Write(nonce[:]); err != nil {
		return ProbeResult{}, err
	}
	var response [33]byte
	for {
		n, err := conn.Read(response[:])
		if ctx.Err() != nil {
			return ProbeResult{}, ctx.Err()
		}
		if err != nil {
			// A closed loopback port can report connection refused before timeout.
			if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, os.ErrDeadlineExceeded) {
				return ProbeResult{}, nil
			}
			return ProbeResult{}, err
		}
		if n != 32 || !bytes.Equal(nonce[:], response[:16]) {
			continue
		}
		load := math.Float64frombits(binary.BigEndian.Uint64(response[24:32]))
		if !validRatio(load) {
			return ProbeResult{}, errors.New("qosroute: invalid load hint")
		}
		return ProbeResult{true, time.Since(start), binary.BigEndian.Uint64(response[16:24]), load}, nil
	}
}

// ServeHealth runs synchronously on a dedicated loopback socket owned by
// the caller. Tie ctx to relay lifetime. Hints are telemetry, not proof of
// capacity or of successful data forwarding.
func ServeHealth(ctx context.Context, conn *net.UDPConn, hints func() (uint64, float64)) error {
	if conn == nil || !conn.LocalAddr().(*net.UDPAddr).IP.IsLoopback() || hints == nil {
		return errors.New("qosroute: invalid local health server")
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	var buf [32]byte
	for {
		n, peer, err := conn.ReadFromUDP(buf[:17])
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return err
		}
		if n != 16 || !peer.IP.IsLoopback() {
			continue
		}
		bps, load := hints()
		if !validRatio(load) {
			continue
		}
		binary.BigEndian.PutUint64(buf[16:24], bps)
		binary.BigEndian.PutUint64(buf[24:], math.Float64bits(load))
		if _, err := conn.WriteToUDP(buf[:], peer); err != nil {
			return err
		}
	}
}

type linkHistory struct {
	last                  LinkQualitySample
	previousRTT           float64
	initialized           bool
	losses                []bool
	cursor, missed, count int
}

func (h *linkHistory) add(sample ProbeResult, now time.Time) LinkQualitySample {
	v := &h.last
	v.SampledAt = now
	v.Reachable = sample.Reachable
	if h.losses[h.cursor] {
		h.missed--
	}
	h.losses[h.cursor] = !v.Reachable
	h.cursor = (h.cursor + 1) % len(h.losses)
	h.count = min(h.count+1, len(h.losses))
	if !v.Reachable {
		h.missed++
		if v.ConsecutiveFails < math.MaxInt {
			v.ConsecutiveFails++
		}
	} else {
		v.ConsecutiveFails = 0
		raw := float64(sample.RTT) / float64(time.Millisecond)
		if h.initialized {
			v.RTTMs += (raw - v.RTTMs) / 8
			v.JitterMs += (math.Abs(raw-h.previousRTT) - v.JitterMs) / 16
		} else {
			v.RTTMs = raw
			h.initialized = true
		}
		h.previousRTT = raw
		v.BandwidthBps, v.LoadRatio = sample.BandwidthBps, sample.LoadRatio
	}
	v.LossRate = float64(h.missed) / float64(h.count)
	return *v
}

// Monitor performs one finite round on demand or on each tick. Each
// round probes links concurrently and joins all workers before returning.
type Monitor struct {
	source   Prober
	now      func() time.Time
	window   int
	mu       sync.Mutex
	history  map[string]*linkHistory
	life     context.Context
	cancel   context.CancelFunc
	inFlight sync.WaitGroup
	done     chan struct{}
	closed   bool
}

func NewMonitor(source Prober, window int, nowFn func() time.Time) (*Monitor, error) {
	if source == nil || window <= 0 || window > 65536 {
		return nil, errors.New("qosroute: invalid monitor")
	}
	life, cancel := context.WithCancel(context.Background())
	return &Monitor{life: life, cancel: cancel, source: source, window: window, now: clock(nowFn), history: map[string]*linkHistory{}}, nil
}

func (m *Monitor) Sample(ctx context.Context, id string) (LinkQualitySample, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return LinkQualitySample{}, ErrClosed
	}
	m.inFlight.Add(1)
	m.mu.Unlock()
	defer m.inFlight.Done()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(m.life, cancel)
	defer stop()
	if id == "" {
		return LinkQualitySample{}, errors.New("qosroute: empty relay")
	}
	r, err := m.source.Probe(ctx, id)
	if err != nil {
		return LinkQualitySample{}, err
	}
	if err := ctx.Err(); err != nil {
		return LinkQualitySample{}, err
	}
	if r.RTT < 0 || !validRatio(r.LoadRatio) {
		return LinkQualitySample{}, errors.New("qosroute: invalid observation")
	}
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return LinkQualitySample{}, ErrClosed
	}
	h := m.history[id]
	if h == nil {
		h = &linkHistory{last: LinkQualitySample{RelayPubHex: id}, losses: make([]bool, m.window)}
		m.history[id] = h
	}
	return h.add(r, now), nil
}

// Start emits complete rounds on ticks. The caller owns the ticker and
// may inject a manual channel. Send and in-flight probes are cancellable.
func (m *Monitor) Start(parent context.Context, ids []string, ticks <-chan time.Time) (<-chan ProbeRound, error) {
	if len(ids) == 0 || ticks == nil {
		return nil, errors.New("qosroute: no probe targets or ticks")
	}
	ids = slices.Clone(ids)
	slices.Sort(ids)
	if ids[0] == "" || len(slices.Compact(ids)) != len(ids) {
		return nil, errors.New("qosroute: invalid probe targets")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.done != nil {
		return nil, errors.New("qosroute: monitor already started or closed")
	}
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(m.life, cancel)
	m.done = make(chan struct{})
	out := make(chan ProbeRound)
	go func() {
		defer close(m.done)
		defer stop()
		defer close(out)
		defer cancel()
		for {
			select {
			case <-ctx.Done():
				return
			case _, ok := <-ticks:
				if !ok {
					return
				}
			}
			samples := make([]LinkQualitySample, len(ids))
			errs := make([]error, len(ids))
			var wg sync.WaitGroup
			for i, id := range ids {
				wg.Go(func() { samples[i], errs[i] = m.Sample(ctx, id) })
			}
			wg.Wait()
			select {
			case <-ctx.Done():
				return
			case out <- ProbeRound{samples, errors.Join(errs...)}:
			}
		}
	}()
	return out, nil
}

type ProbeRound struct {
	Samples []LinkQualitySample
	Err     error
}

func (m *Monitor) Close() {
	m.mu.Lock()
	m.closed = true
	done := m.done
	m.mu.Unlock()
	m.cancel()
	if done != nil {
		<-done
	}
	m.inFlight.Wait()
}
