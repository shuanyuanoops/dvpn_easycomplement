package qosroute

import (
	"context"
	"errors"
	"math"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestUDPHealth(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := UDPHealthProber{Endpoints: map[string]netip.AddrPort{"local": conn.LocalAddr().(*net.UDPAddr).AddrPort()}}
	if _, err := p.Probe(ctx, "unknown"); err == nil {
		t.Fatal("unknown endpoint counted as a miss")
	}
	done := make(chan error, 1)
	go func() { done <- ServeHealth(ctx, conn, func() (uint64, float64) { return 123456, .4 }) }()
	result, err := p.Probe(ctx, "local")
	if err != nil || !result.Reachable || result.BandwidthBps != 123456 || result.LoadRatio != .4 || result.RTT < 0 {
		t.Fatal(result, err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := p.Probe(ctx, "local"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestProbeEWMAAndSlidingLoss(t *testing.T) {
	now := time.Unix(100, 0)
	clock := func() time.Time { return now }
	sim := SimProber{NowFn: clock, Script: func(id string, at time.Time) ProbeResult {
		switch at.Unix() {
		case 100:
			return ProbeResult{true, 16 * time.Millisecond, 100, .4}
		case 101:
			return ProbeResult{true, 32 * time.Millisecond, 200, .2}
		case 102, 103:
			return ProbeResult{}
		case 104:
			return ProbeResult{true, time.Millisecond, 100, math.NaN()}
		default:
			return ProbeResult{true, 32 * time.Millisecond, 300, .5}
		}
	}}
	m, err := NewMonitor(sim, 3, clock)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	for i, loss := range []float64{0, 0, 1.0 / 3, 2.0 / 3, -1, 2.0 / 3, 1.0 / 3, 0} {
		now = time.Unix(int64(100+i), 0)
		v, err := m.Sample(t.Context(), "A")
		if loss < 0 {
			if err == nil {
				t.Fatal("invalid load")
			}
			continue
		}
		if err != nil || v.SampledAt != now || v.LossRate != loss {
			t.Fatal(i, v, err)
		}
		if i == 1 && (v.JitterMs != 1 || v.RTTMs != 18 || v.BandwidthBps != 200) {
			t.Fatal(v)
		}
		if (i == 2 || i == 3) && (v.ConsecutiveFails != i-1 || v.Reachable) || i > 4 && v.ConsecutiveFails != 0 {
			t.Fatal(i, v)
		}
	}
}

type probeFunc func(context.Context, string) (ProbeResult, error)

func (f probeFunc) Probe(ctx context.Context, k string) (ProbeResult, error) { return f(ctx, k) }

func TestMonitorCloseAndCancellation(t *testing.T) {
	started := make(chan struct{}, 2)
	probe := probeFunc(func(ctx context.Context, id string) (ProbeResult, error) {
		started <- struct{}{}
		<-ctx.Done()
		return ProbeResult{}, ctx.Err()
	})
	m, err := NewMonitor(probe, 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	ticks := make(chan time.Time, 1)
	rounds, err := m.Start(t.Context(), []string{"b", "a"}, ticks)
	if err != nil {
		t.Fatal(err)
	}
	ticks <- time.Time{}
	<-started
	<-started // both network callbacks entered, neither holds the monitor lock
	m.Close()
	for r := range rounds {
		if r.Err == nil {
			t.Fatal("cancellation counted as a probe")
		}
	}
	m.Close()
	if _, err := m.Sample(t.Context(), "a"); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

func TestMonitorCloseCancelsDirectSample(t *testing.T) {
	started, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	m, err := NewMonitor(probeFunc(func(ctx context.Context, _ string) (ProbeResult, error) {
		close(started)
		<-ctx.Done()
		close(canceled)
		<-release
		return ProbeResult{}, ctx.Err()
	}), 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	sampled := make(chan error, 1)
	go func() { _, err := m.Sample(context.Background(), "A"); sampled <- err }()
	<-started
	closed := make(chan struct{})
	go func() { m.Close(); close(closed) }()
	select {
	case <-canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("direct sample was not canceled")
	}
	select {
	case <-closed:
		t.Fatal("Close returned before the prober")
	default:
	}
	close(release)
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not join the sample")
	}
	if err := <-sampled; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if len(m.history) != 0 {
		t.Fatal("cancellation affected history")
	}
	m.Close()
}
