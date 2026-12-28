package qosroute

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

type testCircuit struct {
	name      string
	preserved atomic.Int32
	drained   atomic.Bool
	onClose   func() error
}

func (f *testCircuit) ID() string           { return f.name }
func (f *testCircuit) BeginDrain()          { f.drained.Store(true) }
func (f *testCircuit) writeAllowed() bool   { return !f.drained.Load() }
func (f *testCircuit) renewalAllowed() bool { return !f.drained.Load() }
func (f *testCircuit) CloseAndPreserve(context.Context) error {
	f.preserved.Add(1)
	if f.onClose != nil {
		return f.onClose()
	}
	return nil
}

type dialFunc func(context.Context, Route) (Circuit, error)

func (d dialFunc) Dial(ctx context.Context, r Route) (Circuit, error) { return d(ctx, r) }

type refreshFunc func(context.Context, []string) ([]Route, error)

func (f refreshFunc) RefreshPool(ctx context.Context, ids []string) ([]Route, error) {
	return f(ctx, ids)
}

func route(id string) Route {
	return Route{ID: id, Hops: [3]string{id + "0", id + "1", id + "2"}, ExpiresAt: time.Unix(10000, 0)}
}

func TestFailoverEventsAndHardBypass(t *testing.T) {
	now := time.Unix(100, 0)
	a, b, d, e := &testCircuit{name: "a"}, &testCircuit{name: "b"}, &testCircuit{name: "d"}, &testCircuit{name: "e"}
	var ctrl *FailoverController
	dial := dialFunc(func(ctx context.Context, r Route) (Circuit, error) {
		ctrl.Events()
		now = now.Add(12 * time.Millisecond)
		return map[string]*testCircuit{"B": b, "D": d, "E": e}[r.ID], nil
	})
	cfg := FailoverConfig{Dialer: dial, NowFn: func() time.Time { return now }}
	var err error
	ctrl, err = NewFailoverController(cfg, a, route("A"), []Route{route("B"), route("D"), route("E")})
	if err != nil {
		t.Fatal(err)
	}
	step := func(o Observation, want Trigger) *FailoverEvent {
		t.Helper()
		now = now.Add(time.Second)
		event, err := ctrl.Step(t.Context(), o)
		if err != nil || (event == nil) != (want == "") {
			t.Fatal(want, event, err)
		}
		if event != nil && (event.Reason != want || event.RecoveryDurationMs != 12) {
			t.Fatal(event)
		}
		return event
	}
	soft := Observation{CircuitID: "a", Scores: map[string]float64{"A": 1, "B": .85}}
	step(soft, "")
	step(soft, "")
	event := step(soft, SoftDegradation)
	if event.OldCircuitID != "a" || event.NewCircuitID != "b" {
		t.Fatal(event)
	}
	if _, err := ctrl.Step(t.Context(), soft); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
	for range 4 {
		step(Observation{CircuitID: "b", Scores: map[string]float64{"B": 1, "D": 0}}, "")
	}
	missed := func(hop string) Observation {
		return Observation{CircuitID: "b", Samples: []LinkQualitySample{{RelayPubHex: hop, SampledAt: now}}}
	}
	first := missed("B1")
	step(first, "")
	step(first, "") // duplicate
	step(missed("B2"), "")
	step(missed("B1"), "")
	ok := missed("B1")
	ok.Samples[0].Reachable = true
	step(ok, "")
	step(missed("B1"), "")
	step(missed("B1"), "")
	event = step(missed("B1"), HardFault)
	if event.FaultNode != "B1" || event.OldCircuitID != "b" || event.NewCircuitID != "d" {
		t.Fatal(event)
	}
	event = step(Observation{CircuitID: "d", Disconnected: true, FaultNode: "D2"}, HardFault)
	if event.FaultNode != "D2" || event.NewCircuitID != "e" {
		t.Fatal(event)
	}
	active, r := ctrl.Active()
	if active != e || r.ID != "E" || len(ctrl.RetiredCircuits()) != 3 || len(ctrl.Events()) != 3 {
		t.Fatal("missing state")
	}
	if err := ctrl.Close(); err != nil {
		t.Fatal(err)
	}
	for _, v := range []*testCircuit{a, b, d, e} {
		if v.preserved.Load() != 1 {
			t.Fatal("lost or duplicated settlement", v.name)
		}
	}
}

func TestRefreshAfterExhaustionAndPreserve(t *testing.T) {
	old := &testCircuit{name: "old"}
	expired, overlap := route("expired"), route("overlap")
	expired.ExpiresAt = time.Unix(1, 0)
	overlap.Hops[2] = "A2"
	flushErr := errors.New("flush unavailable")
	var ctrl *FailoverController
	old.onClose = func() error { ctrl.Active(); return flushErr }
	refreshes := 0
	var dialed []string
	refresh := refreshFunc(func(ctx context.Context, excluded []string) ([]Route, error) {
		ctrl.RetiredCircuits()
		if !slices.Equal(excluded, []string{"A2"}) {
			t.Error("wrong exclusion list")
		}
		refreshes++
		if refreshes == 1 {
			return nil, nil
		}
		return []Route{overlap, expired, route("bad"), route("bad"), route("good")}, nil
	})
	dial := dialFunc(func(ctx context.Context, r Route) (Circuit, error) {
		ctrl.Active()
		dialed = append(dialed, r.ID)
		if r.ID == "bad" {
			return nil, errors.New("dial failed")
		}
		return &testCircuit{name: "new"}, nil
	})
	var err error
	ctrl, err = NewFailoverController(FailoverConfig{NowFn: func() time.Time { return time.Unix(50, 0) }, Dialer: dial, Refresher: refresh}, old, route("A"), []Route{expired, overlap})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ctrl.Step(t.Context(), Observation{CircuitID: "old", Disconnected: true, FaultNode: "A2"}); !errors.Is(err, ErrNoBackup) {
		t.Fatal(err)
	}
	if active, _ := ctrl.Active(); active != nil || len(ctrl.RetiredCircuits()) != 1 {
		t.Fatal("faulty active")
	}
	event, err := ctrl.Step(t.Context(), Observation{CircuitID: "old"})
	if err != nil || event.FaultNode != "A2" || !slices.Equal(dialed, []string{"bad", "good"}) || refreshes != 2 {
		t.Fatal(err, event, dialed)
	}
	if err := ctrl.Close(); !errors.Is(err, flushErr) || old.preserved.Load() != 1 || ctrl.RetiredCircuits()[0] != old {
		t.Fatal("old grant handle lost", err)
	}
}

func TestConcurrentCloseWhileDialing(t *testing.T) {
	started := make(chan struct{})
	old := &testCircuit{name: "old"}
	late := &testCircuit{name: "late"}
	dial := dialFunc(func(ctx context.Context, r Route) (Circuit, error) {
		close(started)
		<-ctx.Done()
		return late, nil
	})
	ctrl, err := NewFailoverController(FailoverConfig{Dialer: dial, NowFn: func() time.Time { return time.Unix(1, 0) }}, old, route("A"), []Route{route("B")})
	if err != nil {
		t.Fatal(err)
	}
	o := Observation{CircuitID: "old", Disconnected: true}
	done := make(chan error, 1)
	go func() { _, err := ctrl.Step(t.Context(), o); done <- err }()
	<-started
	if _, err := ctrl.Step(t.Context(), o); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	if err := ctrl.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if len(ctrl.Events()) != 0 || late.preserved.Load() != 1 || old.preserved.Load() != 1 {
		t.Fatal("post-close replacement")
	}
	if _, err := ctrl.Step(t.Context(), o); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

func TestPeriodicProbesDrivePoolRecovery(t *testing.T) {
	now := time.Unix(100, 0)
	clock := func() time.Time { return now }
	m, err := NewMonitor(SimProber{NowFn: clock, Script: func(id string, at time.Time) ProbeResult {
		return ProbeResult{Reachable: id != "A0" || at.Unix() < 102, RTT: time.Millisecond}
	}}, 5, clock)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ticks := make(chan time.Time)
	r := route("A")
	rounds, err := m.Start(t.Context(), r.Hops[:], ticks)
	if err != nil {
		t.Fatal(err)
	}
	requests := 0
	cfg := FailoverConfig{NowFn: clock, Refresher: refreshFunc(func(ctx context.Context, excluded []string) ([]Route, error) {
		requests++
		return []Route{route("B")}, nil
	}), Dialer: dialFunc(func(ctx context.Context, r Route) (Circuit, error) {
		return &testCircuit{name: r.ID}, nil
	})}
	c, err := NewFailoverController(cfg, &testCircuit{name: "A"}, r, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := range 5 {
		now = time.Unix(int64(100+i), 0)
		ticks <- now
		round := <-rounds
		if round.Err != nil || len(round.Samples) != 3 {
			t.Fatal(round.Err)
		}
		event, err := c.Step(t.Context(), Observation{CircuitID: "A", Samples: round.Samples})
		if err != nil || (event != nil) != (i == 4) || requests != 1 {
			t.Fatal(i, event, err, requests)
		}
		if i == 4 && (event.FaultNode != "A0" || event.NewCircuitID != "B" || event.Reason != HardFault) {
			t.Fatal(event)
		}
	}
}

func TestHardFaultStopsWritesBeforeDial(t *testing.T) {
	for _, hard := range []bool{true, false} {
		archive := make(chan struct{})
		flushErr := errors.New("archive incomplete")
		old := &testCircuit{name: "old", onClose: func() error { <-archive; return flushErr }}
		policy := DefaultPolicy()
		policy.ConfirmWindows = 1
		var ctrl *FailoverController
		cfg := FailoverConfig{Policy: policy, NowFn: func() time.Time { return time.Unix(100, 0) }, Dialer: dialFunc(func(context.Context, Route) (Circuit, error) {
			if old.writeAllowed() || old.renewalAllowed() {
				t.Error("old handle still admits writes or renewals")
			}
			if active, _ := ctrl.Active(); active != nil {
				t.Error("draining handle still published")
			}
			records := ctrl.RetiredRecords()
			if len(records) != 1 || records[0].Circuit != old || !errors.Is(records[0].Err(), ErrBusy) {
				t.Error("archive should be pending")
			}
			return &testCircuit{name: "new"}, nil
		})}
		var err error
		ctrl, err = NewFailoverController(cfg, old, route("A"), []Route{route("B")})
		if err != nil {
			t.Fatal(err)
		}
		if !old.writeAllowed() || !old.renewalAllowed() {
			t.Fatal("premature drain")
		}
		event, err := ctrl.Step(t.Context(), Observation{CircuitID: "old", Disconnected: hard, Scores: map[string]float64{"A": 1, "B": 0}})
		close(archive)
		if err != nil || event == nil {
			t.Fatal(event, err)
		}
		record := ctrl.RetiredRecords()[0]
		select {
		case <-record.Done:
			if !errors.Is(record.Err(), flushErr) {
				t.Fatal("lost per-circuit error")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("archive did not finish")
		}
		if active, _ := ctrl.Active(); active == nil || active.ID() != "new" {
			t.Fatal("waiting closed controller")
		}
		if !errors.Is(ctrl.Close(), flushErr) || old.preserved.Load() != 1 {
			t.Fatal("duplicate or missing archive")
		}
	}
}

func TestFaultLatchSurvivesProbeRecovery(t *testing.T) {
	overlap := route("B")
	overlap.Hops[0] = "A2"
	refreshes, dials := 0, 0
	cfg := FailoverConfig{NowFn: func() time.Time { return time.Unix(100, 0) },
		Refresher: refreshFunc(func(_ context.Context, excluded []string) ([]Route, error) {
			refreshes++
			if !slices.Equal(excluded, []string{"A2"}) {
				t.Errorf("lost exclusion %v", excluded)
			}
			if refreshes == 1 {
				return nil, ErrNoBackup
			}
			return []Route{overlap}, nil
		}),
		Dialer: dialFunc(func(context.Context, Route) (Circuit, error) {
			dials++
			return &testCircuit{name: "new"}, nil
		}),
	}
	ctrl, err := NewFailoverController(cfg, &testCircuit{name: "old"}, route("A"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	for _, o := range []Observation{
		{CircuitID: "old", Disconnected: true, FaultNode: "A2"},
		{CircuitID: "old", Samples: []LinkQualitySample{{RelayPubHex: "A2", Reachable: true, SampledAt: time.Unix(101, 0)}}},
	} {
		if _, err := ctrl.Step(t.Context(), o); !errors.Is(err, ErrNoBackup) || dials != 0 {
			t.Fatal("dialed faulted node", err)
		}
	}
	ctrl.ClearFaultedNode("A2")
	if event, err := ctrl.Step(t.Context(), Observation{CircuitID: "old"}); err != nil || event == nil || dials != 1 || refreshes != 2 {
		t.Fatal(event, err)
	}
}

func TestDuplicateSoftObservation(t *testing.T) {
	cfg := FailoverConfig{NowFn: func() time.Time { return time.Unix(100, 0) }, Dialer: dialFunc(func(_ context.Context, r Route) (Circuit, error) {
		return &testCircuit{name: r.ID}, nil
	})}
	ctrl, err := NewFailoverController(cfg, &testCircuit{name: "A"}, route("A"), []Route{route("B"), route("C")})
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	for _, id := range []uint64{10, 10, 9, 11, 10, 11, 12} {
		event, err := ctrl.Step(t.Context(), Observation{CircuitID: "A", RoundID: id, Scores: map[string]float64{"A": 1, "B": .5}})
		if err != nil || (event != nil) != (id == 12) {
			t.Fatal("wrong confirmation count", id, event, err)
		}
	}
	if _, err := ctrl.Step(t.Context(), Observation{CircuitID: "B", RoundID: 1}); err != nil {
		t.Fatal(err)
	}
	event, err := ctrl.Step(t.Context(), Observation{CircuitID: "B", RoundID: 1, Disconnected: true, FaultNode: "B1"})
	if err != nil || event == nil || event.Reason != HardFault {
		t.Fatal("suppressed hard failure", event, err)
	}
}

func TestFailedSoftDialKeepsOldCircuitFenced(t *testing.T) {
	policy := DefaultPolicy()
	policy.ConfirmWindows = 1
	old := &testCircuit{name: "old"}
	cfg := FailoverConfig{Policy: policy, NowFn: func() time.Time { return time.Unix(100, 0) }, Dialer: dialFunc(func(_ context.Context, r Route) (Circuit, error) {
		if r.ID == "B" {
			return nil, ErrNoBackup
		}
		return &testCircuit{name: r.ID}, nil
	})}
	ctrl, err := NewFailoverController(cfg, old, route("A"), []Route{route("B"), route("C")})
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	_, err = ctrl.Step(t.Context(), Observation{CircuitID: "old", Scores: map[string]float64{"A": 1, "B": 0}})
	if active, _ := ctrl.Active(); active != nil || old.writeAllowed() || !errors.Is(err, ErrNoBackup) {
		t.Fatal("failed dial revived old circuit")
	}
	event, err := ctrl.Step(t.Context(), Observation{CircuitID: "old"})
	if err != nil || event == nil || event.NewCircuitID != "C" || len(ctrl.RetiredRecords()) != 1 {
		t.Fatal("retry failed", event, err)
	}
}
