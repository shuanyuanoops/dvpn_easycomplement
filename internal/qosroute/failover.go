package qosroute

import (
	"context"
	"errors"
	"math"
	"slices"
	"sync"
	"time"
)

var (
	ErrClosed   = errors.New("qosroute: closed")
	ErrBusy     = errors.New("qosroute: switch in progress")
	ErrStale    = errors.New("qosroute: stale circuit observation")
	ErrNoBackup = errors.New("qosroute: no eligible backup")
)

// Route is a handle to an already verified, single-use bundle. The adapter
// owns the private bundle and wallet, and rechecks tickets at dial time.
// Never serialize the route with externally visible events.
type Route struct {
	ID        string
	Hops      [3]string
	ExpiresAt time.Time
}

func (r Route) valid() bool {
	a, b, c := r.Hops[0], r.Hops[1], r.Hops[2]
	return r.ID != "" && a != "" && b != "" && c != "" && a != b && a != c && b != c && !r.ExpiresAt.IsZero()
}

// Circuit adapters must preserve grants and receipts even on flush error
// or cancellation. CloseAndPreserve drains, best-effort flushes and closes
// the data plane. The controller keeps the handle for independent settlement.
type Circuit interface {
	ID() string
	// BeginDrain must synchronously fence all handles against new writes
	// and voucher renewals, coordinating already admitted operations.
	// Network flush and archival belong in CloseAndPreserve.
	BeginDrain()
	CloseAndPreserve(context.Context) error
}

// RetiredCircuitRecord retains one independent archive completion signal.
type RetiredCircuitRecord struct {
	Circuit Circuit
	Done    <-chan struct{}
	result  *drainResult
}

type drainResult struct {
	done chan struct{}
	err  error
}

// Err returns ErrBusy until archival completes. Closing done publishes err.
func (r RetiredCircuitRecord) Err() error {
	select {
	case <-r.result.done:
		return r.result.err
	default:
		return ErrBusy
	}
}

// Dial uses ctx for setup only. A returned circuit owns its lifetime.
// Return partial circuits on error if there are new grants to preserve.
type CircuitDialer interface {
	Dial(context.Context, Route) (Circuit, error)
}

type PoolRefresher interface {
	RefreshPool(ctx context.Context, excluded []string) ([]Route, error)
}

type Trigger string

const (
	HardFault       Trigger = "hard_fault"
	SoftDegradation Trigger = "soft_degradation"
)

type FailoverEvent struct {
	Reason             Trigger `json:"reason"`
	FaultNode          string  `json:"fault_node,omitempty"`
	OldCircuitID       string  `json:"old_circuit_id"`
	NewCircuitID       string  `json:"new_circuit_id"`
	RecoveryDurationMs int64   `json:"recovery_duration_ms"`
}

// Observation covers one completed probe window for the named circuit.
// Supply comparable scores (same bounds) keyed by route ID. Missing scores
// cannot trigger a soft switch. Disconnected is a direct data-plane signal.
type Observation struct {
	CircuitID    string
	RoundID      uint64 // Optional positive, increasing probe round within this circuit.
	Samples      []LinkQualitySample
	Scores       map[string]float64
	Disconnected bool
	FaultNode    string
}

type FailoverConfig struct {
	DrainTimeout time.Duration
	Policy       Policy
	NowFn        func() time.Time
	Dialer       CircuitDialer
	Refresher    PoolRefresher
}

type FailoverController struct {
	mu           sync.Mutex
	config       FailoverConfig
	guard        *Hysteresis
	active       Circuit
	id           string
	route        Route
	pool         []Route
	spent        map[string]bool
	fails        map[string]int
	faultedNodes map[string]bool
	lastSample   map[string]time.Time
	retired      []RetiredCircuitRecord
	events       []FailoverEvent
	disconnected bool
	fault        string
	drains       sync.WaitGroup
	once         sync.Once
	drainErr     error
	busy, closed bool
	cancel       context.CancelFunc
	done         chan struct{}
}

func NewFailoverController(cfg FailoverConfig, active Circuit, route Route, backups []Route) (*FailoverController, error) {
	guard, err := NewHysteresis(cfg.Policy)
	if err != nil {
		return nil, err
	}
	if cfg.Dialer == nil || active == nil || active.ID() == "" || !route.valid() {
		return nil, errors.New("qosroute: invalid active circuit or dialer")
	}
	cfg.NowFn = clock(cfg.NowFn)
	if cfg.DrainTimeout <= 0 {
		cfg.DrainTimeout = 3 * time.Second
	}
	return &FailoverController{
		config: cfg, guard: guard, active: active, id: active.ID(),
		route: route, pool: slices.Clone(backups),
		spent: map[string]bool{route.ID: true}, fails: map[string]int{},
		lastSample: map[string]time.Time{}, faultedNodes: map[string]bool{},
	}, nil
}

func (c *FailoverController) Active() (Circuit, Route) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.disconnected {
		return nil, Route{}
	}
	return c.active, c.route
}

func (c *FailoverController) RetiredCircuits() []Circuit {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Circuit, len(c.retired))
	for i, r := range c.retired {
		out[i] = r.Circuit
	}
	return out
}

func (c *FailoverController) RetiredRecords() []RetiredCircuitRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.retired)
}

// ClearFaultedNode requires independent confirmation of data-plane recovery.
// A healthy auxiliary endpoint cannot release this exclusion.
func (c *FailoverController) ClearFaultedNode(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.faultedNodes, id)
	delete(c.fails, id)
}

func (c *FailoverController) exclusions() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	ids := make([]string, 0, len(c.faultedNodes)+len(c.fails))
	for id := range c.faultedNodes {
		ids = append(ids, id)
	}
	for id := range c.fails {
		if !c.faultedNodes[id] {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

func (c *FailoverController) Events() []FailoverEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.events)
}

// Step serializes decisions without holding a mutex across callbacks.
// A stale completion cannot replace an unrelated or closed circuit.
func (c *FailoverController) Step(parent context.Context, o Observation) (*FailoverEvent, error) {
	if err := parent.Err(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	if c.busy {
		c.mu.Unlock()
		return nil, ErrBusy
	}
	if c.id != o.CircuitID {
		c.mu.Unlock()
		return nil, ErrStale
	}
	ctx, cancel := context.WithCancel(parent)
	c.busy, c.cancel, c.done = true, cancel, make(chan struct{})
	c.mu.Unlock()
	defer func() {
		cancel()
		c.mu.Lock()
		c.busy = false
		close(c.done)
		c.mu.Unlock()
	}()
	start := c.config.NowFn()
	if o.Disconnected && o.FaultNode != "" && !slices.Contains(c.route.Hops[:], o.FaultNode) {
		return nil, ErrStale
	}
	fresh := c.guard.acceptRound(o.RoundID)
	if !fresh && !o.Disconnected && !c.disconnected {
		return nil, nil
	}
	if fresh && !c.observe(o) && len(o.Samples) > 0 && !o.Disconnected && !c.disconnected {
		return nil, nil // replay of a completed probe round
	}
	reason := c.trigger(o)
	return c.replace(ctx, o, reason, start)
}

// trigger latches a hard outage until activation succeeds. A later retry
// must not flush the same circuit twice or admit writes to a failed link.
func (c *FailoverController) trigger(o Observation) Trigger {
	c.mu.Lock()
	hard := c.disconnected || o.Disconnected
	fault := c.fault
	if o.Disconnected && o.FaultNode != "" {
		fault = o.FaultNode
		c.faultedNodes[fault] = true
	}
	for _, hop := range c.route.Hops {
		if c.fails[hop] >= c.guard.policy.HardFailThreshold {
			hard = true
			c.faultedNodes[hop] = true
			if fault == "" {
				fault = hop
			}
		}
	}
	c.mu.Unlock()
	if !hard {
		return SoftDegradation
	}
	c.guard.reset()
	c.fault = fault
	c.drainActive()
	return HardFault
}

// Once fenced, even a failed soft dial must leave the old circuit retired.
// A subsequent Step can recover without retiring it again.
func (c *FailoverController) drainActive() {
	c.mu.Lock()
	if c.disconnected {
		c.mu.Unlock()
		return
	}
	c.disconnected = true
	old := c.active
	c.mu.Unlock()
	c.retire(old)
}

func (c *FailoverController) replace(ctx context.Context, o Observation, reason Trigger, start time.Time) (*FailoverEvent, error) {
	hard := reason == HardFault
	// A short pool can be replenished before the next outage. Never let
	// a reissued or previously attempted ticket reach the dialer twice.
	refreshed := false
	var dialErr error
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		next, hasRoute := c.choose(c.config.NowFn(), o.Scores, hard)
		if !hasRoute && !refreshed && c.config.Refresher != nil {
			refreshed = true
			routes, err := c.config.Refresher.RefreshPool(ctx, c.exclusions())
			if err != nil {
				c.guard.reset()
				return nil, errors.Join(err, dialErr)
			}
			c.pool = slices.Clone(routes)
			continue
		}
		if !hard {
			current, ok := o.Scores[c.route.ID]
			if !ok || next.ID == "" {
				c.guard.reset()
				return nil, nil
			}
			if !c.guard.ObserveSoft(start, next.ID, current, o.Scores[next.ID]) {
				return nil, nil
			}
		}
		if next.ID == "" {
			return nil, errors.Join(ErrNoBackup, dialErr)
		}
		if !hard {
			c.drainActive()
		}
		c.spent[next.ID] = true
		candidate, err := c.config.Dialer.Dial(ctx, next)
		nextID := ""
		if candidate != nil {
			nextID = candidate.ID()
		}
		if err == nil && (nextID == "" || nextID == c.id) {
			err = errors.New("qosroute: invalid replacement circuit")
		}
		if err != nil {
			if candidate != nil && nextID != c.id {
				c.retire(candidate)
			}
			if !hard {
				c.guard.reset()
				return nil, err
			}
			dialErr = errors.Join(dialErr, err)
			continue
		}
		return c.activate(ctx, reason, start, next, candidate, nextID)
	}
}

func (c *FailoverController) activate(ctx context.Context, reason Trigger, start time.Time, next Route, candidate Circuit, nextID string) (*FailoverEvent, error) {
	end := c.config.NowFn()
	event := FailoverEvent{reason, c.fault, c.id, nextID, max(0, end.Sub(start).Milliseconds())}
	c.mu.Lock()
	if c.closed || ctx.Err() != nil {
		c.mu.Unlock()
		c.retire(candidate)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrClosed
	}
	c.active, c.id, c.route, c.disconnected = candidate, nextID, next, false
	c.fault = ""
	c.events = append(c.events, event)
	c.mu.Unlock()
	c.guard.RecordSwitch(end)
	return &event, nil
}

// Track consecutive misses per hop rather than per circuit. Discard
// duplicate samples and count each hop at most once per round.
func (c *FailoverController) observe(o Observation) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	seen := map[string]bool{}
	for _, s := range o.Samples {
		id := s.RelayPubHex
		if id == "" || seen[id] || s.SampledAt.IsZero() || !s.SampledAt.After(c.lastSample[id]) {
			continue
		}
		seen[id] = true
		c.lastSample[id] = s.SampledAt
		if s.Reachable {
			delete(c.fails, id)
		} else if c.fails[id] < c.guard.policy.HardFailThreshold {
			c.fails[id]++
		}
	}
	return len(seen) > 0
}

// The boolean distinguishes a usable but unscored backup from exhaustion.
func (c *FailoverController) choose(now time.Time, scores map[string]float64, hard bool) (Route, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var next Route
	best := math.Inf(1)
	available := false
	for _, r := range c.pool {
		if !r.valid() || c.spent[r.ID] || !now.Before(r.ExpiresAt) {
			continue
		}
		if slices.ContainsFunc(r.Hops[:], func(id string) bool { return c.faultedNodes[id] || c.fails[id] > 0 }) {
			continue
		}
		if hard {
			return r, true
		}
		available = true
		if score, ok := scores[r.ID]; ok && validRatio(score) && score < best {
			best, next = score, r
		}
	}
	return next, available
}

// Publish the retired handle before beginning any potentially slow I/O.
// Even a failed flush cannot discard the adapter's local grant ledger.
func (c *FailoverController) retire(old Circuit) {
	old.BeginDrain()
	result := &drainResult{done: make(chan struct{})}
	c.mu.Lock()
	c.retired = append(c.retired, RetiredCircuitRecord{old, result.done, result})
	c.mu.Unlock()
	c.drains.Go(func() {
		ctx, cancel := context.WithTimeout(context.Background(), c.config.DrainTimeout)
		defer cancel()
		result.err = old.CloseAndPreserve(ctx)
		close(result.done)
		if err := result.err; err != nil {
			c.mu.Lock()
			c.drainErr = errors.Join(c.drainErr, err)
			c.mu.Unlock()
		}
	})
}

// Close cancels in-flight work, waits for all pending retirements and
// preserves the last live circuit. Adapters must honor cancellation.
func (c *FailoverController) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		c.closed = true
		busy, cancel, done := c.busy, c.cancel, c.done
		c.mu.Unlock()
		if busy {
			cancel()
			<-done
		}
		if !c.disconnected {
			c.retire(c.active)
		}
		c.drains.Wait()
	})
	return c.drainErr
}
