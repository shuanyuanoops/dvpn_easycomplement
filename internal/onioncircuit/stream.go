package onioncircuit

import (
	"context"
	"errors"
	"math"
	"sync"
	"time"

	"dvpn-sim/internal/onionmeter"
)

// A data cell has no grant identifier. On the local ordered path, install a
// verified reverse ACK in the receive loop before the next data cell. Never
// wait for a network reply or wallet write on this loop. The funding worker
// still verifies the ACK independently and commits the pending journal.
type installHook struct {
	mu sync.Mutex
	fn func([]byte)
}

func (h *installHook) set(fn func([]byte)) { h.mu.Lock(); h.fn = fn; h.mu.Unlock() }
func (h *installHook) apply(b []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fn != nil {
		h.fn(b)
	}
}

// Never keep a switch locked while waiting for credit or a new grant. An
// intervening switch invalidates an unsent reservation, not an in-flight one.
func (st *circuitHop) reserveData(sm *onionmeter.SenderMeter, n uint64, dir string, probe func()) (*onionmeter.Reservation, func(), error) {
	if !st.streaming {
		res, err := sm.WaitReserveWithProbe(st.ctx, n, probe)
		return res, func() {}, err
	}
	gate := &st.streamFwd
	if dir == "reverse" {
		gate = &st.streamRev
	}
	for tries := 0; tries < 3; tries++ {
		res, err := sm.WaitReserveWithProbe(st.ctx, n, probe)
		if err != nil {
			return nil, nil, err
		}
		gate.Lock()
		g := sm.Grant()
		if st.ctx.Err() == nil && g.GrantHash == res.GrantHash && !time.Now().After(time.Unix(min(g.ExpiresAt, st.expiresAt), 0)) {
			return res, gate.Unlock, nil
		}
		gate.Unlock()
		if err := sm.Release(res); err != nil {
			return nil, nil, err
		}
		if st.ctx.Err() != nil {
			return nil, nil, st.ctx.Err()
		}
		if time.Now().Unix() > st.expiresAt {
			break
		}
	}
	return nil, nil, onionmeter.ErrGrantExpired
}

type DirectionStats struct {
	CapHits        int    `json:"cap_hits"`
	Prepared       int    `json:"prepared"`
	Activated      int    `json:"activated"`
	ReadyHits      int    `json:"ready_hits"`
	PrepareUS      int64  `json:"prepare_us"`
	ActivateUS     int64  `json:"activate_us"`
	ExpiredStandby int    `json:"expired_standby"`
	OverlapBytes   uint64 `json:"overlap_bytes"`
	Rounds         int    `json:"rounds"`
	Grants         int    `json:"grants"`
	Failures       int    `json:"failures"`
	NoVouchers     int    `json:"no_vouchers"`
	RenewUS        int64  `json:"renew_us"`
	MaxUS          int64  `json:"max_us"`
	Waits          int    `json:"waits"`
	WaitUS         int64  `json:"wait_us"`
	Rate           uint64 `json:"wire_bytes_per_sec"`
	Lead           uint64 `json:"last_lead_bytes"`
	Remaining      uint64 `json:"last_remaining_bytes"`
	MinLead        uint64 `json:"min_lead_bytes"`
	MaxLead        uint64 `json:"max_lead_bytes"`
}
type StreamStats struct {
	ForwardBytes uint64         `json:"final_forward_wire_bytes"`
	ReverseBytes uint64         `json:"final_reverse_wire_bytes"`
	MeterDrops   uint64         `json:"meter_drops"`
	GrantDrops   uint64         `json:"grant_drops"`
	Forward      DirectionStats `json:"forward"`
	Reverse      DirectionStats `json:"reverse"`
}
type forecast struct {
	active                   [3]string
	next                     [3]*preparedGrant // accessed only by the funding worker
	ready, early             bool
	stats                    DirectionStats
	since                    time.Time
	sample                   uint64
	rate                     float64
	latency, jitter          time.Duration
	expiry                   int64
	pending                  chan struct{}
	failed, empty, switching bool
}

// Use byte buckets rather than 1/inter-packet time (TCP often delivers a
// burst in one scheduler slice). A pause invalidates the rate, not the RTT.
func (f *forecast) add(t time.Time, n uint64) {
	dt := t.Sub(f.since)
	if f.since.IsZero() || dt > 500*time.Millisecond {
		f.rate = 120000
		f.since = t
		f.sample = n
		return
	}
	f.sample += n
	if dt >= 8*time.Millisecond {
		f.rate = .65*f.rate + .35*float64(f.sample)/dt.Seconds()
		f.sample = 0
		f.since = t
	}
}
func (f *forecast) feedback(d time.Duration) {
	if f.latency == 0 {
		f.latency = d
		f.jitter = d / 4
		return
	}
	f.jitter = (3*f.jitter + (d - f.latency).Abs()) / 4
	f.latency = (3*f.latency + d) / 4
}
func (f *forecast) lead(cap, frame, inflight uint64) uint64 {
	return f.predicted(cap/3, frame, inflight)
}
func (f *forecast) predicted(limit, frame, inflight uint64) uint64 {
	t := f.latency + 2*f.jitter
	if f.latency == 0 {
		t = 20 * time.Millisecond
	}
	t = min(max(t, 2*time.Millisecond), 500*time.Millisecond)
	// Include one cell of scheduling slack plus outstanding bytes. The
	// reverse receiver estimates transit by the configured ACK interval.
	window := uint64(math.Ceil(f.rate*t.Seconds())) + frame + inflight
	return min(limit, max(frame, window))
}

type streamController struct {
	c        *ClientCircuit
	adaptive bool
	stopping bool
	mu       sync.Mutex
	fwd, rev forecast
	work     chan bool // one entry at most per direction
	done     chan struct{}
	// Data only. Neither RecvPacket nor the control writer needs this lock.
	data sync.Mutex
}

func startStream(c *ClientCircuit, adaptive bool) *streamController {
	s := &streamController{c: c, adaptive: adaptive, work: make(chan bool, 2), done: make(chan struct{})}
	for _, v := range c.fundedGrants {
		f := s.direction(v.Grant.Direction == onionmeter.DirectionReverse)
		f.active[v.Hop] = v.Grant.GrantHash
		if f.expiry == 0 || v.Grant.ExpiresAt < f.expiry {
			f.expiry = v.Grant.ExpiresAt
		}
	}
	go s.run()
	return s
}
func (s *streamController) direction(rev bool) *forecast {
	if rev {
		return &s.rev
	}
	return &s.fwd
}
func (c *ClientCircuit) StreamStats() StreamStats {
	if c.stream == nil {
		return StreamStats{}
	}
	s := c.stream
	s.mu.Lock()
	defer s.mu.Unlock()
	return StreamStats{ForwardBytes: c.FwdBytes.Load(), ReverseBytes: c.RevBytes.Load(), Forward: s.fwd.stats, Reverse: s.rev.stats, MeterDrops: c.MeterDropped.Load(), GrantDrops: c.GrantExhaustedDropped.Load()}
}

// Called with mu held. Only live traffic triggers renewals. On resumption a
// forward packet also wakes the reverse path even if its old quota expired.
func (s *streamController) schedule(rev bool, now time.Time, need uint64) {
	f := s.direction(rev)
	if s.stopping || f.pending != nil || f.empty || f.failed || s.c.ctx.Err() != nil || !s.c.recvStarted.Load() {
		return
	}
	var left, capB, flight, credit uint64
	if rev {
		used, limit, _ := s.c.revRecv.Progress()
		capB, left, flight = limit, limit-used, s.c.meterCfg.AckIntervalBytes
	} else {
		q := s.c.fwdSend.QuotaSnapshot()
		credit = q.CurrentWindowBytes
		capB, left, flight = q.CapBytes, q.AvailableBytes, q.SentUnconfirmedBytes+q.ReservedPendingBytes
	}
	if capB == 0 {
		return
	}
	if f.ready {
		// Keep spending valid old quota. No wallet work occurs on cutover.
		if left >= 1200 && now.Unix()+1 < f.expiry {
			return
		}
		f.pending = make(chan struct{})
		s.work <- rev
		return
	}
	lead := uint64(0)
	limit := capB / 3
	if rev && s.c.meterCfg.ReverseHalf {
		limit = capB / 2
	}
	if s.adaptive {
		lead = f.predicted(limit, 1200, flight)
		if !rev {
			// The client controls the forward source. At most one
			// credit window minus the next ACK batch can be hidden
			// without starting yet another batch on the old grant.
			ack := s.c.meterCfg.AckIntervalBytes
			lead = min(lead, max(uint64(1200), credit-min(credit, ack)))
		}
	} else if rev {
		lead = capB * 4 / 10
	}
	if left >= need && (left > lead || (!rev && !s.adaptive)) && now.Unix()+1 < f.expiry {
		return
	}
	f.pending = make(chan struct{})
	if s.adaptive && lead == limit {
		f.stats.CapHits++
	}
	f.stats.Lead, f.stats.Remaining, f.stats.Rate = lead, left, uint64(f.rate)
	if f.stats.MinLead == 0 || lead < f.stats.MinLead {
		f.stats.MinLead = lead
	}
	f.stats.MaxLead = max(f.stats.MaxLead, lead)
	s.work <- rev
}
func (s *streamController) observe(rev bool, n uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	s.direction(rev).add(now, n)
	s.schedule(rev, now, 0)
}

// The queue is the existing single TUN reader, never an unbounded packet
// buffer. Until the switch actually starts, consume remaining valid credit.
func (s *streamController) enterForward(n uint64) error {
	s.data.Lock()
	s.mu.Lock()
	now := time.Now()
	s.schedule(true, now, 0)
	s.schedule(false, now, n)
	f := &s.fwd
	wait := f.pending
	expired := now.After(time.Unix(f.expiry, 0))
	exhausted := s.c.fwdSend.QuotaSnapshot().AvailableBytes < n
	failed, switching := f.failed, f.switching
	s.mu.Unlock()
	if !expired && !exhausted && !failed && !switching && s.c.ctx.Err() == nil {
		return nil
	}
	s.data.Unlock()
	if s.c.ctx.Err() != nil {
		return s.c.ctx.Err()
	}
	if wait == nil {
		if failed {
			return errors.New("stream: incomplete grant switch")
		}
		if expired {
			return onionmeter.ErrGrantExpired
		}
		return onionmeter.ErrGrantExhausted
	}
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-s.c.ctx.Done():
		return s.c.ctx.Err()
	case <-timer.C:
		return onionmeter.ErrGrantExhausted
	case <-wait:
		s.mu.Lock()
		f.stats.Waits++
		f.stats.WaitUS += time.Since(now).Microseconds()
		s.mu.Unlock()
		return s.enterForward(n)
	}
}
func (s *streamController) forwardValid() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.fwd.failed && !s.fwd.switching && !time.Now().After(time.Unix(s.fwd.expiry, 0))
}

// Stop accepting rotations first. Keep RecvPacket alive for the last
// verified reply. On timeout Close cancels the order, leaving its PENDING
// journal entry to the existing wallet recovery path.
func (s *streamController) drain() {
	s.mu.Lock()
	s.stopping = true
	pending := []chan struct{}{s.fwd.pending, s.rev.pending}
	s.mu.Unlock()
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	for _, ch := range pending {
		if ch == nil {
			continue
		}
		select {
		case <-ch:
		case <-timer.C:
			return
		case <-s.c.ctx.Done():
			return
		}
	}
}

func (s *streamController) run() {
	defer close(s.done)
	for {
		select {
		case <-s.c.ctx.Done():
			return
		case rev := <-s.work:
			if s.c.ctx.Err() != nil {
				return
			}
			s.renew(rev)
		}
	}
}
func (s *streamController) renew(rev bool) {
	hops, dir := []int{2, 1}, onionmeter.DirectionForward
	if rev {
		hops, dir = []int{0, 1, 2}, onionmeter.DirectionReverse
	}
	c := s.c
	if c.meterCfg != nil && c.meterCfg.DoubleBuffer {
		s.rotateBuffered(rev, hops, dir)
		return
	}
	entries := c.popSpareVouchers(len(hops))
	start := time.Now()
	var expiry int64
	var overlap time.Duration
	var err error
	count := 0
	if len(entries) > 0 {
		for i, hop := range hops {
			// Link 2 is independently metered and switched under the
			// middle relay's gate. Overlap its redemption with the last
			// cells on Link 1. Quiesce the source before Link 1 + Link 0.
			if !rev && hop == 1 {
				overlap = time.Since(start)
				s.data.Lock()
				s.mu.Lock()
				s.fwd.switching = true
				s.mu.Unlock()
				s.data.Unlock()
			}
			if c.ctx.Err() != nil {
				err = context.Canceled
				break
			}
			var g *onionmeter.LinkGrant
			g, err = c.RenewLinkGrant(hop, dir, entries[i])
			if err != nil {
				break
			}
			count++
			if expiry == 0 || g.ExpiresAt < expiry {
				expiry = g.ExpiresAt
			}
		}
		c.returnSpareVouchers(entries[count:])
	}
	d := time.Since(start)
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.direction(rev)
	close(f.pending)
	f.pending = nil
	f.switching = false
	if len(entries) == 0 {
		f.stats.NoVouchers++
		f.empty = true
		return
	}
	f.stats.Grants += count
	f.stats.RenewUS += d.Microseconds()
	f.stats.MaxUS = max(f.stats.MaxUS, d.Microseconds())
	if err != nil {
		f.stats.Failures++
		f.failed = true // never spend another set on an ambiguous partial switch
		return
	}
	f.expiry = expiry
	f.stats.Rounds++
	// Only the first forward renewal can overlap ongoing TUN reads.
	// Reverse data continues independently for the entire three-hop round.
	if rev {
		f.feedback(d)
	} else {
		f.feedback(overlap)
	}
	// Cells may already have arrived on the new reverse Link 0.
	if rev {
		if used, _, _ := c.revRecv.Progress(); used > 0 {
			s.schedule(true, time.Now(), 0)
		}
	}
}
