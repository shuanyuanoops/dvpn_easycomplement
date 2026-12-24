package market

import (
	"math"
	"sync"
	"testing"
	"time"
)

// Anchor exactly the same data used in the local and Anvil integration tests.
func makeOffer(t *testing.T, i byte, tier string, price, nonce uint64) VerifiedOffer {
	t.Helper()
	a := account(i + 1)
	reg, q, k := fixture(i, a)
	reg.Tier = tier
	reg.VirtualStake = 3000
	q.Tier, q.PricePerByte, q.Nonce = tier, price, nonce
	s := signed(t, q, k)
	r, err := s.next(RelayRecord{RelayRegistration: reg, Operator: a, Status: StatusNormal, Online: true}, a, testNow(), TierBands{})
	mustOK(t, err)
	offer, err := VerifyOffer(s, VerifyOptions{Epoch: 7, Record: &r, NowFn: testNow}, 1000)
	mustOK(t, err)
	return offer
}

func TestPricingIntegerSteps(t *testing.T) {
	for _, tc := range []struct {
		tier                     string
		base, active, used, want uint64
	}{
		{TierBasic, 1, 100, 0, 2},  // +0.5, minimum step
		{TierBasic, 2, 0, 0, 1},    // -0.5, symmetric
		{TierBasic, 1, 99, 0, 1},   // just short of +0.5
		{TierBasic, 3, 0, 100, 3},  // tier ceiling
		{TierStandard, 2, 0, 0, 2}, // tier floor
		{TierStandard, 3, 0, 0, 2},
		{TierStandard, 3, 100, 0, 4},
		{TierStandard, 4, 0, 100, 5},
		{TierStandard, 3, 35, 0, 3},
		{TierStandard, 3, 0, 70, 3},
		{TierStandard, 3, 0, 71, 3},
		{TierHighAssurance, 10, 0, 0, 8},
		{TierHighAssurance, 10, 101, 0, 12},
		{TierHighAssurance, 11, 0, math.MaxUint64, 12},
	} {
		p := DefaultPricingPolicy(tc.tier, tc.base)
		e, err := NewPricingEngine(p, testNow)
		mustOK(t, err)
		for range 2 {
			got, err := e.Next(LoadSample{tc.active, 100, tc.used, 100})
			mustOK(t, err)
			if got != tc.want {
				t.Fatalf("%+v got %d", tc, got)
			}
		}
	}
}

func TestPricingPolicyAndBounds(t *testing.T) {
	p := DefaultPricingPolicy(TierStandard, 4)
	p.MinPrice, p.MaxPrice = 3, 4
	e, err := NewPricingEngine(p, testNow)
	mustOK(t, err)
	got, err := e.Next(LoadSample{10, 10, 0, 1})
	mustOK(t, err)
	if got != 4 {
		t.Fatal("policy ceiling")
	}
	_, err = e.Next(LoadSample{})
	reject(t, err)
	_, err = e.Next(LoadSample{MaxPaths: 1 << 32, MaxBytes: 1})
	reject(t, err)
	for _, mutate := range []func(*PricingPolicy){
		func(p *PricingPolicy) { p.KUp = math.NaN() },
		func(p *PricingPolicy) { p.KDown = math.Inf(1) },
		func(p *PricingPolicy) { p.High = 1 },
		func(p *PricingPolicy) { p.Low = p.High },
		func(p *PricingPolicy) { p.Alpha = 0 },
		func(p *PricingPolicy) { p.MaxStepRatio = 1.1 },
		func(p *PricingPolicy) { p.Cooldown = -1 },
		func(p *PricingPolicy) { p.GraceDuration = -1 },
		func(p *PricingPolicy) { p.MinPrice = 9 },
		func(p *PricingPolicy) { p.Tier = "unknown" },
	} {
		bad := p
		mutate(&bad)
		_, err := NewPricingEngine(bad, testNow)
		reject(t, err)
	}
	p.KUp = math.MaxFloat64
	e, err = NewPricingEngine(p, testNow)
	mustOK(t, err)
	_, err = e.Next(LoadSample{1, 1, 0, 1})
	reject(t, err)
}

func TestActivationGraceAndCooldown(t *testing.T) {
	now := testNow()
	p := DefaultPricingPolicy(TierStandard, 3)
	e, err := NewPricingEngine(p, func() time.Time { return now })
	mustOK(t, err)
	old := makeOffer(t, 1, TierStandard, 3, 1)
	current := makeOffer(t, 1, TierStandard, 4, 2)
	start := now
	mustOK(t, e.Activate(old))
	now = now.Add(time.Second)
	mustOK(t, e.Activate(current))
	reject(t, e.Activate(old))
	reject(t, e.Activate(current))
	reject(t, e.Activate(makeOffer(t, 2, TierStandard, 5, 3)))
	if !e.AcceptsInFlight(old.record.QuoteHash, start) || e.AcceptsInFlight(old.record.QuoteHash, now) ||
		e.AcceptsInFlight(old.record.QuoteHash, start.Add(-1)) || !e.AcceptsInFlight(current.record.QuoteHash, now) {
		t.Fatal("handshake continuity")
	}
	idle := LoadSample{0, 10, 0, 100}
	now = now.Add(30*time.Second - time.Nanosecond)
	got, err := e.Next(idle)
	mustOK(t, err)
	if got != 4 || !e.AcceptsInFlight(old.record.QuoteHash, start) {
		t.Fatal("cooldown or grace ended early")
	}
	now = now.Add(time.Nanosecond)
	got, err = e.Next(idle)
	mustOK(t, err)
	if got != 3 || e.AcceptsInFlight(old.record.QuoteHash, start) {
		t.Fatal("cooldown or grace extended")
	}
	got, err = e.Next(LoadSample{5, 10, 0, 100})
	mustOK(t, err)
	if got != 4 || old.Record().PricePerByte != 3 {
		t.Fatal("normal load must hold committed price")
	}
	// Overlapping grace periods do not extend a quote's own expiry.
	now = time.Unix(genesis+3595, 0)
	mustOK(t, e.Activate(makeOffer(t, 1, TierStandard, 5, 3)))
	now = now.Add(6 * time.Second)
	if e.AcceptsInFlight(current.record.QuoteHash, start.Add(2*time.Second)) {
		t.Fatal("expired old anchor")
	}
}

func TestConcurrentPricing(t *testing.T) {
	e, err := NewPricingEngine(DefaultPricingPolicy(TierStandard, 3), testNow)
	mustOK(t, err)
	var wg sync.WaitGroup
	for i := range 10 {
		o := makeOffer(t, 0, TierStandard, 3, uint64(i+1))
		wg.Go(func() {
			if _, err := e.Next(LoadSample{5, 10, 90, 100}); err != nil {
				t.Error(err)
			}
			e.AcceptsInFlight(o.record.QuoteHash, testNow())
		})
		mustOK(t, e.Activate(o))
	}
	wg.Wait()
}

func TestGraceEndsOnRotationOrOldExpiry(t *testing.T) {
	for _, rotate := range []bool{false, true} {
		now := testNow()
		e, err := NewPricingEngine(DefaultPricingPolicy(TierStandard, 3), func() time.Time { return now })
		mustOK(t, err)
		reject(t, e.Activate(VerifiedOffer{}))
		old := makeOffer(t, 1, TierStandard, 3, 1)
		old.record.QuoteValidUntil = uint64(now.Unix() + 3)
		next := makeOffer(t, 1, TierStandard, 4, 2)
		mustOK(t, e.Activate(old))
		start := now
		now = now.Add(time.Second)
		if rotate {
			next.record.X25519Pub = word(999)
		}
		mustOK(t, e.Activate(next))
		now = now.Add(2 * time.Second)
		if e.AcceptsInFlight(old.record.QuoteHash, start) == rotate {
			t.Fatal("old price at inclusive expiry")
		}
		now = now.Add(time.Second)
		if e.AcceptsInFlight(old.record.QuoteHash, start) {
			t.Fatal("old price survived expiry")
		}
	}
}

func TestStrictStepRatio(t *testing.T) {
	for _, tc := range []struct{ base, normal, strict uint64 }{{2, 3, 2}, {4, 5, 4}, {5, 6, 6}} {
		for _, strict := range []bool{false, true} {
			p := DefaultPricingPolicy(TierStandard, tc.base)
			p.StrictStepRatio = strict
			e, err := NewPricingEngine(p, testNow)
			mustOK(t, err)
			got, err := e.Next(LoadSample{1, 1, 0, 1})
			mustOK(t, err)
			want := tc.normal
			if strict {
				want = tc.strict
			}
			if got != want {
				t.Fatalf("base=%d strict=%v got %d want %d", tc.base, strict, got, want)
			}
		}
	}
}

func TestQuoteGraceAcrossSamePriceRefresh(t *testing.T) {
	start := testNow()
	now := start
	p := DefaultPricingPolicy(TierStandard, 3)
	e, err := NewPricingEngine(p, func() time.Time { return now })
	mustOK(t, err)
	a, b, c := makeOffer(t, 1, TierStandard, 3, 1), makeOffer(t, 1, TierStandard, 4, 2), makeOffer(t, 1, TierStandard, 4, 3)
	mustOK(t, e.Activate(a))
	first := start.Add(time.Second)
	now = first
	mustOK(t, e.Activate(b))
	now = first.Add(5 * time.Second)
	mustOK(t, e.Activate(c))
	if !e.AcceptsInFlight(a.record.QuoteHash, start) || !e.AcceptsInFlight(b.record.QuoteHash, first) || e.AcceptsInFlight(a.record.QuoteHash, first) {
		t.Fatal("refresh lost or reopened handshake eligibility")
	}
	now = now.Add(-time.Nanosecond)
	if e.AcceptsInFlight(a.record.QuoteHash, start) || e.AcceptsInFlight(b.record.QuoteHash, first) {
		t.Fatal("clock regression accepted")
	}
	now = first.Add(p.GraceDuration)
	if e.AcceptsInFlight(a.record.QuoteHash, start) || !e.AcceptsInFlight(b.record.QuoteHash, first) {
		t.Fatal("incorrect independent grace deadlines")
	}
	next := makeOffer(t, 1, TierStandard, 4, 4)
	next.epoch++
	mustOK(t, e.Activate(next))
	if e.AcceptsInFlight(b.record.QuoteHash, first) || len(e.grace) != 0 {
		t.Fatal("epoch change retained grace")
	}
}

func TestQuoteGraceBound(t *testing.T) {
	now := testNow()
	p := DefaultPricingPolicy(TierStandard, 3)
	e, err := NewPricingEngine(p, func() time.Time { return now })
	mustOK(t, err)
	for i := 0; i <= maxGraceQuotes; i++ {
		mustOK(t, e.Activate(makeOffer(t, 1, TierStandard, 3, uint64(i+1))))
		now = now.Add(time.Millisecond)
	}
	next := makeOffer(t, 1, TierStandard, 3, maxGraceQuotes+2)
	reject(t, e.Activate(next))
	if len(e.grace) != maxGraceQuotes || e.current.offer.record.QuoteNonce != maxGraceQuotes+1 {
		t.Fatal("overflow changed anchors")
	}
	now = now.Add(p.GraceDuration)
	mustOK(t, e.Activate(next))
	if len(e.grace) != 1 {
		t.Fatal("expired entries retained")
	}
}
