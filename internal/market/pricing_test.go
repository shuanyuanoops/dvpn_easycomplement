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

func TestPricingEngineOfferForHandshakeGraceIsolation(t *testing.T) {
	start := testNow()
	now := start
	p := DefaultPricingPolicy(TierStandard, 3)
	e, err := NewPricingEngine(p, func() time.Time { return now })
	mustOK(t, err)

	// No active offer yet -> fail closed.
	if _, ok := e.ActiveOffer(); ok {
		t.Fatal("expected no active offer before Activate")
	}
	if _, ok := e.OfferForHandshake(start, true); ok {
		t.Fatal("expected OfferForHandshake false before Activate")
	}

	offerA := makeOffer(t, 1, TierStandard, 3, 1)
	offerB := makeOffer(t, 1, TierStandard, 5, 2)
	offerC := makeOffer(t, 1, TierStandard, 5, 3)

	// Verify VerifiedOffer exported getters as well.
	if offerA.Epoch() != 7 || offerA.ValidFrom() != genesis || offerA.MinGrantBytes() == 0 ||
		offerA.Band().MinPrice != 2 || !offerA.ValidAt(start) || offerA.ValidAt(time.Time{}) {
		t.Fatalf("unexpected VerifiedOffer getters: epoch=%d from=%d minGrant=%d band=%+v",
			offerA.Epoch(), offerA.ValidFrom(), offerA.MinGrantBytes(), offerA.Band())
	}

	mustOK(t, e.Activate(offerA))
	preHike := start.Add(500 * time.Millisecond)

	// Hike A(3) -> B(5) at start+1s; A enters grace [t1, t1+30s).
	hikeAt := start.Add(time.Second)
	now = hikeAt
	mustOK(t, e.Activate(offerB))

	active, ok := e.ActiveOffer()
	if !ok || active.Record().PricePerByte != 5 || active.Record().QuoteHash != offerB.Record().QuoteHash {
		t.Fatalf("ActiveOffer = (%+v, %v), want offerB", active, ok)
	}

	// Within grace (hikeAt + 5s):
	now = hikeAt.Add(5 * time.Second)

	// 1. Pre-hike initial handshake (allowGrace=true) gets grace offer A (price 3).
	got, ok := e.OfferForHandshake(preHike, true)
	if !ok || got.Record().PricePerByte != 3 || got.Record().QuoteHash != offerA.Record().QuoteHash {
		t.Fatalf("pre-hike handshake should receive grace offer A, got (%+v, %v)", got, ok)
	}
	// 2. Renewal on pre-hike circuit (allowGrace=false) MUST get current offer B (price 5), NEVER grace A.
	got, ok = e.OfferForHandshake(preHike, false)
	if !ok || got.Record().PricePerByte != 5 || got.Record().QuoteHash != offerB.Record().QuoteHash {
		t.Fatalf("renewal must receive current offer B, got (%+v, %v)", got, ok)
	}
	// 3. Post-hike handshake started at or after hikeAt (allowGrace=true) MUST get current offer B (price 5).
	for _, postStart := range []time.Time{hikeAt, hikeAt.Add(2 * time.Second)} {
		got, ok = e.OfferForHandshake(postStart, true)
		if !ok || got.Record().PricePerByte != 5 || got.Record().QuoteHash != offerB.Record().QuoteHash {
			t.Fatalf("post-hike handshake at %v must receive offer B, got (%+v, %v)", postStart, got, ok)
		}
	}
	// 4. Future startedAt (> now) fails closed.
	if _, ok := e.OfferForHandshake(now.Add(time.Millisecond), true); ok {
		t.Fatal("future startedAt must fail closed")
	}

	// 5. Same-price refresh B -> C at hikeAt+5s preserves A's grace window.
	mustOK(t, e.Activate(offerC))
	now = hikeAt.Add(10 * time.Second)
	got, ok = e.OfferForHandshake(preHike, true)
	if !ok || got.Record().PricePerByte != 3 || got.Record().QuoteHash != offerA.Record().QuoteHash {
		t.Fatalf("same-price refresh must preserve A grace, got (%+v, %v)", got, ok)
	}
	// Handshake started during B gets B; handshake started after C gets C.
	got, ok = e.OfferForHandshake(hikeAt.Add(time.Second), true)
	if !ok || got.Record().QuoteHash != offerB.Record().QuoteHash {
		t.Fatalf("handshake during B should resolve B, got (%+v, %v)", got, ok)
	}
	got, ok = e.OfferForHandshake(hikeAt.Add(6*time.Second), true)
	if !ok || got.Record().QuoteHash != offerC.Record().QuoteHash {
		t.Fatalf("handshake after C should resolve C, got (%+v, %v)", got, ok)
	}

	// 6. Clock regression before current.since fails closed for both ActiveOffer and OfferForHandshake.
	now = hikeAt.Add(4 * time.Second)
	if _, ok := e.ActiveOffer(); ok {
		t.Fatal("clock regression must fail ActiveOffer")
	}
	if _, ok := e.OfferForHandshake(preHike, true); ok {
		t.Fatal("clock regression must fail OfferForHandshake")
	}

	// 7. After A's grace deadline elapses (hikeAt + 30s), pre-hike handshake falls back to current C (price 5).
	now = hikeAt.Add(p.GraceDuration)
	got, ok = e.OfferForHandshake(preHike, true)
	if !ok || got.Record().PricePerByte != 5 || got.Record().QuoteHash != offerC.Record().QuoteHash {
		t.Fatalf("after grace expiry must resolve current C, got (%+v, %v)", got, ok)
	}

	// 8. Mid-handshake price decrease C(5) -> D(3): an in-flight handshake started
	// during C(5) must immediately receive the newly lowered current price D(3)
	// rather than pinning the higher retired grace offer C(5).
	offerD := makeOffer(t, 1, TierStandard, 3, 4)
	duringC := hikeAt.Add(6 * time.Second)
	dropAt := hikeAt.Add(p.GraceDuration + time.Second)
	now = dropAt
	mustOK(t, e.Activate(offerD))
	now = dropAt.Add(2 * time.Second)
	got, ok = e.OfferForHandshake(duringC, true)
	if !ok || got.Record().PricePerByte != 3 || got.Record().QuoteHash != offerD.Record().QuoteHash {
		t.Fatalf("mid-handshake price decrease 5->3 must resolve lower current offer D(3), got (%+v, %v)", got, ok)
	}
	got, ok = e.OfferForHandshake(duringC, false)
	if !ok || got.Record().PricePerByte != 3 || got.Record().QuoteHash != offerD.Record().QuoteHash {
		t.Fatalf("renewal after price decrease must resolve D(3), got (%+v, %v)", got, ok)
	}

	// 9. When current offer itself expires, both ActiveOffer and OfferForHandshake fail closed.
	now = time.Unix(genesis+3601, 0)
	if _, ok := e.ActiveOffer(); ok {
		t.Fatal("expired current offer must fail ActiveOffer")
	}
	if _, ok := e.OfferForHandshake(preHike, true); ok {
		t.Fatal("expired current offer must fail OfferForHandshake")
	}

	// 10. Verify directoryCache LookupVerifiedOffer & ExportVerifiedOffers on LocalMarketBackend.
	dirNow := testNow()
	b, err := OpenLocalMarketBackend(t.TempDir()+"/market.json", account(1), 1000, Options{NowFn: func() time.Time { return dirNow }})
	mustOK(t, err)
	defer b.Close()
	op := b.AsAccount(account(2))
	reg, q, key := fixture(1, account(2))
	reg.ASIDHash = ASIDHash("AS1")
	reg.VirtualStake = 3000
	reg.Tier = TierStandard
	q.Tier, q.PricePerByte = TierStandard, 4
	sQuote := signed(t, q, key)
	mustOK(t, op.RegisterRelay(t.Context(), reg))
	mustOK(t, op.SetRelayOnline(t.Context(), reg.NodePub, true))
	mustOK(t, op.UpdateQuote(t.Context(), sQuote))
	mustOK(t, b.Refresh(t.Context(), DirectoryInput{
		Epoch:     7,
		Endpoints: map[[32]byte]Endpoint{reg.X25519Pub: {Addr: "127.0.0.1:9001", AS: "AS1"}},
		Quotes:    map[[32]byte]SignedServiceQuote{reg.NodePub: sQuote},
	}))
	if looked, ok := b.LookupVerifiedOffer(reg.NodePub, dirNow); !ok || looked.Record().PricePerByte != 4 || looked.Epoch() != 7 {
		t.Fatalf("LookupVerifiedOffer = (%+v, %v)", looked, ok)
	}
	if exported := b.ExportVerifiedOffers(dirNow); len(exported) != 1 || exported[0].Record().NodePub != reg.NodePub {
		t.Fatalf("ExportVerifiedOffers = %+v", exported)
	}
	if _, ok := b.LookupVerifiedOffer(reg.NodePub, time.Unix(genesis+3601, 0)); ok {
		t.Fatal("LookupVerifiedOffer must reject expired offer")
	}
	if exported := b.ExportVerifiedOffers(time.Unix(genesis+3601, 0)); len(exported) != 0 {
		t.Fatalf("ExportVerifiedOffers must skip expired offer, got %d", len(exported))
	}
}
