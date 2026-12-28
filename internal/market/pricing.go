package market

import (
	"errors"
	"math"
	"sync"
	"time"
)

// PricingPolicy is per relay. Use DefaultPricingPolicy as a starting point.
// MinPrice and MaxPrice may narrow, but never widen, the tier's price band.
type PricingPolicy struct {
	Tier                          string
	Bands                         TierBands
	BasePrice, MinPrice, MaxPrice uint64
	Low, High                     float64
	KUp, KDown                    float64
	Alpha, MaxStepRatio           float64
	Cooldown, GraceDuration       time.Duration
	// By default Next permits a one-credit minimum step even when that
	// exceeds MaxStepRatio at low prices. Strict mode holds the price if
	// no whole-credit change fits. Manual Activate is independent of Next.
	StrictStepRatio bool
}

func DefaultPricingPolicy(tier string, base uint64) PricingPolicy {
	return PricingPolicy{
		Tier: tier, BasePrice: base, Low: 0.35, High: 0.70,
		KUp: 1, KDown: 0.5, Alpha: 0.5, MaxStepRatio: 0.20,
		Cooldown: 30 * time.Second, GraceDuration: 30 * time.Second,
	}
}

type LoadSample struct {
	ActivePaths, MaxPaths uint64
	UsedBytes, MaxBytes   uint64
}

type activeQuote struct {
	offer VerifiedOffer
	since time.Time
}

const maxGraceQuotes = 64

type graceQuote struct {
	activeQuote
	retiredAt, graceUntil time.Time
}

// PricingEngine only promotes confirmed anchors. Repeated sampling cannot
// move a relay's actual price or extend its grace period.
type PricingEngine struct {
	mu         sync.RWMutex
	policy     PricingPolicy
	nowFn      func() time.Time
	current    activeQuote
	grace      map[[32]byte]graceQuote
	lastChange time.Time
}

func NewPricingEngine(p PricingPolicy, nowFn func() time.Time) (*PricingEngine, error) {
	band, err := p.Bands.band(p.Tier)
	if err != nil {
		return nil, err
	}
	p.MinPrice = max(p.MinPrice, band.MinPrice)
	if p.MaxPrice == 0 {
		p.MaxPrice = band.MaxPrice
	}
	p.MaxPrice = min(p.MaxPrice, band.MaxPrice)
	for _, v := range []float64{p.Low, p.High, p.KUp, p.KDown, p.Alpha, p.MaxStepRatio} {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, errors.New("market: non-finite pricing policy")
		}
	}
	// Keep half-credit increments representable in the EWMA calculation.
	if p.BasePrice < p.MinPrice || p.BasePrice > p.MaxPrice || p.MaxPrice >= 1<<52 ||
		p.Low <= 0 || p.High >= 1 || p.Low >= p.High || p.KUp < 0 || p.KDown < 0 || p.KDown > 1 ||
		p.Alpha <= 0 || p.Alpha > 1 || p.MaxStepRatio <= 0 || p.MaxStepRatio > 1 ||
		p.Cooldown < 0 || p.GraceDuration < 0 {
		return nil, errors.New("market: invalid pricing policy")
	}
	return &PricingEngine{policy: p, nowFn: clock(nowFn), grace: make(map[[32]byte]graceQuote)}, nil
}

func (e *PricingEngine) Next(s LoadSample) (uint64, error) {
	if s.MaxPaths == 0 || s.MaxPaths > math.MaxUint32 || s.MaxBytes == 0 {
		return 0, errors.New("market: invalid load capacity")
	}
	u := min(1.0, max(float64(s.ActivePaths)/float64(s.MaxPaths), float64(s.UsedBytes)/float64(s.MaxBytes)))
	e.mu.RLock()
	defer e.mu.RUnlock()
	p := e.policy
	prev := p.BasePrice
	if e.current.offer.epoch != 0 {
		prev = e.current.offer.record.PricePerByte
	}
	if u >= p.Low && u <= p.High || !e.lastChange.IsZero() && e.nowFn().Sub(e.lastChange) < p.Cooldown {
		return prev, nil
	}

	var factor float64
	if u > p.High {
		excess := (u - p.High) / (1 - p.High)
		factor = 1 + p.KUp*excess*excess
	} else {
		factor = 1 - p.KDown*(p.Low-u)/p.Low
	}
	// EWMA relative to the latest committed integer price. Symmetric
	// half-credit ties move away from prev in either direction.
	delta := p.Alpha * (float64(p.BasePrice)*factor - float64(prev))
	if math.IsInf(delta, 0) || math.IsNaN(delta) {
		return 0, errors.New("market: price target overflow")
	}
	if math.Abs(delta) < 0.5 {
		return prev, nil
	}
	maxDelta := math.Floor(float64(prev) * p.MaxStepRatio)
	if !p.StrictStepRatio {
		maxDelta = max(1, maxDelta)
	} else if math.FMA(float64(prev), p.MaxStepRatio, -maxDelta) < 0 {
		// A rounded product just below an integer can round up to it.
		maxDelta--
	}
	step := uint64(min(maxDelta, math.Round(math.Abs(delta))))
	if delta < 0 {
		return max(p.MinPrice, prev-step), nil
	}
	return min(p.MaxPrice, prev+step), nil
}

// Activate installs a validated public offer, never touching existing Grants.
// It also supports manually quoted prices independent of Next's suggestion.
func (e *PricingEngine) Activate(o VerifiedOffer) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.policy
	now := e.nowFn()
	r := o.record
	band, _ := p.Bands.band(p.Tier)
	if !o.validAt(now) || r.Tier != p.Tier || r.VirtualStake < band.MinStake ||
		r.PricePerByte < p.MinPrice || r.PricePerByte > p.MaxPrice {
		return errors.New("market: ineligible price anchor")
	}
	old := e.current.offer
	if old.epoch != 0 {
		if now.Before(e.current.since) || o.epoch < old.epoch || r.NodePub != old.record.NodePub ||
			r.Operator != old.record.Operator || r.QuoteNonce <= old.record.QuoteNonce {
			return errors.New("market: stale or unrelated price anchor")
		}
		if o.epoch != old.epoch || r.X25519Pub != old.record.X25519Pub {
			clear(e.grace)
		} else if p.GraceDuration > 0 {
			for hash, g := range e.grace {
				if !now.Before(g.graceUntil) || !g.offer.validAt(now) {
					delete(e.grace, hash)
				}
			}
			if old.validAt(now) && now.After(e.current.since) {
				// Backpressure rather than silently revoking an in-flight quote.
				if len(e.grace) >= maxGraceQuotes {
					return errors.New("market: in-flight quote table full")
				}
				e.grace[old.record.QuoteHash] = graceQuote{e.current, now, now.Add(p.GraceDuration)}
			}
		}
		if r.PricePerByte != old.record.PricePerByte {
			e.lastChange = now
		}
	}
	e.current = activeQuote{o, now}
	return nil
}

// AcceptsInFlight is for a trusted, locally recorded handshake start time.
// Admission must still check current governance and liveness. Old quotes
// never re-enter a directory, survive rotation, or outlive their own expiry.
func (e *PricingEngine) AcceptsInFlight(hash [32]byte, startedAt time.Time) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	now := e.nowFn()
	if now.Before(e.current.since) || startedAt.After(now) || !e.current.offer.validAt(now) {
		return false
	}
	matches := func(a activeQuote) bool {
		return a.offer.record.QuoteHash == hash && !startedAt.Before(a.since) && a.offer.validAt(now)
	}
	if matches(e.current) {
		return true
	}
	g, ok := e.grace[hash]
	return ok && startedAt.Before(g.retiredAt) && now.Before(g.graceUntil) && matches(g.activeQuote)
}

// ActiveOffer returns the currently active verified offer if installed,
// monotonic against the engine clock, and still valid at now.
func (e *PricingEngine) ActiveOffer() (VerifiedOffer, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	now := e.nowFn()
	if e.current.offer.epoch == 0 || now.Before(e.current.since) || !e.current.offer.validAt(now) {
		return VerifiedOffer{}, false
	}
	return e.current.offer, true
}

// OfferForHandshake returns the verified offer governing a voucher order on a
// circuit whose trusted handshake began at startedAt. A retired grace offer is
// ONLY returned when allowGrace is true (initial funding, never renewals),
// startedAt falls in [g.since, g.retiredAt), now < g.graceUntil, the retired
// offer itself remains valid at now, and its price does not exceed the current
// active price (so grace protects in-flight handshakes across price hikes and
// same-price refreshes, while a mid-handshake price decrease immediately lets
// clients pay the newly lowered current price). Otherwise it returns the
// current active offer (never weakening the current floor).
func (e *PricingEngine) OfferForHandshake(startedAt time.Time, allowGrace bool) (VerifiedOffer, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	now := e.nowFn()
	if e.current.offer.epoch == 0 || now.Before(e.current.since) || !e.current.offer.validAt(now) {
		return VerifiedOffer{}, false
	}
	if !startedAt.IsZero() && startedAt.After(now) {
		return VerifiedOffer{}, false
	}
	if allowGrace && !startedAt.IsZero() && startedAt.Before(e.current.since) {
		for _, g := range e.grace {
			if !startedAt.Before(g.since) && startedAt.Before(g.retiredAt) &&
				now.Before(g.graceUntil) && g.offer.validAt(now) &&
				g.offer.record.PricePerByte <= e.current.offer.record.PricePerByte {
				return g.offer, true
			}
		}
	}
	return e.current.offer, true
}
