package reputation

import (
	"errors"
	"math"
)

// SLATargets uses milliseconds and fractions (not percentages).
type SLATargets struct {
	MaxRTTMs, MaxLossRate, MinAvailability, MinFulfillment float64
}

func DefaultSLA(t Tier) (SLATargets, error) {
	switch t {
	case TierBasic:
		return SLATargets{250, .05, .95, .95}, nil
	case TierStandard:
		return SLATargets{120, .02, .98, .98}, nil
	case TierHighAssurance:
		return SLATargets{60, .005, .995, .995}, nil
	}
	return SLATargets{}, errors.New("reputation: unknown SLA tier")
}

func finite(x float64) bool   { return !math.IsNaN(x) && !math.IsInf(x, 0) }
func fraction(x float64) bool { return x >= 0 && x <= 1 }

func (s SLATargets) valid() bool {
	return finite(s.MaxRTTMs) && s.MaxRTTMs > 0 && fraction(s.MaxLossRate) &&
		fraction(s.MinAvailability) && fraction(s.MinFulfillment)
}

// Fulfillment is the fraction of expected meter advances backed by valid
// dual signatures. It says nothing about receipt by the Internet destination.
type SessionQuality struct {
	RTTMs, LossRate, Availability, Fulfillment float64
}

type SLAResult struct {
	AvailabilityOK, RTTOK, LossOK, FulfillmentOK bool
	Score                                        float64
}

func (r SLAResult) Met() bool { return r.AvailabilityOK && r.RTTOK && r.LossOK && r.FulfillmentOK }

func (s SLATargets) Evaluate(q SessionQuality) (SLAResult, error) {
	if !s.valid() || !finite(q.RTTMs) || q.RTTMs < 0 || !fraction(q.LossRate) ||
		!fraction(q.Availability) || !fraction(q.Fulfillment) {
		return SLAResult{}, errors.New("reputation: invalid SLA or session quality")
	}
	// Reward actual availability and fulfillment. Beyond the latency or
	// loss budget the corresponding component falls off inversely.
	rtt, loss := 1.0, 1.0
	if q.RTTMs > s.MaxRTTMs {
		rtt = s.MaxRTTMs / q.RTTMs
	}
	if q.LossRate > s.MaxLossRate {
		loss = s.MaxLossRate / q.LossRate
	}
	return SLAResult{
		AvailabilityOK: q.Availability >= s.MinAvailability, RTTOK: q.RTTMs <= s.MaxRTTMs,
		LossOK: q.LossRate <= s.MaxLossRate, FulfillmentOK: q.Fulfillment >= s.MinFulfillment,
		Score: min(100, 35*q.Availability+25*rtt+20*loss+20*q.Fulfillment),
	}, nil
}
