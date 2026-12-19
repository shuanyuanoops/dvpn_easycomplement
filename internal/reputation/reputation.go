// Package reputation implements the reputation layer of the dVPN prototype.
//
// The package is deliberately conservative: a single bad window can only move a
// node into WATCH, never into a penalty. RESTRICTED requires several
// consecutive anomalous windows, and SLASHED is never produced by the automatic
// transition function at all. SLASHED is a governance decision and must be set
// by an external process after explicit evidence review. MaxSlashBps is
// reserved for that process; this package does not execute slashing.
package reputation

import (
	"fmt"
	"strings"
)

// Tier is a service level. Each tier has its own sampling rate, minimum sample
// size and consecutive-anomaly requirement.
type Tier string

const (
	TierBasic         Tier = "basic"
	TierStandard      Tier = "standard"
	TierHighAssurance Tier = "high_assurance"
)

// Valid reports whether t is one of the three defined service tiers.
func (t Tier) Valid() bool {
	switch t {
	case TierBasic, TierStandard, TierHighAssurance:
		return true
	default:
		return false
	}
}

// Params are the tunable thresholds of the reputation policy. All thresholds
// live here; no decision is made against a hard-coded constant.
type Params struct {
	Tier              Tier
	SamplingRate      float64 // 0 < rate <= 1
	MinSamples        int     // below this many auditable samples no anomaly verdict
	BaselineFailure   float64 // normal failure rate p0, 0 <= p0 < 1
	Z                 float64 // confidence coefficient; <=0 means 1.96
	WatchMargin       float64 // added above BaselineFailure to form the anomaly threshold
	RestrictedWindows int     // consecutive anomalous windows needed for RESTRICTED
	MaxSlashBps       int     // reserved; 0 means automatic slashing is disabled
}

// DefaultParams returns the default policy for a service tier.
//
// The tiers trade sampling cost for detection power:
//
//	basic         5%  sampling, 20 min samples, 3 windows, margin 0.05
//	standard     20%  sampling, 30 min samples, 3 windows, margin 0.05
//	high_assurance 50% sampling, 50 min samples, 2 windows, margin 0.05
//
// Automatic slashing is disabled for every tier (MaxSlashBps == 0).
func DefaultParams(t Tier) (Params, error) {
	var p Params
	switch t {
	case TierBasic:
		p = Params{
			Tier:              TierBasic,
			SamplingRate:      0.05,
			MinSamples:        20,
			BaselineFailure:   0.02,
			Z:                 1.96,
			WatchMargin:       0.05,
			RestrictedWindows: 3,
			MaxSlashBps:       0,
		}
	case TierStandard:
		p = Params{
			Tier:              TierStandard,
			SamplingRate:      0.20,
			MinSamples:        30,
			BaselineFailure:   0.02,
			Z:                 1.96,
			WatchMargin:       0.05,
			RestrictedWindows: 3,
			MaxSlashBps:       0,
		}
	case TierHighAssurance:
		p = Params{
			Tier:              TierHighAssurance,
			SamplingRate:      0.50,
			MinSamples:        50,
			BaselineFailure:   0.02,
			Z:                 1.96,
			WatchMargin:       0.05,
			RestrictedWindows: 2,
			MaxSlashBps:       0,
		}
	default:
		return Params{}, fmt.Errorf("reputation: unknown tier %q", t)
	}
	return p, nil
}

// Validate checks that the policy parameters are usable. Z <= 0 is allowed and
// means "use the 1.96 default"; MaxSlashBps is reserved and not restricted
// here beyond the documented semantics.
func (p Params) Validate() error {
	if !p.Tier.Valid() {
		return fmt.Errorf("reputation: invalid tier %q", p.Tier)
	}
	if p.SamplingRate <= 0 || p.SamplingRate > 1 {
		return fmt.Errorf("reputation: sampling rate must be in (0,1], got %v", p.SamplingRate)
	}
	if p.MinSamples <= 0 {
		return fmt.Errorf("reputation: min samples must be > 0, got %d", p.MinSamples)
	}
	if p.BaselineFailure < 0 || p.BaselineFailure >= 1 {
		return fmt.Errorf("reputation: baseline failure must be in [0,1), got %v", p.BaselineFailure)
	}
	if p.WatchMargin < 0 || p.WatchMargin > 1 {
		return fmt.Errorf("reputation: watch margin must be in [0,1], got %v", p.WatchMargin)
	}
	if p.RestrictedWindows <= 0 {
		return fmt.Errorf("reputation: restricted windows must be > 0, got %d", p.RestrictedWindows)
	}
	return nil
}

// Status is the reputation state of a node.
type Status string

const (
	Normal     Status = "NORMAL"
	Watch      Status = "WATCH"
	Restricted Status = "RESTRICTED"
	Suspended  Status = "SUSPENDED"
	Slashed    Status = "SLASHED"
)

// ParseStatus parses a reputation status. Matching is case-insensitive and
// ignores surrounding whitespace.
func ParseStatus(s string) (Status, bool) {
	switch Status(strings.ToUpper(strings.TrimSpace(s))) {
	case Normal:
		return Normal, true
	case Watch:
		return Watch, true
	case Restricted:
		return Restricted, true
	case Suspended:
		return Suspended, true
	case Slashed:
		return Slashed, true
	default:
		return "", false
	}
}

// ParseTier parses a service tier. Matching is case-insensitive and ignores
// surrounding whitespace.
func ParseTier(s string) (Tier, bool) {
	switch t := Tier(strings.ToLower(strings.TrimSpace(s))); t {
	case TierBasic:
		return TierBasic, true
	case TierStandard:
		return TierStandard, true
	case TierHighAssurance:
		return TierHighAssurance, true
	default:
		return "", false
	}
}
