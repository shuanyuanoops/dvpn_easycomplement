package reputation

import (
	"math"

	"dvpn-sim/internal/sampling"
)

// WindowVerdict is the result of evaluating one audit window.
type WindowVerdict struct {
	Samples     int     `json:"samples"`
	Auditable   int     `json:"auditable"`
	Failures    int     `json:"failures"`
	FailureRate float64 `json:"failure_rate"`
	Baseline    float64 `json:"baseline"`
	LowerBound  float64 `json:"lower_bound"`
	UpperBound  float64 `json:"upper_bound"`
	Anomaly     bool    `json:"anomaly"`
	Reason      string  `json:"reason"`
}

const (
	reasonInsufficient = "insufficient samples"
	reasonInvalid      = "invalid params"
	reasonNormal       = "within tolerance"
	reasonAnomaly      = "failure lower bound above baseline + margin"
)

// EvaluateWindow judges a single window using a Wilson score interval.
//
// Only auditable samples count. A window is anomalous when there are enough
// auditable samples and the Wilson lower bound of the failure rate is strictly
// above BaselineFailure + WatchMargin. If Auditable < MinSamples the window is
// never anomalous, regardless of the observed rate.
func EvaluateWindow(stats sampling.Stats, p Params) WindowVerdict {
	auditable, failures, rate := normalizeStats(stats)
	v := WindowVerdict{
		Samples:     stats.Total,
		Auditable:   auditable,
		Failures:    failures,
		FailureRate: rate,
		Baseline:    p.BaselineFailure,
	}
	// Only the fields this function actually reads are checked. A caller may
	// build a window-only Params without sampling-rate or tier fields; the
	// full policy check remains Params.Validate.
	if !windowParamsValid(p) {
		v.LowerBound, v.UpperBound = 0, 1
		v.Reason = reasonInvalid
		return v
	}
	v.LowerBound, v.UpperBound = WilsonInterval(rate, auditable, p.Z)
	if auditable < p.MinSamples {
		v.Reason = reasonInsufficient
		return v
	}
	threshold := p.BaselineFailure + p.WatchMargin
	if v.LowerBound > threshold {
		v.Anomaly = true
		v.Reason = reasonAnomaly
		return v
	}
	v.Reason = reasonNormal
	return v
}

// windowParamsValid checks the subset of Params used by EvaluateWindow.
// Z <= 0 is intentionally allowed: WilsonInterval falls back to 1.96.
func windowParamsValid(p Params) bool {
	if p.MinSamples <= 0 {
		return false
	}
	if math.IsNaN(p.BaselineFailure) || p.BaselineFailure < 0 || p.BaselineFailure >= 1 {
		return false
	}
	if math.IsNaN(p.WatchMargin) || p.WatchMargin < 0 || p.WatchMargin > 1 {
		return false
	}
	return true
}

// normalizeStats derives a consistent auditable/failure/rate triple from the
// sampling counters.
//
// FailureRate from the sampler is authoritative when non-zero. When it is zero
// but auditable samples exist, the rate is recomputed from NO_RESPONSE and
// CONNECTION_FAILED, as those are the two failure classes that may indicate
// packet dropping. CLIENT_ABORTED, PROTOCOL_UNSUPPORTED and AUDIT_INCOMPLETE are
// not counted as failures here.
func normalizeStats(stats sampling.Stats) (auditable, failures int, rate float64) {
	auditable = stats.Auditable
	if auditable < 0 {
		auditable = 0
	}
	failures = stats.NoResponse + stats.ConnectionFailed
	if failures < 0 {
		failures = 0
	}
	rate = stats.FailureRate
	if rate <= 0 && auditable > 0 {
		rate = float64(failures) / float64(auditable)
	}
	if math.IsNaN(rate) || rate < 0 {
		rate = 0
	}
	if rate > 1 {
		rate = 1
	}
	if failures == 0 && auditable > 0 && rate > 0 {
		failures = int(math.Round(rate * float64(auditable)))
	}
	if failures > auditable {
		failures = auditable
	}
	return auditable, failures, rate
}

// WilsonInterval returns the Wilson score interval for a binomial proportion.
//
// p is the observed proportion, n the number of trials and z the confidence
// coefficient. n <= 0 yields the uninformative interval [0,1]; z <= 0 uses
// 1.96; p is clamped to [0,1]. The returned interval always lies in [0,1].
func WilsonInterval(p float64, n int, z float64) (lower, upper float64) {
	if n <= 0 {
		return 0, 1
	}
	if z <= 0 || math.IsNaN(z) || math.IsInf(z, 0) {
		z = 1.96
	}
	if math.IsNaN(p) {
		p = 0
	}
	if p < 0 {
		p = 0
	}
	if p > 1 {
		p = 1
	}
	nf := float64(n)
	z2 := z * z
	denom := 1 + z2/nf
	center := (p + z2/(2*nf)) / denom
	half := z * math.Sqrt(p*(1-p)/nf+z2/(4*nf*nf)) / denom
	lower = center - half
	upper = center + half
	if lower < 0 {
		lower = 0
	}
	if upper > 1 {
		upper = 1
	}
	return lower, upper
}
