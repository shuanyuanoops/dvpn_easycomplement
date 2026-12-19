package reputation

import (
	"math"
	"testing"

	"dvpn-sim/internal/sampling"
)

func mustDefault(t *testing.T, tier Tier) Params {
	t.Helper()
	p, err := DefaultParams(tier)
	if err != nil {
		t.Fatalf("DefaultParams(%q): %v", tier, err)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("default params for %q invalid: %v", tier, err)
	}
	return p
}

func mkStats(total, auditable, noResponse, connectionFailed int) sampling.Stats {
	return sampling.Stats{
		Total:            total,
		Auditable:        auditable,
		Success:          auditable - noResponse - connectionFailed,
		NoResponse:       noResponse,
		ConnectionFailed: connectionFailed,
	}
}

func TestDefaultParams(t *testing.T) {
	want := map[Tier]struct {
		rate       float64
		minSamples int
		restricted int
	}{
		TierBasic:         {0.05, 20, 3},
		TierStandard:      {0.20, 30, 3},
		TierHighAssurance: {0.50, 50, 2},
	}
	for tier, w := range want {
		p := mustDefault(t, tier)
		if p.Tier != tier {
			t.Errorf("%s: tier = %q", tier, p.Tier)
		}
		if p.SamplingRate != w.rate {
			t.Errorf("%s: sampling rate = %v, want %v", tier, p.SamplingRate, w.rate)
		}
		if p.MinSamples != w.minSamples {
			t.Errorf("%s: min samples = %d, want %d", tier, p.MinSamples, w.minSamples)
		}
		if p.RestrictedWindows != w.restricted {
			t.Errorf("%s: restricted windows = %d, want %d", tier, p.RestrictedWindows, w.restricted)
		}
		if p.BaselineFailure != 0.02 {
			t.Errorf("%s: baseline = %v", tier, p.BaselineFailure)
		}
		if p.Z != 1.96 {
			t.Errorf("%s: z = %v", tier, p.Z)
		}
		if p.WatchMargin != 0.05 {
			t.Errorf("%s: margin = %v", tier, p.WatchMargin)
		}
		if p.MaxSlashBps != 0 {
			t.Errorf("%s: automatic slashing must be off, got %d", tier, p.MaxSlashBps)
		}
	}
	if _, err := DefaultParams(Tier("platinum")); err == nil {
		t.Fatal("unknown tier should fail")
	}
	if Tier("platinum").Valid() {
		t.Fatal("unknown tier should not be valid")
	}
	if !TierBasic.Valid() || !TierStandard.Valid() || !TierHighAssurance.Valid() {
		t.Fatal("defined tiers should be valid")
	}
}

func TestParamsValidate(t *testing.T) {
	base := mustDefault(t, TierStandard)
	cases := []struct {
		name string
		mod  func(*Params)
		ok   bool
	}{
		{"valid", func(*Params) {}, true},
		{"zero sampling", func(p *Params) { p.SamplingRate = 0 }, false},
		{"negative sampling", func(p *Params) { p.SamplingRate = -0.1 }, false},
		{"sampling over one", func(p *Params) { p.SamplingRate = 1.1 }, false},
		{"zero min samples", func(p *Params) { p.MinSamples = 0 }, false},
		{"negative min samples", func(p *Params) { p.MinSamples = -1 }, false},
		{"negative baseline", func(p *Params) { p.BaselineFailure = -0.01 }, false},
		{"baseline one", func(p *Params) { p.BaselineFailure = 1 }, false},
		{"negative margin", func(p *Params) { p.WatchMargin = -0.01 }, false},
		{"margin over one", func(p *Params) { p.WatchMargin = 1.01 }, false},
		{"zero restricted windows", func(p *Params) { p.RestrictedWindows = 0 }, false},
		{"negative restricted windows", func(p *Params) { p.RestrictedWindows = -1 }, false},
		{"zero z falls back", func(p *Params) { p.Z = 0 }, true},
		{"bad tier", func(p *Params) { p.Tier = Tier("gold") }, false},
	}
	for _, c := range cases {
		p := base
		c.mod(&p)
		err := p.Validate()
		if c.ok && err != nil {
			t.Errorf("%s: unexpected error: %v", c.name, err)
		}
		if !c.ok && err == nil {
			t.Errorf("%s: expected error", c.name)
		}
	}
}

func TestEvaluateWindowNormal(t *testing.T) {
	p := mustDefault(t, TierStandard)
	v := EvaluateWindow(mkStats(250, 200, 3, 1), p)
	if v.Anomaly {
		t.Fatalf("normal window flagged anomalous: %+v", v)
	}
	if v.Reason != reasonNormal {
		t.Fatalf("reason = %q, want %q", v.Reason, reasonNormal)
	}
	if v.Auditable != 200 || v.Failures != 4 {
		t.Fatalf("auditable=%d failures=%d", v.Auditable, v.Failures)
	}
	if math.Abs(v.FailureRate-0.02) > 1e-9 {
		t.Fatalf("failure rate = %v, want 0.02", v.FailureRate)
	}
	if v.LowerBound < 0 || v.UpperBound > 1 || v.LowerBound > v.UpperBound {
		t.Fatalf("invalid interval: [%v,%v]", v.LowerBound, v.UpperBound)
	}
}

func TestEvaluateWindowAnomalous(t *testing.T) {
	p := mustDefault(t, TierStandard)
	v := EvaluateWindow(mkStats(250, 200, 45, 15), p)
	if !v.Anomaly {
		t.Fatalf("high failure window not flagged: %+v", v)
	}
	threshold := p.BaselineFailure + p.WatchMargin
	if !(v.LowerBound > threshold) {
		t.Fatalf("lower bound %v <= threshold %v", v.LowerBound, threshold)
	}
	if v.Reason != reasonAnomaly {
		t.Fatalf("reason = %q", v.Reason)
	}
}

func TestEvaluateWindowInsufficientSamples(t *testing.T) {
	p := mustDefault(t, TierStandard)
	// 50% failure rate but only 10 auditable samples: no verdict.
	v := EvaluateWindow(mkStats(20, 10, 5, 0), p)
	if v.Anomaly {
		t.Fatalf("small sample flagged anomalous: %+v", v)
	}
	if v.Reason != "insufficient samples" {
		t.Fatalf("reason = %q, want %q", v.Reason, "insufficient samples")
	}
	if v.LowerBound != 0 && v.LowerBound > v.UpperBound {
		t.Fatalf("invalid interval: [%v,%v]", v.LowerBound, v.UpperBound)
	}
}

func TestEvaluateWindowUsesFailureRateWhenProvided(t *testing.T) {
	p := mustDefault(t, TierStandard)
	stats := mkStats(200, 100, 0, 0)
	stats.FailureRate = 0.5
	v := EvaluateWindow(stats, p)
	if math.Abs(v.FailureRate-0.5) > 1e-9 {
		t.Fatalf("failure rate = %v, want 0.5", v.FailureRate)
	}
	if v.Failures != 50 {
		t.Fatalf("failures = %d, want 50 derived from rate", v.Failures)
	}
	if !v.Anomaly {
		t.Fatalf("expected anomaly: %+v", v)
	}
}

// EvaluateWindow only depends on the window-level fields; a minimal Params
// (without tier or sampling rate) must still be usable.
func TestEvaluateWindowMinimalParams(t *testing.T) {
	p := Params{MinSamples: 20, BaselineFailure: 0.02, Z: 1.96, WatchMargin: 0.05}
	if v := EvaluateWindow(mkStats(100, 100, 2, 0), p); v.Anomaly {
		t.Fatalf("low failure flagged: %+v", v)
	}
	if v := EvaluateWindow(mkStats(100, 100, 40, 0), p); !v.Anomaly {
		t.Fatalf("high failure not flagged: %+v", v)
	}
}

func TestEvaluateWindowInvalidParams(t *testing.T) {
	p := mustDefault(t, TierStandard)
	p.MinSamples = 0
	v := EvaluateWindow(mkStats(200, 100, 50, 0), p)
	if v.Anomaly {
		t.Fatal("invalid params must not produce an anomaly")
	}
	if v.Reason != reasonInvalid {
		t.Fatalf("reason = %q, want %q", v.Reason, reasonInvalid)
	}
	if v.LowerBound != 0 || v.UpperBound != 1 {
		t.Fatalf("interval = [%v,%v], want [0,1]", v.LowerBound, v.UpperBound)
	}
}

func TestWilsonIntervalBoundaries(t *testing.T) {
	lower, upper := WilsonInterval(0.5, 0, 1.96)
	if lower != 0 || upper != 1 {
		t.Fatalf("n=0 interval = [%v,%v], want [0,1]", lower, upper)
	}
	for _, p := range []float64{0, 1} {
		lower, upper = WilsonInterval(p, 100, 1.96)
		if lower < 0 || lower > 1 || upper < 0 || upper > 1 || lower > upper {
			t.Fatalf("p=%v interval out of range: [%v,%v]", p, lower, upper)
		}
	}
	// Known Wilson interval for p=0.5, n=100, z=1.96.
	lower, upper = WilsonInterval(0.5, 100, 1.96)
	if math.Abs(lower-0.4038) > 1e-3 || math.Abs(upper-0.5962) > 1e-3 {
		t.Fatalf("p=0.5 n=100 interval = [%v,%v], want ~[0.4038,0.5962]", lower, upper)
	}
	// A non-positive z must fall back to 1.96.
	l0, u0 := WilsonInterval(0.5, 100, 0)
	l1, u1 := WilsonInterval(0.5, 100, 1.96)
	if l0 != l1 || u0 != u1 {
		t.Fatalf("z<=0 fallback mismatch: [%v,%v] vs [%v,%v]", l0, u0, l1, u1)
	}
	// p=0 still yields a finite upper bound.
	lower, upper = WilsonInterval(0, 100, 1.96)
	if lower != 0 || upper <= 0 || upper >= 1 {
		t.Fatalf("p=0 interval = [%v,%v]", lower, upper)
	}
}

func TestNextNormalToWatch(t *testing.T) {
	p := mustDefault(t, TierStandard)
	tr := Next(Normal, 0, WindowVerdict{Anomaly: true}, p)
	if tr.Previous != Normal || tr.Current != Watch || tr.ConsecutiveAnomalies != 1 {
		t.Fatalf("transition = %+v", tr)
	}
	// A single anomalous window must never reach RESTRICTED or SLASHED.
	if tr.Current == Restricted || tr.Current == Slashed {
		t.Fatalf("single window escalated to %s", tr.Current)
	}
}

func TestNextWatchToRestricted(t *testing.T) {
	p := mustDefault(t, TierStandard) // restricted after 3 consecutive anomalies
	anomaly := WindowVerdict{Anomaly: true}

	tr := Next(Watch, 1, anomaly, p)
	if tr.Current != Watch || tr.ConsecutiveAnomalies != 2 {
		t.Fatalf("step 2 = %+v", tr)
	}
	tr = Next(Watch, 2, anomaly, p)
	if tr.Previous != Watch || tr.Current != Restricted || tr.ConsecutiveAnomalies != 3 {
		t.Fatalf("step 3 = %+v", tr)
	}
	// RESTRICTED continues to count but must not auto-slash.
	tr = Next(Restricted, 3, anomaly, p)
	if tr.Current != Restricted || tr.ConsecutiveAnomalies != 4 || tr.Current == Slashed {
		t.Fatalf("restricted continuation = %+v", tr)
	}
}

func TestNextRecovery(t *testing.T) {
	p := mustDefault(t, TierStandard)
	clean := WindowVerdict{Anomaly: false}

	for _, prev := range []Status{Watch, Restricted} {
		tr := Next(prev, 2, clean, p)
		if tr.Current != Normal || tr.ConsecutiveAnomalies != 0 {
			t.Fatalf("%s recovery = %+v", prev, tr)
		}
	}
	tr := Next(Normal, 0, clean, p)
	if tr.Current != Normal || tr.ConsecutiveAnomalies != 0 {
		t.Fatalf("normal stays normal: %+v", tr)
	}
}

func TestNextTerminalStates(t *testing.T) {
	p := mustDefault(t, TierStandard)
	for _, prev := range []Status{Slashed, Suspended} {
		for _, anomaly := range []bool{false, true} {
			tr := Next(prev, 3, WindowVerdict{Anomaly: anomaly}, p)
			if tr.Previous != prev || tr.Current != prev {
				t.Fatalf("%s anomaly=%v changed to %s", prev, anomaly, tr.Current)
			}
		}
	}
}

func TestNextNeverTransitionsIntoSlashed(t *testing.T) {
	p := mustDefault(t, TierHighAssurance)
	prevStates := []Status{Normal, Watch, Restricted}
	for _, prev := range prevStates {
		for _, streak := range []int{0, 1, 2, 5, 100} {
			for _, anomaly := range []bool{false, true} {
				tr := Next(prev, streak, WindowVerdict{Anomaly: anomaly}, p)
				if tr.Current == Slashed {
					t.Fatalf("Next(%s,%d,anomaly=%v) returned SLASHED", prev, streak, anomaly)
				}
			}
		}
	}
}

func TestTierThresholdsTakeEffect(t *testing.T) {
	basic := mustDefault(t, TierBasic)
	standard := mustDefault(t, TierStandard)
	high := mustDefault(t, TierHighAssurance)

	if !(basic.SamplingRate < standard.SamplingRate && standard.SamplingRate < high.SamplingRate) {
		t.Fatalf("sampling rates not increasing: %v %v %v",
			basic.SamplingRate, standard.SamplingRate, high.SamplingRate)
	}

	// 25 auditable samples is enough for basic, not enough for standard/high.
	stats := mkStats(100, 25, 10, 0)
	if v := EvaluateWindow(stats, basic); !v.Anomaly {
		t.Fatalf("basic should flag 25-sample high failure: %+v", v)
	}
	if v := EvaluateWindow(stats, standard); v.Anomaly || v.Reason != reasonInsufficient {
		t.Fatalf("standard min samples not enforced: %+v", v)
	}
	if v := EvaluateWindow(stats, high); v.Anomaly || v.Reason != reasonInsufficient {
		t.Fatalf("high min samples not enforced: %+v", v)
	}

	// High assurance needs only 2 consecutive anomalies, standard needs 3.
	anomaly := WindowVerdict{Anomaly: true}
	if tr := Next(Watch, 1, anomaly, high); tr.Current != Restricted {
		t.Fatalf("high assurance should restrict at 2 windows: %+v", tr)
	}
	if tr := Next(Watch, 1, anomaly, standard); tr.Current != Watch {
		t.Fatalf("standard should wait for 3 windows: %+v", tr)
	}
}

func TestParseStatusAndTier(t *testing.T) {
	statuses := map[string]Status{
		"NORMAL":      Normal,
		"watch":       Watch,
		" Restricted": Restricted,
		"suspended":   Suspended,
		"SLASHED":     Slashed,
	}
	for in, want := range statuses {
		got, ok := ParseStatus(in)
		if !ok || got != want {
			t.Errorf("ParseStatus(%q) = %q,%v want %q,true", in, got, ok, want)
		}
	}
	if _, ok := ParseStatus("banished"); ok {
		t.Error("ParseStatus accepted unknown status")
	}

	tiers := map[string]Tier{
		"basic":           TierBasic,
		"STANDARD":        TierStandard,
		" High_Assurance": TierHighAssurance,
	}
	for in, want := range tiers {
		got, ok := ParseTier(in)
		if !ok || got != want {
			t.Errorf("ParseTier(%q) = %q,%v want %q,true", in, got, ok, want)
		}
	}
	if _, ok := ParseTier("platinum"); ok {
		t.Error("ParseTier accepted unknown tier")
	}
}
