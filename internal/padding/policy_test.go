package padding

import (
	"errors"
	"math"
	mathrand "math/rand"
	"testing"

	"dvpn-sim/internal/frame"
)

func testConfig(mode Mode, seed int64) Config {
	return Config{
		Mode:           mode,
		Candidates:     DefaultCandidates(),
		Initial:        DefaultInitialFor(5),
		FixedSize:      1200,
		WindowSize:     64,
		MinSamples:     16,
		UpdateEvery:    4,
		Smoothing:      8,
		Blend:          0.30,
		MaxStep:        0.08,
		MinProbability: 0.03,
		MaxProbability: 0.60,
		Rand:           mathrand.New(mathrand.NewSource(seed)),
	}
}

func TestNewRejectsInvalidCandidates(t *testing.T) {
	// A candidate smaller than the authenticated header can never carry a
	// frame, regardless of the inner cell.
	cfg := testConfig(Probabilistic, 1)
	cfg.Candidates = []int{40, 256}
	cfg.Initial = []float64{0.5, 0.5}
	if _, err := New(cfg); err == nil {
		t.Fatal("accepted a candidate below AuthHeaderSize")
	}

	// The exact header size is legal for an empty inner cell.
	cfg = testConfig(Probabilistic, 1)
	cfg.Candidates = []int{frame.AuthHeaderSize, 256}
	cfg.Initial = []float64{0.5, 0.5}
	if _, err := New(cfg); err != nil {
		t.Fatalf("rejected candidate == AuthHeaderSize: %v", err)
	}

	// Candidates must be strictly increasing and match the probability count.
	cfg = testConfig(Probabilistic, 1)
	cfg.Candidates = []int{256, 256}
	cfg.Initial = []float64{0.5, 0.5}
	if _, err := New(cfg); err == nil {
		t.Fatal("accepted duplicate candidates")
	}
	cfg = testConfig(Probabilistic, 1)
	cfg.Candidates = []int{256, 512}
	cfg.Initial = []float64{1}
	if _, err := New(cfg); err == nil {
		t.Fatal("accepted mismatched initial probability count")
	}
}

// P(T|L) must be exactly zero for every T below the minimum frame length, and
// Choose must never return such a target even after many samples.
func TestChooseNeverBelowMinimum(t *testing.T) {
	pol, err := New(testConfig(Probabilistic, 7))
	if err != nil {
		t.Fatal(err)
	}
	for _, innerLen := range []int{0, 1, 20, 92, 300, 460, 700, 900, 1149} {
		min := frame.MinFrameSize(innerLen)
		probs := pol.TargetProbabilities(innerLen)
		var sum float64
		var hasEligible bool
		for _, p := range probs {
			if p.Size < min {
				if p.Probability != 0 {
					t.Fatalf("inner=%d: P(T=%d|L)=%v, want 0", innerLen, p.Size, p.Probability)
				}
				continue
			}
			hasEligible = true
			sum += p.Probability
		}
		if !hasEligible {
			continue
		}
		if math.Abs(sum-1) > 1e-9 {
			t.Fatalf("inner=%d: conditional probabilities sum to %v", innerLen, sum)
		}
		for i := 0; i < 200; i++ {
			target, err := pol.Choose(innerLen)
			if err != nil {
				t.Fatalf("inner=%d: %v", innerLen, err)
			}
			if target < min {
				t.Fatalf("inner=%d: chose T=%d below minimum %d", innerLen, target, min)
			}
		}
	}

	// An inner cell larger than the largest candidate is an error, never a
	// silent truncation.
	big := 1200 - frame.AuthHeaderSize + 1
	if target, err := pol.Choose(big); !errors.Is(err, ErrNoTarget) {
		t.Fatalf("oversize inner: target=%d err=%v, want ErrNoTarget", target, err)
	}
}

// The conditional distributions for different inner lengths overlap: a small
// frame can reach the largest target and a medium frame shares the larger
// targets. This rules out a nearest-bucket mapping.
func TestProbabilityOverlapNotNearestBucket(t *testing.T) {
	pol, err := New(testConfig(Probabilistic, 99))
	if err != nil {
		t.Fatal(err)
	}
	prob := func(innerLen int) map[int]float64 {
		out := make(map[int]float64)
		for _, p := range pol.TargetProbabilities(innerLen) {
			out[p.Size] = p.Probability
		}
		return out
	}
	small := prob(92)   // min frame 143
	medium := prob(300) // min frame 351
	large := prob(760)  // min frame 811: only 1024 and 1200 are feasible

	if small[1200] <= 0 {
		t.Fatal("small frames have no chance of the largest target")
	}
	if medium[512] <= 0 || medium[1200] <= 0 {
		t.Fatalf("medium frame distribution lost overlap: %v", medium)
	}
	if large[768] != 0 || large[512] != 0 || large[256] != 0 {
		t.Fatalf("large frame has probability on an infeasible target: %v", large)
	}
	if large[1024] <= 0 || large[1200] <= 0 {
		t.Fatalf("large frame distribution has no feasible targets: %v", large)
	}
	// A nearest-bucket policy would put almost all mass on 256 for the small
	// frame or on 768 for the large one; require genuine spread.
	if small[256] > 0.95 || large[1200] > 0.95 {
		t.Fatalf("distribution collapsed to one bucket: small=%v large=%v", small, large)
	}
}

// Identical seeds and observation sequences must produce identical choices;
// different seeds must differ somewhere. Production randomness is crypto/rand.
func TestDeterministicSeed(t *testing.T) {
	seq := []int{92, 300, 92, 700, 92, 92, 300, 500, 92, 1100, 92, 300}
	run := func(seed int64) []int {
		pol, err := New(testConfig(Probabilistic, seed))
		if err != nil {
			t.Fatal(err)
		}
		out := make([]int, len(seq))
		for i, innerLen := range seq {
			target, err := pol.Choose(innerLen)
			if err != nil {
				t.Fatalf("seed=%d: %v", seed, err)
			}
			out[i] = target
		}
		return out
	}
	a := run(123)
	b := run(123)
	c := run(124)
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("same seed diverged at %d: %d vs %d", i, a[i], b[i])
		}
	}
	different := false
	for i := range a {
		if a[i] != c[i] {
			different = true
		}
	}
	if !different {
		t.Fatal("different seeds produced the same choices")
	}
}

// The window histogram, min-sample gate, smoothing and bounds are all
// observable. Updates must not move any probability past MaxStep.
func TestHistogramSmoothingAndUpdateLimits(t *testing.T) {
	cfg := testConfig(Probabilistic, 5)
	cfg.WindowSize = 64
	cfg.MinSamples = 16
	cfg.UpdateEvery = 4
	cfg.Smoothing = 8
	cfg.Blend = 0.4
	cfg.MaxStep = 0.05
	pol, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	prev := pol.Snapshot()
	if prev.Updates != 0 || prev.WindowSamples != 0 || prev.Samples != 0 {
		t.Fatalf("fresh policy snapshot = %+v", prev)
	}
	// Feed small frames only. Before MinSamples the distribution must not move.
	for i := 0; i < cfg.MinSamples-1; i++ {
		if _, err := pol.Choose(92); err != nil {
			t.Fatal(err)
		}
	}
	if got := pol.Snapshot().Updates; got != 0 {
		t.Fatalf("updated before MinSamples: %d updates", got)
	}
	// Cross the gate; an update happens at the next UpdateEvery boundary.
	for i := 0; i < cfg.WindowSize; i++ {
		if _, err := pol.Choose(92); err != nil {
			t.Fatal(err)
		}
	}
	snap := pol.Snapshot()
	if snap.Updates == 0 {
		t.Fatal("no update after MinSamples")
	}
	if snap.WindowSamples != cfg.WindowSize {
		t.Fatalf("window samples = %d, want %d", snap.WindowSamples, cfg.WindowSize)
	}
	var total int64
	for _, c := range snap.Counts {
		total += c
	}
	if total != int64(cfg.WindowSize) {
		t.Fatalf("histogram counts sum to %d, want %d", total, cfg.WindowSize)
	}
	// All small frames fall in the first candidate interval.
	if snap.Counts[0] != int64(cfg.WindowSize) {
		t.Fatalf("small-frame histogram = %v", snap.Counts)
	}
	for i, q := range snap.Weights {
		if q < cfg.MinProbability-1e-9 || q > cfg.MaxProbability+1e-9 {
			t.Fatalf("q[%d]=%v outside [%v,%v]", i, q, cfg.MinProbability, cfg.MaxProbability)
		}
	}

	// Track every update and assert the per-update movement bound.
	prev = snap
	for i := 0; i < 400; i++ {
		if _, err := pol.Choose(300); err != nil {
			t.Fatal(err)
		}
		cur := pol.Snapshot()
		if cur.Updates != prev.Updates {
			for j := range cur.Weights {
				if d := math.Abs(cur.Weights[j] - prev.Weights[j]); d > cfg.MaxStep+2e-9 {
					t.Fatalf("update %d moved q[%d] by %v > MaxStep %v", cur.Updates, j, d, cfg.MaxStep)
				}
			}
		}
		prev = cur
	}
	// The window is now full of larger frames; the histogram moved.
	last := pol.Snapshot()
	if last.Counts[0] == int64(cfg.WindowSize) {
		t.Fatalf("histogram did not slide: %v", last.Counts)
	}
}

// Fixed mode is the fallback: exact 1200-byte frames, no sampling and no
// truncation. It is the baseline used by the distribution-comparison script.
func TestFixedFallback(t *testing.T) {
	pol, err := New(Config{Mode: Fixed})
	if err != nil {
		t.Fatal(err)
	}
	if pol.Mode() != Fixed || pol.MaxFrameSize() != 1200 || pol.FixedSize() != 1200 {
		t.Fatalf("fixed policy = mode %s max %d fixed %d", pol.Mode(), pol.MaxFrameSize(), pol.FixedSize())
	}
	for _, innerLen := range []int{0, 92, 900, 1149} {
		target, err := pol.Choose(innerLen)
		if err != nil {
			t.Fatalf("inner=%d: %v", innerLen, err)
		}
		if target != 1200 {
			t.Fatalf("inner=%d: target=%d, want 1200", innerLen, target)
		}
	}
	if _, err := pol.Choose(1150); !errors.Is(err, ErrNoTarget) {
		t.Fatalf("oversize inner: %v", err)
	}
	// Fixed mode never records samples.
	if s := pol.Snapshot(); s.Samples != 0 || s.Updates != 0 {
		t.Fatalf("fixed snapshot = %+v", s)
	}
}

// The default initial distribution is spread over all candidates, not a
// one-hot or nearest-bucket initialisation.
func TestDefaultInitialSpread(t *testing.T) {
	w := DefaultInitialFor(5)
	if len(w) != 5 {
		t.Fatalf("got %d weights", len(w))
	}
	for i, v := range w {
		if v < 0.05 {
			t.Fatalf("initial weight %d = %v is effectively one-hot", i, v)
		}
	}
	var s float64
	for _, v := range w {
		s += v
	}
	if math.Abs(s-1) > 1e-9 {
		t.Fatalf("initial weights sum to %v", s)
	}
}
