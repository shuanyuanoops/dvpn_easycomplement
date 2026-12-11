// Package padding implements the Stage-3 probabilistic frame padding policy.
//
// The policy chooses a target *total frame size* T for an inner ciphertext of
// length L_inner. The smallest legal frame is L = frame.AuthHeaderSize +
// L_inner, so every candidate T with T < L has probability exactly zero. The
// inner length prefix is never changed by padding: padding is trailing zero
// bytes outside the inner cell, and the per-link MAC authenticates the total
// frame length (see internal/frame).
//
// Sampling is deliberately not a nearest-bucket mapping. A marginal
// distribution q over the candidate sizes is maintained; for a concrete inner
// length the eligible candidates are renormalised as
//
//	P(T | L) = q(T) / sum(q(T') for T' >= L)   when T >= L
//	P(T | L) = 0                              when T < L
//
// This keeps distributions for different L overlapping: a small frame can
// still be padded to any larger target, and a larger frame shares the same
// larger-target tail. Only the infeasible smaller targets are removed.
//
// q starts from configured initial probabilities and is updated from a sliding
// window histogram of observed inner lengths. Updates are smoothed with
// pseudo-counts, limited in per-update movement and bounded by floor/cap
// probabilities, so a short burst of one traffic shape cannot collapse the
// output distribution onto one target (which would reintroduce length
// leakage). The histogram buckets are the candidate intervals, i.e. the
// smallest candidate that can carry the observed frame. Secure randomness is
// read from crypto/rand by default; a deterministic io.Reader is accepted for
// tests and reproducible experiments.
package padding

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"sync"

	"dvpn-sim/internal/frame"
)

// Mode selects between the fixed fallback and the probabilistic policy.
type Mode string

const (
	// Fixed always uses Config.FixedSize (1200 by default). This is the
	// backward-compatible fallback and the baseline for byte comparisons.
	Fixed Mode = "fixed"
	// Probabilistic samples a target frame size from the configured candidates.
	Probabilistic Mode = "probabilistic"
)

// ParseMode accepts "fixed", "probabilistic" and the short aliases "prob" and
// "probabilistic-padding".
func ParseMode(s string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "fixed", "fixed-1200", "fixed1200":
		return Fixed, nil
	case "prob", "probabilistic", "probability", "probabilistic-padding":
		return Probabilistic, nil
	default:
		return "", fmt.Errorf("padding: unknown mode %q (want fixed or probabilistic)", s)
	}
}

// ErrNoTarget means no candidate frame size is large enough for the inner
// cell. Callers must never truncate the inner cell to make it fit.
var ErrNoTarget = errors.New("padding: no candidate frame size fits the inner cell")

// weightScale converts floating probabilities to integer sampling weights.
// A probability below 1e-6 therefore samples as zero; the configured floor
// (MinProbability) is expected to be well above that.
const weightScale = 1_000_000

// Config is the policy configuration. Zero values receive conservative
// defaults in New, so callers only need to override what they care about.
type Config struct {
	Mode Mode

	// Candidates are the allowed total frame sizes in strictly increasing
	// order. Every candidate must be at least frame.AuthHeaderSize. A frame
	// only becomes eligible for a particular inner cell when
	// candidate >= frame.AuthHeaderSize+len(inner).
	Candidates []int
	// Initial is the initial marginal probability q(T) for each candidate.
	// Empty means DefaultInitialFor(len(Candidates)).
	Initial []float64
	// FixedSize is used when Mode == Fixed. Default 1200.
	FixedSize int

	// WindowSize is the number of recent inner lengths kept in the sliding
	// histogram. Default 256.
	WindowSize int
	// MinSamples is the number of retained window samples required before the
	// observed histogram may update q. Default 64.
	MinSamples int
	// UpdateEvery limits how often q is updated: at most once per this many
	// observed frames. Default 16.
	UpdateEvery int
	// Smoothing is the pseudo-count mass blended into the observed histogram.
	// Default 16. It stabilises rare candidate intervals.
	Smoothing float64
	// Blend is the weight of the freshly observed distribution in one update.
	// Default 0.25.
	Blend float64
	// MaxStep is the maximum absolute change of any q(T) in one update.
	// Default 0.08.
	MaxStep float64
	// MinProbability / MaxProbability bound q(T) after projection.
	// Defaults 0.03 and 0.60.
	MinProbability float64
	MaxProbability float64

	// Rand is the randomness source. Nil means crypto/rand.Reader. Tests and
	// reproducible experiments may supply a deterministic reader; production
	// callers must leave it nil.
	Rand io.Reader
}

// DefaultCandidates is the candidate set used by cmd/matrixlab.
func DefaultCandidates() []int { return []int{256, 512, 768, 1024, 1200} }

// DefaultInitialFor returns a descending initial distribution over n
// candidates: 1/1, 1/2, 1/3, ... normalised. It is intentionally spread over
// all candidates (never a one-hot bucket) so different inner lengths overlap.
func DefaultInitialFor(n int) []float64 {
	if n <= 0 {
		return nil
	}
	w := make([]float64, n)
	var sum float64
	for i := range w {
		w[i] = 1 / float64(i+1)
		sum += w[i]
	}
	for i := range w {
		w[i] /= sum
	}
	return w
}

// TargetProb is one row of the conditional distribution P(T|L).
type TargetProb struct {
	Size        int
	Probability float64
}

// Snapshot is an immutable copy of the policy's current state.
type Snapshot struct {
	Mode          Mode
	Candidates    []int
	Weights       []float64
	Counts        []int64 // observed window histogram, per candidate interval
	WindowSamples int
	Samples       int64 // total observations since New
	Updates       int64
}

// Policy is safe for concurrent Choose/Snapshot calls.
type Policy struct {
	cfg     Config
	initial []float64
	rng     io.Reader

	mu          sync.Mutex
	weights     []float64
	ring        []int
	next        int
	filled      int
	counts      []int64
	samples     int64
	sinceUpdate int
	updates     int64
}

// New validates cfg and returns a policy. Candidate sizes are sorted only by
// validation: they must already be strictly increasing, so an initial
// probability list cannot silently pair with the wrong size.
func New(cfg Config) (*Policy, error) {
	if cfg.Mode == "" {
		cfg.Mode = Fixed
	}
	if cfg.Mode != Fixed && cfg.Mode != Probabilistic {
		return nil, fmt.Errorf("padding: unknown mode %q", cfg.Mode)
	}
	if cfg.FixedSize == 0 {
		cfg.FixedSize = 1200
	}
	if len(cfg.Candidates) == 0 {
		cfg.Candidates = DefaultCandidates()
	}
	if len(cfg.Initial) == 0 {
		cfg.Initial = DefaultInitialFor(len(cfg.Candidates))
	}
	if cfg.WindowSize == 0 {
		cfg.WindowSize = 256
	}
	if cfg.MinSamples == 0 {
		cfg.MinSamples = 64
	}
	if cfg.UpdateEvery == 0 {
		cfg.UpdateEvery = 16
	}
	if cfg.Smoothing == 0 {
		cfg.Smoothing = 16
	}
	if cfg.Blend == 0 {
		cfg.Blend = 0.25
	}
	if cfg.MaxStep == 0 {
		cfg.MaxStep = 0.08
	}
	if cfg.MinProbability == 0 {
		cfg.MinProbability = 0.03
	}
	if cfg.MaxProbability == 0 {
		cfg.MaxProbability = 0.60
	}
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}

	if cfg.Mode == Fixed {
		if cfg.FixedSize < frame.AuthHeaderSize || cfg.FixedSize > 0xffff {
			return nil, fmt.Errorf("padding: fixed frame size %d outside [%d,65535]", cfg.FixedSize, frame.AuthHeaderSize)
		}
	} else {
		if len(cfg.Candidates) < 1 {
			return nil, errors.New("padding: probabilistic mode needs at least one candidate")
		}
		for i, c := range cfg.Candidates {
			if c < frame.AuthHeaderSize {
				return nil, fmt.Errorf("padding: candidate %d (%d B) is smaller than the authenticated header (%d B)",
					i, c, frame.AuthHeaderSize)
			}
			if c > 0xffff {
				return nil, fmt.Errorf("padding: candidate %d (%d B) exceeds the 16-bit transport limit", i, c)
			}
			if i > 0 && c <= cfg.Candidates[i-1] {
				return nil, fmt.Errorf("padding: candidates must be strictly increasing: %d then %d", cfg.Candidates[i-1], c)
			}
		}
		if len(cfg.Initial) != len(cfg.Candidates) {
			return nil, fmt.Errorf("padding: %d initial probabilities for %d candidates", len(cfg.Initial), len(cfg.Candidates))
		}
		for i, p := range cfg.Initial {
			if math.IsNaN(p) || math.IsInf(p, 0) || p < 0 {
				return nil, fmt.Errorf("padding: initial probability %d is invalid: %v", i, p)
			}
		}
		if sum(cfg.Initial) <= 0 {
			return nil, errors.New("padding: initial probabilities sum to zero")
		}
	}
	if cfg.WindowSize < 1 {
		return nil, fmt.Errorf("padding: window size %d must be positive", cfg.WindowSize)
	}
	if cfg.MinSamples < 1 || cfg.MinSamples > cfg.WindowSize {
		return nil, fmt.Errorf("padding: min samples %d must be in [1,%d]", cfg.MinSamples, cfg.WindowSize)
	}
	if cfg.UpdateEvery < 1 {
		return nil, fmt.Errorf("padding: update interval %d must be positive", cfg.UpdateEvery)
	}
	if cfg.Smoothing < 0 {
		return nil, fmt.Errorf("padding: smoothing %v must not be negative", cfg.Smoothing)
	}
	if cfg.Blend < 0 || cfg.Blend > 1 {
		return nil, fmt.Errorf("padding: blend %v must be in [0,1]", cfg.Blend)
	}
	if cfg.MaxStep < 0 || cfg.MaxStep > 1 {
		return nil, fmt.Errorf("padding: max step %v must be in [0,1]", cfg.MaxStep)
	}
	if cfg.MinProbability < 0 || cfg.MaxProbability > 1 || cfg.MinProbability > cfg.MaxProbability {
		return nil, fmt.Errorf("padding: probability bounds [%v,%v] are invalid", cfg.MinProbability, cfg.MaxProbability)
	}
	n := float64(len(cfg.Candidates))
	if cfg.MinProbability*n > 1+1e-9 {
		return nil, fmt.Errorf("padding: minimum probability %v * %d candidates exceeds 1", cfg.MinProbability, len(cfg.Candidates))
	}
	if cfg.MaxProbability*n < 1-1e-9 {
		return nil, fmt.Errorf("padding: maximum probability %v * %d candidates is below 1", cfg.MaxProbability, len(cfg.Candidates))
	}

	p := &Policy{
		cfg:     cfg,
		initial: projectSimplex(append([]float64(nil), cfg.Initial...), cfg.MinProbability, cfg.MaxProbability),
		rng:     cfg.Rand,
		counts:  make([]int64, len(cfg.Candidates)),
	}
	if cfg.Mode == Probabilistic {
		p.weights = append([]float64(nil), p.initial...)
		p.ring = make([]int, cfg.WindowSize)
	} else {
		p.weights = make([]float64, len(cfg.Candidates))
		for i := range p.weights {
			p.weights[i] = 1 / float64(len(p.weights))
		}
	}
	return p, nil
}

// Mode returns the configured mode.
func (p *Policy) Mode() Mode { return p.cfg.Mode }

// Candidates returns a copy of the configured candidate sizes.
func (p *Policy) Candidates() []int {
	out := make([]int, len(p.cfg.Candidates))
	copy(out, p.cfg.Candidates)
	return out
}

// MaxFrameSize is the largest frame the policy can produce. It is useful for
// sizing receive buffers.
func (p *Policy) MaxFrameSize() int {
	if p.cfg.Mode == Fixed {
		return p.cfg.FixedSize
	}
	return p.cfg.Candidates[len(p.cfg.Candidates)-1]
}

// FixedSize returns the configured fixed fallback size.
func (p *Policy) FixedSize() int { return p.cfg.FixedSize }

// Choose returns the target total frame size for an inner cell of innerLen
// bytes. The result is always >= frame.AuthHeaderSize+innerLen. Fixed mode
// returns FixedSize; probabilistic mode samples P(T|L) with secure randomness.
// A successful choice is also recorded in the sliding-window histogram.
func (p *Policy) Choose(innerLen int) (int, error) {
	if innerLen < 0 || innerLen > 0xffff {
		return 0, fmt.Errorf("padding: inner length %d out of range", innerLen)
	}
	minFrame := frame.MinFrameSize(innerLen)

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.cfg.Mode == Fixed {
		if p.cfg.FixedSize < minFrame {
			return 0, fmt.Errorf("%w: fixed size %d < minimum %d", ErrNoTarget, p.cfg.FixedSize, minFrame)
		}
		return p.cfg.FixedSize, nil
	}

	target, err := p.drawLocked(minFrame)
	if err != nil {
		return 0, err
	}
	p.observeLocked(minFrame)
	return target, nil
}

// drawLocked samples one eligible candidate using the current marginal q.
func (p *Policy) drawLocked(minFrame int) (int, error) {
	type option struct {
		size   int
		weight uint64
	}
	options := make([]option, 0, len(p.cfg.Candidates))
	var total uint64
	for i, c := range p.cfg.Candidates {
		if c < minFrame {
			continue
		}
		w := uint64(math.Round(p.weights[i] * weightScale))
		if w == 0 {
			continue
		}
		options = append(options, option{size: c, weight: w})
		total += w
	}
	if len(options) == 0 {
		return 0, fmt.Errorf("%w: no candidate >= %d", ErrNoTarget, minFrame)
	}
	if total == 0 {
		return 0, fmt.Errorf("%w: all eligible probabilities are zero", ErrNoTarget)
	}
	r, err := uniformBelow(p.rng, total)
	if err != nil {
		return 0, fmt.Errorf("padding: secure random sampling: %w", err)
	}
	for _, o := range options {
		if r < o.weight {
			return o.size, nil
		}
		r -= o.weight
	}
	// Unreachable unless the reader/weights changed while locked.
	return options[len(options)-1].size, nil
}

// observeLocked adds one observed inner length to the sliding window and
// updates q at most once per UpdateEvery observations.
func (p *Policy) observeLocked(minFrame int) {
	idx := sort.SearchInts(p.cfg.Candidates, minFrame)
	if idx >= len(p.cfg.Candidates) {
		idx = len(p.cfg.Candidates) - 1
	}
	if p.filled == len(p.ring) {
		old := p.ring[p.next]
		p.counts[old]--
	} else {
		p.filled++
	}
	p.ring[p.next] = idx
	p.counts[idx]++
	p.next = (p.next + 1) % len(p.ring)
	p.samples++
	p.sinceUpdate++
	if p.filled >= p.cfg.MinSamples && p.sinceUpdate >= p.cfg.UpdateEvery {
		p.updateLocked()
	}
}

// updateLocked blends the observed histogram into q with bounded movement.
func (p *Policy) updateLocked() {
	totalObs := float64(p.filled)
	obs := make([]float64, len(p.cfg.Candidates))
	for i := range obs {
		obs[i] = (float64(p.counts[i]) + p.cfg.Smoothing*p.initial[i]) / (totalObs + p.cfg.Smoothing)
	}
	observed := projectSimplex(obs, p.cfg.MinProbability, p.cfg.MaxProbability)

	next := make([]float64, len(p.weights))
	for i := range next {
		blended := (1-p.cfg.Blend)*p.weights[i] + p.cfg.Blend*observed[i]
		delta := blended - p.weights[i]
		if delta > p.cfg.MaxStep {
			delta = p.cfg.MaxStep
		} else if delta < -p.cfg.MaxStep {
			delta = -p.cfg.MaxStep
		}
		next[i] = p.weights[i] + delta
	}
	// Re-normalising and enforcing the floor/cap can move a component slightly
	// beyond MaxStep. Interpolate back towards the old weights until every
	// component is within the configured per-update limit.
	final := projectSimplex(next, p.cfg.MinProbability, p.cfg.MaxProbability)
	for tries := 0; tries < 32; tries++ {
		maxDelta := 0.0
		for i := range final {
			if d := math.Abs(final[i] - p.weights[i]); d > maxDelta {
				maxDelta = d
			}
		}
		if maxDelta <= p.cfg.MaxStep+1e-12 {
			break
		}
		s := p.cfg.MaxStep / maxDelta * 0.999
		if s > 1 {
			s = 1
		}
		trial := make([]float64, len(final))
		for i := range final {
			trial[i] = p.weights[i] + s*(final[i]-p.weights[i])
		}
		final = projectSimplex(trial, p.cfg.MinProbability, p.cfg.MaxProbability)
	}
	p.weights = final
	p.sinceUpdate = 0
	p.updates++
}

// TargetProbabilities returns the full conditional distribution P(T|L) for an
// inner length. Ineligible candidates are present with probability 0, so the
// caller can assert the T >= L invariant directly. The probabilities sum to 1
// when at least one candidate is eligible.
func (p *Policy) TargetProbabilities(innerLen int) []TargetProb {
	minFrame := frame.MinFrameSize(innerLen)
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]TargetProb, len(p.cfg.Candidates))
	var sumEligible float64
	for i, c := range p.cfg.Candidates {
		out[i].Size = c
		if c >= minFrame {
			out[i].Probability = p.weights[i]
			sumEligible += p.weights[i]
		}
	}
	if sumEligible > 0 {
		for i := range out {
			if out[i].Probability > 0 {
				out[i].Probability /= sumEligible
			}
		}
	}
	return out
}

// Snapshot copies the current policy state for logging and tests.
func (p *Policy) Snapshot() Snapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := Snapshot{
		Mode:          p.cfg.Mode,
		Candidates:    append([]int(nil), p.cfg.Candidates...),
		Weights:       append([]float64(nil), p.weights...),
		Counts:        append([]int64(nil), p.counts...),
		WindowSamples: p.filled,
		Samples:       p.samples,
		Updates:       p.updates,
	}
	return s
}

// uniformBelow returns a uniform integer in [0,n) from r, rejecting the small
// bias region so a non-power-of-two total stays unbiased.
func uniformBelow(r io.Reader, n uint64) (uint64, error) {
	if n <= 1 {
		return 0, nil
	}
	limit := math.MaxUint64 - (math.MaxUint64 % n)
	var buf [8]byte
	for {
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return 0, err
		}
		v := binary.BigEndian.Uint64(buf[:])
		if v < limit {
			return v % n, nil
		}
	}
}

// projectSimplex enforces lo <= w[i] <= hi and sum(w)=1. It is an iterative
// clamp-and-renormalise projection; New validates that the bounds are feasible,
// so it always converges for the small candidate sets used here.
func projectSimplex(w []float64, lo, hi float64) []float64 {
	n := len(w)
	out := make([]float64, n)
	copy(out, w)
	total := sum(out)
	if total <= 0 {
		for i := range out {
			out[i] = 1 / float64(n)
		}
	}
	for iter := 0; iter < 128; iter++ {
		for i := range out {
			if out[i] < lo {
				out[i] = lo
			}
			if out[i] > hi {
				out[i] = hi
			}
		}
		s := sum(out)
		if s <= 0 {
			for i := range out {
				out[i] = 1 / float64(n)
			}
			s = 1
		}
		for i := range out {
			out[i] /= s
		}
		ok := true
		for _, v := range out {
			if v < lo-1e-12 || v > hi+1e-12 {
				ok = false
				break
			}
		}
		if ok {
			break
		}
	}
	// Make the sum exact enough for tests and integer weight conversion.
	s := sum(out)
	if s > 0 {
		for i := range out {
			out[i] /= s
		}
	}
	return out
}

func sum(v []float64) float64 {
	var s float64
	for _, x := range v {
		s += x
	}
	return s
}
