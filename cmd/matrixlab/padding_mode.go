package main

import (
	"flag"
	"fmt"
	"log"
	mathrand "math/rand"
	"strconv"
	"strings"

	"dvpn-sim/internal/frame"
	"dvpn-sim/internal/padding"
)

// paddingFlags are shared by the client and by every relay. They are parsed
// independently per process, so each node can use a different policy (for
// example, fixed on the client and probabilistic on the relays).
type paddingFlags struct {
	mode        string
	sizes       string
	probs       string
	fixed       int
	window      int
	minSamples  int
	updateEvery int
	smoothing   float64
	blend       float64
	maxStep     float64
	minProb     float64
	maxProb     float64
	seed        int64
}

func addPaddingFlags(fs *flag.FlagSet) *paddingFlags {
	f := &paddingFlags{}
	fs.StringVar(&f.mode, "padding-mode", "fixed", "frame padding: fixed|probabilistic")
	fs.StringVar(&f.sizes, "padding-sizes", joinInts(padding.DefaultCandidates()),
		"candidate total frame sizes, increasing (probabilistic mode)")
	fs.StringVar(&f.probs, "padding-prob", "", "initial target probabilities (default: descending spread over candidates)")
	fs.IntVar(&f.fixed, "padding-fixed", 1200, "fixed frame size used by fixed mode")
	fs.IntVar(&f.window, "padding-window", 256, "sliding-window histogram size in frames")
	fs.IntVar(&f.minSamples, "padding-min-samples", 64, "minimum window samples before probabilities update")
	fs.IntVar(&f.updateEvery, "padding-update-every", 16, "observe at most this many frames between probability updates")
	fs.Float64Var(&f.smoothing, "padding-smoothing", 16, "pseudo-count smoothing mass for the observed histogram")
	fs.Float64Var(&f.blend, "padding-blend", 0.25, "per-update weight of the observed distribution")
	fs.Float64Var(&f.maxStep, "padding-max-step", 0.08, "maximum absolute probability change per update")
	fs.Float64Var(&f.minProb, "padding-min-prob", 0.03, "floor for every target probability")
	fs.Float64Var(&f.maxProb, "padding-max-prob", 0.60, "cap for every target probability")
	fs.Int64Var(&f.seed, "padding-seed", 0, "deterministic RNG seed for reproducible experiments (0 = crypto/rand)")
	return f
}

// buildPolicy parses the flags and returns a configured policy. Non-zero
// -padding-seed deliberately replaces crypto/rand with a deterministic stream;
// it is for tests and reproducible comparisons only and is logged as such.
func (f *paddingFlags) buildPolicy() (*padding.Policy, error) {
	mode, err := padding.ParseMode(f.mode)
	if err != nil {
		return nil, err
	}
	sizes, err := parseIntList(f.sizes)
	if err != nil {
		return nil, fmt.Errorf("padding sizes: %w", err)
	}
	probs := padding.DefaultInitialFor(len(sizes))
	if strings.TrimSpace(f.probs) != "" {
		probs, err = parseFloatList(f.probs)
		if err != nil {
			return nil, fmt.Errorf("padding probabilities: %w", err)
		}
	}
	cfg := padding.Config{
		Mode:           mode,
		Candidates:     sizes,
		Initial:        probs,
		FixedSize:      f.fixed,
		WindowSize:     f.window,
		MinSamples:     f.minSamples,
		UpdateEvery:    f.updateEvery,
		Smoothing:      f.smoothing,
		Blend:          f.blend,
		MaxStep:        f.maxStep,
		MinProbability: f.minProb,
		MaxProbability: f.maxProb,
	}
	if f.seed != 0 {
		cfg.Rand = mathrand.New(mathrand.NewSource(f.seed))
		log.Printf("padding: deterministic seed=%d selected; this replaces crypto/rand and is for experiments only", f.seed)
	}
	pol, err := padding.New(cfg)
	if err != nil {
		return nil, err
	}
	if mode == padding.Fixed && f.fixed < frame.AuthHeaderSize {
		return nil, fmt.Errorf("fixed frame size %d is too small", f.fixed)
	}
	return pol, nil
}

func joinInts(v []int) string {
	parts := make([]string, len(v))
	for i, n := range v {
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ",")
}

func parseIntList(s string) ([]int, error) {
	parts := strings.Split(s, ",")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, fmt.Errorf("%q is not an integer", p)
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty list")
	}
	return out, nil
}

func parseFloatList(s string) ([]float64, error) {
	parts := strings.Split(s, ",")
	out := make([]float64, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		v, err := strconv.ParseFloat(p, 64)
		if err != nil {
			return nil, fmt.Errorf("%q is not a number", p)
		}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty list")
	}
	return out, nil
}

// parseFraming validates the TLS stream framing mode. "auto" resolves to the
// fixed framing for the fixed fallback and to explicit 2-byte length framing
// for probabilistic variable-size frames.
func parseFraming(s string, mode padding.Mode) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "auto":
		if mode == padding.Probabilistic {
			return framingLength, nil
		}
		return framingFixed, nil
	case "fixed":
		return framingFixed, nil
	case "length", "len", "prefix":
		return framingLength, nil
	default:
		return "", fmt.Errorf("unknown TLS framing %q (want auto, fixed or length)", s)
	}
}

const (
	framingFixed  = "fixed"
	framingLength = "length"
)

// encodePaddedFrame asks the policy for a target size and builds exactly that
// many bytes. The inner length prefix remains len(inner); padding is trailing
// zeros chosen outside the inner cell.
func encodePaddedFrame(pol *padding.Policy, inner []byte, typ byte, tag, seq uint64, key []byte, ctx frame.Context) ([]byte, error) {
	target, err := pol.Choose(len(inner))
	if err != nil {
		return nil, err
	}
	return frame.EncodeAuth(inner, target, typ, tag, seq, key, ctx)
}

// maxEncodedFrame is the largest frame any node will build. Control frames
// (session-init/ack, receipts, queries) stay at the fixed 1200-byte size, so
// the receive buffer must cover them even in probabilistic data mode.
func maxEncodedFrame(pol *padding.Policy) int {
	m := pol.MaxFrameSize()
	if m < sessionControlFrameSize {
		m = sessionControlFrameSize
	}
	return m
}
