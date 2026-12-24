package torpath

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
)

type RoutingStrategy string

const (
	Random        RoutingStrategy = "random"
	LowLatency    RoutingStrategy = "low_latency"
	LowCost       RoutingStrategy = "low_cost"
	LoadBalanced  RoutingStrategy = "load_balanced"
	HighStability RoutingStrategy = "high_stability"
	Balanced      RoutingStrategy = "balanced"
	Custom        RoutingStrategy = "custom"
)

type ScoreWeights struct{ Latency, Cost, Load, Risk float64 }

func (s RoutingStrategy) Weights(custom ScoreWeights) (ScoreWeights, error) {
	switch s {
	case Random:
		return ScoreWeights{}, nil
	case LowLatency:
		return ScoreWeights{.6, .1, .1, .2}, nil
	case LowCost:
		return ScoreWeights{.1, .6, .1, .2}, nil
	case LoadBalanced:
		return ScoreWeights{.15, .15, .55, .15}, nil
	case HighStability:
		return ScoreWeights{.25, .2, .15, .4}, nil
	case "", Balanced:
		return ScoreWeights{.3, .25, .2, .25}, nil
	case Custom:
		sum := custom.Latency + custom.Cost + custom.Load + custom.Risk
		if sum > 0 && !math.IsInf(sum, 0) && min(custom.Latency, custom.Cost, custom.Load, custom.Risk) >= 0 {
			return ScoreWeights{custom.Latency / sum, custom.Cost / sum, custom.Load / sum, custom.Risk / sum}, nil
		}
	}
	return ScoreWeights{}, errors.New("torpath: invalid routing strategy or weights")
}

type RelayMetrics struct {
	RTTMs, JitterMs, LossRate, LoadRatio, Reputation float64
}

// Metrics, Status and InitialUsage are keyed by lowercase hex of the X25519
// relay pub. Missing metrics are neutral. A nil status map denotes a
// pre-filtered legacy pool; a supplied status map must admit each relay.
type MultiObjectiveConstraints struct {
	SelectionConstraints
	Strategy RoutingStrategy
	Weights  ScoreWeights
	Metrics  map[string]RelayMetrics
	Status   map[string]string
	// Reservations from previously issued slots count against the same caps.
	InitialUsage        map[string]int
	PayExitForward      bool
	MaxPathPricePerByte uint64
	// Optional pure predicate for snapshot-based voucher budget checks.
	WithinBudget func([3]RelayInfo) bool
}

type RouteMetrics struct {
	LatencyMs  float64
	Cost       uint64 // two directions, five or six paid links
	Load, Risk float64
}

type PathScore struct {
	Raw        RouteMetrics
	Normalized ScoreWeights
	Score      float64
}

type MultiObjectiveReport struct {
	Strategy                      RoutingStrategy
	Paths                         []PathScore // indexed by row ID, independent of matrix shuffle
	Usage                         []RelayUsage
	LoadVariance, Gini, MaxToMean float64
}

func unit(x float64) float64 {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return 0
	}
	return max(0, min(1, x))
}

func (m RelayMetrics) valid() bool {
	return m.RTTMs >= 0 && m.JitterMs >= 0 && m.RTTMs+.5*m.JitterMs <= math.MaxFloat64/4 &&
		m.LossRate >= 0 && m.LossRate <= 1 && m.LoadRatio >= 0 && m.LoadRatio <= 1 &&
		m.Reputation >= 0 && m.Reputation <= 100
}

type candidateRelay struct {
	info    RelayInfo
	metrics RelayMetrics
	watch   bool
	uses    int
}

func eligiblePool(relays []RelayInfo, c MultiObjectiveConstraints) ([]candidateRelay, error) {
	if c.ReuseCap <= 0 || TierRank(c.RequiredTier) < 0 {
		return nil, errors.New("torpath: invalid constraints")
	}
	sorted := slices.Clone(relays)
	slices.SortFunc(sorted, func(a, b RelayInfo) int { return bytes.Compare(a.Pub, b.Pub) })
	var pool []candidateRelay
	for i, r := range sorted {
		if len(r.Pub) != 32 {
			return nil, errors.New("torpath: invalid relay key")
		}
		if i > 0 && bytes.Equal(sorted[i-1].Pub, r.Pub) {
			if !sameRelayInfo(sorted[i-1], r) {
				return nil, errors.New("torpath: conflicting relay metadata")
			}
			continue
		}
		k := hex.EncodeToString(r.Pub)
		status, ok := c.Status[k]
		if !ok && c.Status == nil {
			status = StatusNormal
		}
		if status != StatusNormal && status != StatusWatch {
			continue
		}
		if !r.Eligible(c.MinStake) || strings.TrimSpace(r.AS) == "" || r.MaxPaths < 0 || TierRank(r.Tier) < TierRank(c.RequiredTier) {
			continue
		}
		m, ok := c.Metrics[k]
		if !ok {
			m = RelayMetrics{120, 10, .02, .5, 75}
		}
		if !m.valid() {
			return nil, errors.New("torpath: invalid measurement")
		}
		uses := c.InitialUsage[k]
		if uses < 0 || uses > c.ReuseCap || (r.MaxPaths > 0 && uses > r.MaxPaths) {
			return nil, errors.New("torpath: invalid initial usage")
		}
		pool = append(pool, candidateRelay{info: r, metrics: m, watch: status == StatusWatch, uses: uses})
	}
	return pool, nil
}

// ComputeLoadGini includes eligible relays with zero assignments.
func ComputeLoadGini(usage []RelayUsage) float64 {
	x := make([]int, len(usage))
	for i, r := range usage {
		x[i] = max(0, r.Uses)
	}
	slices.Sort(x)
	var total, diff float64
	for i, u := range x {
		diff += float64(i)*float64(u) - total
		total += float64(u)
	}
	if total == 0 {
		return 0
	}
	return unit(diff / (float64(len(x)) * total))
}

func MaxToMeanLoadRatio(usage []RelayUsage) float64 {
	var sum, peak float64
	for _, r := range usage {
		u := float64(max(0, r.Uses))
		sum += u
		peak = max(peak, u)
	}
	if sum == 0 {
		return 0
	}
	return peak * float64(len(usage)) / sum
}

func scale(v, lo, hi float64) float64 {
	if hi <= lo {
		return 0
	}
	return unit((v - lo) / (hi - lo))
}

// ScorePath uses bounds from the current legal candidate set. Subtract
// prices as integers first so adjacent uint64 prices remain distinguishable.
func ScorePath(m, lo, hi RouteMetrics, w ScoreWeights) PathScore {
	n := ScoreWeights{Latency: scale(m.LatencyMs, lo.LatencyMs, hi.LatencyMs), Load: scale(m.Load, lo.Load, hi.Load), Risk: scale(m.Risk, lo.Risk, hi.Risk)}
	if hi.Cost > lo.Cost && m.Cost > lo.Cost {
		n.Cost = unit(float64(m.Cost-lo.Cost) / float64(hi.Cost-lo.Cost))
	}
	return PathScore{m, n, unit(n.Latency*w.Latency + n.Cost*w.Cost + n.Load*w.Load + n.Risk*w.Risk)}
}

type triple [3]int

func measure(pool []candidateRelay, t triple, c MultiObjectiveConstraints) (RouteMetrics, bool) {
	var m RouteMetrics
	var sum, peak, penalty float64
	success := 1.0
	var path [3]RelayInfo
	for i, index := range t {
		r := pool[index]
		path[i] = r.info
		times := uint64(2)
		if i == 2 && !c.PayExitForward {
			times = 1
		}
		if r.info.Price > (math.MaxUint64-m.Cost)/times {
			return RouteMetrics{}, false
		}
		m.Cost += times * r.info.Price
		q := r.metrics
		m.LatencyMs += q.RTTMs + .5*q.JitterMs
		limit := r.info.MaxPaths
		if limit == 0 {
			limit = c.ReuseCap
		}
		load := unit(q.LoadRatio + float64(r.uses)/float64(limit))
		peak = max(peak, load)
		sum += load
		success *= q.Reputation / 100 * (1 - q.LossRate)
		if r.watch {
			penalty += .15
		}
	}
	m.Load = unit(.6*peak + .4*sum/3)
	m.Risk = unit(1 - success + penalty)
	return m, (c.MaxPathPricePerByte == 0 || m.Cost <= c.MaxPathPricePerByte) && (c.WithinBudget == nil || c.WithinBudget(path))
}

type choice struct {
	indices triple
	raw     RouteMetrics
}

// Seeded iteration breaks ties without biasing entry and middle by key order.
// For large directories take a bounded sample, stratified by AS.
func candidates(pool []candidateRelay, c MultiObjectiveConstraints, rng *rand.Rand, remaining int) []choice {
	var order []int
	// Each future row can use an AS at most once. Count only capacity
	// usable by those rows, then debit the hypothetical current path.
	capacity := make(map[string]int)
	for _, i := range rng.Perm(len(pool)) {
		r := pool[i]
		if r.uses < c.ReuseCap && (r.info.MaxPaths == 0 || r.uses < r.info.MaxPaths) {
			order = append(order, i)
			limit := c.ReuseCap
			if r.info.MaxPaths > 0 {
				limit = min(limit, r.info.MaxPaths)
			}
			as := r.info.AS
			capacity[as] = min(remaining+1, capacity[as]+min(remaining+1, limit-r.uses))
		}
	}
	spare := -3 * remaining
	for _, n := range capacity {
		spare += min(n, remaining)
	}
	if spare < 0 {
		return nil
	}
	debit := func(i int) int {
		if capacity[pool[i].info.AS] <= remaining {
			return 1
		}
		return 0
	}
	if len(order) > 40 {
		counts := map[string]int{}
		depth := make([]int, len(pool))
		for _, i := range order {
			as := pool[i].info.AS
			depth[i] = counts[as]
			counts[as]++
		}
		slices.SortStableFunc(order, func(i, j int) int { return depth[i] - depth[j] })
		order = order[:40]
	}
	var out []choice
	for a, i := range order {
		for b := a + 1; b < len(order); b++ {
			j := order[b]
			if pool[i].info.AS == pool[j].info.AS {
				continue
			}
			for _, k := range order[b+1:] {
				if spare < 3 && debit(i)+debit(j)+debit(k) > spare {
					continue
				}
				if pool[i].info.AS == pool[k].info.AS || pool[j].info.AS == pool[k].info.AS {
					continue
				}
				// Exit position changes the cost with five paid links. A budget
				// callback may distinguish all permutations.
				permutations := [6]triple{{i, j, k}, {j, k, i}, {k, i, j}, {j, i, k}, {k, j, i}, {i, k, j}}
				n := 1
				if !c.PayExitForward {
					n = 3
				}
				if c.WithinBudget != nil {
					n = 6
				}
				for _, t := range permutations[:n] {
					if m, ok := measure(pool, t, c); ok {
						out = append(out, choice{t, m})
					}
				}
			}
		}
	}
	return out
}

func bounds(options []choice) (RouteMetrics, RouteMetrics) {
	lo, hi := options[0].raw, options[0].raw
	for _, v := range options[1:] {
		m := v.raw
		lo = RouteMetrics{min(lo.LatencyMs, m.LatencyMs), min(lo.Cost, m.Cost), min(lo.Load, m.Load), min(lo.Risk, m.Risk)}
		hi = RouteMetrics{max(hi.LatencyMs, m.LatencyMs), max(hi.Cost, m.Cost), max(hi.Load, m.Load), max(hi.Risk, m.Risk)}
	}
	return lo, hi
}

// BuildMatrixMultiObjective re-scores legal paths after each assignment.
// Random picks the first feasible triple of a seeded permutation, as in
// BuildMatrixConstrained. Each retry starts with fresh per-node counters.
func BuildMatrixMultiObjective(clients [][]byte, relays []RelayInfo, seed [32]byte, c MultiObjectiveConstraints) (*BlindNetwork, *MultiObjectiveReport, error) {
	if len(clients) == 0 {
		return nil, nil, errors.New("torpath: no clients")
	}
	ids := make(map[string]int, len(clients))
	for i, key := range clients {
		if _, dup := ids[string(key)]; len(key) != 32 || dup {
			return nil, nil, errors.New("torpath: invalid or duplicate client")
		}
		ids[string(key)] = i
	}
	if c.Strategy == "" {
		c.Strategy = Balanced
	}
	weights, err := c.Strategy.Weights(c.Weights)
	if err != nil {
		return nil, nil, err
	}
	base, err := eligiblePool(relays, c)
	if err != nil {
		return nil, nil, err
	}
	if len(base) < 3 {
		return nil, nil, ErrNoRoute
	}
	for attempt := 0; attempt < 8; attempt++ {
		rng := seededRand(seed, attempt)
		pool := slices.Clone(base)
		report := &MultiObjectiveReport{Strategy: c.Strategy}
		network := &BlindNetwork{rowsByClient: ids}
		for i, client := range clients {
			options := candidates(pool, c, rng, len(clients)-i-1)
			if len(options) == 0 {
				break
			}
			lo, hi := bounds(options)
			best := math.Inf(1)
			var path triple
			var winner PathScore
			for _, option := range options {
				score := ScorePath(option.raw, lo, hi, weights)
				if score.Score < best {
					path, winner, best = option.indices, score, score.Score
					if c.Strategy == Random {
						break
					}
				}
			}
			for _, index := range path {
				pool[index].uses++
			}
			pub := func(i int) []byte { return bytes.Clone(pool[path[i]].info.Pub) }
			network.Rows = append(network.Rows, Row{ID: i, ClientPub: bytes.Clone(client), EntryPub: pub(0), MiddlePub: pub(1), ExitPub: pub(2)})
			report.Paths = append(report.Paths, winner)
		}
		if len(network.Rows) != len(clients) {
			continue
		}
		for range 3 {
			rng.Shuffle(len(network.Rows), func(i, j int) { network.Rows[i], network.Rows[j] = network.Rows[j], network.Rows[i] })
		}
		var total float64
		for _, r := range pool {
			report.Usage = append(report.Usage, RelayUsage{Pub: bytes.Clone(r.info.Pub), AS: r.info.AS, Uses: r.uses})
			total += float64(r.uses)
		}
		mean := total / float64(len(pool))
		for _, r := range report.Usage {
			delta := float64(r.Uses) - mean
			report.LoadVariance += delta * delta / float64(len(pool))
		}
		report.Gini = ComputeLoadGini(report.Usage)
		report.MaxToMean = MaxToMeanLoadRatio(report.Usage)
		return network, report, nil
	}
	return nil, nil, ErrNoRoute
}

var ErrNoRoute = errors.New("torpath: no assignment satisfies routing constraints")
