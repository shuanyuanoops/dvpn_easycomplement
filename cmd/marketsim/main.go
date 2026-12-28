package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/market"
	"dvpn-sim/internal/privroute"
	"dvpn-sim/internal/qosroute"
	"dvpn-sim/internal/reputation"
	"dvpn-sim/internal/torpath"
)

const (
	summaryFormat         = "dvpn-sim/marketsim-summary/v1"
	defaultVoucherDenom   = uint64(2_000_000)
	defaultCellSize       = uint64(1200)
	defaultMinGrantBytes  = uint64(12_000)
	defaultMaxRelayBytes  = uint64(500_000_000)
	defaultTargetFwdBytes = uint64(512 * 1024)
	defaultTargetRevBytes = uint64(1024 * 1024)
	defaultBudgetMaxBi    = uint64(36)
	defaultBudgetMaxCreds = uint64(40_000_000)
	vouchersPerSwitch     = 6
	failoverRounds        = 24
	failoverRoundSeconds  = 10
)

var allStrategies = []torpath.RoutingStrategy{
	torpath.Random,
	torpath.LowLatency,
	torpath.LowCost,
	torpath.LoadBalanced,
	torpath.HighStability,
	torpath.Balanced,
}

// SimConfig parameterizes a deterministic multi-experiment market & routing run.
type SimConfig struct {
	Relays      int      `json:"relays"`
	Clients     int      `json:"clients"`
	Epochs      int      `json:"epochs"`
	Seed        int64    `json:"seed"`
	Strategies  []string `json:"strategies"`
	InjectFault bool     `json:"inject_fault"`
}

// FixtureSummary describes the deterministic relay market fixture.
type FixtureSummary struct {
	RelayCount          int    `json:"relay_count"`
	ASCount             int    `json:"as_count"`
	HighAssuranceCount  int    `json:"high_assurance_count"`
	StandardCount       int    `json:"standard_count"`
	BasicCount          int    `json:"basic_count"`
	WatchCount          int    `json:"watch_count"`
	VoucherDenomination uint64 `json:"voucher_denomination"`
	PayExitForward      bool   `json:"pay_exit_forward"`
}

// StrategyResult holds per-strategy metrics for Experiment 1.
type StrategyResult struct {
	Strategy               string  `json:"strategy"`
	AvgLatencyMs           float64 `json:"avg_latency_ms"`
	AvgBiPricePerByte      float64 `json:"avg_bi_price_per_byte"`
	LoadGini               float64 `json:"load_gini"`
	MaxToMeanRatio         float64 `json:"max_to_mean_ratio"`
	LoadVariance           float64 `json:"load_variance"`
	MaxNodeUtilization     float64 `json:"max_node_utilization"`
	AvgRisk                float64 `json:"avg_risk"`
	BudgetSatisfactionRate float64 `json:"budget_satisfaction_rate"`
	EstimatedAvgFeeCredits float64 `json:"estimated_avg_fee_credits"`
	HardConstraintsPassed  bool    `json:"hard_constraints_passed"`
}

// Exp1Summary holds Experiment 1 multi-strategy comparison outputs.
type Exp1Summary struct {
	BudgetMaxPathPricePerByte uint64           `json:"budget_max_path_price_per_byte"`
	BudgetMaxTotalCredits     uint64           `json:"budget_max_total_credits"`
	TargetForwardBytes        uint64           `json:"target_forward_bytes"`
	TargetReverseBytes        uint64           `json:"target_reverse_bytes"`
	Results                   []StrategyResult `json:"results"`
}

// PricingEpochRow tracks fixed vs dynamic pricing metrics for one epoch.
type PricingEpochRow struct {
	Epoch                     int     `json:"epoch"`
	IsPeak                    bool    `json:"is_peak"`
	ActiveClients             int     `json:"active_clients"`
	FixedHotspotUtilization   float64 `json:"fixed_hotspot_utilization"`
	DynamicHotspotUtilization float64 `json:"dynamic_hotspot_utilization"`
	FixedLoadGini             float64 `json:"fixed_load_gini"`
	DynamicLoadGini           float64 `json:"dynamic_load_gini"`
	FixedAvgPrice             float64 `json:"fixed_avg_price"`
	DynamicAvgPrice           float64 `json:"dynamic_avg_price"`
	FixedHotspotAvgPrice      float64 `json:"fixed_hotspot_avg_price"`
	DynamicHotspotAvgPrice    float64 `json:"dynamic_hotspot_avg_price"`
	FixedColdAvgPrice         float64 `json:"fixed_cold_avg_price"`
	DynamicColdAvgPrice       float64 `json:"dynamic_cold_avg_price"`
}

// Exp2Summary holds Experiment 2 dynamic pricing peak-shaving outputs.
type Exp2Summary struct {
	PeakStartEpoch                int               `json:"peak_start_epoch"`
	PeakEndEpoch                  int               `json:"peak_end_epoch"`
	FixedPeakHotspotUtilization   float64           `json:"fixed_peak_hotspot_utilization"`
	DynamicPeakHotspotUtilization float64           `json:"dynamic_peak_hotspot_utilization"`
	FixedPeakLoadGini             float64           `json:"fixed_peak_load_gini"`
	DynamicPeakLoadGini           float64           `json:"dynamic_peak_load_gini"`
	DynamicHotspotPriceInitial    float64           `json:"dynamic_hotspot_price_initial"`
	DynamicHotspotPricePeak       float64           `json:"dynamic_hotspot_price_peak"`
	DynamicColdPriceInitial       float64           `json:"dynamic_cold_price_initial"`
	DynamicColdPriceMin           float64           `json:"dynamic_cold_price_min"`
	QuoteUpdatesSigned            int               `json:"quote_updates_signed"`
	Epochs                        []PricingEpochRow `json:"epochs"`
}

// FailoverControllerSummary summarizes one controller's 24-round failover run.
type FailoverControllerSummary struct {
	Mode                     string                   `json:"mode"`
	TotalSwitches            int                      `json:"total_switches"`
	TransientSwitches        int                      `json:"transient_switches"`
	HardFaultSwitches        int                      `json:"hard_fault_switches"`
	SoftDegradationSwitches  int                      `json:"soft_degradation_switches"`
	WastedVouchers           int                      `json:"wasted_vouchers"`
	HardFaultRecovered       bool                     `json:"hard_fault_recovered"`
	HardFaultRecoveryMs      int64                    `json:"hard_fault_recovery_ms"`
	AvgRecoveryMs            float64                  `json:"avg_recovery_ms"`
	BackupHitRate            float64                  `json:"backup_hit_rate"`
	RetiredCircuitsPreserved int                      `json:"retired_circuits_preserved"`
	CooldownSuppressed       int                      `json:"cooldown_suppressed"`
	Events                   []qosroute.FailoverEvent `json:"events"`
}

// Exp3Summary holds Experiment 3 hysteresis vs naive failover outputs.
type Exp3Summary struct {
	Rounds               int                       `json:"rounds"`
	RoundIntervalSeconds int                       `json:"round_interval_seconds"`
	FaultInjected        bool                      `json:"fault_injected"`
	VouchersPerSwitch    int                       `json:"vouchers_per_switch"`
	Naive                FailoverControllerSummary `json:"naive"`
	Hysteresis           FailoverControllerSummary `json:"hysteresis"`
}

// StatusTransitionRow records a governance reputation status change.
type StatusTransitionRow struct {
	Epoch      int     `json:"epoch"`
	RelayLabel string  `json:"relay_label"`
	Tier       string  `json:"tier"`
	FromStatus string  `json:"from_status"`
	ToStatus   string  `json:"to_status"`
	Score      float64 `json:"score"`
}

// ReputationEpochRow tracks reputation & economic disincentive metrics for one epoch.
type ReputationEpochRow struct {
	Epoch                  int     `json:"epoch"`
	HealthyAvgScore        float64 `json:"healthy_avg_score"`
	DegradedAvgScore       float64 `json:"degraded_avg_score"`
	NormalCount            int     `json:"normal_count"`
	WatchCount             int     `json:"watch_count"`
	RestrictedCount        int     `json:"restricted_count"`
	SlashedCount           int     `json:"slashed_count"`
	DegradedNormal         int     `json:"degraded_normal"`
	DegradedWatch          int     `json:"degraded_watch"`
	DegradedRestricted     int     `json:"degraded_restricted"`
	HealthyAssignments     int     `json:"healthy_assignments"`
	DegradedAssignments    int     `json:"degraded_assignments"`
	HealthyRevenueCredits  uint64  `json:"healthy_revenue_credits"`
	DegradedRevenueCredits uint64  `json:"degraded_revenue_credits"`
	EvidencePacksVerified  int     `json:"evidence_packs_verified"`
}

// Exp4Summary holds Experiment 4 reputation decay & economic disincentive outputs.
type Exp4Summary struct {
	FaultInjected           bool                  `json:"fault_injected"`
	DegradedRelayCount      int                   `json:"degraded_relay_count"`
	DegradedInitialAvgScore float64               `json:"degraded_initial_avg_score"`
	DegradedFinalAvgScore   float64               `json:"degraded_final_avg_score"`
	HealthyFinalAvgScore    float64               `json:"healthy_final_avg_score"`
	FirstWatchEpoch         int                   `json:"first_watch_epoch"`
	FirstAllRestrictedEpoch int                   `json:"first_all_restricted_epoch"`
	TotalSlashedCount       int                   `json:"total_slashed_count"`
	EvidencePacksVerified   int                   `json:"evidence_packs_verified"`
	Transitions             []StatusTransitionRow `json:"transitions"`
	Epochs                  []ReputationEpochRow  `json:"epochs"`
}

// SimSummary is the complete structured output of RunSimulation.
type SimSummary struct {
	Format             string         `json:"format"`
	Config             SimConfig      `json:"config"`
	Fixture            FixtureSummary `json:"fixture"`
	Exp1Strategies     Exp1Summary    `json:"exp1_strategies"`
	Exp2DynamicPricing Exp2Summary    `json:"exp2_dynamic_pricing"`
	Exp3Failover       Exp3Summary    `json:"exp3_failover"`
	Exp4Reputation     Exp4Summary    `json:"exp4_reputation"`
	TrustBoundaries    []string       `json:"trust_boundaries"`
}

// simClock is a deterministic injectable clock shared across simulation components.
type simClock struct {
	mu  sync.RWMutex
	now time.Time
}

func newSimClock(t time.Time) *simClock {
	return &simClock{now: t.UTC()}
}

func (c *simClock) Now() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.now
}

func (c *simClock) Advance(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	return c.now
}

func (c *simClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t.UTC()
}

type simRelay struct {
	index        int
	label        string
	as           string
	tier         string
	operator     escrow.EVMAddress
	nodePriv     ed25519.PrivateKey
	nodePub      [32]byte
	x25519Pub    [32]byte
	x25519Hex    string
	stake        uint64
	basePrice    uint64
	maxPaths     int
	maxBytes     uint64
	metrics      torpath.RelayMetrics
	initialWatch bool
	endpoint     market.Endpoint
}

type marketFixture struct {
	admin       escrow.EVMAddress
	auditorPriv ed25519.PrivateKey
	auditorPub  ed25519.PublicKey
	asCount     int
	relays      []simRelay
	clients     [][]byte
	byX25519    map[string]int
}

func main() {
	if err := runCLI(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "marketsim: %v\n", err)
		os.Exit(1)
	}
}

func runCLI(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("marketsim", flag.ContinueOnError)
	fs.SetOutput(stderr)

	relays := fs.Int("relays", 30, "number of simulated relays (min 6)")
	clients := fs.Int("clients", 100, "number of simulated clients (min 1)")
	epochs := fs.Int("epochs", 10, "number of simulated epochs (min 1)")
	seed := fs.Int64("seed", 42, "deterministic simulation seed")
	strategiesRaw := fs.String("strategies", "all", `comma-separated strategies or "all"`)
	injectFault := fs.Bool("inject-fault", true, "inject hard outage and degraded relays in Exp 3 & Exp 4")
	outDir := fs.String("out-dir", "", "optional directory for summary.json, strategies.csv, epochs.csv (empty = stdout only)")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	strats, err := ParseStrategies(*strategiesRaw)
	if err != nil {
		return err
	}
	stratNames := make([]string, len(strats))
	for i, s := range strats {
		stratNames[i] = string(s)
	}

	cfg := SimConfig{
		Relays:      *relays,
		Clients:     *clients,
		Epochs:      *epochs,
		Seed:        *seed,
		Strategies:  stratNames,
		InjectFault: *injectFault,
	}

	summary, err := RunSimulation(cfg)
	if err != nil {
		return err
	}
	if trimmed := strings.TrimSpace(*outDir); trimmed != "" {
		if err := WriteArtifacts(trimmed, summary); err != nil {
			return err
		}
	}
	_, err = io.WriteString(stdout, FormatMarkdown(summary))
	return err
}

// ParseStrategies validates a comma-separated strategy list or "all".
func ParseStrategies(raw string) ([]torpath.RoutingStrategy, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("strategies must not be empty")
	}
	if strings.EqualFold(trimmed, "all") {
		return slices.Clone(allStrategies), nil
	}
	valid := make(map[string]torpath.RoutingStrategy, len(allStrategies))
	for _, s := range allStrategies {
		valid[string(s)] = s
	}
	parts := strings.Split(trimmed, ",")
	seen := make(map[string]bool, len(parts))
	out := make([]torpath.RoutingStrategy, 0, len(parts))
	for _, p := range parts {
		name := strings.ToLower(strings.TrimSpace(p))
		if name == "" {
			return nil, fmt.Errorf("empty strategy entry in %q", raw)
		}
		if name == "all" {
			return nil, errors.New(`"all" cannot be combined with explicit strategies`)
		}
		strat, ok := valid[name]
		if !ok {
			return nil, fmt.Errorf("unknown strategy %q (valid: random,low_latency,low_cost,load_balanced,high_stability,balanced)", name)
		}
		if seen[name] {
			return nil, fmt.Errorf("duplicate strategy %q", name)
		}
		seen[name] = true
		out = append(out, strat)
	}
	return out, nil
}

// ValidateConfig checks SimConfig bounds and normalizes strategy defaults.
func ValidateConfig(cfg SimConfig) (SimConfig, []torpath.RoutingStrategy, error) {
	if cfg.Relays < 6 {
		return cfg, nil, fmt.Errorf("relays must be >= 6, got %d", cfg.Relays)
	}
	if cfg.Clients < 1 {
		return cfg, nil, fmt.Errorf("clients must be >= 1, got %d", cfg.Clients)
	}
	if cfg.Epochs < 1 {
		return cfg, nil, fmt.Errorf("epochs must be >= 1, got %d", cfg.Epochs)
	}
	raw := "all"
	if len(cfg.Strategies) > 0 {
		raw = strings.Join(cfg.Strategies, ",")
	}
	strats, err := ParseStrategies(raw)
	if err != nil {
		return cfg, nil, err
	}
	cfg.Strategies = make([]string, len(strats))
	for i, s := range strats {
		cfg.Strategies[i] = string(s)
	}
	return cfg, strats, nil
}

// RunSimulation executes all four real-package experiments deterministically.
func RunSimulation(cfg SimConfig) (SimSummary, error) {
	normCfg, strats, err := ValidateConfig(cfg)
	if err != nil {
		return SimSummary{}, err
	}
	fx := buildFixture(normCfg)

	exp1, err := runExp1Strategies(normCfg, fx, strats)
	if err != nil {
		return SimSummary{}, fmt.Errorf("exp1: %w", err)
	}
	exp2, err := runExp2DynamicPricing(normCfg, fx)
	if err != nil {
		return SimSummary{}, fmt.Errorf("exp2: %w", err)
	}
	exp3, err := runExp3Failover(normCfg, fx)
	if err != nil {
		return SimSummary{}, fmt.Errorf("exp3: %w", err)
	}
	exp4, err := runExp4Reputation(normCfg, fx)
	if err != nil {
		return SimSummary{}, fmt.Errorf("exp4: %w", err)
	}

	var haCount, stdCount, basicCount, watchCount int
	for _, r := range fx.relays {
		switch r.tier {
		case market.TierHighAssurance:
			haCount++
		case market.TierStandard:
			stdCount++
		case market.TierBasic:
			basicCount++
		}
		if r.initialWatch {
			watchCount++
		}
	}

	return SimSummary{
		Format: summaryFormat,
		Config: normCfg,
		Fixture: FixtureSummary{
			RelayCount:          len(fx.relays),
			ASCount:             fx.asCount,
			HighAssuranceCount:  haCount,
			StandardCount:       stdCount,
			BasicCount:          basicCount,
			WatchCount:          watchCount,
			VoucherDenomination: defaultVoucherDenom,
			PayExitForward:      true,
		},
		Exp1Strategies:     exp1,
		Exp2DynamicPricing: exp2,
		Exp3Failover:       exp3,
		Exp4Reputation:     exp4,
		TrustBoundaries: []string{
			"Virtual test credits only: no real ETH, ERC-20, or monetary settlement is modeled.",
			"No proof of physical Internet delivery: receipts and SLA scores provide probabilistic accountability only.",
			"Conservative reputation transitions: automatic state machine produces NORMAL, WATCH, or RESTRICTED only; SLASHED is never automatic.",
			"Failover switches new/rebuilt 3-hop circuits onto disjoint healthy backups while preserving retired circuits for independent settlement and expiry refunds; it is not zero-loss live TCP migration.",
			"In-memory market and probe simulation uses deterministic synthetic clocks and workloads backed by the real market, torpath, qosroute, and reputation packages.",
		},
	}, nil
}

func domainSeed(seed int64, domain string) [32]byte {
	return sha256.Sum256([]byte(fmt.Sprintf("dvpn-sim/marketsim/v1/%d/%s", seed, domain)))
}

func domainRNG(seed int64, domain string) *rand.Rand {
	h := domainSeed(seed, domain)
	var lo, hi uint64
	for i := 0; i < 8; i++ {
		lo = (lo << 8) | uint64(h[i])
		hi = (hi << 8) | uint64(h[i+8])
	}
	return rand.New(rand.NewPCG(lo, hi))
}

func deriveEVMAddress(seed int64, label string) escrow.EVMAddress {
	h := domainSeed(seed, "evm/"+label)
	var addr escrow.EVMAddress
	copy(addr[:], h[:20])
	addr[19] |= 1
	return addr
}

func deriveEd25519(seed int64, label string) ed25519.PrivateKey {
	h := domainSeed(seed, "ed25519/"+label)
	return ed25519.NewKeyFromSeed(h[:])
}

func deriveKey32(seed int64, label string) [32]byte {
	h := domainSeed(seed, "key32/"+label)
	h[31] |= 1
	return h
}

func tierForIndex(i int) string {
	switch i % 10 {
	case 0, 3, 6:
		return market.TierHighAssurance
	case 1, 4, 7, 9:
		return market.TierStandard
	default:
		return market.TierBasic
	}
}

func buildFixture(cfg SimConfig) marketFixture {
	asCount := max(6, min(12, cfg.Relays/2))
	rng := domainRNG(cfg.Seed, "fixture")
	admin := deriveEVMAddress(cfg.Seed, "admin")
	auditorPriv := deriveEd25519(cfg.Seed, "auditor")
	auditorPub := auditorPriv.Public().(ed25519.PublicKey)

	avgUses := float64(3*cfg.Clients) / float64(cfg.Relays)
	baseMaxPaths := max(12, int(math.Ceil(avgUses*3.0)))

	relays := make([]simRelay, cfg.Relays)
	byX25519 := make(map[string]int, cfg.Relays)
	watchAssigned := 0
	watchTarget := 0
	if cfg.Relays >= 12 {
		watchTarget = 2
	}

	for i := 0; i < cfg.Relays; i++ {
		tier := tierForIndex(i)
		as := fmt.Sprintf("AS%d", 64500+(i%asCount))
		op := deriveEVMAddress(cfg.Seed, fmt.Sprintf("op-%03d", i))
		priv := deriveEd25519(cfg.Seed, fmt.Sprintf("relay-%03d", i))
		var nodePub [32]byte
		copy(nodePub[:], priv.Public().(ed25519.PublicKey))
		xPub := deriveKey32(cfg.Seed, fmt.Sprintf("x25519-%03d", i))
		xHex := hex.EncodeToString(xPub[:])

		var stake, price uint64
		var m torpath.RelayMetrics
		isWatch := false

		switch tier {
		case market.TierHighAssurance:
			stake = 3500 + uint64(rng.IntN(2501))
			price = 8 + uint64(rng.IntN(4)) // [8, 11] within [4, 12]
			m = torpath.RelayMetrics{
				RTTMs:      round2(16 + rng.Float64()*18),       // 16..34 ms
				JitterMs:   round2(1.0 + rng.Float64()*3.0),     // 1..4 ms
				LossRate:   round4(0.001 + rng.Float64()*0.003), // 0.1%..0.4%
				LoadRatio:  round4(0.06 + rng.Float64()*0.05),   // ambient baseline
				Reputation: round2(92 + rng.Float64()*6),        // 92..98
			}
		case market.TierStandard:
			stake = 2200 + uint64(rng.IntN(1001))
			price = 3 + uint64(rng.IntN(3)) // [3, 5] within [2, 6]
			rtt := round2(48 + rng.Float64()*42)
			// Some standard relays are geographically nearby (very low RTT) but have
			// standard-tier loss/reputation, creating a genuine low_latency vs high_stability trade-off.
			if i%7 == 1 {
				rtt = round2(14 + rng.Float64()*10) // 14..24 ms nearby standard relay
			}
			m = torpath.RelayMetrics{
				RTTMs:      rtt,
				JitterMs:   round2(4.0 + rng.Float64()*8.0),     // 4..12 ms
				LossRate:   round4(0.009 + rng.Float64()*0.011), // 0.9%..2.0%
				LoadRatio:  round4(0.05 + rng.Float64()*0.05),
				Reputation: round2(78 + rng.Float64()*10), // 78..88
			}
		default: // basic
			stake = 1100 + uint64(rng.IntN(701))
			price = 1 + uint64(rng.IntN(2)) // [1, 2] within [1, 3]
			m = torpath.RelayMetrics{
				RTTMs:      round2(115 + rng.Float64()*95),      // 115..210 ms
				JitterMs:   round2(12.0 + rng.Float64()*16.0),   // 12..28 ms
				LossRate:   round4(0.022 + rng.Float64()*0.023), // 2.2%..4.5%
				LoadRatio:  round4(0.04 + rng.Float64()*0.05),
				Reputation: round2(60 + rng.Float64()*14), // 60..74
			}
			if watchAssigned < watchTarget && i >= cfg.Relays/2 {
				isWatch = true
				watchAssigned++
				m.LossRate = round4(0.045 + rng.Float64()*0.010)
				m.Reputation = round2(54 + rng.Float64()*6)
			}
		}

		relays[i] = simRelay{
			index:        i,
			label:        fmt.Sprintf("relay-%02d", i+1),
			as:           as,
			tier:         tier,
			operator:     op,
			nodePriv:     priv,
			nodePub:      nodePub,
			x25519Pub:    xPub,
			x25519Hex:    xHex,
			stake:        stake,
			basePrice:    price,
			maxPaths:     baseMaxPaths,
			maxBytes:     defaultMaxRelayBytes,
			metrics:      m,
			initialWatch: isWatch,
			endpoint: market.Endpoint{
				Addr:    fmt.Sprintf("127.0.0.1:%d", 31000+i),
				Gateway: fmt.Sprintf("127.0.0.1:%d", 32000+i),
				AS:      as,
			},
		}
		byX25519[xHex] = i
	}

	clients := make([][]byte, cfg.Clients)
	for i := 0; i < cfg.Clients; i++ {
		k := deriveKey32(cfg.Seed, fmt.Sprintf("client-%04d", i))
		clients[i] = k[:]
	}

	return marketFixture{
		admin:       admin,
		auditorPriv: auditorPriv,
		auditorPub:  auditorPub,
		asCount:     asCount,
		relays:      relays,
		clients:     clients,
		byX25519:    byX25519,
	}
}

type initializedMarket struct {
	backend   *market.LocalMarketBackend
	endpoints map[[32]byte]market.Endpoint
	quotes    map[[32]byte]market.SignedServiceQuote
	nonces    map[[32]byte]uint64
}

func registerMarketFixture(
	ctx context.Context,
	clk *simClock,
	fx marketFixture,
	validDuration time.Duration,
	priceOverride func(r simRelay) uint64,
	maxPathsOverride func(r simRelay) int,
	applyInitialWatch bool,
) (*initializedMarket, error) {
	backend, err := market.OpenLocalMarketBackend("", fx.admin, 1000, market.Options{NowFn: clk.Now})
	if err != nil {
		return nil, err
	}
	endpoints := make(map[[32]byte]market.Endpoint, len(fx.relays))
	quotes := make(map[[32]byte]market.SignedServiceQuote, len(fx.relays))
	nonces := make(map[[32]byte]uint64, len(fx.relays))
	now := clk.Now()

	for _, r := range fx.relays {
		price := r.basePrice
		if priceOverride != nil {
			price = priceOverride(r)
		}
		maxPaths := r.maxPaths
		if maxPathsOverride != nil {
			maxPaths = maxPathsOverride(r)
		}
		opView := backend.AsAccount(r.operator)
		reg := market.RelayRegistration{
			NodePub:      r.nodePub,
			X25519Pub:    r.x25519Pub,
			ASIDHash:     market.ASIDHash(r.as),
			Tier:         r.tier,
			VirtualStake: r.stake,
			MaxPaths:     uint64(maxPaths),
			MaxBytes:     r.maxBytes,
		}
		if err := opView.RegisterRelay(ctx, reg); err != nil {
			return nil, fmt.Errorf("register %s: %w", r.label, err)
		}
		if err := opView.SetRelayOnline(ctx, r.nodePub, true); err != nil {
			return nil, fmt.Errorf("online %s: %w", r.label, err)
		}
		q := market.ServiceQuote{
			Format:        market.ServiceQuoteFormat,
			Epoch:         1,
			NodePub:       r.nodePub[:],
			OperatorAddr:  r.operator.Hex(),
			Tier:          r.tier,
			PricePerByte:  price,
			MinGrantBytes: defaultMinGrantBytes,
			MaxBytes:      r.maxBytes,
			MaxPaths:      maxPaths,
			ValidFrom:     now.Unix(),
			ValidUntil:    now.Add(validDuration).Unix(),
			Nonce:         1,
		}
		signed, err := market.SignServiceQuote(q, r.nodePriv)
		if err != nil {
			return nil, fmt.Errorf("sign quote %s: %w", r.label, err)
		}
		if err := opView.UpdateQuote(ctx, signed); err != nil {
			return nil, fmt.Errorf("update quote %s: %w", r.label, err)
		}
		if applyInitialWatch && r.initialWatch {
			evHash := sha256.Sum256([]byte("initial-watch/" + r.label))
			if err := backend.SetRelayStatus(ctx, r.nodePub, market.StatusWatch, evHash); err != nil {
				return nil, fmt.Errorf("set watch %s: %w", r.label, err)
			}
		}
		endpoints[r.x25519Pub] = r.endpoint
		quotes[r.nodePub] = signed
		nonces[r.nodePub] = 1
	}

	if err := backend.Refresh(ctx, market.DirectoryInput{
		Epoch:     1,
		Endpoints: endpoints,
		Quotes:    quotes,
	}); err != nil {
		return nil, fmt.Errorf("refresh directory: %w", err)
	}

	return &initializedMarket{
		backend:   backend,
		endpoints: endpoints,
		quotes:    quotes,
		nonces:    nonces,
	}, nil
}

func directoryToRoutingInputs(
	descs []privroute.RelayDescriptor,
	fx marketFixture,
	metricsOverride map[string]torpath.RelayMetrics,
) ([]torpath.RelayInfo, map[string]string, map[string]torpath.RelayMetrics) {
	relays := make([]torpath.RelayInfo, 0, len(descs))
	status := make(map[string]string, len(descs))
	metrics := make(map[string]torpath.RelayMetrics, len(descs))
	for _, d := range descs {
		info := d.RelayInfo()
		k := hex.EncodeToString(info.Pub)
		relays = append(relays, info)
		status[k] = d.Status
		if metricsOverride != nil {
			if m, ok := metricsOverride[k]; ok {
				metrics[k] = m
				continue
			}
		}
		if idx, ok := fx.byX25519[k]; ok {
			metrics[k] = fx.relays[idx].metrics
		}
	}
	return relays, status, metrics
}

func verifyHardConstraints(
	net *torpath.BlindNetwork,
	report *torpath.MultiObjectiveReport,
	relays []torpath.RelayInfo,
	reuseCap int,
) error {
	byPub := make(map[string]torpath.RelayInfo, len(relays))
	for _, r := range relays {
		byPub[hex.EncodeToString(r.Pub)] = r
	}
	counts := make(map[string]int, len(relays))
	for _, row := range net.Rows {
		pubs := [3]string{
			hex.EncodeToString(row.EntryPub),
			hex.EncodeToString(row.MiddlePub),
			hex.EncodeToString(row.ExitPub),
		}
		if pubs[0] == pubs[1] || pubs[0] == pubs[2] || pubs[1] == pubs[2] {
			return fmt.Errorf("row %d has duplicate relay pub", row.ID)
		}
		var ases [3]string
		for i, p := range pubs {
			info, ok := byPub[p]
			if !ok {
				return fmt.Errorf("row %d references unknown/ineligible relay %s", row.ID, p)
			}
			ases[i] = info.AS
			counts[p]++
			if counts[p] > reuseCap {
				return fmt.Errorf("relay %s exceeded reuseCap %d", p, reuseCap)
			}
			if info.MaxPaths > 0 && counts[p] > info.MaxPaths {
				return fmt.Errorf("relay %s exceeded maxPaths %d", p, info.MaxPaths)
			}
		}
		if ases[0] == ases[1] || ases[0] == ases[2] || ases[1] == ases[2] {
			return fmt.Errorf("row %d violated 3-AS diversity: %v", row.ID, ases)
		}
	}
	for _, u := range report.Usage {
		if u.Uses > reuseCap {
			return fmt.Errorf("usage report exceeded reuseCap %d", reuseCap)
		}
	}
	return nil
}

// -----------------------------------------------------------------------------
// Experiment 1: Multi-Strategy Comparison
// -----------------------------------------------------------------------------

func runExp1Strategies(cfg SimConfig, fx marketFixture, strategies []torpath.RoutingStrategy) (Exp1Summary, error) {
	ctx := context.Background()
	baseTime := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	clk := newSimClock(baseTime)

	im, err := registerMarketFixture(ctx, clk, fx, 24*time.Hour, nil, nil, true)
	if err != nil {
		return Exp1Summary{}, err
	}
	defer im.backend.Close()

	now := clk.Now()
	descs := im.backend.ExportDirectoryDescriptors(now)
	relays, status, metrics := directoryToRoutingInputs(descs, fx, nil)
	reuseCap := fx.relays[0].maxPaths

	// Map X25519 hex -> VerifiedOffer from the refreshed directory snapshot.
	offersByX25519 := make(map[string]market.VerifiedOffer, len(fx.relays))
	for _, r := range fx.relays {
		offer, ok := im.backend.LookupVerifiedOffer(r.nodePub, now)
		if !ok {
			return Exp1Summary{}, fmt.Errorf("missing verified offer for %s", r.label)
		}
		offersByX25519[r.x25519Hex] = offer
	}

	uncappedSpec := market.BudgetSpec{
		TargetForwardBytes:  defaultTargetFwdBytes,
		TargetReverseBytes:  defaultTargetRevBytes,
		VoucherDenomination: defaultVoucherDenom,
		PayExitForward:      true,
		CellSize:            defaultCellSize,
		NowFn:               clk.Now,
	}
	cappedSpec := uncappedSpec
	cappedSpec.MaxPathPricePerByte = defaultBudgetMaxBi
	cappedSpec.MaxTotalCredits = defaultBudgetMaxCreds

	seed := domainSeed(cfg.Seed, "exp1-matrix")
	results := make([]StrategyResult, 0, len(strategies))

	for _, strat := range strategies {
		net, rep, err := torpath.BuildMatrixMultiObjective(
			fx.clients,
			relays,
			seed,
			torpath.MultiObjectiveConstraints{
				SelectionConstraints: torpath.SelectionConstraints{
					MinStake: 1000,
					ReuseCap: reuseCap,
				},
				Strategy:       strat,
				Metrics:        metrics,
				Status:         status,
				PayExitForward: true,
			},
		)
		if err != nil {
			return Exp1Summary{}, fmt.Errorf("strategy %s: %w", strat, err)
		}
		if err := verifyHardConstraints(net, rep, relays, reuseCap); err != nil {
			return Exp1Summary{}, fmt.Errorf("strategy %s hard constraints: %w", strat, err)
		}

		// Map row.ID -> Row because net.Rows is shuffled while rep.Paths is indexed by row.ID.
		rowsByID := make([]torpath.Row, len(net.Rows))
		for _, row := range net.Rows {
			rowsByID[row.ID] = row
		}

		var sumLat, sumBiPrice, sumRisk, sumFee float64
		var budgetOK int
		for id, ps := range rep.Paths {
			row := rowsByID[id]
			pathOffers := [3]market.VerifiedOffer{
				offersByX25519[hex.EncodeToString(row.EntryPub)],
				offersByX25519[hex.EncodeToString(row.MiddlePub)],
				offersByX25519[hex.EncodeToString(row.ExitPub)],
			}
			est, err := market.EstimatePath(pathOffers, uncappedSpec)
			if err != nil {
				return Exp1Summary{}, fmt.Errorf("strategy %s row %d estimate: %w", strat, id, err)
			}
			if est.PathPricePerByte != ps.Raw.Cost {
				return Exp1Summary{}, fmt.Errorf("strategy %s row %d price mismatch: estimate=%d torpath=%d", strat, id, est.PathPricePerByte, ps.Raw.Cost)
			}
			if _, bErr := market.EstimatePath(pathOffers, cappedSpec); bErr == nil {
				budgetOK++
			} else if !errors.Is(bErr, market.ErrBudget) {
				return Exp1Summary{}, fmt.Errorf("strategy %s row %d budget check: %w", strat, id, bErr)
			}
			sumLat += ps.Raw.LatencyMs
			sumBiPrice += float64(est.PathPricePerByte)
			sumRisk += ps.Raw.Risk
			sumFee += float64(est.EstimatedFeeCredits)
		}

		maxUtil := 0.0
		for _, u := range rep.Usage {
			idx := fx.byX25519[hex.EncodeToString(u.Pub)]
			util := float64(u.Uses) / float64(fx.relays[idx].maxPaths)
			if util > maxUtil {
				maxUtil = util
			}
		}

		n := float64(len(rep.Paths))
		results = append(results, StrategyResult{
			Strategy:               string(strat),
			AvgLatencyMs:           round2(sumLat / n),
			AvgBiPricePerByte:      round2(sumBiPrice / n),
			LoadGini:               round4(rep.Gini),
			MaxToMeanRatio:         round4(rep.MaxToMean),
			LoadVariance:           round4(rep.LoadVariance),
			MaxNodeUtilization:     round4(maxUtil),
			AvgRisk:                round4(sumRisk / n),
			BudgetSatisfactionRate: round4(float64(budgetOK) / n),
			EstimatedAvgFeeCredits: round2(sumFee / n),
			HardConstraintsPassed:  true,
		})
	}

	return Exp1Summary{
		BudgetMaxPathPricePerByte: defaultBudgetMaxBi,
		BudgetMaxTotalCredits:     defaultBudgetMaxCreds,
		TargetForwardBytes:        defaultTargetFwdBytes,
		TargetReverseBytes:        defaultTargetRevBytes,
		Results:                   results,
	}, nil
}

// -----------------------------------------------------------------------------
// Experiment 2: Fixed vs Supply-Demand Dynamic Pricing Peak-Shaving
// -----------------------------------------------------------------------------

func runExp2DynamicPricing(cfg SimConfig, fx marketFixture) (Exp2Summary, error) {
	ctx := context.Background()
	baseTime := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	clk := newSimClock(baseTime)
	quoteLifetime := time.Duration(max(24, cfg.Epochs+4)) * time.Hour

	// Choose capacity with ~2.2x headroom over network-wide peak average so fixed pricing
	// saturates cheap hotspots (~0.95-1.0) while dynamic pricing can genuinely shave peaks (<0.80).
	avgPeakUses := float64(3*cfg.Clients) / float64(cfg.Relays)
	exp2MaxPaths := max(10, int(math.Ceil(avgPeakUses*2.2)))
	if cfg.Relays < 9 {
		exp2MaxPaths = max(exp2MaxPaths, cfg.Clients)
	}

	// Start basic at 2, standard at 4, high_assurance at 8 so every tier has room
	// to both rise under overload and discount when idle within its TierBand.
	exp2InitPrice := func(r simRelay) uint64 {
		switch r.tier {
		case market.TierBasic:
			return 2
		case market.TierStandard:
			if r.index%2 == 0 {
				return 3
			}
			return 5
		default:
			return 8
		}
	}
	exp2MaxPathsFn := func(r simRelay) int { return exp2MaxPaths }

	fixedMarket, err := registerMarketFixture(ctx, clk, fx, quoteLifetime, exp2InitPrice, exp2MaxPathsFn, false)
	if err != nil {
		return Exp2Summary{}, fmt.Errorf("init fixed market: %w", err)
	}
	defer fixedMarket.backend.Close()

	dynMarket, err := registerMarketFixture(ctx, clk, fx, quoteLifetime, exp2InitPrice, exp2MaxPathsFn, false)
	if err != nil {
		return Exp2Summary{}, fmt.Errorf("init dynamic market: %w", err)
	}
	defer dynMarket.backend.Close()

	// Initialize one real market.PricingEngine per relay on the dynamic market.
	engines := make([]*market.PricingEngine, len(fx.relays))
	now := clk.Now()
	for i, r := range fx.relays {
		pol := market.DefaultPricingPolicy(r.tier, exp2InitPrice(r))
		pol.KUp = 1.6
		pol.KDown = 0.65
		pol.Alpha = 0.55
		pol.MaxStepRatio = 0.25
		pol.Cooldown = 2 * time.Minute
		pol.GraceDuration = 30 * time.Second
		eng, err := market.NewPricingEngine(pol, clk.Now)
		if err != nil {
			return Exp2Summary{}, fmt.Errorf("pricing engine %s: %w", r.label, err)
		}
		offer, ok := dynMarket.backend.LookupVerifiedOffer(r.nodePub, now)
		if !ok {
			return Exp2Summary{}, fmt.Errorf("missing initial dynamic offer for %s", r.label)
		}
		if err := eng.Activate(offer); err != nil {
			return Exp2Summary{}, fmt.Errorf("activate initial offer %s: %w", r.label, err)
		}
		engines[i] = eng
	}

	peakStart, peakEnd := 0, 0
	if cfg.Epochs >= 2 {
		peakStart = 2
		peakEnd = min(6, cfg.Epochs)
	}

	cohortSize := max(2, len(fx.relays)/4)
	var hotspotCohort, coldCohort []int
	epochRows := make([]PricingEpochRow, 0, cfg.Epochs)
	quoteUpdatesSigned := 0

	var fixedPeakHotspotUtil, dynPeakHotspotUtil float64
	var fixedPeakGini, dynPeakGini float64
	var dynHotspotInit, dynHotspotPeak float64
	var dynColdInit, dynColdMin float64

	// runWorkload routes a cost-sensitive + balanced client mix against one market snapshot.
	runWorkload := func(
		im *initializedMarket,
		epoch int,
		activeClients int,
		isPeak bool,
	) ([]torpath.RelayUsage, float64, map[int]uint64, error) {
		descs := im.backend.ExportDirectoryDescriptors(clk.Now())
		relays, status, metrics := directoryToRoutingInputs(descs, fx, nil)
		prices := make(map[int]uint64, len(descs))
		for _, d := range descs {
			idx := fx.byX25519[hex.EncodeToString(d.Pub)]
			prices[idx] = d.Price
		}
		batch := fx.clients[:activeClients]
		costShare := 0.70
		if isPeak {
			costShare = 0.75
		}
		costCount := int(math.Round(float64(activeClients) * costShare))
		if costCount == 0 && activeClients > 0 {
			costCount = 1
		}
		if costCount > activeClients {
			costCount = activeClients
		}
		balCount := activeClients - costCount

		var combinedUsage []torpath.RelayUsage
		usageMap := make(map[string]int, len(relays))

		if costCount > 0 {
			seedCost := domainSeed(cfg.Seed, fmt.Sprintf("exp2/e%d/cost", epoch))
			_, repCost, err := torpath.BuildMatrixMultiObjective(
				batch[:costCount],
				relays,
				seedCost,
				torpath.MultiObjectiveConstraints{
					SelectionConstraints: torpath.SelectionConstraints{MinStake: 1000, ReuseCap: exp2MaxPaths},
					Strategy:             torpath.LowCost,
					Metrics:              metrics,
					Status:               status,
					PayExitForward:       true,
				},
			)
			if err != nil {
				return nil, 0, nil, err
			}
			for _, u := range repCost.Usage {
				usageMap[hex.EncodeToString(u.Pub)] = u.Uses
			}
			combinedUsage = repCost.Usage
		}

		if balCount > 0 {
			seedBal := domainSeed(cfg.Seed, fmt.Sprintf("exp2/e%d/bal", epoch))
			_, repBal, err := torpath.BuildMatrixMultiObjective(
				batch[costCount:],
				relays,
				seedBal,
				torpath.MultiObjectiveConstraints{
					SelectionConstraints: torpath.SelectionConstraints{MinStake: 1000, ReuseCap: exp2MaxPaths},
					Strategy:             torpath.Balanced,
					Metrics:              metrics,
					Status:               status,
					InitialUsage:         usageMap,
					PayExitForward:       true,
				},
			)
			if err != nil {
				return nil, 0, nil, err
			}
			combinedUsage = repBal.Usage
		}

		return combinedUsage, torpath.ComputeLoadGini(combinedUsage), prices, nil
	}

	topKUtil := func(usage []torpath.RelayUsage, k int) float64 {
		utils := make([]float64, len(usage))
		for i, u := range usage {
			utils[i] = float64(u.Uses) / float64(exp2MaxPaths)
		}
		slices.Sort(utils)
		var sum float64
		for i := len(utils) - k; i < len(utils); i++ {
			sum += utils[i]
		}
		return sum / float64(k)
	}

	avgPriceOf := func(prices map[int]uint64, indices []int) float64 {
		var sum float64
		for _, idx := range indices {
			sum += float64(prices[idx])
		}
		return sum / float64(len(indices))
	}

	allIndices := make([]int, len(fx.relays))
	for i := range fx.relays {
		allIndices[i] = i
	}

	for epoch := 1; epoch <= cfg.Epochs; epoch++ {
		isPeak := peakStart > 0 && epoch >= peakStart && epoch <= peakEnd
		activeClients := max(1, (cfg.Clients*75)/100)
		if isPeak || cfg.Epochs == 1 {
			activeClients = cfg.Clients
		}

		fixedUsage, fixedGini, fixedPrices, err := runWorkload(fixedMarket, epoch, activeClients, isPeak)
		if err != nil {
			return Exp2Summary{}, fmt.Errorf("epoch %d fixed workload: %w", epoch, err)
		}
		dynUsage, dynGini, dynPrices, err := runWorkload(dynMarket, epoch, activeClients, isPeak)
		if err != nil {
			return Exp2Summary{}, fmt.Errorf("epoch %d dynamic workload: %w", epoch, err)
		}

		// Anchor hotspot & cold cohorts from Epoch 1 baseline demand (when both markets have identical prices).
		if epoch == 1 {
			type pair struct {
				idx  int
				uses int
			}
			ranked := make([]pair, 0, len(fixedUsage))
			for _, u := range fixedUsage {
				ranked = append(ranked, pair{idx: fx.byX25519[hex.EncodeToString(u.Pub)], uses: u.Uses})
			}
			slices.SortFunc(ranked, func(a, b pair) int {
				if a.uses != b.uses {
					return b.uses - a.uses
				}
				return a.idx - b.idx
			})
			hotspotCohort = make([]int, cohortSize)
			coldCohort = make([]int, cohortSize)
			for i := 0; i < cohortSize; i++ {
				hotspotCohort[i] = ranked[i].idx
				coldCohort[i] = ranked[len(ranked)-1-i].idx
			}
			dynHotspotInit = avgPriceOf(dynPrices, hotspotCohort)
			dynHotspotPeak = dynHotspotInit
			dynColdInit = avgPriceOf(dynPrices, coldCohort)
			dynColdMin = dynColdInit
		}

		// Measure top-quartile hotspot utilization symmetrically across fixed and dynamic markets.
		fixedHotUtil := topKUtil(fixedUsage, cohortSize)
		dynHotUtil := topKUtil(dynUsage, cohortSize)

		fixedHotPrice := avgPriceOf(fixedPrices, hotspotCohort)
		dynHotPrice := avgPriceOf(dynPrices, hotspotCohort)
		fixedColdPrice := avgPriceOf(fixedPrices, coldCohort)
		dynColdPrice := avgPriceOf(dynPrices, coldCohort)

		if dynHotPrice > dynHotspotPeak {
			dynHotspotPeak = dynHotPrice
		}
		if dynColdPrice < dynColdMin {
			dynColdMin = dynColdPrice
		}
		if isPeak {
			if fixedHotUtil > fixedPeakHotspotUtil {
				fixedPeakHotspotUtil = fixedHotUtil
			}
			if dynHotUtil > dynPeakHotspotUtil {
				dynPeakHotspotUtil = dynHotUtil
			}
			if fixedGini > fixedPeakGini {
				fixedPeakGini = fixedGini
			}
			if dynGini > dynPeakGini {
				dynPeakGini = dynGini
			}
		}

		epochRows = append(epochRows, PricingEpochRow{
			Epoch:                     epoch,
			IsPeak:                    isPeak,
			ActiveClients:             activeClients,
			FixedHotspotUtilization:   round4(fixedHotUtil),
			DynamicHotspotUtilization: round4(dynHotUtil),
			FixedLoadGini:             round4(fixedGini),
			DynamicLoadGini:           round4(dynGini),
			FixedAvgPrice:             round2(avgPriceOf(fixedPrices, allIndices)),
			DynamicAvgPrice:           round2(avgPriceOf(dynPrices, allIndices)),
			FixedHotspotAvgPrice:      round2(fixedHotPrice),
			DynamicHotspotAvgPrice:    round2(dynHotPrice),
			FixedColdAvgPrice:         round2(fixedColdPrice),
			DynamicColdAvgPrice:       round2(dynColdPrice),
		})

		// Advance clock past cooldown (+5m) and run PricingEngine.Next -> Sign -> UpdateQuote -> Refresh -> Activate.
		clk.Advance(5 * time.Minute)
		nowEpochEnd := clk.Now()

		dynUseByIdx := make(map[int]int, len(dynUsage))
		for _, u := range dynUsage {
			dynUseByIdx[fx.byX25519[hex.EncodeToString(u.Pub)]] = u.Uses
		}

		updatedAny := make([]int, 0, len(fx.relays))
		for i, r := range fx.relays {
			uses := uint64(dynUseByIdx[i])
			sample := market.LoadSample{
				ActivePaths: uses,
				MaxPaths:    uint64(exp2MaxPaths),
				UsedBytes:   uses * (defaultTargetFwdBytes + defaultTargetRevBytes),
				MaxBytes:    r.maxBytes,
			}
			nextPrice, err := engines[i].Next(sample)
			if err != nil {
				return Exp2Summary{}, fmt.Errorf("epoch %d pricing next %s: %w", epoch, r.label, err)
			}
			curPrice := dynMarket.quotes[r.nodePub].Quote.PricePerByte
			if nextPrice == curPrice {
				continue
			}
			nextNonce := dynMarket.nonces[r.nodePub] + 1
			q := market.ServiceQuote{
				Format:        market.ServiceQuoteFormat,
				Epoch:         1,
				NodePub:       r.nodePub[:],
				OperatorAddr:  r.operator.Hex(),
				Tier:          r.tier,
				PricePerByte:  nextPrice,
				MinGrantBytes: defaultMinGrantBytes,
				MaxBytes:      r.maxBytes,
				MaxPaths:      exp2MaxPaths,
				ValidFrom:     nowEpochEnd.Unix(),
				ValidUntil:    nowEpochEnd.Add(quoteLifetime).Unix(),
				Nonce:         nextNonce,
			}
			signed, err := market.SignServiceQuote(q, r.nodePriv)
			if err != nil {
				return Exp2Summary{}, fmt.Errorf("epoch %d sign %s: %w", epoch, r.label, err)
			}
			if err := dynMarket.backend.AsAccount(r.operator).UpdateQuote(ctx, signed); err != nil {
				return Exp2Summary{}, fmt.Errorf("epoch %d update quote %s: %w", epoch, r.label, err)
			}
			dynMarket.quotes[r.nodePub] = signed
			dynMarket.nonces[r.nodePub] = nextNonce
			updatedAny = append(updatedAny, i)
			quoteUpdatesSigned++
		}

		if len(updatedAny) > 0 {
			if err := dynMarket.backend.Refresh(ctx, market.DirectoryInput{
				Epoch:     1,
				Endpoints: dynMarket.endpoints,
				Quotes:    dynMarket.quotes,
			}); err != nil {
				return Exp2Summary{}, fmt.Errorf("epoch %d refresh dynamic market: %w", epoch, err)
			}
			for _, idx := range updatedAny {
				r := fx.relays[idx]
				offer, ok := dynMarket.backend.LookupVerifiedOffer(r.nodePub, nowEpochEnd)
				if !ok {
					return Exp2Summary{}, fmt.Errorf("epoch %d lookup updated offer %s", epoch, r.label)
				}
				if err := engines[idx].Activate(offer); err != nil {
					return Exp2Summary{}, fmt.Errorf("epoch %d activate offer %s: %w", epoch, r.label, err)
				}
			}
		}
	}

	// Also capture final updated prices right after last epoch if peak was only epoch 1.
	if peakStart == 0 && len(epochRows) > 0 {
		fixedPeakHotspotUtil = epochRows[0].FixedHotspotUtilization
		dynPeakHotspotUtil = epochRows[0].DynamicHotspotUtilization
		fixedPeakGini = epochRows[0].FixedLoadGini
		dynPeakGini = epochRows[0].DynamicLoadGini
	}

	return Exp2Summary{
		PeakStartEpoch:                peakStart,
		PeakEndEpoch:                  peakEnd,
		FixedPeakHotspotUtilization:   round4(fixedPeakHotspotUtil),
		DynamicPeakHotspotUtilization: round4(dynPeakHotspotUtil),
		FixedPeakLoadGini:             round4(fixedPeakGini),
		DynamicPeakLoadGini:           round4(dynPeakGini),
		DynamicHotspotPriceInitial:    round2(dynHotspotInit),
		DynamicHotspotPricePeak:       round2(dynHotspotPeak),
		DynamicColdPriceInitial:       round2(dynColdInit),
		DynamicColdPriceMin:           round2(dynColdMin),
		QuoteUpdatesSigned:            quoteUpdatesSigned,
		Epochs:                        epochRows,
	}, nil
}

// -----------------------------------------------------------------------------
// Experiment 3: Hysteresis vs Naive Failover & Hard-Fault Recovery
// -----------------------------------------------------------------------------

type simCircuit struct {
	id        string
	mu        sync.Mutex
	draining  bool
	preserved bool
}

func (c *simCircuit) ID() string { return c.id }

func (c *simCircuit) BeginDrain() {
	c.mu.Lock()
	c.draining = true
	c.mu.Unlock()
}

func (c *simCircuit) CloseAndPreserve(_ context.Context) error {
	c.mu.Lock()
	c.preserved = true
	c.mu.Unlock()
	return nil
}

type simDialer struct {
	clk       *simClock
	prefix    string
	mu        sync.Mutex
	seq       int
	rttLookup func(hop string) float64
}

func (d *simDialer) Dial(_ context.Context, route qosroute.Route) (qosroute.Circuit, error) {
	var totalRTT float64
	for _, h := range route.Hops {
		totalRTT += d.rttLookup(h)
	}
	// Realistic 3-hop onion circuit setup (~2*sum(RTT) + 30ms local crypto/handshake).
	handshakeMs := int64(math.Round(2*totalRTT + 30))
	if handshakeMs < 60 {
		handshakeMs = 60
	}
	d.clk.Advance(time.Duration(handshakeMs) * time.Millisecond)

	d.mu.Lock()
	d.seq++
	id := fmt.Sprintf("%s-ckt-%02d", d.prefix, d.seq)
	d.mu.Unlock()
	return &simCircuit{id: id}, nil
}

type simPoolRefresher struct {
	prefix    string
	allRoutes []qosroute.Route
	expires   time.Time
	mu        sync.Mutex
	seq       int
	refreshes int
}

func (r *simPoolRefresher) RefreshPool(_ context.Context, excluded []string) ([]qosroute.Route, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.refreshes++
	excl := make(map[string]bool, len(excluded))
	for _, id := range excluded {
		excl[id] = true
	}
	var out []qosroute.Route
	for _, tpl := range r.allRoutes {
		if excl[tpl.Hops[0]] || excl[tpl.Hops[1]] || excl[tpl.Hops[2]] {
			continue
		}
		r.seq++
		out = append(out, qosroute.Route{
			ID:        fmt.Sprintf("%s-ref-%02d", r.prefix, r.seq),
			Hops:      tpl.Hops,
			ExpiresAt: r.expires,
		})
	}
	if len(out) == 0 {
		return nil, qosroute.ErrNoBackup
	}
	return out, nil
}

func runExp3Failover(cfg SimConfig, fx marketFixture) (Exp3Summary, error) {
	baseTime := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	expires := baseTime.Add(2 * time.Hour)

	// Select distinct relay IDs for primary + 3 backup routes (fully disjoint for >=12 relays;
	// strictly excluding faulted/degraded hops even for 6..11 relays).
	h := func(i int) string { return fx.relays[i%len(fx.relays)].x25519Hex }
	primaryHops := [3]string{h(0), h(1), h(2)}
	backup1Hops := [3]string{h(3), h(4), h(5)}
	var backup2Hops, backup3Hops [3]string
	if len(fx.relays) >= 12 {
		backup2Hops = [3]string{h(6), h(7), h(8)}
		backup3Hops = [3]string{h(9), h(10), h(11)}
	} else {
		// 6..11 relays: backup2 avoids r1 (hard-faulted) and r4 (backup1 soft-degraded),
		// backup3 avoids r1, r4, and r5 (backup2 soft-degraded).
		backup2Hops = [3]string{h(0), h(2), h(5)}
		backup3Hops = [3]string{h(0), h(2), h(3)}
	}

	faultMiddleHop := primaryHops[1]  // r1: transient jitter (r1-12) + hard outage (r13-18)
	softDegradeHop1 := backup1Hops[1] // r4: sustained >25% soft degradation (r19-21)
	softDegradeHop2 := backup2Hops[2] // r8 (or r5 for <12): >25% degradation during cooldown (r22-24)

	monitoredMap := map[string]bool{}
	var monitoredIDs []string
	for _, hops := range [][3]string{primaryHops, backup1Hops, backup2Hops, backup3Hops} {
		for _, id := range hops {
			if !monitoredMap[id] {
				monitoredMap[id] = true
				monitoredIDs = append(monitoredIDs, id)
			}
		}
	}
	slices.Sort(monitoredIDs)

	// Shared deterministic 24-round probe script used identically by BOTH controllers.
	probeScript := func(id string, now time.Time) qosroute.ProbeResult {
		round := int(now.Sub(baseTime) / (failoverRoundSeconds * time.Second))
		baseRTT := 45 * time.Millisecond
		baseLoad := 0.30
		switch id {
		case backup1Hops[0], backup1Hops[1], backup1Hops[2]:
			baseRTT = 44 * time.Millisecond
			baseLoad = 0.30
		case backup2Hops[0], backup2Hops[1], backup2Hops[2]:
			// Slightly lower baseline RTT than backup3 so soft failover at round 21 selects backup2.
			baseRTT = 45 * time.Millisecond
			baseLoad = 0.30
		case backup3Hops[0], backup3Hops[1], backup3Hops[2]:
			baseRTT = 46 * time.Millisecond
			baseLoad = 0.30
		}

		if !cfg.InjectFault {
			return qosroute.ProbeResult{Reachable: true, RTT: baseRTT, BandwidthBps: 200_000_000, LoadRatio: baseLoad}
		}

		switch {
		// Rounds 1-12: transient jitter/load spikes & sub-15% fluctuations.
		case round == 3 && id == faultMiddleHop:
			// Single-round transient spike: naive flaps, hysteresis suppresses (1 < 3 windows).
			return qosroute.ProbeResult{Reachable: true, RTT: 145 * time.Millisecond, BandwidthBps: 50_000_000, LoadRatio: 0.95}
		case round == 5 && id == softDegradeHop1:
			// Sub-15% minor fluctuation (~7-10%): triggers naive on backup1 while hysteresis stays on primary.
			return qosroute.ProbeResult{Reachable: true, RTT: 68 * time.Millisecond, BandwidthBps: 150_000_000, LoadRatio: 0.38}
		case (round >= 6 && round <= 8) && id == faultMiddleHop:
			// Sub-15% mild drift (~7-9%): hysteresis suppresses because improvement < 15%.
			return qosroute.ProbeResult{Reachable: true, RTT: 62 * time.Millisecond, BandwidthBps: 165_000_000, LoadRatio: 0.34}
		case (round == 9 || round == 10) && id == faultMiddleHop:
			// 2-round transient congestion burst: naive flaps, hysteresis suppresses (2 < 3 windows).
			return qosroute.ProbeResult{Reachable: true, RTT: 160 * time.Millisecond, BandwidthBps: 45_000_000, LoadRatio: 0.95}
		case round == 9 && id == backup3Hops[1]:
			// Minor transient load blip on backup3 so naive flaps again while backup2 stays clean.
			return qosroute.ProbeResult{Reachable: true, RTT: 75 * time.Millisecond, BandwidthBps: 135_000_000, LoadRatio: 0.42}

		// Rounds 13-18: hard outage of active middle hop r1 (3 consecutive misses -> HardFault).
		case (round >= 13 && round <= 18) && id == faultMiddleHop:
			return qosroute.ProbeResult{Reachable: false}

		// Rounds 19-21: sustained >25% soft degradation on backup1 middle hop -> confirmed soft failover to backup2 at round 21.
		case (round >= 19 && round <= 24) && id == softDegradeHop1:
			return qosroute.ProbeResult{Reachable: true, RTT: 320 * time.Millisecond, BandwidthBps: 30_000_000, LoadRatio: 0.95}

		// Rounds 22-24: >25% soft degradation on backup2 right after round 21 switch -> suppressed by 30s cooldown.
		case (round >= 22 && round <= 24) && id == softDegradeHop2:
			return qosroute.ProbeResult{Reachable: true, RTT: 330 * time.Millisecond, BandwidthBps: 28_000_000, LoadRatio: 0.96}

		default:
			return qosroute.ProbeResult{Reachable: true, RTT: baseRTT, BandwidthBps: 200_000_000, LoadRatio: baseLoad}
		}
	}

	// Score a route using real Monitor samples and torpath.ScorePath on fixed 0-based reference
	// bounds so scores across routes remain strictly comparable in [0, 1].
	refLo := torpath.RouteMetrics{LatencyMs: 0, Cost: 0, Load: 0.0, Risk: 0.0}
	refHi := torpath.RouteMetrics{LatencyMs: 600, Cost: 60, Load: 1.0, Risk: 1.0}
	scoreWeights := torpath.ScoreWeights{Latency: 0.40, Cost: 0.10, Load: 0.35, Risk: 0.15}

	scoreRoute := func(r qosroute.Route, samples map[string]qosroute.LinkQualitySample) float64 {
		var lat, sumLoad, peakLoad float64
		success := 1.0
		var cost uint64
		for _, hop := range r.Hops {
			s := samples[hop]
			lat += s.RTTMs + 0.5*s.JitterMs
			sumLoad += s.LoadRatio
			if s.LoadRatio > peakLoad {
				peakLoad = s.LoadRatio
			}
			success *= (1.0 - s.LossRate)
			cost += 6 // uniform neutral cost term so QoS dominates route quality score
		}
		raw := torpath.RouteMetrics{
			LatencyMs: lat,
			Cost:      cost,
			Load:      0.6*peakLoad + 0.4*(sumLoad/3.0),
			Risk:      1.0 - success,
		}
		return torpath.ScorePath(raw, refLo, refHi, scoreWeights).Score
	}

	runController := func(mode string, pol qosroute.Policy, attachRefresher bool) (FailoverControllerSummary, error) {
		ctx := context.Background()
		clk := newSimClock(baseTime)

		prober := qosroute.SimProber{NowFn: clk.Now, Script: probeScript}
		mon, err := qosroute.NewMonitor(prober, 8, clk.Now)
		if err != nil {
			return FailoverControllerSummary{}, err
		}
		defer mon.Close()

		latestSamples := make(map[string]qosroute.LinkQualitySample, len(monitoredIDs))
		dialer := &simDialer{
			clk:    clk,
			prefix: mode,
			rttLookup: func(hop string) float64 {
				if s, ok := latestSamples[hop]; ok && s.RTTMs > 0 {
					return s.RTTMs
				}
				return 30
			},
		}

		primary := qosroute.Route{ID: mode + "-primary", Hops: primaryHops, ExpiresAt: expires}
		initialBackups := []qosroute.Route{
			{ID: mode + "-backup-1", Hops: backup1Hops, ExpiresAt: expires},
			{ID: mode + "-backup-2", Hops: backup2Hops, ExpiresAt: expires},
			{ID: mode + "-backup-3", Hops: backup3Hops, ExpiresAt: expires},
		}
		initialBackupIDs := map[string]bool{}
		for _, b := range initialBackups {
			initialBackupIDs[b.ID] = true
		}

		var refresher *simPoolRefresher
		var refIface qosroute.PoolRefresher
		if attachRefresher {
			refresher = &simPoolRefresher{
				prefix: mode,
				allRoutes: []qosroute.Route{
					{Hops: backup1Hops},
					{Hops: backup2Hops},
					{Hops: backup3Hops},
					{Hops: primaryHops},
				},
				expires: expires,
			}
			refIface = refresher
		}

		initialCircuit := &simCircuit{id: mode + "-ckt-00"}
		ctrl, err := qosroute.NewFailoverController(
			qosroute.FailoverConfig{
				DrainTimeout: time.Second,
				Policy:       pol,
				NowFn:        clk.Now,
				Dialer:       dialer,
				Refresher:    refIface,
			},
			initialCircuit,
			primary,
			initialBackups,
		)
		if err != nil {
			return FailoverControllerSummary{}, err
		}
		defer ctrl.Close()

		// Track all routes that may be in the controller's pool so scores are supplied for every candidate.
		knownRoutes := make(map[string]qosroute.Route)
		knownRoutes[primary.ID] = primary
		for _, b := range initialBackups {
			knownRoutes[b.ID] = b
		}

		var (
			transientSwitches int
			hardSwitches      int
			softSwitches      int
			backupHits        int
			cooldownSuppr     int
			hardRecoveryMs    int64
			hasLastSwitch     bool
			lastSwitchTime    time.Time
		)

		for round := 1; round <= failoverRounds; round++ {
			roundTime := baseTime.Add(time.Duration(round*failoverRoundSeconds) * time.Second)
			clk.Set(roundTime)

			samples := make([]qosroute.LinkQualitySample, 0, len(monitoredIDs))
			for _, id := range monitoredIDs {
				s, err := mon.Sample(ctx, id)
				if err != nil {
					return FailoverControllerSummary{}, fmt.Errorf("%s round %d sample %s: %w", mode, round, id, err)
				}
				latestSamples[id] = s
				samples = append(samples, s)
			}

			activeCkt, activeRoute := ctrl.Active()
			if activeCkt == nil {
				return FailoverControllerSummary{}, fmt.Errorf("%s round %d has no active circuit", mode, round)
			}

			// Pre-populate score map for active route, initial backups, and any upcoming refreshed IDs.
			scores := make(map[string]float64, len(knownRoutes)+8)
			scores[activeRoute.ID] = scoreRoute(activeRoute, latestSamples)
			bestBackupScore := math.Inf(1)
			for id, r := range knownRoutes {
				sc := scoreRoute(r, latestSamples)
				scores[id] = sc
				if id != activeRoute.ID && !slices.Contains(r.Hops[:], faultMiddleHop) {
					if sc < bestBackupScore {
						bestBackupScore = sc
					}
				}
			}
			// Also score deterministic next refresher IDs if naive refreshes its pool.
			if refresher != nil {
				refresher.mu.Lock()
				baseSeq := refresher.seq
				refresher.mu.Unlock()
				for offset := 1; offset <= 4; offset++ {
					tpl := refresher.allRoutes[(offset-1)%len(refresher.allRoutes)]
					id := fmt.Sprintf("%s-ref-%02d", mode, baseSeq+offset)
					r := qosroute.Route{ID: id, Hops: tpl.Hops, ExpiresAt: expires}
					scores[id] = scoreRoute(r, latestSamples)
				}
			}

			inCooldownCandidate := hasLastSwitch &&
				pol.CooldownDuration > 0 &&
				roundTime.Sub(lastSwitchTime) < pol.CooldownDuration &&
				bestBackupScore <= scores[activeRoute.ID]*(1.0-pol.MinImprovementRatio)

			ev, err := ctrl.Step(ctx, qosroute.Observation{
				CircuitID: activeCkt.ID(),
				RoundID:   uint64(round),
				Samples:   samples,
				Scores:    scores,
			})
			if err != nil {
				return FailoverControllerSummary{}, fmt.Errorf("%s round %d step: %w", mode, round, err)
			}
			if ev == nil {
				if inCooldownCandidate {
					cooldownSuppr++
				}
				continue
			}

			hasLastSwitch = true
			lastSwitchTime = clk.Now()
			_, newRoute := ctrl.Active()
			knownRoutes[newRoute.ID] = newRoute
			if initialBackupIDs[newRoute.ID] {
				backupHits++
			}
			switch {
			case ev.Reason == qosroute.HardFault:
				hardSwitches++
				if hardRecoveryMs == 0 {
					hardRecoveryMs = ev.RecoveryDurationMs
				}
			case round <= 12:
				transientSwitches++
			default:
				softSwitches++
			}
		}

		// Wait for all retired-by-failover circuits to complete archival before reading counts.
		retiredRecs := ctrl.RetiredRecords()
		preservedCount := 0
		for _, rec := range retiredRecs {
			<-rec.Done
			if rec.Err() == nil {
				preservedCount++
			}
		}

		events := ctrl.Events()
		totalSwitches := len(events)
		var sumRecMs float64
		for _, ev := range events {
			sumRecMs += float64(ev.RecoveryDurationMs)
		}
		avgRecMs := 0.0
		backupHitRate := 0.0
		if totalSwitches > 0 {
			avgRecMs = round2(sumRecMs / float64(totalSwitches))
			backupHitRate = round4(float64(backupHits) / float64(totalSwitches))
		}

		return FailoverControllerSummary{
			Mode:                     mode,
			TotalSwitches:            totalSwitches,
			TransientSwitches:        transientSwitches,
			HardFaultSwitches:        hardSwitches,
			SoftDegradationSwitches:  softSwitches,
			WastedVouchers:           transientSwitches * vouchersPerSwitch,
			HardFaultRecovered:       hardSwitches > 0,
			HardFaultRecoveryMs:      hardRecoveryMs,
			AvgRecoveryMs:            avgRecMs,
			BackupHitRate:            backupHitRate,
			RetiredCircuitsPreserved: preservedCount,
			CooldownSuppressed:       cooldownSuppr,
			Events:                   events,
		}, nil
	}

	naivePolicy := qosroute.Policy{
		HardFailThreshold:    3,
		MinImprovementRatio:  0.01,
		ConfirmWindows:       1,
		CooldownDuration:     0,
		SwitchWindow:         10 * time.Minute,
		MaxSwitchesPerWindow: 100,
	}
	hysteresisPolicy := qosroute.DefaultPolicy()

	naiveRes, err := runController("naive", naivePolicy, true)
	if err != nil {
		return Exp3Summary{}, err
	}
	hystRes, err := runController("hysteresis", hysteresisPolicy, false)
	if err != nil {
		return Exp3Summary{}, err
	}

	return Exp3Summary{
		Rounds:               failoverRounds,
		RoundIntervalSeconds: failoverRoundSeconds,
		FaultInjected:        cfg.InjectFault,
		VouchersPerSwitch:    vouchersPerSwitch,
		Naive:                naiveRes,
		Hysteresis:           hystRes,
	}, nil
}

// -----------------------------------------------------------------------------
// Experiment 4: Malicious/Degraded Relay Reputation Decay & Economic Disincentive
// -----------------------------------------------------------------------------

func runExp4Reputation(cfg SimConfig, fx marketFixture) (Exp4Summary, error) {
	ctx := context.Background()
	baseTime := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	clk := newSimClock(baseTime)
	quoteLifetime := time.Duration(max(24, cfg.Epochs+4)) * 6 * time.Hour

	// Ensure capacity stays feasible even when 3 relays are excluded as RESTRICTED
	// (especially when relays == 6 leaving 3 healthy relays).
	remainingHealthy := max(3, cfg.Relays-3)
	exp4MaxPaths := max(cfg.Clients, int(math.Ceil(float64(3*cfg.Clients)/float64(remainingHealthy)*2.0)))
	exp4MaxPathsFn := func(r simRelay) int { return exp4MaxPaths }

	im, err := registerMarketFixture(ctx, clk, fx, quoteLifetime, nil, exp4MaxPathsFn, false)
	if err != nil {
		return Exp4Summary{}, fmt.Errorf("init reputation market: %w", err)
	}
	defer im.backend.Close()

	// Pick 3 degraded relays: 1 high_assurance + 2 standard (when injectFault is true).
	degradedSet := make(map[int]bool)
	if cfg.InjectFault {
		haPicked, stdPicked := 0, 0
		for i, r := range fx.relays {
			if r.tier == market.TierHighAssurance && haPicked < 1 {
				degradedSet[i] = true
				haPicked++
			} else if r.tier == market.TierStandard && stdPicked < 2 {
				degradedSet[i] = true
				stdPicked++
			}
			if haPicked == 1 && stdPicked == 2 {
				break
			}
		}
	}

	scorers := make([]*reputation.QoSScorer, len(fx.relays))
	slas := make([]reputation.SLATargets, len(fx.relays))
	prevStatus := make([]reputation.Status, len(fx.relays))
	for i, r := range fx.relays {
		qCfg, err := reputation.DefaultQoSConfig(reputation.Tier(r.tier))
		if err != nil {
			return Exp4Summary{}, fmt.Errorf("qos config %s: %w", r.label, err)
		}
		qCfg.NowFn = clk.Now
		sc, err := reputation.NewQoSScorer(qCfg)
		if err != nil {
			return Exp4Summary{}, fmt.Errorf("new scorer %s: %w", r.label, err)
		}
		scorers[i] = sc
		slas[i] = qCfg.SLA
		prevStatus[i] = reputation.Normal
	}

	syncer := new(reputation.GovernanceSyncer)
	faultStartEpoch := 2
	if cfg.Epochs < 4 {
		faultStartEpoch = 1
	}

	const sessionWireBytesOneDir = uint64(524_400) // cell-aligned ~512 KiB per direction
	const sessionBiWireBytes = 2 * sessionWireBytesOneDir

	var (
		transitions          []StatusTransitionRow
		epochRows            []ReputationEpochRow
		firstWatchEpoch      int
		firstAllRestrictedEp int
		totalSlashed         int
		totalPacksVerified   int
		degradedInitScore    float64
		degradedFinalScore   float64
		healthyFinalScore    float64
	)

	makeWindowSamples := func(total, failures int) []reputation.WindowSample {
		out := make([]reputation.WindowSample, total)
		for i := 0; i < total; i++ {
			out[i] = reputation.WindowSample{
				Auditable:      true,
				SevereLoss:     i < failures,
				TimedOut:       i < failures/2,
				RefusedReceipt: i < failures/4,
			}
		}
		return out
	}

	for epoch := 1; epoch <= cfg.Epochs; epoch++ {
		clk.Advance(6 * time.Hour)
		now := clk.Now()
		faultActive := cfg.InjectFault && epoch >= faultStartEpoch

		// Step 1: Observe session quality, close audit windows, seal evidence packs, sync governance.
		epochMetrics := make(map[string]torpath.RelayMetrics, len(fx.relays))
		packsThisEpoch := 0
		var normalCnt, watchCnt, restrictedCnt, slashedCnt int
		var degNormal, degWatch, degRestricted int
		var degScoreSum, healthyScoreSum float64
		var degCnt, healthyCnt int

		for i, r := range fx.relays {
			isDeg := degradedSet[i]
			curSnap := scorers[i].Snapshot()
			sla := slas[i]

			var (
				samples []reputation.WindowSample
				meter   reputation.MeterStatsSummary
				grants  [][32]byte
			)

			if isDeg && faultActive {
				if curSnap.Status == reputation.Restricted {
					// Restricted relays receive no new sessions -> inconclusive audit window keeps RESTRICTED.
					samples = nil
					meter = reputation.MeterStatsSummary{Expected: 0, Confirmed: 0, Refused: 0, WireBytes: 0}
				} else {
					badQ := reputation.SessionQuality{
						RTTMs:        sla.MaxRTTMs * 3.5,
						LossRate:     0.28,
						Availability: 0.64,
						Fulfillment:  0.60,
					}
					if _, err := scorers[i].Observe(badQ, 0.85); err != nil {
						return Exp4Summary{}, fmt.Errorf("epoch %d observe degraded %s: %w", epoch, r.label, err)
					}
					sampleCount := 60
					failCount := 24 // 40% failure -> Wilson lower bound >> 0.07
					samples = makeWindowSamples(sampleCount, failCount)
					meter = reputation.MeterStatsSummary{
						Expected:  60,
						Confirmed: 36,
						Refused:   12,
						WireBytes: 36 * defaultCellSize,
					}
					gHash := sha256.Sum256([]byte(fmt.Sprintf("grant/%d/%s", epoch, r.label)))
					grants = [][32]byte{gHash}
				}
			} else {
				goodQ := reputation.SessionQuality{
					RTTMs:        min(r.metrics.RTTMs, sla.MaxRTTMs*0.85),
					LossRate:     min(r.metrics.LossRate, sla.MaxLossRate*0.5),
					Availability: 0.996,
					Fulfillment:  0.996,
				}
				if _, err := scorers[i].Observe(goodQ, 0.65); err != nil {
					return Exp4Summary{}, fmt.Errorf("epoch %d observe healthy %s: %w", epoch, r.label, err)
				}
				samples = makeWindowSamples(50, 0)
				meter = reputation.MeterStatsSummary{
					Expected:  50,
					Confirmed: 50,
					Refused:   0,
					WireBytes: 50 * defaultCellSize,
				}
				gHash := sha256.Sum256([]byte(fmt.Sprintf("grant/%d/%s", epoch, r.label)))
				grants = [][32]byte{gHash}
			}

			verdict, snap, err := scorers[i].CloseWindowWithID(uint64(epoch), samples)
			if err != nil {
				return Exp4Summary{}, fmt.Errorf("epoch %d close window %s: %w", epoch, r.label, err)
			}
			if snap.Status != prevStatus[i] {
				transitions = append(transitions, StatusTransitionRow{
					Epoch:      epoch,
					RelayLabel: r.label,
					Tier:       r.tier,
					FromStatus: string(prevStatus[i]),
					ToStatus:   string(snap.Status),
					Score:      round2(snap.Score),
				})
				prevStatus[i] = snap.Status
			}

			rec, err := im.backend.GetRelay(ctx, r.nodePub)
			if err != nil {
				return Exp4Summary{}, fmt.Errorf("epoch %d get relay %s: %w", epoch, r.label, err)
			}
			pack, err := reputation.NewQualityAuditEvidencePack(
				rec,
				im.quotes[r.nodePub],
				reputation.QualityAuditStats{
					GeneratedAt: now,
					WindowSeq:   uint64(epoch),
					Snapshot:    snap,
					Verdicts:    []reputation.WindowVerdict{verdict},
					Meter:       meter,
				},
				grants,
			)
			if err != nil {
				return Exp4Summary{}, fmt.Errorf("epoch %d evidence pack %s: %w", epoch, r.label, err)
			}
			if err := pack.Seal(fx.auditorPriv); err != nil {
				return Exp4Summary{}, fmt.Errorf("epoch %d seal pack %s: %w", epoch, r.label, err)
			}
			if err := pack.Verify(fx.auditorPub); err != nil {
				return Exp4Summary{}, fmt.Errorf("epoch %d verify pack %s: %w", epoch, r.label, err)
			}
			if err := syncer.SyncMarket(ctx, im.backend, fx.auditorPub, pack); err != nil {
				return Exp4Summary{}, fmt.Errorf("epoch %d sync market %s: %w", epoch, r.label, err)
			}
			packsThisEpoch++
			totalPacksVerified++

			switch snap.Status {
			case reputation.Normal:
				normalCnt++
				if isDeg {
					degNormal++
				}
			case reputation.Watch:
				watchCnt++
				if isDeg {
					degWatch++
				}
			case reputation.Restricted:
				restrictedCnt++
				if isDeg {
					degRestricted++
				}
			case reputation.Slashed:
				slashedCnt++
			}

			if isDeg {
				degScoreSum += snap.Score
				degCnt++
			} else {
				healthyScoreSum += snap.Score
				healthyCnt++
			}

			// Feed updated QoS score & degraded metrics back into routing view.
			m := r.metrics
			m.Reputation = snap.Score
			if isDeg && faultActive {
				m.RTTMs = sla.MaxRTTMs * 3.5
				m.LossRate = 0.28
				m.JitterMs = 45.0
			}
			epochMetrics[r.x25519Hex] = m
		}

		if degCnt > 0 && degWatch > 0 && firstWatchEpoch == 0 {
			firstWatchEpoch = epoch
		}
		if degCnt > 0 && degRestricted == degCnt && firstAllRestrictedEp == 0 {
			firstAllRestrictedEp = epoch
		}
		totalSlashed += slashedCnt

		// Step 2: Refresh directory so RESTRICTED relays are excluded from admission, then route.
		if err := im.backend.Refresh(ctx, market.DirectoryInput{
			Epoch:     1,
			Endpoints: im.endpoints,
			Quotes:    im.quotes,
		}); err != nil {
			return Exp4Summary{}, fmt.Errorf("epoch %d refresh: %w", epoch, err)
		}
		descs := im.backend.ExportDirectoryDescriptors(now)
		relays, status, metrics := directoryToRoutingInputs(descs, fx, epochMetrics)

		_, rep, err := torpath.BuildMatrixMultiObjective(
			fx.clients,
			relays,
			domainSeed(cfg.Seed, fmt.Sprintf("exp4/e%d", epoch)),
			torpath.MultiObjectiveConstraints{
				SelectionConstraints: torpath.SelectionConstraints{
					MinStake: 1000,
					ReuseCap: exp4MaxPaths,
				},
				Strategy:       torpath.Balanced,
				Metrics:        metrics,
				Status:         status,
				PayExitForward: true,
			},
		)
		if err != nil {
			return Exp4Summary{}, fmt.Errorf("epoch %d route: %w", epoch, err)
		}

		var healthyAssign, degAssign int
		var healthyRev, degRev uint64
		for _, u := range rep.Usage {
			idx := fx.byX25519[hex.EncodeToString(u.Pub)]
			rev := uint64(u.Uses) * sessionBiWireBytes * fx.relays[idx].basePrice
			if degradedSet[idx] {
				degAssign += u.Uses
				degRev += rev
			} else {
				healthyAssign += u.Uses
				healthyRev += rev
			}
		}

		healthyAvg := 0.0
		if healthyCnt > 0 {
			healthyAvg = round2(healthyScoreSum / float64(healthyCnt))
		}
		degAvg := 0.0
		if degCnt > 0 {
			degAvg = round2(degScoreSum / float64(degCnt))
		}
		if epoch == 1 {
			degradedInitScore = degAvg
		}
		degradedFinalScore = degAvg
		healthyFinalScore = healthyAvg

		epochRows = append(epochRows, ReputationEpochRow{
			Epoch:                  epoch,
			HealthyAvgScore:        healthyAvg,
			DegradedAvgScore:       degAvg,
			NormalCount:            normalCnt,
			WatchCount:             watchCnt,
			RestrictedCount:        restrictedCnt,
			SlashedCount:           slashedCnt,
			DegradedNormal:         degNormal,
			DegradedWatch:          degWatch,
			DegradedRestricted:     degRestricted,
			HealthyAssignments:     healthyAssign,
			DegradedAssignments:    degAssign,
			HealthyRevenueCredits:  healthyRev,
			DegradedRevenueCredits: degRev,
			EvidencePacksVerified:  packsThisEpoch,
		})
	}

	return Exp4Summary{
		FaultInjected:           cfg.InjectFault,
		DegradedRelayCount:      len(degradedSet),
		DegradedInitialAvgScore: degradedInitScore,
		DegradedFinalAvgScore:   degradedFinalScore,
		HealthyFinalAvgScore:    healthyFinalScore,
		FirstWatchEpoch:         firstWatchEpoch,
		FirstAllRestrictedEpoch: firstAllRestrictedEp,
		TotalSlashedCount:       totalSlashed,
		EvidencePacksVerified:   totalPacksVerified,
		Transitions:             transitions,
		Epochs:                  epochRows,
	}, nil
}

// -----------------------------------------------------------------------------
// Artifacts & Markdown Formatting
// -----------------------------------------------------------------------------

// WriteArtifacts creates outDir and writes summary.json, strategies.csv, and epochs.csv.
func WriteArtifacts(outDir string, s SimSummary) error {
	if strings.TrimSpace(outDir) == "" {
		return errors.New("outDir must not be empty")
	}
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return fmt.Errorf("create out-dir: %w", err)
	}

	jsonBytes, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal summary.json: %w", err)
	}
	jsonBytes = append(jsonBytes, '\n')
	if err := os.WriteFile(filepath.Join(outDir, "summary.json"), jsonBytes, 0644); err != nil {
		return fmt.Errorf("write summary.json: %w", err)
	}

	stratCSV, err := formatStrategiesCSV(s.Exp1Strategies.Results)
	if err != nil {
		return fmt.Errorf("format strategies.csv: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "strategies.csv"), stratCSV, 0644); err != nil {
		return fmt.Errorf("write strategies.csv: %w", err)
	}

	epochsCSV, err := formatEpochsCSV(s.Exp2DynamicPricing.Epochs, s.Exp4Reputation.Epochs)
	if err != nil {
		return fmt.Errorf("format epochs.csv: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "epochs.csv"), epochsCSV, 0644); err != nil {
		return fmt.Errorf("write epochs.csv: %w", err)
	}
	return nil
}

func formatStrategiesCSV(rows []StrategyResult) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	header := []string{
		"strategy",
		"avg_latency_ms",
		"avg_bi_price_per_byte",
		"load_gini",
		"max_to_mean_ratio",
		"load_variance",
		"max_node_utilization",
		"avg_risk",
		"budget_satisfaction_rate",
		"estimated_avg_fee_credits",
		"hard_constraints_passed",
	}
	if err := w.Write(header); err != nil {
		return nil, err
	}
	for _, r := range rows {
		rec := []string{
			r.Strategy,
			fmt.Sprintf("%.2f", r.AvgLatencyMs),
			fmt.Sprintf("%.2f", r.AvgBiPricePerByte),
			fmt.Sprintf("%.4f", r.LoadGini),
			fmt.Sprintf("%.4f", r.MaxToMeanRatio),
			fmt.Sprintf("%.4f", r.LoadVariance),
			fmt.Sprintf("%.4f", r.MaxNodeUtilization),
			fmt.Sprintf("%.4f", r.AvgRisk),
			fmt.Sprintf("%.4f", r.BudgetSatisfactionRate),
			fmt.Sprintf("%.2f", r.EstimatedAvgFeeCredits),
			strconv.FormatBool(r.HardConstraintsPassed),
		}
		if err := w.Write(rec); err != nil {
			return nil, err
		}
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

func formatEpochsCSV(pricing []PricingEpochRow, rep []ReputationEpochRow) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	header := []string{
		"epoch",
		"is_peak",
		"active_clients",
		"fixed_hotspot_utilization",
		"dynamic_hotspot_utilization",
		"fixed_load_gini",
		"dynamic_load_gini",
		"fixed_avg_price",
		"dynamic_avg_price",
		"fixed_hotspot_avg_price",
		"dynamic_hotspot_avg_price",
		"fixed_cold_avg_price",
		"dynamic_cold_avg_price",
		"healthy_avg_score",
		"degraded_avg_score",
		"normal_count",
		"watch_count",
		"restricted_count",
		"slashed_count",
		"degraded_normal",
		"degraded_watch",
		"degraded_restricted",
		"healthy_assignments",
		"degraded_assignments",
		"healthy_revenue_credits",
		"degraded_revenue_credits",
		"evidence_packs_verified",
	}
	if err := w.Write(header); err != nil {
		return nil, err
	}
	n := max(len(pricing), len(rep))
	for i := 0; i < n; i++ {
		var p PricingEpochRow
		var r ReputationEpochRow
		if i < len(pricing) {
			p = pricing[i]
		}
		if i < len(rep) {
			r = rep[i]
		}
		ep := p.Epoch
		if ep == 0 {
			ep = r.Epoch
		}
		rec := []string{
			strconv.Itoa(ep),
			strconv.FormatBool(p.IsPeak),
			strconv.Itoa(p.ActiveClients),
			fmt.Sprintf("%.4f", p.FixedHotspotUtilization),
			fmt.Sprintf("%.4f", p.DynamicHotspotUtilization),
			fmt.Sprintf("%.4f", p.FixedLoadGini),
			fmt.Sprintf("%.4f", p.DynamicLoadGini),
			fmt.Sprintf("%.2f", p.FixedAvgPrice),
			fmt.Sprintf("%.2f", p.DynamicAvgPrice),
			fmt.Sprintf("%.2f", p.FixedHotspotAvgPrice),
			fmt.Sprintf("%.2f", p.DynamicHotspotAvgPrice),
			fmt.Sprintf("%.2f", p.FixedColdAvgPrice),
			fmt.Sprintf("%.2f", p.DynamicColdAvgPrice),
			fmt.Sprintf("%.2f", r.HealthyAvgScore),
			fmt.Sprintf("%.2f", r.DegradedAvgScore),
			strconv.Itoa(r.NormalCount),
			strconv.Itoa(r.WatchCount),
			strconv.Itoa(r.RestrictedCount),
			strconv.Itoa(r.SlashedCount),
			strconv.Itoa(r.DegradedNormal),
			strconv.Itoa(r.DegradedWatch),
			strconv.Itoa(r.DegradedRestricted),
			strconv.Itoa(r.HealthyAssignments),
			strconv.Itoa(r.DegradedAssignments),
			strconv.FormatUint(r.HealthyRevenueCredits, 10),
			strconv.FormatUint(r.DegradedRevenueCredits, 10),
			strconv.Itoa(r.EvidencePacksVerified),
		}
		if err := w.Write(rec); err != nil {
			return nil, err
		}
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

// FormatMarkdown renders a concise Markdown benchmark report for stdout.
func FormatMarkdown(s SimSummary) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# dVPN Bandwidth Market & Multi-Objective Routing Benchmark\n\n")
	fmt.Fprintf(&b, "- **Config**: relays=%d, clients=%d, epochs=%d, seed=%d, inject_fault=%t\n",
		s.Config.Relays, s.Config.Clients, s.Config.Epochs, s.Config.Seed, s.Config.InjectFault)
	fmt.Fprintf(&b, "- **Fixture**: %d ASes | tiers: high_assurance=%d, standard=%d, basic=%d | watch=%d | voucher=%d credits | pay_exit_forward=%t\n\n",
		s.Fixture.ASCount, s.Fixture.HighAssuranceCount, s.Fixture.StandardCount, s.Fixture.BasicCount,
		s.Fixture.WatchCount, s.Fixture.VoucherDenomination, s.Fixture.PayExitForward)

	// Experiment 1
	fmt.Fprintf(&b, "## Experiment 1: Multi-Strategy Routing Comparison\n\n")
	fmt.Fprintf(&b, "| Strategy | Avg RTT (ms) | Avg Bi-Price (cr/B) | Load Gini | Max/Mean | Max Util | Avg Risk | Budget Sat | Avg Fee (cr) | Hard Constraints |\n")
	fmt.Fprintf(&b, "|---|---:|---:|---:|---:|---:|---:|---:|---:|---|\n")
	for _, r := range s.Exp1Strategies.Results {
		status := "PASS"
		if !r.HardConstraintsPassed {
			status = "FAIL"
		}
		fmt.Fprintf(&b, "| `%s` | %.2f | %.2f | %.4f | %.3f | %.3f | %.4f | %.1f%% | %.0f | %s |\n",
			r.Strategy, r.AvgLatencyMs, r.AvgBiPricePerByte, r.LoadGini, r.MaxToMeanRatio,
			r.MaxNodeUtilization, r.AvgRisk, r.BudgetSatisfactionRate*100, r.EstimatedAvgFeeCredits, status)
	}
	fmt.Fprintf(&b, "\n")

	// Experiment 2
	e2 := s.Exp2DynamicPricing
	fmt.Fprintf(&b, "## Experiment 2: Fixed vs Supply-Demand Dynamic Pricing Peak-Shaving\n\n")
	fmt.Fprintf(&b, "- **Peak Window**: epochs %d..%d | **Signed Dynamic Quote Updates**: %d\n",
		e2.PeakStartEpoch, e2.PeakEndEpoch, e2.QuoteUpdatesSigned)
	fmt.Fprintf(&b, "- **Peak Hotspot Utilization**: fixed=%.4f vs dynamic=%.4f | **Peak Load Gini**: fixed=%.4f vs dynamic=%.4f\n",
		e2.FixedPeakHotspotUtilization, e2.DynamicPeakHotspotUtilization, e2.FixedPeakLoadGini, e2.DynamicPeakLoadGini)
	fmt.Fprintf(&b, "- **Dynamic Price Response**: hotspot %.2f -> %.2f cr/B | cold %.2f -> %.2f cr/B\n\n",
		e2.DynamicHotspotPriceInitial, e2.DynamicHotspotPricePeak, e2.DynamicColdPriceInitial, e2.DynamicColdPriceMin)
	fmt.Fprintf(&b, "| Epoch | Peak | Clients | Fixed Hot Util | Dyn Hot Util | Fixed Gini | Dyn Gini | Dyn Avg Price | Dyn Hot Price | Dyn Cold Price |\n")
	fmt.Fprintf(&b, "|---:|:---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, r := range e2.Epochs {
		pk := ""
		if r.IsPeak {
			pk = "YES"
		}
		fmt.Fprintf(&b, "| %d | %s | %d | %.4f | %.4f | %.4f | %.4f | %.2f | %.2f | %.2f |\n",
			r.Epoch, pk, r.ActiveClients, r.FixedHotspotUtilization, r.DynamicHotspotUtilization,
			r.FixedLoadGini, r.DynamicLoadGini, r.DynamicAvgPrice, r.DynamicHotspotAvgPrice, r.DynamicColdAvgPrice)
	}
	fmt.Fprintf(&b, "\n")

	// Experiment 3
	e3 := s.Exp3Failover
	fmt.Fprintf(&b, "## Experiment 3: Hysteresis vs Naive Failover & Hard-Fault Recovery\n\n")
	fmt.Fprintf(&b, "| Mode | Total Switches | Transient Flaps | Hard-Fault Switches | Soft Switches | Wasted Vouchers | Hard Recovery (ms) | Backup Hit Rate | Retired Preserved | Cooldown Suppressed |\n")
	fmt.Fprintf(&b, "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, c := range []FailoverControllerSummary{e3.Naive, e3.Hysteresis} {
		fmt.Fprintf(&b, "| `%s` | %d | %d | %d | %d | %d | %d | %.1f%% | %d | %d |\n",
			c.Mode, c.TotalSwitches, c.TransientSwitches, c.HardFaultSwitches, c.SoftDegradationSwitches,
			c.WastedVouchers, c.HardFaultRecoveryMs, c.BackupHitRate*100, c.RetiredCircuitsPreserved, c.CooldownSuppressed)
	}
	fmt.Fprintf(&b, "\n")

	// Experiment 4
	e4 := s.Exp4Reputation
	fmt.Fprintf(&b, "## Experiment 4: Degraded Relay Reputation Decay & Economic Disincentive\n\n")
	fmt.Fprintf(&b, "- **Degraded Relays**: %d | **Score**: %.2f -> %.2f (healthy final: %.2f) | **First WATCH**: epoch %d | **All RESTRICTED**: epoch %d | **Total SLASHED**: %d | **Verified Evidence Packs**: %d\n\n",
		e4.DegradedRelayCount, e4.DegradedInitialAvgScore, e4.DegradedFinalAvgScore, e4.HealthyFinalAvgScore,
		e4.FirstWatchEpoch, e4.FirstAllRestrictedEpoch, e4.TotalSlashedCount, e4.EvidencePacksVerified)
	fmt.Fprintf(&b, "| Epoch | Healthy Score | Degraded Score | Deg N/W/R | Slashed | Healthy Assign | Degraded Assign | Degraded Revenue (cr) | Packs Verified |\n")
	fmt.Fprintf(&b, "|---:|---:|---:|:---:|---:|---:|---:|---:|---:|\n")
	for _, r := range e4.Epochs {
		fmt.Fprintf(&b, "| %d | %.2f | %.2f | %d/%d/%d | %d | %d | %d | %d | %d |\n",
			r.Epoch, r.HealthyAvgScore, r.DegradedAvgScore,
			r.DegradedNormal, r.DegradedWatch, r.DegradedRestricted,
			r.SlashedCount, r.HealthyAssignments, r.DegradedAssignments,
			r.DegradedRevenueCredits, r.EvidencePacksVerified)
	}
	fmt.Fprintf(&b, "\n")

	fmt.Fprintf(&b, "## Honest Trust Boundaries\n\n")
	for _, note := range s.TrustBoundaries {
		fmt.Fprintf(&b, "- %s\n", note)
	}
	return b.String()
}

func round2(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return math.Round(v*100) / 100
}

func round4(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return math.Round(v*10000) / 10000
}
