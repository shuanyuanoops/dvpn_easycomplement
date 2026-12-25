// Package marketui provides the role-isolated Bandwidth Market and Smart
// Routing console backend and HTTP handlers mounted in dvpn-lab.
//
// Architectural invariants:
//   - Decoupled from supervisor/TUN runtime processes (pure in-memory sandbox
//     backed by the real market, torpath, qosroute, and reputation engines).
//   - Zero background goroutines in NewDefaultService().
//   - Lock-free read-only GET hot path via atomic.Pointer[MarketSnapshot]
//     (0 RPCs, 0 disk I/O, 0 mutex locks, 0 rebuilds on GET /api/market/state).
//   - Zero secret material in any JSON DTO or HTTP response.
package marketui

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/lab/events"
	"dvpn-sim/internal/market"
	"dvpn-sim/internal/qosroute"
	"dvpn-sim/internal/reputation"
	"dvpn-sim/internal/runtimeview"
	"dvpn-sim/internal/torpath"
)

const (
	snapshotFormat        = "dvpn-sim/market-ui-snapshot/v1"
	defaultVoucherDenom   = uint64(2_000_000)
	defaultCellSize       = uint64(1200)
	defaultMinGrantBytes  = uint64(12_000)
	defaultMaxRelayBytes  = uint64(500_000_000)
	defaultTargetFwdBytes = uint64(512 * 1024)
	defaultTargetRevBytes = uint64(1024 * 1024)
	maxEventLogEntries    = 64

	benchRelayCount      = 18
	benchClientCount     = 60
	benchASCount         = 6
	benchMaxPathBiPrice  = uint64(36)
	benchMaxTotalCredits = uint64(40_000_000)
)

var allStrategies = []torpath.RoutingStrategy{
	torpath.Random,
	torpath.LowLatency,
	torpath.LowCost,
	torpath.LoadBalanced,
	torpath.HighStability,
	torpath.Balanced,
}

var defaultTrustBoundaries = []string{
	"Isolated in-memory 8-relay / 6-AS sandbox using real market, torpath, qosroute, and reputation engines.",
	"Uses non-monetary virtual test credits only; no real ETH, ERC-20, or mainnet custody.",
	"No claim of cryptographic proof of public Internet delivery; reputation uses conservative Wilson windows.",
	"Automatic SLASHED is permanently disabled (MaxSlashBps=0); transitions only move across NORMAL / WATCH / RESTRICTED.",
	"Failover protects new/rebuilt circuits via disjoint backup paths while preserving retired circuits for settlement and refund.",
}

// -----------------------------------------------------------------------------
// Public Read-Only Snapshot DTOs (strictly free of forbidden secret JSON keys)
// -----------------------------------------------------------------------------

// MarketSnapshot is an immutable snapshot published via atomic.Pointer for
// zero-lock, zero-RPC, zero-rebuild GET /api/market/state reads.
type MarketSnapshot struct {
	Format          string               `json:"format"`
	Scope           string               `json:"scope"`
	Mode            string               `json:"mode"`
	Epoch           uint64               `json:"epoch"`
	SimTime         time.Time            `json:"sim_time"`
	UpdatedAt       time.Time            `json:"updated_at"`
	ClockOffsetSec  int64                `json:"clock_offset_sec"`
	Version         uint64               `json:"version"`
	TrustBoundaries []string             `json:"trust_boundaries"`
	Routing         RoutingConfigView    `json:"routing"`
	ActiveCircuitID string               `json:"active_circuit_id"`
	PrimaryRoute    *RouteSelectionView  `json:"primary_route,omitempty"`
	BackupRoute     *RouteSelectionView  `json:"backup_route,omitempty"`
	BackupNote      string               `json:"backup_note,omitempty"`
	BudgetEstimate  *BudgetEstimateView  `json:"budget_estimate,omitempty"`
	Summary         SandboxSummaryView   `json:"summary"`
	Relays          []RelayMarketView    `json:"relays"`
	Failover        FailoverStatsView    `json:"failover"`
	Benchmark       BenchmarkSummaryView `json:"benchmark"`
	EventLog        []MarketLogEntry     `json:"event_log"`
}

// RoutingConfigView summarizes active user selection preferences and weights.
type RoutingConfigView struct {
	Strategy            string           `json:"strategy"`
	AvailableStrategies []string         `json:"available_strategies"`
	RequiredTier        string           `json:"required_tier"`
	AvailableTiers      []string         `json:"available_tiers"`
	MaxPathPricePerByte uint64           `json:"max_path_price_per_byte"`
	PayExitForward      bool             `json:"pay_exit_forward"`
	VoucherDenomination uint64           `json:"voucher_denomination"`
	TargetForwardBytes  uint64           `json:"target_forward_bytes"`
	TargetReverseBytes  uint64           `json:"target_reverse_bytes"`
	Weights             ScoreWeightsView `json:"weights"`
}

// ScoreWeightsView exposes the 4 normalized scoring weights or per-factor costs.
type ScoreWeightsView struct {
	Latency float64 `json:"latency"`
	Cost    float64 `json:"cost"`
	Load    float64 `json:"load"`
	Risk    float64 `json:"risk"`
}

// RouteHopView describes one hop in the primary or disjoint backup route.
type RouteHopView struct {
	Position        int     `json:"position"`
	Role            string  `json:"role"`
	RelayID         string  `json:"relay_id"`
	AS              string  `json:"as"`
	Tier            string  `json:"tier"`
	Status          string  `json:"status"`
	PricePerByte    uint64  `json:"price_per_byte"`
	RTTMs           float64 `json:"rtt_ms"`
	JitterMs        float64 `json:"jitter_ms"`
	LossRate        float64 `json:"loss_rate"`
	LoadRatio       float64 `json:"load_ratio"`
	ReputationScore float64 `json:"reputation_score"`
	NodePubShort    string  `json:"node_pub_short"`
}

// RouteSelectionView contains one selected 3-hop route and its 4-factor breakdown.
type RouteSelectionView struct {
	RouteID          string           `json:"route_id"`
	Hops             []RouteHopView   `json:"hops"`
	RawLatencyMs     float64          `json:"raw_latency_ms"`
	RawBiPrice       uint64           `json:"raw_bi_price"`
	RawLoad          float64          `json:"raw_load"`
	RawRisk          float64          `json:"raw_risk"`
	Normalized       ScoreWeightsView `json:"normalized"`
	CompositeScore   float64          `json:"composite_score"`
	DisjointFromMain bool             `json:"disjoint_from_main,omitempty"`
}

// BudgetEstimateView mirrors market.QuoteEstimate for the selected primary path.
type BudgetEstimateView struct {
	WithinBudget           bool   `json:"within_budget"`
	ForwardPricePerByte    uint64 `json:"forward_price_per_byte"`
	ReversePricePerByte    uint64 `json:"reverse_price_per_byte"`
	PathPricePerByte       uint64 `json:"path_price_per_byte"`
	ForwardWireBytes       uint64 `json:"forward_wire_bytes"`
	ReverseWireBytes       uint64 `json:"reverse_wire_bytes"`
	RoundBytes             uint64 `json:"round_bytes"`
	InitialVouchers        uint64 `json:"initial_vouchers"`
	RequiredVouchers       uint64 `json:"required_vouchers"`
	EstimatedFeeCredits    uint64 `json:"estimated_fee_credits"`
	RequiredVoucherCredits uint64 `json:"required_voucher_credits"`
	EstimatedRefundCredits uint64 `json:"estimated_refund_credits"`
	ErrorMessage           string `json:"error_message,omitempty"`
}

// SandboxSummaryView reports aggregate counts across the 8-relay sandbox.
type SandboxSummaryView struct {
	TotalRelays     int     `json:"total_relays"`
	ASCount         int     `json:"as_count"`
	OnlineRelays    int     `json:"online_relays"`
	NormalCount     int     `json:"normal_count"`
	WatchCount      int     `json:"watch_count"`
	RestrictedCount int     `json:"restricted_count"`
	SlashedCount    int     `json:"slashed_count"`
	AvgPricePerByte float64 `json:"avg_price_per_byte"`
	AvgReputation   float64 `json:"avg_reputation"`
}

// RelayMarketView is the sanitized public view of one sandbox relay.
type RelayMarketView struct {
	RelayID              string  `json:"relay_id"`
	AS                   string  `json:"as"`
	Tier                 string  `json:"tier"`
	OperatorAddr         string  `json:"operator_addr"`
	NodePubShort         string  `json:"node_pub_short"`
	X25519PubShort       string  `json:"x25519_pub_short"`
	VirtualStake         uint64  `json:"virtual_stake"`
	MaxPaths             int     `json:"max_paths"`
	MaxBytes             uint64  `json:"max_bytes"`
	PricePerByte         uint64  `json:"price_per_byte"`
	BasePricePerByte     uint64  `json:"base_price_per_byte"`
	TierMinPrice         uint64  `json:"tier_min_price"`
	TierMaxPrice         uint64  `json:"tier_max_price"`
	QuoteNonce           uint64  `json:"quote_nonce"`
	QuoteHashShort       string  `json:"quote_hash_short"`
	QuoteValidUntil      int64   `json:"quote_valid_until"`
	Online               bool    `json:"online"`
	Faulted              bool    `json:"faulted"`
	Status               string  `json:"status"`
	ReputationScore      float64 `json:"reputation_score"`
	ConsecutiveAnomalies int     `json:"consecutive_anomalies"`
	RTTMs                float64 `json:"rtt_ms"`
	JitterMs             float64 `json:"jitter_ms"`
	LossRate             float64 `json:"loss_rate"`
	LoadRatio            float64 `json:"load_ratio"`
	RouteMembership      string  `json:"route_membership"`
	LastEvidenceHash     string  `json:"last_evidence_hash,omitempty"`
}

// FailoverStatsView summarizes hysteresis policy and failover history.
type FailoverStatsView struct {
	PolicyHardFailThreshold    int                      `json:"policy_hard_fail_threshold"`
	PolicyMinImprovementRatio  float64                  `json:"policy_min_improvement_ratio"`
	PolicyConfirmWindows       int                      `json:"policy_confirm_windows"`
	PolicyCooldownSeconds      int                      `json:"policy_cooldown_seconds"`
	PolicyMaxSwitchesPerWindow int                      `json:"policy_max_switches_per_window"`
	TotalFailovers             int                      `json:"total_failovers"`
	HardFaultFailovers         int                      `json:"hard_fault_failovers"`
	SoftFailovers              int                      `json:"soft_failovers"`
	SuppressedCount            int                      `json:"suppressed_count"`
	RetiredCircuitsPreserved   int                      `json:"retired_circuits_preserved"`
	EvidencePacksVerified      int                      `json:"evidence_packs_verified"`
	Events                     []qosroute.FailoverEvent `json:"events"`
}

// BenchmarkStrategyRow is one row in the lightweight 6-strategy comparison table.
type BenchmarkStrategyRow struct {
	Strategy               string  `json:"strategy"`
	AvgLatencyMs           float64 `json:"avg_latency_ms"`
	AvgBiPricePerByte      float64 `json:"avg_bi_price_per_byte"`
	LoadGini               float64 `json:"load_gini"`
	MaxToMeanRatio         float64 `json:"max_to_mean_ratio"`
	MaxNodeUtilization     float64 `json:"max_node_utilization"`
	AvgRisk                float64 `json:"avg_risk"`
	BudgetSatisfactionRate float64 `json:"budget_satisfaction_rate"`
	EstimatedAvgFeeCredits float64 `json:"estimated_avg_fee_credits"`
	HardConstraintsPassed  bool    `json:"hard_constraints_passed"`
}

// BenchmarkSummaryView holds the latest 18-relay × 60-client benchmark table.
type BenchmarkSummaryView struct {
	RunCount    int                    `json:"run_count"`
	RelayCount  int                    `json:"relay_count"`
	ClientCount int                    `json:"client_count"`
	ASCount     int                    `json:"as_count"`
	DurationMs  int64                  `json:"duration_ms"`
	UpdatedAt   time.Time              `json:"updated_at"`
	Rows        []BenchmarkStrategyRow `json:"rows"`
}

// MarketLogEntry is a bounded sanitized operator/sandbox activity entry.
type MarketLogEntry struct {
	Seq       uint64    `json:"seq"`
	SimTime   time.Time `json:"sim_time"`
	Kind      string    `json:"kind"`
	RelayID   string    `json:"relay_id,omitempty"`
	CircuitID string    `json:"circuit_id,omitempty"`
	Summary   string    `json:"summary"`
}

// -----------------------------------------------------------------------------
// Mutation Request / Response DTOs
// -----------------------------------------------------------------------------

// StrategyRequest configures routing preference, tier floor, and budget cap.
type StrategyRequest struct {
	Strategy            string `json:"strategy"`
	RequiredTier        string `json:"required_tier"`
	MaxPathPricePerByte uint64 `json:"max_path_price_per_byte"`
	PayExitForward      *bool  `json:"pay_exit_forward,omitempty"`
}

// StrategyResponse returns the newly published snapshot after a strategy update.
type StrategyResponse struct {
	OK       bool            `json:"ok"`
	Snapshot *MarketSnapshot `json:"snapshot"`
}

// QuoteRequest triggers either a manual TierBand-validated quote or a dynamic
// PricingEngine.Next supply/demand quote update for one sandbox relay.
type QuoteRequest struct {
	RelayID      string   `json:"relay_id"`
	Mode         string   `json:"mode"` // "manual" | "dynamic"
	PricePerByte uint64   `json:"price_per_byte,omitempty"`
	LoadRatio    *float64 `json:"load_ratio,omitempty"`
}

// QuoteResponse returns quote update details and the refreshed snapshot.
type QuoteResponse struct {
	OK         bool            `json:"ok"`
	RelayID    string          `json:"relay_id"`
	Mode       string          `json:"mode"`
	OldPrice   uint64          `json:"old_price"`
	NewPrice   uint64          `json:"new_price"`
	QuoteNonce uint64          `json:"quote_nonce"`
	QuoteHash  string          `json:"quote_hash"`
	Snapshot   *MarketSnapshot `json:"snapshot"`
}

// SimulateFaultRequest injects jitter, high_loss, outage, or recovery on a relay.
type SimulateFaultRequest struct {
	RelayID string `json:"relay_id"`
	Action  string `json:"action"` // "jitter" | "high_loss" | "outage" | "recover"
}

// SimulateFaultResponse reports the transition, failover, or hysteresis outcome.
type SimulateFaultResponse struct {
	OK                   bool            `json:"ok"`
	RelayID              string          `json:"relay_id"`
	Action               string          `json:"action"`
	StatusBefore         string          `json:"status_before"`
	StatusAfter          string          `json:"status_after"`
	FailoverTriggered    bool            `json:"failover_triggered"`
	HysteresisSuppressed bool            `json:"hysteresis_suppressed"`
	EvidencePackHash     string          `json:"evidence_pack_hash,omitempty"`
	Detail               string          `json:"detail"`
	Snapshot             *MarketSnapshot `json:"snapshot"`
}

// BenchmarkRequest optionally selects pay_exit_forward for the 6-strategy run.
type BenchmarkRequest struct {
	PayExitForward *bool `json:"pay_exit_forward,omitempty"`
}

// BenchmarkResponse returns the fresh benchmark table and published snapshot.
type BenchmarkResponse struct {
	OK        bool                 `json:"ok"`
	Benchmark BenchmarkSummaryView `json:"benchmark"`
	Snapshot  *MarketSnapshot      `json:"snapshot"`
}

// -----------------------------------------------------------------------------
// Sandbox Internal State & Real Engine Adapters
// -----------------------------------------------------------------------------

type sandboxRelay struct {
	id           string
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
	quoteNonce   uint64
	signedQuote  market.SignedServiceQuote
	pricing      *market.PricingEngine
	scorer       *reputation.QoSScorer
	windowSeq    uint64
	verdicts     []reputation.WindowVerdict
	endpoint     market.Endpoint
	nominalRTT   float64
	nominalJit   float64
	nominalLoss  float64
	nominalLoad  float64
	rttMs        float64
	jitterMs     float64
	lossRate     float64
	loadRatio    float64
	faulted      bool
	lastEvHash   string
	meterConfirm uint64
	meterRefused uint64
}

type sandboxCircuit struct {
	id      string
	routeID string
	hops    [3]string
	drained atomic.Bool
	closed  atomic.Bool
}

func (c *sandboxCircuit) ID() string  { return c.id }
func (c *sandboxCircuit) BeginDrain() { c.drained.Store(true) }
func (c *sandboxCircuit) CloseAndPreserve(context.Context) error {
	c.drained.Store(true)
	c.closed.Store(true)
	return nil
}

type sandboxDialer struct {
	nextID   atomic.Uint64
	validate func(ctx context.Context, r qosroute.Route) error
}

func (d *sandboxDialer) Dial(ctx context.Context, r qosroute.Route) (qosroute.Circuit, error) {
	if d.validate != nil {
		if err := d.validate(ctx, r); err != nil {
			return nil, err
		}
	}
	n := d.nextID.Add(1)
	return &sandboxCircuit{
		id:      fmt.Sprintf("circ-%d", n),
		routeID: r.ID,
		hops:    r.Hops,
	}, nil
}

type sandboxRefresher struct {
	fn func(excluded []string) ([]qosroute.Route, error)
}

func (r *sandboxRefresher) RefreshPool(_ context.Context, excluded []string) ([]qosroute.Route, error) {
	if r.fn == nil {
		return nil, qosroute.ErrNoBackup
	}
	return r.fn(excluded)
}

// Service owns the isolated 8-relay / 6-AS market & routing sandbox.
// All mutations serialize under mu and atomically swap snap; GET reads only
// perform s.snap.Load() with zero locks, zero RPCs, and zero rebuilds.
type Service struct {
	snap     atomic.Pointer[MarketSnapshot]
	rebuilds atomic.Uint64

	clockOffsetNano atomic.Int64
	lastNowNano     atomic.Int64

	mu sync.Mutex

	bus     *events.Bus
	runIDFn func() string

	epoch       uint64
	adminAddr   escrow.EVMAddress
	auditorPriv ed25519.PrivateKey
	auditorPub  ed25519.PublicKey
	clientPub   []byte
	secretSeeds []string

	backend   *market.LocalMarketBackend
	govSyncer *reputation.GovernanceSyncer
	relays    []*sandboxRelay
	byID      map[string]*sandboxRelay
	byX25519  map[string]*sandboxRelay

	strategy            torpath.RoutingStrategy
	requiredTier        string
	maxPathPricePerByte uint64
	payExitForward      bool

	routeSeq     uint64
	probeRound   uint64
	dialer       *sandboxDialer
	failover     *qosroute.FailoverController
	hysteresis   *qosroute.Hysteresis
	primaryRoute *RouteSelectionView
	backupRoute  *RouteSelectionView
	backupNote   string

	historicalFailovers []qosroute.FailoverEvent
	historicalRetired   int
	suppressedCount     int
	evidenceVerified    int

	benchmark BenchmarkSummaryView
	logSeq    uint64
	eventLog  []MarketLogEntry
}

type relaySeedSpec struct {
	id        string
	as        string
	tier      string
	basePrice uint64
	stake     uint64
	maxPaths  int
	rttMs     float64
	jitterMs  float64
	lossRate  float64
	loadRatio float64
}

var defaultSandboxSpecs = []relaySeedSpec{
	{id: "relay-1", as: "AS1", tier: market.TierHighAssurance, basePrice: 6, stake: 5000, maxPaths: 20, rttMs: 18, jitterMs: 2.0, lossRate: 0.002, loadRatio: 0.28},
	{id: "relay-2", as: "AS2", tier: market.TierHighAssurance, basePrice: 7, stake: 4800, maxPaths: 18, rttMs: 22, jitterMs: 2.5, lossRate: 0.003, loadRatio: 0.55},
	{id: "relay-3", as: "AS3", tier: market.TierHighAssurance, basePrice: 5, stake: 4500, maxPaths: 22, rttMs: 26, jitterMs: 3.0, lossRate: 0.003, loadRatio: 0.20},
	{id: "relay-4", as: "AS4", tier: market.TierStandard, basePrice: 3, stake: 3200, maxPaths: 24, rttMs: 42, jitterMs: 4.5, lossRate: 0.006, loadRatio: 0.18},
	{id: "relay-5", as: "AS5", tier: market.TierStandard, basePrice: 4, stake: 3000, maxPaths: 20, rttMs: 35, jitterMs: 4.0, lossRate: 0.008, loadRatio: 0.78},
	{id: "relay-6", as: "AS6", tier: market.TierStandard, basePrice: 2, stake: 2800, maxPaths: 26, rttMs: 58, jitterMs: 6.0, lossRate: 0.010, loadRatio: 0.22},
	{id: "relay-7", as: "AS1", tier: market.TierBasic, basePrice: 1, stake: 1600, maxPaths: 28, rttMs: 95, jitterMs: 11.0, lossRate: 0.018, loadRatio: 0.15},
	{id: "relay-8", as: "AS2", tier: market.TierBasic, basePrice: 2, stake: 1500, maxPaths: 24, rttMs: 78, jitterMs: 8.5, lossRate: 0.015, loadRatio: 0.30},
}

// NewDefaultService constructs a deterministic 8-relay / 6-AS market and
// routing sandbox backed by real market, reputation, qosroute, and torpath
// engines. It spawns ZERO background goroutines.
func NewDefaultService() (*Service, error) {
	return NewDefaultServiceWithBus(nil, nil)
}

// NewDefaultServiceWithBus constructs the default sandbox service wired to an
// optional event bus and run ID provider. Spawns ZERO background goroutines.
func NewDefaultServiceWithBus(bus *events.Bus, runIDFn func() string) (*Service, error) {
	s := &Service{
		bus:            bus,
		runIDFn:        runIDFn,
		epoch:          1,
		govSyncer:      new(reputation.GovernanceSyncer),
		byID:           make(map[string]*sandboxRelay, len(defaultSandboxSpecs)),
		byX25519:       make(map[string]*sandboxRelay, len(defaultSandboxSpecs)),
		strategy:       torpath.Balanced,
		requiredTier:   market.TierBasic,
		payExitForward: true,
		dialer:         &sandboxDialer{},
	}
	s.dialer.validate = s.validateRouteForDialLocked
	s.lastNowNano.Store(time.Now().UTC().UnixNano())

	s.adminAddr = deriveAddr("dvpn-sim/marketui/admin")
	audSeed := sha256.Sum256([]byte("dvpn-sim/marketui/auditor-ed25519"))
	s.auditorPriv = ed25519.NewKeyFromSeed(audSeed[:])
	s.auditorPub = s.auditorPriv.Public().(ed25519.PublicKey)
	s.secretSeeds = append(s.secretSeeds, hex.EncodeToString(audSeed[:]), hex.EncodeToString(s.auditorPriv))

	cliKey := sha256.Sum256([]byte("dvpn-sim/marketui/client-pub"))
	s.clientPub = bytes.Clone(cliKey[:])

	var err error
	s.backend, err = market.OpenLocalMarketBackend("", s.adminAddr, 1000, market.Options{
		Bands: market.DefaultTierBands(),
		NowFn: s.now,
	})
	if err != nil {
		return nil, fmt.Errorf("marketui: open local backend: %w", err)
	}

	s.hysteresis, err = qosroute.NewHysteresis(qosroute.DefaultPolicy())
	if err != nil {
		return nil, fmt.Errorf("marketui: init hysteresis: %w", err)
	}

	ctx := context.Background()
	now := s.now()
	for i, spec := range defaultSandboxSpecs {
		seed := sha256.Sum256([]byte("dvpn-sim/marketui/relay-ed25519/" + spec.id))
		priv := ed25519.NewKeyFromSeed(seed[:])
		pub := priv.Public().(ed25519.PublicKey)
		var nodePub [32]byte
		copy(nodePub[:], pub)
		x25519Pub := sha256.Sum256([]byte("dvpn-sim/marketui/relay-x25519/" + spec.id))
		opAddr := deriveAddr("dvpn-sim/marketui/operator/" + spec.id)

		s.secretSeeds = append(s.secretSeeds, hex.EncodeToString(seed[:]), hex.EncodeToString(priv))

		reg := market.RelayRegistration{
			NodePub:      nodePub,
			X25519Pub:    x25519Pub,
			ASIDHash:     market.ASIDHash(spec.as),
			Tier:         spec.tier,
			VirtualStake: spec.stake,
			MaxPaths:     uint64(spec.maxPaths),
			MaxBytes:     defaultMaxRelayBytes,
		}
		opBackend := s.backend.AsAccount(opAddr)
		if err := opBackend.RegisterRelay(ctx, reg); err != nil {
			return nil, fmt.Errorf("marketui: register %s: %w", spec.id, err)
		}

		q := market.ServiceQuote{
			Format:        market.ServiceQuoteFormat,
			Epoch:         s.epoch,
			NodePub:       bytes.Clone(nodePub[:]),
			OperatorAddr:  opAddr.Hex(),
			Tier:          spec.tier,
			PricePerByte:  spec.basePrice,
			MinGrantBytes: defaultMinGrantBytes,
			MaxBytes:      defaultMaxRelayBytes,
			MaxPaths:      spec.maxPaths,
			ValidFrom:     now.Add(-60 * time.Second).Unix(),
			ValidUntil:    now.Add(7 * 24 * time.Hour).Unix(),
			Nonce:         1,
		}
		signed, err := market.SignServiceQuote(q, priv)
		if err != nil {
			return nil, fmt.Errorf("marketui: sign quote %s: %w", spec.id, err)
		}
		if err := opBackend.UpdateQuote(ctx, signed); err != nil {
			return nil, fmt.Errorf("marketui: anchor quote %s: %w", spec.id, err)
		}
		if err := opBackend.SetRelayOnline(ctx, nodePub, true); err != nil {
			return nil, fmt.Errorf("marketui: set online %s: %w", spec.id, err)
		}

		policy := market.DefaultPricingPolicy(spec.tier, spec.basePrice)
		pe, err := market.NewPricingEngine(policy, s.now)
		if err != nil {
			return nil, fmt.Errorf("marketui: pricing engine %s: %w", spec.id, err)
		}

		qosCfg, err := reputation.DefaultQoSConfig(reputation.Tier(spec.tier))
		if err != nil {
			return nil, fmt.Errorf("marketui: qos config %s: %w", spec.id, err)
		}
		qosCfg.NowFn = s.now
		scorer, err := reputation.NewQoSScorer(qosCfg)
		if err != nil {
			return nil, fmt.Errorf("marketui: qos scorer %s: %w", spec.id, err)
		}
		if _, err := scorer.Observe(reputation.SessionQuality{
			RTTMs:        spec.rttMs,
			LossRate:     spec.lossRate,
			Availability: 0.996,
			Fulfillment:  0.995,
		}, 0.85); err != nil {
			return nil, fmt.Errorf("marketui: initial observe %s: %w", spec.id, err)
		}

		r := &sandboxRelay{
			id:           spec.id,
			as:           spec.as,
			tier:         spec.tier,
			operator:     opAddr,
			nodePriv:     priv,
			nodePub:      nodePub,
			x25519Pub:    x25519Pub,
			x25519Hex:    hex.EncodeToString(x25519Pub[:]),
			stake:        spec.stake,
			basePrice:    spec.basePrice,
			maxPaths:     spec.maxPaths,
			maxBytes:     defaultMaxRelayBytes,
			quoteNonce:   1,
			signedQuote:  signed,
			pricing:      pe,
			scorer:       scorer,
			endpoint:     market.Endpoint{Addr: fmt.Sprintf("127.0.0.1:%d", 19101+i), Gateway: fmt.Sprintf("gw-%s", spec.as), AS: spec.as},
			nominalRTT:   spec.rttMs,
			nominalJit:   spec.jitterMs,
			nominalLoss:  spec.lossRate,
			nominalLoad:  spec.loadRatio,
			rttMs:        spec.rttMs,
			jitterMs:     spec.jitterMs,
			lossRate:     spec.lossRate,
			loadRatio:    spec.loadRatio,
			meterConfirm: 120,
		}
		s.relays = append(s.relays, r)
		s.byID[r.id] = r
		s.byX25519[r.x25519Hex] = r
	}

	if err := s.refreshBackendLocked(ctx); err != nil {
		return nil, fmt.Errorf("marketui: initial refresh: %w", err)
	}
	for _, r := range s.relays {
		offer, ok := s.backend.LookupVerifiedOffer(r.nodePub, s.now())
		if !ok {
			return nil, fmt.Errorf("marketui: missing verified offer for %s", r.id)
		}
		if err := r.pricing.Activate(offer); err != nil {
			return nil, fmt.Errorf("marketui: activate quote %s: %w", r.id, err)
		}
	}

	if err := s.recomputeRoutesAndSyncControllerLocked(ctx, true); err != nil {
		return nil, fmt.Errorf("marketui: initial route build: %w", err)
	}

	bench, err := runLightweightBenchmark(s.payExitForward, 1)
	if err != nil {
		return nil, fmt.Errorf("marketui: initial benchmark: %w", err)
	}
	s.benchmark = bench

	s.appendLogLocked("strategy", "", s.activeCircuitIDLocked(), "Initialized 8-relay / 6-AS market sandbox with balanced multi-objective routing")
	s.publishSnapshotLocked()
	return s, nil
}

// SetEventBus attaches or updates the event bus used to emit ScopeMarket events.
func (s *Service) SetEventBus(bus *events.Bus, runIDFn func() string) {
	s.mu.Lock()
	s.bus = bus
	s.runIDFn = runIDFn
	s.mu.Unlock()
}

// Snapshot returns the latest immutable MarketSnapshot using a single lock-free
// atomic pointer load (0 RPCs, 0 disk reads, 0 mutex locks, 0 rebuilds).
func (s *Service) Snapshot() *MarketSnapshot {
	return s.snap.Load()
}

// RebuildCount returns how many times a new snapshot was built and published.
// Used by hot-path tests to assert GET /api/market/state triggers 0 rebuilds.
func (s *Service) RebuildCount() uint64 {
	return s.rebuilds.Load()
}

// secretSeedsForAudit returns all sandbox Ed25519 seed/key hex strings so
// unit tests can prove zero secret leakage across every HTTP endpoint.
func (s *Service) secretSeedsForAudit() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.secretSeeds)
}

func (s *Service) now() time.Time {
	cand := time.Now().UTC().UnixNano() + s.clockOffsetNano.Load()
	for {
		prev := s.lastNowNano.Load()
		if cand < prev {
			return time.Unix(0, prev).UTC()
		}
		if s.lastNowNano.CompareAndSwap(prev, cand) {
			return time.Unix(0, cand).UTC()
		}
	}
}

func (s *Service) advanceClockLocked(d time.Duration) time.Time {
	if d > 0 {
		s.clockOffsetNano.Add(d.Nanoseconds())
	}
	return s.now()
}

func (s *Service) runIDLocked() string {
	if s.runIDFn != nil {
		if id := strings.TrimSpace(s.runIDFn()); id != "" {
			return id
		}
	}
	return "market-sandbox"
}

func (s *Service) emitMarketEvent(bus *events.Bus, runID, action string, snap *MarketSnapshot) {
	if bus == nil || snap == nil {
		return
	}
	bus.Publish(runID, runtimeview.EventMarketStateChanged, runtimeview.ScopeMarket, "market-ui", map[string]any{
		"action":            action,
		"version":           snap.Version,
		"strategy":          snap.Routing.Strategy,
		"active_circuit_id": snap.ActiveCircuitID,
		"total_failovers":   snap.Failover.TotalFailovers,
		"suppressed_count":  snap.Failover.SuppressedCount,
	})
}

// -----------------------------------------------------------------------------
// Four State-Mutating Sandbox Operations
// -----------------------------------------------------------------------------

// UpdateStrategy updates routing strategy, required tier, budget cap, and
// PayExitForward mode, then recomputes primary + disjoint backup routes and
// publishes a new immutable snapshot.
func (s *Service) UpdateStrategy(ctx context.Context, req StrategyRequest) (*StrategyResponse, error) {
	strat := torpath.RoutingStrategy(strings.TrimSpace(req.Strategy))
	if strat == "" {
		strat = torpath.Balanced
	}
	if !isAllowedStrategy(strat) {
		return nil, fmt.Errorf("unsupported strategy %q", req.Strategy)
	}
	tier := strings.TrimSpace(strings.ToLower(req.RequiredTier))
	if tier == "" {
		tier = market.TierBasic
	}
	if torpath.TierRank(tier) < 0 {
		return nil, fmt.Errorf("unsupported required_tier %q", req.RequiredTier)
	}

	s.mu.Lock()
	prevStrat := s.strategy
	prevTier := s.requiredTier
	prevMax := s.maxPathPricePerByte
	prevPayExit := s.payExitForward

	s.strategy = strat
	s.requiredTier = tier
	s.maxPathPricePerByte = req.MaxPathPricePerByte
	if req.PayExitForward != nil {
		s.payExitForward = *req.PayExitForward
	}

	s.advanceClockLocked(1 * time.Second)
	if err := s.recomputeRoutesAndSyncControllerLocked(ctx, true); err != nil {
		// Roll back cleanly so an impossible budget cap never corrupts state.
		s.strategy = prevStrat
		s.requiredTier = prevTier
		s.maxPathPricePerByte = prevMax
		s.payExitForward = prevPayExit
		s.mu.Unlock()
		return nil, err
	}

	s.appendLogLocked("strategy", "", s.activeCircuitIDLocked(),
		fmt.Sprintf("Strategy=%s tier=%s maxBiPrice=%d payExitFwd=%t -> primary %s",
			s.strategy, s.requiredTier, s.maxPathPricePerByte, s.payExitForward, formatRouteHops(s.primaryRoute)))
	snap := s.publishSnapshotLocked()
	bus, runID := s.bus, s.runIDLocked()
	s.mu.Unlock()

	s.emitMarketEvent(bus, runID, "strategy", snap)
	return &StrategyResponse{OK: true, Snapshot: snap}, nil
}

// UpdateQuote signs and anchors a new SignedServiceQuote for the chosen relay,
// either at an operator-specified manual price (validated inside TierBand) or
// computed by the relay's supply/demand PricingEngine.Next.
func (s *Service) UpdateQuote(ctx context.Context, req QuoteRequest) (*QuoteResponse, error) {
	mode := strings.TrimSpace(strings.ToLower(req.Mode))
	if mode != "manual" && mode != "dynamic" {
		return nil, fmt.Errorf("unsupported quote mode %q (want manual or dynamic)", req.Mode)
	}

	s.mu.Lock()
	r, ok := s.byID[strings.TrimSpace(req.RelayID)]
	if !ok {
		s.mu.Unlock()
		return nil, fmt.Errorf("unknown relay_id %q", req.RelayID)
	}
	if r.faulted || r.scorer.Snapshot().Status == reputation.Restricted {
		s.mu.Unlock()
		return nil, fmt.Errorf("relay %s is offline or RESTRICTED; recover before publishing a new quote", r.id)
	}

	oldPrice := r.signedQuote.Quote.PricePerByte
	var newPrice uint64
	if mode == "manual" {
		band := tierBandFor(r.tier)
		if req.PricePerByte < band.MinPrice || req.PricePerByte > band.MaxPrice {
			s.mu.Unlock()
			return nil, fmt.Errorf("price %d outside %s tier band [%d, %d]", req.PricePerByte, r.tier, band.MinPrice, band.MaxPrice)
		}
		s.advanceClockLocked(2 * time.Second)
		newPrice = req.PricePerByte
	} else {
		load := r.loadRatio
		if req.LoadRatio != nil {
			if math.IsNaN(*req.LoadRatio) || math.IsInf(*req.LoadRatio, 0) || *req.LoadRatio < 0 || *req.LoadRatio > 1 {
				s.mu.Unlock()
				return nil, errors.New("load_ratio must be in [0, 1]")
			}
			load = *req.LoadRatio
			r.loadRatio = load
		}
		// Advance sandbox clock past PricingPolicy.Cooldown (30s).
		s.advanceClockLocked(35 * time.Second)
		sample := market.LoadSample{
			ActivePaths: uint64(math.Round(load * float64(r.maxPaths))),
			MaxPaths:    uint64(r.maxPaths),
			UsedBytes:   uint64(math.Round(load * float64(r.maxBytes))),
			MaxBytes:    r.maxBytes,
		}
		var err error
		newPrice, err = r.pricing.Next(sample)
		if err != nil {
			s.mu.Unlock()
			return nil, fmt.Errorf("pricing engine next: %w", err)
		}
	}

	now := s.now()
	nextNonce := r.quoteNonce + 1
	q := market.ServiceQuote{
		Format:        market.ServiceQuoteFormat,
		Epoch:         s.epoch,
		NodePub:       bytes.Clone(r.nodePub[:]),
		OperatorAddr:  r.operator.Hex(),
		Tier:          r.tier,
		PricePerByte:  newPrice,
		MinGrantBytes: defaultMinGrantBytes,
		MaxBytes:      r.maxBytes,
		MaxPaths:      r.maxPaths,
		ValidFrom:     now.Add(-60 * time.Second).Unix(),
		ValidUntil:    now.Add(7 * 24 * time.Hour).Unix(),
		Nonce:         nextNonce,
	}
	signed, err := market.SignServiceQuote(q, r.nodePriv)
	if err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("sign service quote: %w", err)
	}
	if err := s.backend.AsAccount(r.operator).UpdateQuote(ctx, signed); err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("anchor quote: %w", err)
	}
	prevQuote := r.signedQuote
	prevNonce := r.quoteNonce
	r.signedQuote = signed
	r.quoteNonce = nextNonce

	if err := s.refreshBackendLocked(ctx); err != nil {
		r.signedQuote = prevQuote
		r.quoteNonce = prevNonce
		s.mu.Unlock()
		return nil, fmt.Errorf("refresh directory: %w", err)
	}
	offer, ok := s.backend.LookupVerifiedOffer(r.nodePub, now)
	if !ok {
		s.mu.Unlock()
		return nil, fmt.Errorf("verified offer missing after quote anchor for %s", r.id)
	}
	if err := r.pricing.Activate(offer); err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("activate quote: %w", err)
	}

	// Recompute routes; if a price hike exceeds budget or <3 eligible relays remain,
	// transition cleanly into the degraded PrimaryRoute==nil state and publish snapshot.
	if err := s.recomputeRoutesAndSyncControllerLocked(ctx, false); err != nil {
		s.waitRetiredDrainsLocked()
		if isRouteExhaustedErr(err) {
			s.clearRoutesLocked("No eligible 3-hop route satisfies current health, tier, and budget constraints.")
			s.appendLogLocked("quote", r.id, "",
				fmt.Sprintf("%s quote %s: %d -> %d uCR/B (nonce=%d); degraded: no eligible 3-hop route (%v)", mode, r.id, oldPrice, newPrice, nextNonce, err))
		} else {
			s.mu.Unlock()
			return nil, fmt.Errorf("recompute routes after quote: %w", err)
		}
	} else {
		s.waitRetiredDrainsLocked()
		s.appendLogLocked("quote", r.id, s.activeCircuitIDLocked(),
			fmt.Sprintf("%s quote %s: %d -> %d uCR/B (nonce=%d, load=%.0f%%)", mode, r.id, oldPrice, newPrice, nextNonce, r.loadRatio*100))
	}
	snap := s.publishSnapshotLocked()
	bus, runID := s.bus, s.runIDLocked()
	s.mu.Unlock()

	s.emitMarketEvent(bus, runID, "quote", snap)
	return &QuoteResponse{
		OK:         true,
		RelayID:    r.id,
		Mode:       mode,
		OldPrice:   oldPrice,
		NewPrice:   newPrice,
		QuoteNonce: nextNonce,
		QuoteHash:  shortHex(signed.QuoteHash, 16),
		Snapshot:   snap,
	}, nil
}

// SimulateFault injects jitter (hysteresis suppressed), high_loss (Wilson
// anomaly -> signed QualityAuditEvidencePack -> GovernanceSyncer NORMAL->WATCH->RESTRICTED),
// outage (3 unreachable probe rounds -> HardFault failover preserving retired circuit),
// or recover (ClearFaultedNode + clean recovery windows restoring NORMAL).
func (s *Service) SimulateFault(ctx context.Context, req SimulateFaultRequest) (*SimulateFaultResponse, error) {
	action := strings.TrimSpace(strings.ToLower(req.Action))
	switch action {
	case "jitter", "high_loss", "outage", "recover":
	default:
		return nil, fmt.Errorf("unsupported fault action %q (want jitter, high_loss, outage, or recover)", req.Action)
	}

	s.mu.Lock()
	r, err := s.resolveTargetRelayLocked(req.RelayID)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	statusBefore := string(r.scorer.Snapshot().Status)
	resp := &SimulateFaultResponse{
		OK:           true,
		RelayID:      r.id,
		Action:       action,
		StatusBefore: statusBefore,
	}

	switch action {
	case "jitter":
		if err := s.handleJitterLocked(ctx, r, resp); err != nil {
			s.mu.Unlock()
			return nil, err
		}
	case "high_loss":
		if err := s.handleHighLossLocked(ctx, r, resp); err != nil {
			s.mu.Unlock()
			return nil, err
		}
	case "outage":
		if err := s.handleOutageLocked(ctx, r, resp); err != nil {
			s.mu.Unlock()
			return nil, err
		}
	case "recover":
		if err := s.handleRecoverLocked(ctx, r, resp); err != nil {
			s.mu.Unlock()
			return nil, err
		}
	}

	resp.StatusAfter = string(r.scorer.Snapshot().Status)
	snap := s.publishSnapshotLocked()
	resp.Snapshot = snap
	bus, runID := s.bus, s.runIDLocked()
	s.mu.Unlock()

	s.emitMarketEvent(bus, runID, "simulate-fault:"+action, snap)
	return resp, nil
}

// RunBenchmark executes a deterministic 18-relay × 60-client 6-strategy
// comparison using torpath.BuildMatrixMultiObjective and market.EstimatePath,
// then publishes the refreshed snapshot.
func (s *Service) RunBenchmark(_ context.Context, req BenchmarkRequest) (*BenchmarkResponse, error) {
	s.mu.Lock()
	payExit := s.payExitForward
	if req.PayExitForward != nil {
		payExit = *req.PayExitForward
	}
	nextRun := s.benchmark.RunCount + 1
	s.mu.Unlock()

	bench, err := runLightweightBenchmark(payExit, nextRun)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	s.advanceClockLocked(1 * time.Second)
	s.benchmark = bench
	s.appendLogLocked("benchmark", "", s.activeCircuitIDLocked(),
		fmt.Sprintf("Completed 6-strategy benchmark (%d relays x %d clients, %d ms, all hard constraints passed)",
			bench.RelayCount, bench.ClientCount, bench.DurationMs))
	snap := s.publishSnapshotLocked()
	bus, runID := s.bus, s.runIDLocked()
	s.mu.Unlock()

	s.emitMarketEvent(bus, runID, "benchmark", snap)
	return &BenchmarkResponse{
		OK:        true,
		Benchmark: bench,
		Snapshot:  snap,
	}, nil
}

// -----------------------------------------------------------------------------
// Fault / Recovery Handlers (called under s.mu)
// -----------------------------------------------------------------------------

func (s *Service) handleJitterLocked(ctx context.Context, r *sandboxRelay, resp *SimulateFaultResponse) error {
	if s.failover == nil || s.primaryRoute == nil {
		return errors.New("no active circuit for jitter evaluation (sandbox degraded: recover at least 3 AS-disjoint relays)")
	}
	activeCirc, activeRoute := s.failover.Active()
	if activeCirc == nil {
		return errors.New("no active circuit for jitter evaluation")
	}

	// Evaluate a transient single-window RTT/jitter spike through both
	// qosroute.Hysteresis and qosroute.FailoverController. Because the spike
	// lasts 1 window (< ConfirmWindows=3) and then subsides, hysteresis
	// strictly suppresses unnecessary switching (0 wasted vouchers).
	backupID := "backup-candidate"
	if s.backupRoute != nil && s.backupRoute.RouteID != "" {
		backupID = s.backupRoute.RouteID
	}
	curScore := 0.28
	if s.primaryRoute != nil {
		curScore = clampUnit(s.primaryRoute.CompositeScore)
	}
	bakScore := 0.32
	if s.backupRoute != nil {
		bakScore = clampUnit(s.backupRoute.CompositeScore)
	}
	spikedScore := min(0.95, max(curScore+0.30, bakScore+0.25))

	// Round 1: transient spike.
	t1 := s.advanceClockLocked(10 * time.Second)
	s.probeRound++
	soft1 := s.hysteresis.ObserveSoft(t1, backupID, spikedScore, bakScore)
	spikeSamples := s.buildActiveProbeSamplesLocked(activeRoute, t1, r.x25519Hex, true, 85.0, 22.0)
	ev1, err := s.failover.Step(ctx, qosroute.Observation{
		CircuitID: activeCirc.ID(),
		RoundID:   s.probeRound,
		Samples:   spikeSamples,
		Scores: map[string]float64{
			activeRoute.ID: spikedScore,
			backupID:       bakScore,
		},
	})
	if err != nil {
		return fmt.Errorf("jitter spike step: %w", err)
	}

	// Round 2: transient recovery resets soft streak back to 0.
	t2 := s.advanceClockLocked(10 * time.Second)
	s.probeRound++
	_ = s.hysteresis.ObserveSoft(t2, backupID, curScore, max(curScore, bakScore))
	normalSamples := s.buildActiveProbeSamplesLocked(activeRoute, t2, "", true, 0, 0)
	ev2, err := s.failover.Step(ctx, qosroute.Observation{
		CircuitID: activeCirc.ID(),
		RoundID:   s.probeRound,
		Samples:   normalSamples,
		Scores: map[string]float64{
			activeRoute.ID: curScore,
			backupID:       max(curScore, bakScore),
		},
	})
	if err != nil {
		return fmt.Errorf("jitter recovery step: %w", err)
	}

	if soft1 || ev1 != nil || ev2 != nil {
		return errors.New("unexpected switch during transient single-window jitter")
	}
	// Reflect a small observable jitter bump on the relay without switching.
	r.jitterMs = min(r.nominalJit+12.0, r.jitterMs+4.0)
	s.suppressedCount++
	resp.HysteresisSuppressed = true
	resp.FailoverTriggered = false
	resp.Detail = fmt.Sprintf("Transient jitter spike on %s suppressed by hysteresis (streak 1/%d < ConfirmWindows; 0 vouchers wasted)",
		r.id, qosroute.DefaultPolicy().ConfirmWindows)
	s.appendLogLocked("hysteresis_suppressed", r.id, activeCirc.ID(), resp.Detail)
	return nil
}

func (s *Service) handleHighLossLocked(ctx context.Context, r *sandboxRelay, resp *SimulateFaultResponse) error {
	defer s.waitRetiredDrainsLocked()

	s.advanceClockLocked(10 * time.Second)
	r.lossRate = min(0.38, max(0.24, r.lossRate+0.12))
	r.rttMs = min(450, r.rttMs+38)
	r.jitterMs = min(120, r.jitterMs+14)
	r.meterRefused += 8

	if _, err := r.scorer.Observe(reputation.SessionQuality{
		RTTMs:        r.rttMs,
		LossRate:     r.lossRate,
		Availability: 0.85,
		Fulfillment:  0.82,
	}, 0.90); err != nil {
		return fmt.Errorf("qos observe high_loss: %w", err)
	}

	// Build an anomalous audit window exceeding MinSamples for all tiers (60 >= 50).
	samples := make([]reputation.WindowSample, 60)
	for i := range samples {
		samples[i] = reputation.WindowSample{
			Auditable:  true,
			SevereLoss: i < 22, // 36.7% loss -> Wilson lower bound >> baseline+margin
		}
	}
	r.windowSeq++
	verdict, qosSnap, err := r.scorer.CloseWindowWithID(r.windowSeq, samples)
	if err != nil {
		return fmt.Errorf("close anomaly window: %w", err)
	}
	if qosSnap.Status == reputation.Slashed {
		return errors.New("invariant violation: automatic SLASHED must never occur")
	}
	r.verdicts = append(r.verdicts, verdict)
	if len(r.verdicts) > 8 {
		r.verdicts = r.verdicts[len(r.verdicts)-8:]
	}

	packHash, err := s.sealAndSyncGovernanceLocked(ctx, r, qosSnap)
	if err != nil {
		return err
	}
	resp.EvidencePackHash = shortHex(packHash, 16)

	// Refresh directory so RESTRICTED relays are immediately excluded from routing.
	if err := s.refreshBackendLocked(ctx); err != nil {
		return fmt.Errorf("refresh after governance sync: %w", err)
	}
	resetCtrl := qosSnap.Status == reputation.Restricted
	if err := s.recomputeRoutesAndSyncControllerLocked(ctx, resetCtrl); err != nil {
		if isRouteExhaustedErr(err) {
			s.clearRoutesLocked("Fewer than 3 eligible AS-disjoint relays remain under current health, tier, and budget constraints.")
		} else {
			return fmt.Errorf("recompute routes after high_loss: %w", err)
		}
	}

	resp.Detail = fmt.Sprintf("High-loss Wilson anomaly on %s (score=%.1f, status=%s -> %s, anomalies=%d, evidence=%s)",
		r.id, qosSnap.Score, resp.StatusBefore, qosSnap.Status, qosSnap.ConsecutiveAnomalies, resp.EvidencePackHash)
	if s.primaryRoute == nil {
		resp.Detail += "; degraded: no eligible 3-hop route available"
	}
	s.appendLogLocked("reputation", r.id, s.activeCircuitIDLocked(), resp.Detail)
	return nil
}

func (s *Service) handleOutageLocked(ctx context.Context, r *sandboxRelay, resp *SimulateFaultResponse) error {
	defer s.waitRetiredDrainsLocked()

	r.faulted = true
	if err := s.backend.AsAccount(r.operator).SetRelayOnline(ctx, r.nodePub, false); err != nil {
		return fmt.Errorf("set relay offline: %w", err)
	}
	if err := s.refreshBackendLocked(ctx); err != nil {
		return fmt.Errorf("refresh after outage: %w", err)
	}

	var activeCirc qosroute.Circuit
	var activeRoute qosroute.Route
	if s.failover != nil {
		activeCirc, activeRoute = s.failover.Active()
	}
	onActive := activeCirc != nil && slices.Contains(activeRoute.Hops[:], r.x25519Hex)

	if onActive {
		var triggered *qosroute.FailoverEvent
		for round := 0; round < qosroute.DefaultPolicy().HardFailThreshold; round++ {
			now := s.advanceClockLocked(5 * time.Second)
			s.probeRound++
			samples := s.buildActiveProbeSamplesLocked(activeRoute, now, r.x25519Hex, false, 0, 0)
			ev, err := s.failover.Step(ctx, qosroute.Observation{
				CircuitID: activeCirc.ID(),
				RoundID:   s.probeRound,
				Samples:   samples,
			})
			if err != nil {
				s.waitRetiredDrainsLocked()
				if isRouteExhaustedErr(err) {
					s.clearRoutesLocked("Fewer than 3 eligible AS-disjoint relays remain after HardFault outage; active circuit retired and preserved.")
					resp.FailoverTriggered = false
					resp.Detail = fmt.Sprintf("HardFault on %s after %d unreachable rounds: active circuit %s retired and preserved; degraded with no eligible 3-hop replacement route",
						r.id, round+1, activeCirc.ID())
					s.appendLogLocked("failover", r.id, activeCirc.ID(), resp.Detail)
					return nil
				}
				return fmt.Errorf("outage probe round %d: %w", round+1, err)
			}
			if ev != nil {
				triggered = ev
				break
			}
		}
		// Ensure all async drain completions finish synchronously so zero goroutines linger.
		s.waitRetiredDrainsLocked()
		if triggered == nil {
			return errors.New("expected HardFault failover after 3 unreachable probe rounds")
		}
		resp.FailoverTriggered = true
		_, newRoute := s.failover.Active()
		s.syncViewsFromActiveRouteLocked(newRoute)
		resp.Detail = fmt.Sprintf("HardFault on %s after 3 unreachable rounds: switched %s -> %s (%s); retired circuit preserved",
			r.id, triggered.OldCircuitID, triggered.NewCircuitID, formatRouteHops(s.primaryRoute))
		s.appendLogLocked("failover", r.id, triggered.NewCircuitID, resp.Detail)
		return nil
	}

	// Non-active relay outage: exclude from backup pool and recompute routes.
	s.advanceClockLocked(5 * time.Second)
	if err := s.recomputeRoutesAndSyncControllerLocked(ctx, false); err != nil {
		if isRouteExhaustedErr(err) {
			s.clearRoutesLocked("Fewer than 3 eligible AS-disjoint relays remain under current health, tier, and budget constraints.")
			resp.Detail = fmt.Sprintf("Outage injected on relay %s; degraded with fewer than 3 eligible AS-disjoint relays remaining", r.id)
			s.appendLogLocked("failover", r.id, "", resp.Detail)
			return nil
		}
		return err
	}
	resp.Detail = fmt.Sprintf("Outage injected on standby relay %s; excluded from market directory and backup pool", r.id)
	s.appendLogLocked("failover", r.id, s.activeCircuitIDLocked(), resp.Detail)
	return nil
}

func (s *Service) handleRecoverLocked(ctx context.Context, r *sandboxRelay, resp *SimulateFaultResponse) error {
	defer s.waitRetiredDrainsLocked()

	r.faulted = false
	r.rttMs = r.nominalRTT
	r.jitterMs = r.nominalJit
	r.lossRate = r.nominalLoss
	r.loadRatio = r.nominalLoad
	if s.failover != nil {
		s.failover.ClearFaultedNode(r.x25519Hex)
	}

	// If relay was WATCH or RESTRICTED, close clean recovery windows via real QoSScorer
	// and sync NORMAL status back via signed QualityAuditEvidencePack + GovernanceSyncer.
	if r.scorer.Snapshot().Status != reputation.Normal {
		cleanSamples := make([]reputation.WindowSample, 60)
		for i := range cleanSamples {
			cleanSamples[i] = reputation.WindowSample{Auditable: true}
		}
		var lastSnap reputation.QoSSnapshot
		for attempt := 0; attempt < 4 && r.scorer.Snapshot().Status != reputation.Normal; attempt++ {
			s.advanceClockLocked(10 * time.Second)
			if _, err := r.scorer.Observe(reputation.SessionQuality{
				RTTMs:        r.nominalRTT,
				LossRate:     r.nominalLoss,
				Availability: 0.997,
				Fulfillment:  0.996,
			}, 0.90); err != nil {
				return fmt.Errorf("qos observe recovery: %w", err)
			}
			r.windowSeq++
			verdict, snap, err := r.scorer.CloseWindowWithID(r.windowSeq, cleanSamples)
			if err != nil {
				return fmt.Errorf("close recovery window: %w", err)
			}
			r.verdicts = append(r.verdicts, verdict)
			if len(r.verdicts) > 8 {
				r.verdicts = r.verdicts[len(r.verdicts)-8:]
			}
			lastSnap = snap
		}
		packHash, err := s.sealAndSyncGovernanceLocked(ctx, r, lastSnap)
		if err != nil {
			return err
		}
		resp.EvidencePackHash = shortHex(packHash, 16)
	} else {
		s.advanceClockLocked(5 * time.Second)
		_, _ = r.scorer.Observe(reputation.SessionQuality{
			RTTMs:        r.nominalRTT,
			LossRate:     r.nominalLoss,
			Availability: 0.997,
			Fulfillment:  0.996,
		}, 0.80)
	}

	if err := s.backend.AsAccount(r.operator).SetRelayOnline(ctx, r.nodePub, true); err != nil {
		return fmt.Errorf("restore relay online: %w", err)
	}
	if err := s.refreshBackendLocked(ctx); err != nil {
		return fmt.Errorf("refresh after recovery: %w", err)
	}
	if err := s.recomputeRoutesAndSyncControllerLocked(ctx, s.failover == nil); err != nil {
		if isRouteExhaustedErr(err) {
			s.clearRoutesLocked("Fewer than 3 eligible AS-disjoint relays remain; recover additional relays to restore routing.")
		} else {
			return fmt.Errorf("recompute routes after recovery: %w", err)
		}
	}

	resp.Detail = fmt.Sprintf("Recovered %s to NORMAL & online (score=%.1f)", r.id, r.scorer.Snapshot().Score)
	if s.primaryRoute == nil {
		resp.Detail += "; still degraded pending >= 3 eligible AS-disjoint relays"
	}
	s.appendLogLocked("recover", r.id, s.activeCircuitIDLocked(), resp.Detail)
	return nil
}

func (s *Service) sealAndSyncGovernanceLocked(ctx context.Context, r *sandboxRelay, qosSnap reputation.QoSSnapshot) (string, error) {
	record, err := s.backend.GetRelay(ctx, r.nodePub)
	if err != nil {
		return "", fmt.Errorf("load relay record: %w", err)
	}
	r.meterConfirm += 20
	stats := reputation.QualityAuditStats{
		GeneratedAt: s.now(),
		WindowSeq:   r.windowSeq,
		Snapshot:    qosSnap,
		Verdicts:    slices.Clone(r.verdicts),
		Meter: reputation.MeterStatsSummary{
			Expected:  r.meterConfirm + r.meterRefused,
			Confirmed: r.meterConfirm,
			Refused:   r.meterRefused,
			WireBytes: r.meterConfirm * defaultCellSize,
		},
	}
	pack, err := reputation.NewQualityAuditEvidencePack(record, r.signedQuote, stats, nil)
	if err != nil {
		return "", fmt.Errorf("build quality audit pack: %w", err)
	}
	if err := pack.Seal(s.auditorPriv); err != nil {
		return "", fmt.Errorf("seal quality audit pack: %w", err)
	}
	if err := pack.Verify(s.auditorPub); err != nil {
		return "", fmt.Errorf("verify quality audit pack: %w", err)
	}
	if err := s.govSyncer.SyncMarket(ctx, s.backend, s.auditorPub, pack); err != nil {
		return "", fmt.Errorf("sync governance status: %w", err)
	}
	s.evidenceVerified++
	r.lastEvHash = shortHex(pack.PackHash, 16)
	return pack.PackHash, nil
}

// -----------------------------------------------------------------------------
// Route Selection, Controller Sync & Snapshot Publication (called under s.mu)
// -----------------------------------------------------------------------------

func (s *Service) directoryInputLocked() market.DirectoryInput {
	eps := make(map[[32]byte]market.Endpoint, len(s.relays))
	quotes := make(map[[32]byte]market.SignedServiceQuote, len(s.relays))
	for _, r := range s.relays {
		eps[r.x25519Pub] = r.endpoint
		quotes[r.nodePub] = r.signedQuote
	}
	return market.DirectoryInput{
		Epoch:     s.epoch,
		Endpoints: eps,
		Quotes:    quotes,
	}
}

func (s *Service) refreshBackendLocked(ctx context.Context) error {
	return s.backend.Refresh(ctx, s.directoryInputLocked())
}

func (s *Service) buildSelectionInputsLocked(exclude map[string]bool) ([]torpath.RelayInfo, map[string]torpath.RelayMetrics, map[string]string) {
	descs := s.backend.ExportDirectoryDescriptors(s.now())
	infos := make([]torpath.RelayInfo, 0, len(descs))
	metrics := make(map[string]torpath.RelayMetrics, len(descs))
	status := make(map[string]string, len(descs))

	for _, d := range descs {
		xHex := hex.EncodeToString(d.Pub)
		if exclude != nil && exclude[xHex] {
			continue
		}
		r, ok := s.byX25519[xHex]
		if !ok || r.faulted {
			continue
		}
		qSnap := r.scorer.Snapshot()
		infos = append(infos, torpath.RelayInfo{
			Pub:        bytes.Clone(d.Pub),
			AS:         d.AS,
			Online:     true,
			Stake:      d.Stake,
			Tier:       d.Tier,
			OperatorID: d.OperatorID,
			MaxPaths:   d.MaxPaths,
			MaxBytes:   d.MaxBytes,
			Price:      d.Price,
		})
		metrics[xHex] = torpath.RelayMetrics{
			RTTMs:      r.rttMs,
			JitterMs:   r.jitterMs,
			LossRate:   r.lossRate,
			LoadRatio:  r.loadRatio,
			Reputation: qSnap.Score,
		}
		status[xHex] = string(qSnap.Status)
	}
	return infos, metrics, status
}

func (s *Service) selectRouteLocked(exclude map[string]bool, tag string) (*RouteSelectionView, [3]string, error) {
	infos, metrics, status := s.buildSelectionInputsLocked(exclude)
	if len(infos) < 3 {
		return nil, [3]string{}, torpath.ErrNoRoute
	}
	constraints := torpath.MultiObjectiveConstraints{
		SelectionConstraints: torpath.SelectionConstraints{
			MinStake:     1000,
			ReuseCap:     4,
			RequiredTier: s.requiredTier,
		},
		Strategy:            s.strategy,
		Metrics:             metrics,
		Status:              status,
		PayExitForward:      s.payExitForward,
		MaxPathPricePerByte: s.maxPathPricePerByte,
	}
	seed := sha256.Sum256([]byte(fmt.Sprintf("dvpn-sim/marketui/route/%s/%s/%s/%d", tag, s.strategy, s.requiredTier, s.epoch)))
	netw, rep, err := torpath.BuildMatrixMultiObjective([][]byte{s.clientPub}, infos, seed, constraints)
	if err != nil {
		return nil, [3]string{}, err
	}
	row := netw.Rows[0]
	hopPubs := [3]string{
		hex.EncodeToString(row.EntryPub),
		hex.EncodeToString(row.MiddlePub),
		hex.EncodeToString(row.ExitPub),
	}
	s.routeSeq++
	routeID := fmt.Sprintf("route-%d", s.routeSeq)
	view := s.buildRouteViewLocked(routeID, hopPubs, rep.Paths[0], exclude != nil)
	return view, hopPubs, nil
}

func (s *Service) buildRouteViewLocked(routeID string, hopPubs [3]string, score torpath.PathScore, disjoint bool) *RouteSelectionView {
	roles := [3]string{"ENTRY", "MIDDLE", "EXIT"}
	hops := make([]RouteHopView, 3)
	for i, xHex := range hopPubs {
		r := s.byX25519[xHex]
		if r == nil {
			continue
		}
		qSnap := r.scorer.Snapshot()
		hops[i] = RouteHopView{
			Position:        i,
			Role:            roles[i],
			RelayID:         r.id,
			AS:              r.as,
			Tier:            r.tier,
			Status:          string(qSnap.Status),
			PricePerByte:    r.signedQuote.Quote.PricePerByte,
			RTTMs:           round2(r.rttMs),
			JitterMs:        round2(r.jitterMs),
			LossRate:        round4(r.lossRate),
			LoadRatio:       round3(r.loadRatio),
			ReputationScore: round2(qSnap.Score),
			NodePubShort:    shortHex(hex.EncodeToString(r.nodePub[:]), 12),
		}
	}
	return &RouteSelectionView{
		RouteID:      routeID,
		Hops:         hops,
		RawLatencyMs: round2(score.Raw.LatencyMs),
		RawBiPrice:   score.Raw.Cost,
		RawLoad:      round4(score.Raw.Load),
		RawRisk:      round4(score.Raw.Risk),
		Normalized: ScoreWeightsView{
			Latency: round4(score.Normalized.Latency),
			Cost:    round4(score.Normalized.Cost),
			Load:    round4(score.Normalized.Load),
			Risk:    round4(score.Normalized.Risk),
		},
		CompositeScore:   round4(score.Score),
		DisjointFromMain: disjoint,
	}
}

func (s *Service) recomputeRoutesAndSyncControllerLocked(ctx context.Context, resetController bool) error {
	primary, primaryHops, err := s.selectRouteLocked(nil, "primary")
	if err != nil {
		return err
	}
	excludePrimary := map[string]bool{
		primaryHops[0]: true,
		primaryHops[1]: true,
		primaryHops[2]: true,
	}
	backup, backupHops, backupErr := s.selectRouteLocked(excludePrimary, "backup")
	s.primaryRoute = primary
	if backupErr == nil {
		s.backupRoute = backup
		s.backupNote = ""
	} else {
		s.backupRoute = nil
		s.backupNote = "Fewer than 3 disjoint eligible relays remain under current tier/budget/health filters."
	}

	if !resetController && s.failover != nil {
		// Keep active circuit if all 3 hops remain healthy & eligible; only replace if needed.
		_, curRoute := s.failover.Active()
		if curRoute.Hops == primaryHops {
			return nil
		}
	}

	return s.installFailoverControllerLocked(ctx, primary.RouteID, primaryHops, backup, backupHops)
}

func isRouteExhaustedErr(err error) bool {
	return errors.Is(err, torpath.ErrNoRoute) || errors.Is(err, qosroute.ErrNoBackup)
}

func (s *Service) validateRouteForDialLocked(ctx context.Context, r qosroute.Route) error {
	minRank := torpath.TierRank(s.requiredTier)
	seenAS := make(map[string]bool, 3)
	var pathPrice uint64
	for i, xHex := range r.Hops {
		rel, ok := s.byX25519[xHex]
		if !ok {
			return fmt.Errorf("unknown relay hop %s", xHex)
		}
		if rel.faulted {
			return fmt.Errorf("hop %s is faulted", rel.id)
		}
		if rel.scorer.Snapshot().Status == reputation.Restricted {
			return fmt.Errorf("hop %s is RESTRICTED", rel.id)
		}
		rec, err := s.backend.GetRelay(ctx, rel.nodePub)
		if err != nil || !rec.Online || (rec.Status != market.StatusNormal && rec.Status != market.StatusWatch) {
			return fmt.Errorf("hop %s is ineligible in market directory", rel.id)
		}
		if torpath.TierRank(rel.tier) < minRank {
			return fmt.Errorf("hop %s tier %s below required %s", rel.id, rel.tier, s.requiredTier)
		}
		if seenAS[rel.as] {
			return fmt.Errorf("duplicate AS %s in route", rel.as)
		}
		seenAS[rel.as] = true
		mult := uint64(2)
		if i == 2 && !s.payExitForward {
			mult = 1
		}
		pathPrice += mult * rel.signedQuote.Quote.PricePerByte
	}
	if s.maxPathPricePerByte > 0 && pathPrice > s.maxPathPricePerByte {
		return fmt.Errorf("route price %d exceeds max %d", pathPrice, s.maxPathPricePerByte)
	}
	return nil
}

func (s *Service) clearRoutesLocked(reason string) {
	if s.failover != nil {
		s.waitRetiredDrainsLocked()
		_ = s.failover.Close()
		s.historicalFailovers = append(s.historicalFailovers, s.failover.Events()...)
		s.historicalRetired += len(s.failover.RetiredCircuits())
		s.failover = nil
	}
	s.primaryRoute = nil
	s.backupRoute = nil
	s.backupNote = reason
	s.probeRound = 0
}

func (s *Service) installFailoverControllerLocked(ctx context.Context, primaryID string, primaryHops [3]string, backup *RouteSelectionView, backupHops [3]string) error {
	if s.failover != nil {
		s.waitRetiredDrainsLocked()
		s.historicalFailovers = append(s.historicalFailovers, s.failover.Events()...)
		s.historicalRetired += len(s.failover.RetiredCircuits())
		_ = s.failover.Close()
		s.failover = nil
	}

	expires := s.now().Add(7 * 24 * time.Hour)
	mainRoute := qosroute.Route{
		ID:        primaryID,
		Hops:      primaryHops,
		ExpiresAt: expires,
	}
	var backups []qosroute.Route
	if backup != nil {
		backups = append(backups, qosroute.Route{
			ID:        backup.RouteID,
			Hops:      backupHops,
			ExpiresAt: expires,
		})
	}
	initCirc, err := s.dialer.Dial(ctx, mainRoute)
	if err != nil {
		return err
	}
	refresher := &sandboxRefresher{
		fn: func(excluded []string) ([]qosroute.Route, error) {
			exMap := make(map[string]bool, len(excluded))
			for _, x := range excluded {
				exMap[x] = true
			}
			view, hops, selErr := s.selectRouteLocked(exMap, "refresh")
			if selErr != nil {
				return nil, selErr
			}
			return []qosroute.Route{{
				ID:        view.RouteID,
				Hops:      hops,
				ExpiresAt: s.now().Add(7 * 24 * time.Hour),
			}}, nil
		},
	}
	fc, err := qosroute.NewFailoverController(qosroute.FailoverConfig{
		DrainTimeout: time.Second,
		Policy:       qosroute.DefaultPolicy(),
		NowFn:        s.now,
		Dialer:       s.dialer,
		Refresher:    refresher,
	}, initCirc, mainRoute, backups)
	if err != nil {
		return err
	}
	s.failover = fc
	s.probeRound = 0
	return nil
}

func (s *Service) syncViewsFromActiveRouteLocked(active qosroute.Route) {
	// Score the newly active route directly via its current relay metrics.
	raw, score := s.scoreSingleRouteLocked(active.Hops)
	s.primaryRoute = s.buildRouteViewLocked(active.ID, active.Hops, score, false)
	s.primaryRoute.RawLatencyMs = round2(raw.LatencyMs)
	s.primaryRoute.RawBiPrice = raw.Cost
	s.primaryRoute.RawLoad = round4(raw.Load)
	s.primaryRoute.RawRisk = round4(raw.Risk)

	exclude := map[string]bool{
		active.Hops[0]: true,
		active.Hops[1]: true,
		active.Hops[2]: true,
	}
	backup, _, err := s.selectRouteLocked(exclude, "post-failover-backup")
	if err == nil {
		s.backupRoute = backup
		s.backupNote = ""
	} else {
		s.backupRoute = nil
		s.backupNote = "Fewer than 3 disjoint healthy relays remain after failover."
	}
}

func (s *Service) scoreSingleRouteLocked(hops [3]string) (torpath.RouteMetrics, torpath.PathScore) {
	var raw torpath.RouteMetrics
	var sumLoad, peakLoad, watchPen float64
	success := 1.0
	for i, xHex := range hops {
		r := s.byX25519[xHex]
		if r == nil {
			continue
		}
		mult := uint64(2)
		if i == 2 && !s.payExitForward {
			mult = 1
		}
		raw.Cost += mult * r.signedQuote.Quote.PricePerByte
		raw.LatencyMs += r.rttMs + 0.5*r.jitterMs
		peakLoad = max(peakLoad, r.loadRatio)
		sumLoad += r.loadRatio
		qSnap := r.scorer.Snapshot()
		success *= (qSnap.Score / 100.0) * (1.0 - r.lossRate)
		if qSnap.Status == reputation.Watch {
			watchPen += 0.15
		}
	}
	raw.Load = clampUnit(0.6*peakLoad + 0.4*sumLoad/3.0)
	raw.Risk = clampUnit(1.0 - success + watchPen)
	w, _ := s.strategy.Weights(torpath.ScoreWeights{})
	lo := torpath.RouteMetrics{LatencyMs: 60, Cost: 10, Load: 0.15, Risk: 0.05}
	hi := torpath.RouteMetrics{LatencyMs: 260, Cost: 45, Load: 0.90, Risk: 0.65}
	return raw, torpath.ScorePath(raw, lo, hi, w)
}

func (s *Service) waitRetiredDrainsLocked() {
	if s.failover == nil {
		return
	}
	for _, rec := range s.failover.RetiredRecords() {
		<-rec.Done
	}
}

func (s *Service) buildActiveProbeSamplesLocked(route qosroute.Route, now time.Time, targetX25519 string, targetReachable bool, extraRTT, extraJit float64) []qosroute.LinkQualitySample {
	samples := make([]qosroute.LinkQualitySample, 0, len(route.Hops))
	for _, xHex := range route.Hops {
		r := s.byX25519[xHex]
		rtt, jit, loss, load := 30.0, 3.0, 0.005, 0.25
		if r != nil {
			rtt, jit, loss, load = r.rttMs, r.jitterMs, r.lossRate, r.loadRatio
		}
		reach := true
		if xHex == targetX25519 {
			reach = targetReachable
			rtt += extraRTT
			jit += extraJit
		}
		samples = append(samples, qosroute.LinkQualitySample{
			RelayPubHex: xHex,
			Reachable:   reach,
			RTTMs:       rtt,
			JitterMs:    jit,
			LossRate:    loss,
			LoadRatio:   load,
			SampledAt:   now,
		})
	}
	return samples
}

func (s *Service) resolveTargetRelayLocked(relayID string) (*sandboxRelay, error) {
	id := strings.TrimSpace(relayID)
	if id == "" {
		if s.primaryRoute != nil && len(s.primaryRoute.Hops) > 0 {
			id = s.primaryRoute.Hops[0].RelayID
		} else {
			id = s.relays[0].id
		}
	}
	r, ok := s.byID[id]
	if !ok {
		return nil, fmt.Errorf("unknown relay_id %q", id)
	}
	return r, nil
}

func (s *Service) activeCircuitIDLocked() string {
	if s.failover == nil {
		return ""
	}
	c, _ := s.failover.Active()
	if c == nil {
		return ""
	}
	return c.ID()
}

func (s *Service) appendLogLocked(kind, relayID, circID, summary string) {
	s.logSeq++
	s.eventLog = append(s.eventLog, MarketLogEntry{
		Seq:       s.logSeq,
		SimTime:   s.now(),
		Kind:      kind,
		RelayID:   relayID,
		CircuitID: circID,
		Summary:   runtimeview.SanitizeString(summary),
	})
	if len(s.eventLog) > maxEventLogEntries {
		s.eventLog = s.eventLog[len(s.eventLog)-maxEventLogEntries:]
	}
}

func (s *Service) estimatePrimaryBudgetLocked() *BudgetEstimateView {
	if s.primaryRoute == nil || len(s.primaryRoute.Hops) != 3 {
		return &BudgetEstimateView{WithinBudget: false, ErrorMessage: "no primary route available"}
	}
	now := s.now()
	var offers [3]market.VerifiedOffer
	for i, h := range s.primaryRoute.Hops {
		r := s.byID[h.RelayID]
		if r == nil {
			return &BudgetEstimateView{WithinBudget: false, ErrorMessage: "missing relay metadata"}
		}
		offer, ok := s.backend.LookupVerifiedOffer(r.nodePub, now)
		if !ok {
			return &BudgetEstimateView{WithinBudget: false, ErrorMessage: "quote verification pending"}
		}
		offers[i] = offer
	}
	est, err := market.EstimatePath(offers, market.BudgetSpec{
		TargetForwardBytes:  defaultTargetFwdBytes,
		TargetReverseBytes:  defaultTargetRevBytes,
		MaxPathPricePerByte: s.maxPathPricePerByte,
		VoucherDenomination: defaultVoucherDenom,
		PayExitForward:      s.payExitForward,
		CellSize:            defaultCellSize,
		RequiredTier:        s.requiredTier,
		NowFn:               s.now,
	})
	if err != nil {
		return &BudgetEstimateView{WithinBudget: false, ErrorMessage: err.Error()}
	}
	return &BudgetEstimateView{
		WithinBudget:           true,
		ForwardPricePerByte:    est.ForwardPricePerByte,
		ReversePricePerByte:    est.ReversePricePerByte,
		PathPricePerByte:       est.PathPricePerByte,
		ForwardWireBytes:       est.ForwardWireBytes,
		ReverseWireBytes:       est.ReverseWireBytes,
		RoundBytes:             est.RoundBytes,
		InitialVouchers:        est.InitialVouchers,
		RequiredVouchers:       est.RequiredVouchers,
		EstimatedFeeCredits:    est.EstimatedFeeCredits,
		RequiredVoucherCredits: est.RequiredVoucherCredits,
		EstimatedRefundCredits: est.EstimatedRefundCredits,
	}
}

func (s *Service) publishSnapshotLocked() *MarketSnapshot {
	ver := s.rebuilds.Add(1)
	weights, _ := s.strategy.Weights(torpath.ScoreWeights{})

	primaryRoles := map[string]string{}
	if s.primaryRoute != nil {
		for _, h := range s.primaryRoute.Hops {
			primaryRoles[h.RelayID] = "PRIMARY (" + h.Role + ")"
		}
	}
	backupRoles := map[string]string{}
	if s.backupRoute != nil {
		for _, h := range s.backupRoute.Hops {
			backupRoles[h.RelayID] = "BACKUP (" + h.Role + ")"
		}
	}

	asSet := map[string]struct{}{}
	relayViews := make([]RelayMarketView, 0, len(s.relays))
	var sumPrice, sumRep float64
	var summary SandboxSummaryView
	summary.TotalRelays = len(s.relays)

	for _, r := range s.relays {
		asSet[r.as] = struct{}{}
		qSnap := r.scorer.Snapshot()
		rec, _ := s.backend.GetRelay(context.Background(), r.nodePub)
		band := tierBandFor(r.tier)

		if rec.Online {
			summary.OnlineRelays++
		}
		switch qSnap.Status {
		case reputation.Normal:
			summary.NormalCount++
		case reputation.Watch:
			summary.WatchCount++
		case reputation.Restricted:
			summary.RestrictedCount++
		case reputation.Slashed:
			summary.SlashedCount++
		}
		sumPrice += float64(r.signedQuote.Quote.PricePerByte)
		sumRep += qSnap.Score

		membership := "STANDBY"
		if r.faulted || !rec.Online || qSnap.Status == reputation.Restricted {
			membership = "EXCLUDED"
		} else if role, ok := primaryRoles[r.id]; ok {
			membership = role
		} else if role, ok := backupRoles[r.id]; ok {
			membership = role
		}

		relayViews = append(relayViews, RelayMarketView{
			RelayID:              r.id,
			AS:                   r.as,
			Tier:                 r.tier,
			OperatorAddr:         r.operator.Hex(),
			NodePubShort:         shortHex(hex.EncodeToString(r.nodePub[:]), 12),
			X25519PubShort:       shortHex(r.x25519Hex, 12),
			VirtualStake:         r.stake,
			MaxPaths:             r.maxPaths,
			MaxBytes:             r.maxBytes,
			PricePerByte:         r.signedQuote.Quote.PricePerByte,
			BasePricePerByte:     r.basePrice,
			TierMinPrice:         band.MinPrice,
			TierMaxPrice:         band.MaxPrice,
			QuoteNonce:           r.quoteNonce,
			QuoteHashShort:       shortHex(r.signedQuote.QuoteHash, 14),
			QuoteValidUntil:      r.signedQuote.Quote.ValidUntil,
			Online:               rec.Online,
			Faulted:              r.faulted,
			Status:               string(qSnap.Status),
			ReputationScore:      round2(qSnap.Score),
			ConsecutiveAnomalies: qSnap.ConsecutiveAnomalies,
			RTTMs:                round2(r.rttMs),
			JitterMs:             round2(r.jitterMs),
			LossRate:             round4(r.lossRate),
			LoadRatio:            round3(r.loadRatio),
			RouteMembership:      membership,
			LastEvidenceHash:     r.lastEvHash,
		})
	}
	summary.ASCount = len(asSet)
	if len(s.relays) > 0 {
		summary.AvgPricePerByte = round2(sumPrice / float64(len(s.relays)))
		summary.AvgReputation = round2(sumRep / float64(len(s.relays)))
	}

	allEvents := slices.Clone(s.historicalFailovers)
	retired := s.historicalRetired
	if s.failover != nil {
		allEvents = append(allEvents, s.failover.Events()...)
		retired += len(s.failover.RetiredCircuits())
	}
	var hardCnt, softCnt int
	for _, ev := range allEvents {
		if ev.Reason == qosroute.HardFault {
			hardCnt++
		} else {
			softCnt++
		}
	}
	pol := qosroute.DefaultPolicy()
	availStrats := make([]string, len(allStrategies))
	for i, st := range allStrategies {
		availStrats[i] = string(st)
	}

	snap := &MarketSnapshot{
		Format:          snapshotFormat,
		Scope:           runtimeview.ScopeMarket,
		Mode:            "isolated-sandbox",
		Epoch:           s.epoch,
		SimTime:         s.now(),
		UpdatedAt:       time.Now().UTC(),
		ClockOffsetSec:  s.clockOffsetNano.Load() / int64(time.Second),
		Version:         ver,
		TrustBoundaries: slices.Clone(defaultTrustBoundaries),
		Routing: RoutingConfigView{
			Strategy:            string(s.strategy),
			AvailableStrategies: availStrats,
			RequiredTier:        s.requiredTier,
			AvailableTiers:      []string{market.TierBasic, market.TierStandard, market.TierHighAssurance},
			MaxPathPricePerByte: s.maxPathPricePerByte,
			PayExitForward:      s.payExitForward,
			VoucherDenomination: defaultVoucherDenom,
			TargetForwardBytes:  defaultTargetFwdBytes,
			TargetReverseBytes:  defaultTargetRevBytes,
			Weights: ScoreWeightsView{
				Latency: round3(weights.Latency),
				Cost:    round3(weights.Cost),
				Load:    round3(weights.Load),
				Risk:    round3(weights.Risk),
			},
		},
		ActiveCircuitID: s.activeCircuitIDLocked(),
		PrimaryRoute:    cloneRouteView(s.primaryRoute),
		BackupRoute:     cloneRouteView(s.backupRoute),
		BackupNote:      s.backupNote,
		BudgetEstimate:  s.estimatePrimaryBudgetLocked(),
		Summary:         summary,
		Relays:          relayViews,
		Failover: FailoverStatsView{
			PolicyHardFailThreshold:    pol.HardFailThreshold,
			PolicyMinImprovementRatio:  pol.MinImprovementRatio,
			PolicyConfirmWindows:       pol.ConfirmWindows,
			PolicyCooldownSeconds:      int(pol.CooldownDuration / time.Second),
			PolicyMaxSwitchesPerWindow: pol.MaxSwitchesPerWindow,
			TotalFailovers:             len(allEvents),
			HardFaultFailovers:         hardCnt,
			SoftFailovers:              softCnt,
			SuppressedCount:            s.suppressedCount,
			RetiredCircuitsPreserved:   retired,
			EvidencePacksVerified:      s.evidenceVerified,
			Events:                     allEvents,
		},
		Benchmark: BenchmarkSummaryView{
			RunCount:    s.benchmark.RunCount,
			RelayCount:  s.benchmark.RelayCount,
			ClientCount: s.benchmark.ClientCount,
			ASCount:     s.benchmark.ASCount,
			DurationMs:  s.benchmark.DurationMs,
			UpdatedAt:   s.benchmark.UpdatedAt,
			Rows:        slices.Clone(s.benchmark.Rows),
		},
		EventLog: slices.Clone(s.eventLog),
	}
	s.snap.Store(snap)
	return snap
}

// -----------------------------------------------------------------------------
// Lightweight Deterministic 18-Relay × 60-Client 6-Strategy Benchmark
// -----------------------------------------------------------------------------

func runLightweightBenchmark(payExitForward bool, runCount int) (BenchmarkSummaryView, error) {
	start := time.Now()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	admin := deriveAddr("dvpn-sim/marketui/bench/admin")

	backend, err := market.OpenLocalMarketBackend("", admin, 1000, market.Options{
		Bands: market.DefaultTierBands(),
		NowFn: nowFn,
	})
	if err != nil {
		return BenchmarkSummaryView{}, err
	}
	ctx := context.Background()

	type benchRelay struct {
		as        string
		tier      string
		nodePub   [32]byte
		x25519Pub [32]byte
		xHex      string
		maxPaths  int
		price     uint64
		metrics   torpath.RelayMetrics
		status    string
	}

	tiers := []string{market.TierHighAssurance, market.TierStandard, market.TierBasic}
	relays := make([]benchRelay, 0, benchRelayCount)
	endpoints := make(map[[32]byte]market.Endpoint, benchRelayCount)
	quotes := make(map[[32]byte]market.SignedServiceQuote, benchRelayCount)

	for i := 0; i < benchRelayCount; i++ {
		tier := tiers[i%3]
		asName := fmt.Sprintf("AS%d", (i%benchASCount)+1)
		seed := sha256.Sum256([]byte(fmt.Sprintf("dvpn-sim/marketui/bench/ed/%d", i)))
		priv := ed25519.NewKeyFromSeed(seed[:])
		pub := priv.Public().(ed25519.PublicKey)
		var nodePub [32]byte
		copy(nodePub[:], pub)
		xPub := sha256.Sum256([]byte(fmt.Sprintf("dvpn-sim/marketui/bench/x/%d", i)))
		op := deriveAddr(fmt.Sprintf("dvpn-sim/marketui/bench/op/%d", i))

		var stake, price uint64
		var rtt, jit, loss, load, rep float64
		switch tier {
		case market.TierHighAssurance:
			stake = 4500 + uint64(i*50)
			price = 5 + uint64(i%5) // 5..9
			rtt = 16 + float64((i%6)*4)
			jit = 2.0 + float64(i%3)*0.5
			loss = 0.002 + float64(i%3)*0.001
			load = 0.15 + float64((i*7)%60)/100.0
			rep = 96.0 - float64(i%4)
		case market.TierStandard:
			stake = 2600 + uint64(i*40)
			price = 2 + uint64(i%4) // 2..5
			rtt = 35 + float64((i%6)*7)
			jit = 4.0 + float64(i%4)*1.0
			loss = 0.007 + float64(i%4)*0.002
			load = 0.12 + float64((i*11)%65)/100.0
			rep = 90.0 - float64(i%5)
		default:
			stake = 1400 + uint64(i*30)
			price = 1 + uint64(i%3) // 1..3
			rtt = 72 + float64((i%6)*9)
			jit = 8.0 + float64(i%5)*1.5
			loss = 0.015 + float64(i%5)*0.004
			load = 0.10 + float64((i*13)%55)/100.0
			rep = 84.0 - float64(i%6)
		}

		maxPaths := 45
		reg := market.RelayRegistration{
			NodePub:      nodePub,
			X25519Pub:    xPub,
			ASIDHash:     market.ASIDHash(asName),
			Tier:         tier,
			VirtualStake: stake,
			MaxPaths:     uint64(maxPaths),
			MaxBytes:     defaultMaxRelayBytes,
		}
		opB := backend.AsAccount(op)
		if err := opB.RegisterRelay(ctx, reg); err != nil {
			return BenchmarkSummaryView{}, err
		}
		q := market.ServiceQuote{
			Format:        market.ServiceQuoteFormat,
			Epoch:         1,
			NodePub:       bytes.Clone(nodePub[:]),
			OperatorAddr:  op.Hex(),
			Tier:          tier,
			PricePerByte:  price,
			MinGrantBytes: defaultMinGrantBytes,
			MaxBytes:      defaultMaxRelayBytes,
			MaxPaths:      maxPaths,
			ValidFrom:     now.Add(-60 * time.Second).Unix(),
			ValidUntil:    now.Add(24 * time.Hour).Unix(),
			Nonce:         1,
		}
		sq, err := market.SignServiceQuote(q, priv)
		if err != nil {
			return BenchmarkSummaryView{}, err
		}
		if err := opB.UpdateQuote(ctx, sq); err != nil {
			return BenchmarkSummaryView{}, err
		}
		if err := opB.SetRelayOnline(ctx, nodePub, true); err != nil {
			return BenchmarkSummaryView{}, err
		}
		endpoints[xPub] = market.Endpoint{Addr: fmt.Sprintf("127.0.0.1:%d", 21000+i), Gateway: "gw-" + asName, AS: asName}
		quotes[nodePub] = sq
		relays = append(relays, benchRelay{
			as:        asName,
			tier:      tier,
			nodePub:   nodePub,
			x25519Pub: xPub,
			xHex:      hex.EncodeToString(xPub[:]),
			maxPaths:  maxPaths,
			price:     price,
			metrics:   torpath.RelayMetrics{RTTMs: rtt, JitterMs: jit, LossRate: loss, LoadRatio: load, Reputation: rep},
			status:    torpath.StatusNormal,
		})
	}
	if err := backend.Refresh(ctx, market.DirectoryInput{Epoch: 1, Endpoints: endpoints, Quotes: quotes}); err != nil {
		return BenchmarkSummaryView{}, err
	}

	descs := backend.ExportDirectoryDescriptors(now)
	infos := make([]torpath.RelayInfo, 0, len(descs))
	metricsMap := make(map[string]torpath.RelayMetrics, len(relays))
	statusMap := make(map[string]string, len(relays))
	byX := make(map[string]benchRelay, len(relays))
	offerByX := make(map[string]market.VerifiedOffer, len(relays))
	for _, br := range relays {
		metricsMap[br.xHex] = br.metrics
		statusMap[br.xHex] = br.status
		byX[br.xHex] = br
		if offer, ok := backend.LookupVerifiedOffer(br.nodePub, now); ok {
			offerByX[br.xHex] = offer
		}
	}
	for _, d := range descs {
		infos = append(infos, torpath.RelayInfo{
			Pub:        bytes.Clone(d.Pub),
			AS:         d.AS,
			Online:     true,
			Stake:      d.Stake,
			Tier:       d.Tier,
			OperatorID: d.OperatorID,
			MaxPaths:   d.MaxPaths,
			MaxBytes:   d.MaxBytes,
			Price:      d.Price,
		})
	}

	clients := make([][]byte, benchClientCount)
	for i := 0; i < benchClientCount; i++ {
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], uint64(i+1))
		h := sha256.Sum256(append([]byte("dvpn-sim/marketui/bench/client/"), buf[:]...))
		clients[i] = bytes.Clone(h[:])
	}
	benchSeed := sha256.Sum256([]byte("dvpn-sim/marketui/bench/seed/v1"))

	rows := make([]BenchmarkStrategyRow, 0, len(allStrategies))
	for _, strat := range allStrategies {
		netw, rep, err := torpath.BuildMatrixMultiObjective(clients, infos, benchSeed, torpath.MultiObjectiveConstraints{
			SelectionConstraints: torpath.SelectionConstraints{
				MinStake:     1000,
				ReuseCap:     45,
				RequiredTier: market.TierBasic,
			},
			Strategy:       strat,
			Metrics:        metricsMap,
			Status:         statusMap,
			PayExitForward: payExitForward,
		})
		if err != nil {
			return BenchmarkSummaryView{}, fmt.Errorf("benchmark strategy %s: %w", strat, err)
		}

		var sumLat, sumCost, sumRisk, sumFee float64
		var budgetOK int
		hardOK := len(netw.Rows) == benchClientCount
		for _, p := range rep.Paths {
			sumLat += p.Raw.LatencyMs
			sumCost += float64(p.Raw.Cost)
			sumRisk += p.Raw.Risk
		}
		for _, row := range netw.Rows {
			eHex := hex.EncodeToString(row.EntryPub)
			mHex := hex.EncodeToString(row.MiddlePub)
			xHex := hex.EncodeToString(row.ExitPub)
			er, mr, xr := byX[eHex], byX[mHex], byX[xHex]
			if eHex == mHex || eHex == xHex || mHex == xHex || er.as == mr.as || er.as == xr.as || mr.as == xr.as {
				hardOK = false
			}
			est, estErr := market.EstimatePath([3]market.VerifiedOffer{offerByX[eHex], offerByX[mHex], offerByX[xHex]}, market.BudgetSpec{
				TargetForwardBytes:  defaultTargetFwdBytes,
				TargetReverseBytes:  defaultTargetRevBytes,
				MaxPathPricePerByte: benchMaxPathBiPrice,
				MaxTotalCredits:     benchMaxTotalCredits,
				VoucherDenomination: defaultVoucherDenom,
				PayExitForward:      payExitForward,
				CellSize:            defaultCellSize,
				RequiredTier:        market.TierBasic,
				NowFn:               nowFn,
			})
			if estErr == nil {
				budgetOK++
				sumFee += float64(est.EstimatedFeeCredits)
			} else if est2, err2 := market.EstimatePath([3]market.VerifiedOffer{offerByX[eHex], offerByX[mHex], offerByX[xHex]}, market.BudgetSpec{
				TargetForwardBytes:  defaultTargetFwdBytes,
				TargetReverseBytes:  defaultTargetRevBytes,
				VoucherDenomination: defaultVoucherDenom,
				PayExitForward:      payExitForward,
				CellSize:            defaultCellSize,
				RequiredTier:        market.TierBasic,
				NowFn:               nowFn,
			}); err2 == nil {
				sumFee += float64(est2.EstimatedFeeCredits)
			}
		}

		var maxUtil float64
		for _, u := range rep.Usage {
			if u.Uses > 45 {
				hardOK = false
			}
			xHex := hex.EncodeToString(u.Pub)
			if br, ok := byX[xHex]; ok && br.maxPaths > 0 {
				util := float64(u.Uses) / float64(br.maxPaths)
				if util > maxUtil {
					maxUtil = util
				}
			}
		}
		n := float64(len(rep.Paths))
		rows = append(rows, BenchmarkStrategyRow{
			Strategy:               string(strat),
			AvgLatencyMs:           round2(sumLat / n),
			AvgBiPricePerByte:      round2(sumCost / n),
			LoadGini:               round4(rep.Gini),
			MaxToMeanRatio:         round3(rep.MaxToMean),
			MaxNodeUtilization:     round4(maxUtil),
			AvgRisk:                round4(sumRisk / n),
			BudgetSatisfactionRate: round4(float64(budgetOK) / n),
			EstimatedAvgFeeCredits: round2(sumFee / n),
			HardConstraintsPassed:  hardOK,
		})
	}

	return BenchmarkSummaryView{
		RunCount:    runCount,
		RelayCount:  benchRelayCount,
		ClientCount: benchClientCount,
		ASCount:     benchASCount,
		DurationMs:  max(1, time.Since(start).Milliseconds()),
		UpdatedAt:   time.Now().UTC(),
		Rows:        rows,
	}, nil
}

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

func deriveAddr(label string) escrow.EVMAddress {
	h := sha256.Sum256([]byte(label))
	var addr escrow.EVMAddress
	copy(addr[:], h[:20])
	if addr.IsZero() {
		addr[19] = 1
	}
	return addr
}

func tierBandFor(tier string) market.TierBand {
	bands := market.DefaultTierBands()
	switch tier {
	case market.TierBasic:
		return bands[0]
	case market.TierStandard:
		return bands[1]
	default:
		return bands[2]
	}
}

func isAllowedStrategy(s torpath.RoutingStrategy) bool {
	for _, cand := range allStrategies {
		if cand == s {
			return true
		}
	}
	return false
}

func shortHex(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func clampUnit(x float64) float64 {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return 0
	}
	return max(0, min(1, x))
}

func round2(x float64) float64 { return math.Round(x*100) / 100 }
func round3(x float64) float64 { return math.Round(x*1000) / 1000 }
func round4(x float64) float64 { return math.Round(x*10000) / 10000 }

func cloneRouteView(in *RouteSelectionView) *RouteSelectionView {
	if in == nil {
		return nil
	}
	cp := *in
	cp.Hops = slices.Clone(in.Hops)
	return &cp
}

func formatRouteHops(r *RouteSelectionView) string {
	if r == nil || len(r.Hops) == 0 {
		return "-"
	}
	parts := make([]string, len(r.Hops))
	for i, h := range r.Hops {
		parts[i] = h.RelayID + "(" + h.AS + ")"
	}
	return strings.Join(parts, " -> ")
}
