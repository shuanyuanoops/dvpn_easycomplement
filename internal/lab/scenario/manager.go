package scenario

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/lab/auth"
	"dvpn-sim/internal/lab/events"
	"dvpn-sim/internal/lab/supervisor"
	"dvpn-sim/internal/onioncircuit"
	"dvpn-sim/internal/onionmeter"
	"dvpn-sim/internal/runtimeview"
)

// Supported testing & demo profiles (GPT.md §6.3).
const (
	ProfileComponent       = "component"
	ProfileEVMLocal        = "evm-local"
	ProfileOnionLocal      = "onion-local"
	ProfileSchemeALocal    = "scheme-a-local"
	ProfileSchemeAEVMLocal = "scheme-a-evm-local"
)

// Well-known Anvil local-dev-only test accounts (ChainID 31337 ONLY; NEVER mainnet/Base Sepolia).
const (
	anvilAdminKeyHex  = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
	anvilAdminAddr    = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
	anvilVVAKeyHex    = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
	anvilVVAAddr      = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8"
	anvilAliceKeyHex  = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"
	anvilAliceAddr    = "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc"
	anvilRefundAddr   = "0x90f79bf6eb2c4f870365e785982e1f101e93b906"
	defaultVoucherDen = uint64(60_000)
)

// DefaultRelayIDs are the five isolated AS-diverse relay instances managed by Lab
// (selecting 3-of-5 per circuit so route privacy and unselected relays are directly observable).
var DefaultRelayIDs = []string{"relay-1", "relay-2", "relay-3", "relay-4", "relay-5"}

// CheckResult records one verifiable test assertion (T0..T11) in report.json.
type CheckResult struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"`
	Passed   bool   `json:"passed"`
	Detail   string `json:"detail"`
	Duration string `json:"duration,omitempty"`
}

// EVMRuntimeInfo exposes non-secret local Anvil deployment metadata to UI/Reports.
type EVMRuntimeInfo struct {
	Enabled         bool   `json:"enabled"`
	NetworkLabel    string `json:"network_label"`
	ChainID         uint64 `json:"chain_id"`
	RPCURL          string `json:"rpc_url,omitempty"`
	ContractAddress string `json:"contract_address,omitempty"`
	RuntimeCodeHash string `json:"runtime_code_hash,omitempty"`
	DeployBlock     uint64 `json:"deploy_block,omitempty"`
	DeployTxHash    string `json:"deploy_tx_hash,omitempty"`
	ManifestHash    string `json:"manifest_hash,omitempty"`
	Scope           string `json:"scope,omitempty"`
	AdminAddress    string `json:"admin_address,omitempty"`
	VVAAddress      string `json:"vva_address,omitempty"`
	Verified        bool   `json:"verified"`
}

// SettlementOpResult captures the result of submitting a Relay's dual-signed receipts.
type SettlementOpResult struct {
	RelayID            string    `json:"relay_id"`
	LedgerMode         string    `json:"ledger_mode"`
	ReceiptsSubmitted  int       `json:"receipts_submitted"`
	ReceiptsClosed     int       `json:"receipts_closed,omitempty"`
	ReceiptsNew        int       `json:"receipts_new"`
	ReceiptsIdempotent int       `json:"receipts_idempotent"`
	DeltaBytes         uint64    `json:"delta_bytes"`
	DeltaAmount        uint64    `json:"delta_amount"`
	SettledBalance     uint64    `json:"settled_balance"`
	BalanceStatus      string    `json:"balance_status"`
	Conserved          *bool     `json:"conserved,omitempty"`
	Timestamp          time.Time `json:"timestamp"`
	Error              string    `json:"error,omitempty"`
}

// RefundOpResult captures the outcome of claiming post-expiry unused Grant refunds.
type RefundOpResult struct {
	GrantsChecked   int       `json:"grants_checked"`
	GrantsRefunded  int       `json:"grants_refunded"`
	RefundedAmount  uint64    `json:"refunded_amount"`
	Destination     string    `json:"destination"`
	RemainingLocked *uint64   `json:"remaining_locked"`
	Conserved       *bool     `json:"conserved,omitempty"`
	Timestamp       time.Time `json:"timestamp"`
	SkippedReasons  []string  `json:"skipped_reasons,omitempty"`
}

// RunReport is persisted to <run-dir>/report.json (strictly zero secrets).
type RunReport struct {
	Schema       string          `json:"schema"`
	RunID        string          `json:"run_id"`
	RunDir       string          `json:"run_dir"`
	Profile      string          `json:"profile"`
	TestCategory string          `json:"test_category"`
	LedgerMode   string          `json:"ledger_mode"`
	PaddingMode  string          `json:"padding_mode"`
	Environment  string          `json:"environment"`
	StartedAt    time.Time       `json:"started_at"`
	FinishedAt   time.Time       `json:"finished_at"`
	Passed       bool            `json:"passed"`
	EVM          *EVMRuntimeInfo `json:"evm,omitempty"`
	Checks       []CheckResult   `json:"checks"`
	Summary      map[string]any  `json:"summary,omitempty"`
}

// ManagerConfig configures the host-side Lab Manager.
type ManagerConfig struct {
	RepoRoot     string
	RunRoot      string
	SelfBin      string
	UIAddr       string
	StrictAuth   bool
	DefaultGrace time.Duration
}

type cachedRelayBal struct {
	balance        uint64
	status         string
	hasVerified    bool
	lastVerifiedAt time.Time
	updatedAt      time.Time
}

type walletRPCState struct {
	hasBalance            bool
	balance               uint64
	balanceAt             time.Time
	hasRefundBal          bool
	refundBalance         uint64
	hasOfferings          bool
	activeKeyID           string
	denomination          uint64
	keySetStatus          string
	hasGrantBook          bool
	currentLocked         uint64
	refundedGrantsCount   int
	refundedAmount        uint64
	refundableGrantsCount int
	refundableAmount      uint64
}

type cachedRelayTotals struct {
	confirmedWireBytes uint64
	confirmedAmount    uint64
}

// Manager coordinates isolated runs, Anvil/escrowd, the unshare -Urnm dp-agent,
// live telemetry snapshots, and role-isolated Client/Relay/Lab APIs.
type Manager struct {
	transfer    TransferConfig
	settler     *backgroundSettlement
	settleMu    sync.Mutex
	cfg         ManagerConfig
	bus         *events.Bus
	auth        *auth.Manager
	perf        *apiPerfTracker
	preflightFn func(string) error

	// op serializes mutations across all roles. Never held by snapshot readers.
	op                sync.Mutex
	sampleMu          sync.Mutex
	poolMu            sync.Mutex
	pool              Pool
	used              bool
	clientReserved    bool // set before dial, cleared only after a confirmed disconnect
	reportSecrets     []string
	mu                sync.RWMutex
	runDir            *supervisor.RunDir
	sup               *supervisor.Supervisor
	telemetrySrv      *runtimeview.TelemetryServer
	profile           string
	paddingMode       string
	runState          string // IDLE | STARTING | RUNNING | STOPPING | STOPPED | FAILED
	startedAt         time.Time
	lastError         string
	manifest          *supervisor.RunManifest
	ports             map[string]int
	evmInfo           *EVMRuntimeInfo
	evmManifest       *escrow.EVMDeploymentManifest
	evmManifestPath   string
	escrowURL         string
	escrowPubHex      string
	escrowGrace       time.Duration
	escrowAdminToken  string
	escrowUserToken   string
	dpControlSock     string
	dpControlToken    string
	dpClient          *http.Client
	dpReady           bool
	relayIdentities   map[string]DPRelayIdentity
	clientSnap        *runtimeview.ClientSnapshot
	relaySnaps        map[string]*runtimeview.RelaySnapshot
	walletLastStatus  string
	walletLastBatchID string
	walletLastTxHash  string
	walletLastError   string
	lastTraffic       *DPTrafficResp
	lastRefund        *RefundOpResult
	lastSettleByRelay map[string]*SettlementOpResult
	onionSettledBal   map[string]uint64
	lastReport        *RunReport
	grantTTLDefault   int
	hasConnectedOnce  bool
	clientGrantTTL    int

	cachedEscrowStatus  *escrow.StatusResponse
	cachedEscrowReach   string
	cachedEscrowAt      time.Time
	cachedWallet        *runtimeview.WalletSummary
	cachedWalletDisk    *runtimeview.WalletSummary
	cachedWalletFileSig string
	cachedGrants        []*onionmeter.LinkGrant
	cachedPending       map[string]pendingSample
	cachedWalletRPC     walletRPCState
	cachedRelayBals     map[string]cachedRelayBal
	cachedRelayTotals   map[string]cachedRelayTotals
	demoUsers           map[string]*demoUserRecord
	demoUserOrder       []string
	activeUserID        string
	autoSettle          bool
	cachedInbox         []DeliveredMessage
	cachedDestReply     string
	cachedAuditorChain  *escrow.TreasuryAuditSnapshot
	adminAuditLog       []AdminAuditEntry
	initialSeedAmount   uint64
	samplerCancel       context.CancelFunc
	samplerDone         chan struct{}
	samplerWake         chan struct{}
}

// NewManager initializes the Lab Manager (without starting any run yet).
func NewManager(cfg ManagerConfig) (*Manager, error) {
	if strings.TrimSpace(cfg.RepoRoot) == "" {
		wd, err := os.Getwd()
		if err != nil {
			return nil, err
		}
		cfg.RepoRoot = wd
	}
	if strings.TrimSpace(cfg.RunRoot) == "" {
		cfg.RunRoot = supervisor.DefaultRunRoot()
	}
	if strings.TrimSpace(cfg.SelfBin) == "" {
		if exe, err := os.Executable(); err == nil {
			cfg.SelfBin = exe
		}
	}
	if cfg.DefaultGrace <= 0 {
		cfg.DefaultGrace = 2 * time.Second
	}
	am, err := auth.NewManager(DefaultRelayIDs, cfg.StrictAuth)
	if err != nil {
		return nil, err
	}
	return &Manager{
		cfg:               cfg,
		bus:               events.NewBus(512),
		auth:              am,
		perf:              newAPIPerfTracker(),
		preflightFn:       PreflightCheck,
		runState:          "IDLE",
		ports:             make(map[string]int),
		relayIdentities:   make(map[string]DPRelayIdentity),
		relaySnaps:        make(map[string]*runtimeview.RelaySnapshot),
		lastSettleByRelay: make(map[string]*SettlementOpResult),
		onionSettledBal:   make(map[string]uint64),
		grantTTLDefault:   86400,

		cachedEscrowReach: "N/A",
		cachedRelayBals:   make(map[string]cachedRelayBal),
		cachedRelayTotals: make(map[string]cachedRelayTotals),
		samplerWake:       make(chan struct{}, 1),
	}, nil
}

func (m *Manager) Bus() *events.Bus    { return m.bus }
func (m *Manager) Auth() *auth.Manager { return m.auth }
func (m *Manager) Config() ManagerConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg
}

// SetUIAddr records the resolved loopback HTTP address into the active manifest.
func (m *Manager) SetUIAddr(addr string) {
	m.mu.Lock()
	m.cfg.UIAddr = addr
	if m.manifest != nil && m.runDir != nil {
		m.manifest.UIAddr = addr
		_ = m.runDir.SaveManifest(m.manifest)
	}
	m.mu.Unlock()
}

// ActiveRunID returns the currently active run ID (or empty string if none).
func (m *Manager) ActiveRunID() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.runDir == nil {
		return ""
	}
	return m.runDir.RunID
}

// CreateRun allocates a brand-new isolated run directory with marker and manifest.
func (m *Manager) CreateRun(profile, paddingMode string) (*supervisor.RunManifest, error) {
	if !m.op.TryLock() {
		return nil, errBusy
	}
	defer m.op.Unlock()
	profile = normalizeProfile(profile)
	if profile == "" {
		return nil, fmt.Errorf("unsupported profile; choose one of: %s, %s, %s, %s, %s",
			ProfileComponent, ProfileEVMLocal, ProfileOnionLocal, ProfileSchemeALocal, ProfileSchemeAEVMLocal)
	}
	if paddingMode == "" {
		paddingMode = "fixed"
	}
	if paddingMode != "fixed" && paddingMode != "probabilistic" {
		return nil, fmt.Errorf("unsupported padding_mode %q (want fixed or probabilistic)", paddingMode)
	}
	// Run profile preflight BEFORE creating any RunDir or disturbing any existing run.
	if err := m.runPreflight(profile); err != nil {
		return nil, fmt.Errorf("preflight failed for profile %s: %w", profile, err)
	}

	m.mu.RLock()
	state := m.runState
	addr := m.cfg.UIAddr
	m.mu.RUnlock()
	if state != "IDLE" && state != runtimeview.ProcessStopped && state != runtimeview.ProcessFailed {
		return nil, errors.New("已有运行，请先明确停止，或另开终端用 --run-once 独立验收")
	}

	rd, err := supervisor.CreateRunDir(m.cfg.RunRoot, profile, paddingMode)
	if err != nil {
		return nil, err
	}
	// Write 0600 role access tokens strictly under keys/ (never served via HTTP).
	if err := m.auth.WriteAccessFile0600(filepath.Join(rd.KeysDir, "ui-access.json")); err != nil {
		return nil, err
	}

	manifest := &supervisor.RunManifest{
		Schema:      "dvpn-lab-manifest/v1",
		RunID:       rd.RunID,
		Profile:     profile,
		PaddingMode: paddingMode,
		RunDir:      rd.Path,
		CreatedAt:   time.Now().UTC(),
		UIAddr:      addr,
		Ports:       make(map[string]int),
		PIDs:        make(map[string]int),
		Status:      "CREATED",
	}
	if err := rd.SaveManifest(manifest); err != nil {
		return nil, err
	}

	m.mu.Lock()
	m.runDir = rd
	m.sup = supervisor.New(rd.RunID, m.bus)
	m.profile = profile
	m.paddingMode = paddingMode
	m.runState = "CREATED"
	m.startedAt = time.Now().UTC()
	m.lastError = ""
	m.manifest = manifest
	m.ports = make(map[string]int)
	m.evmInfo = nil
	m.evmManifest = nil
	m.evmManifestPath = ""
	m.escrowURL = ""
	m.escrowPubHex = ""
	m.transfer = TransferConfig{}
	m.settler = nil
	m.escrowGrace = m.cfg.DefaultGrace
	m.escrowAdminToken = ""
	m.escrowUserToken = ""
	m.dpControlSock = ""
	m.dpControlToken = ""
	m.dpClient = nil
	m.dpReady = false
	m.relayIdentities = make(map[string]DPRelayIdentity)
	m.pool = Pool{}
	m.clientSnap = nil
	m.relaySnaps = make(map[string]*runtimeview.RelaySnapshot)
	m.walletLastStatus = ""
	m.walletLastBatchID = ""
	m.walletLastTxHash = ""
	m.walletLastError = ""
	m.lastTraffic = nil
	m.lastRefund = nil
	m.lastSettleByRelay = make(map[string]*SettlementOpResult)
	m.onionSettledBal = make(map[string]uint64)
	m.lastReport = nil
	m.hasConnectedOnce = false
	m.used, m.clientReserved = false, false
	m.grantTTLDefault, m.clientGrantTTL = 86400, 0
	m.reportSecrets = nil
	m.cachedEscrowStatus = nil
	m.cachedEscrowReach = "N/A"
	m.cachedEscrowAt = time.Time{}
	m.cachedWallet = nil
	m.cachedWalletDisk = nil
	m.cachedWalletFileSig = ""
	m.cachedGrants = nil
	m.cachedPending = nil
	m.cachedWalletRPC = walletRPCState{}
	m.cachedRelayBals = make(map[string]cachedRelayBal)
	m.cachedRelayTotals = make(map[string]cachedRelayTotals)
	m.autoSettle = false
	m.cachedInbox = nil
	m.cachedDestReply = "收到！"
	m.cachedAuditorChain = nil
	m.adminAuditLog = nil
	m.initialSeedAmount = 0
	m.initDefaultUserLocked(rd, profile)
	m.mu.Unlock()

	m.bus.Publish(rd.RunID, runtimeview.EventProcessStateChanged, runtimeview.ScopeLab, "lab-manager", map[string]any{
		"name":    "run",
		"state":   "CREATED",
		"profile": profile,
		"run_id":  rd.RunID,
	})
	cp := *manifest
	return &cp, nil
}

// StartOptions customize a StartRun call.
type StartOptions struct {
	Transfer    TransferConfig `json:"transfer,omitempty"`
	Profile     string         `json:"profile,omitempty"`
	PaddingMode string         `json:"padding_mode,omitempty"`
	SeedAlice   uint64         `json:"seed_alice,omitempty"`
	GrantTTLSec int            `json:"grant_ttl_sec,omitempty"`
	GraceSec    uint64         `json:"grace_sec,omitempty"`
	AutoBuy     int            `json:"auto_buy,omitempty"`
	AutoConnect bool           `json:"auto_connect,omitempty"`
	AutoSettle  bool           `json:"auto_settle,omitempty"`
}

// StartRun launches all infrastructure & services required by the selected profile.
func (m *Manager) StartRun(ctx context.Context, runID string, opts StartOptions) error {
	if !m.op.TryLock() {
		return errBusy
	}
	defer m.op.Unlock()
	m.mu.Lock()
	if m.runDir == nil || m.runDir.RunID != runID {
		m.mu.Unlock()
		return fmt.Errorf("run %q is not the active run", runID)
	}
	if m.runState != "CREATED" {
		m.mu.Unlock()
		return errors.New("只能启动新建的运行，不能重复启动或复用已停止的目录")
	}
	if (opts.Profile != "" && normalizeProfile(opts.Profile) != m.profile) || (opts.PaddingMode != "" && opts.PaddingMode != m.paddingMode) {
		m.mu.Unlock()
		return errors.New("启动配置与创建时不符")
	}
	if err := opts.configureTransfer(m.profile, m.paddingMode); err != nil {
		m.mu.Unlock()
		return err
	}
	minV := opts.Transfer.minVouchers()
	if opts.AutoBuy < 0 || opts.AutoBuy > 50 || (opts.AutoConnect && (m.profile == ProfileSchemeALocal || m.profile == ProfileSchemeAEVMLocal) && opts.AutoBuy < minV) {
		m.mu.Unlock()
		return fmt.Errorf("自动购券限 0 到 50 张，Scheme A 自动连接至少需要 %d 张", minV)
	}
	m.transfer = opts.Transfer
	m.autoSettle = opts.AutoSettle || opts.Transfer.streaming()
	m.initialSeedAmount = opts.SeedAlice
	if profileUsesEVM(m.profile) {
		if m.initialSeedAmount == 0 {
			m.initialSeedAmount = 600000
		}
		m.initialSeedAmount += uint64(len(DefaultRelayIDs)) * presetBond
	}
	m.used = opts.AutoBuy > 0 || opts.AutoConnect
	if opts.GrantTTLSec > 0 {
		m.grantTTLDefault = opts.GrantTTLSec
	}
	if opts.GraceSec > 0 {
		m.escrowGrace = time.Duration(opts.GraceSec) * time.Second
	}
	m.transfer.Grace = uint64(m.escrowGrace / time.Second)
	profile := m.profile
	paddingMode := m.paddingMode
	rd := m.runDir
	sup := m.sup
	m.runState = runtimeview.ProcessStarting
	m.lastError = ""
	m.mu.Unlock()

	fail := func(err error) error {
		_ = m.stopRun(runID)
		m.mu.Lock()
		m.runState = runtimeview.ProcessFailed
		m.lastError = runtimeview.SanitizeString(err.Error())
		if m.manifest != nil {
			m.manifest.Status = runtimeview.ProcessFailed
			_ = rd.SaveManifest(m.manifest)
		}
		m.mu.Unlock()
		m.bus.Publish(runID, runtimeview.EventRuntimeError, runtimeview.ScopeLab, "lab-manager", map[string]any{
			"profile": profile,
			"error":   runtimeview.SanitizeString(err.Error()),
		})
		return err
	}

	if err := m.runPreflight(profile); err != nil {
		return fail(err)
	}

	if profile == ProfileComponent {
		m.mu.Lock()
		m.runState = runtimeview.ProcessRunning
		if m.manifest != nil {
			m.manifest.Status = runtimeview.ProcessRunning
			_ = rd.SaveManifest(m.manifest)
		}
		m.mu.Unlock()
		return nil
	}

	// Build isolated binaries strictly into rd.BinDir (NEVER touches repo bin/).
	targets := map[string]string{
		"dvpnctl":   "./cmd/dvpnctl",
		"escrowd":   "./cmd/escrowd",
		"matrixlab": "./cmd/matrixlab",
	}
	if profileUsesDataPlane(profile) {
		targets["dhtnode"] = "./cmd/dhtnode"
		targets["dkgd"] = "./cmd/dkgd"
		targets["dkgctl"] = "./cmd/dkgctl"
		targets["dkgexport"] = "./cmd/dkgexport"
		targets["asnode"] = "./cmd/asnode"
		targets["vca"] = "./cmd/vca"
		targets["matrixgate"] = "./cmd/matrixgate"
	}
	if err := supervisor.BuildBinaries(ctx, m.cfg.RepoRoot, rd.BinDir, targets); err != nil {
		return fail(fmt.Errorf("build isolated binaries: %w", err))
	}

	// Start UDS telemetry server on host (works across unshare -Urnm netns!).
	teleSock := "unix://" + filepath.Join(rd.IPCDir, "tele.sock")
	teleSrv, err := runtimeview.NewTelemetryServer(teleSock, m.onTelemetryEnvelope)
	if err != nil {
		return fail(fmt.Errorf("start telemetry server: %w", err))
	}
	m.mu.Lock()
	m.telemetrySrv = teleSrv
	m.mu.Unlock()

	// Start Escrow / EVM infrastructure when profile needs it.
	if profileUsesEVM(profile) {
		if err := m.startEVMAndEscrow(ctx, rd, sup, opts); err != nil {
			return fail(err)
		}
	} else if profile == ProfileSchemeALocal {
		if err := m.startLocalEscrow(ctx, rd, sup, opts); err != nil {
			return fail(err)
		}
	}

	// Start isolated unshare -Urnm data-plane agent + 3 relays when profile uses TUN/onion.
	if profileUsesDataPlane(profile) {
		if err := m.startDataPlaneAndRelays(ctx, rd, sup, teleSrv, profile, paddingMode); err != nil {
			return fail(err)
		}
	}

	// Update manifest with allocated ports and PIDs.
	m.mu.Lock()
	m.runState = runtimeview.ProcessRunning
	if m.manifest != nil {
		m.manifest.Profile = profile
		m.manifest.PaddingMode = paddingMode
		m.manifest.Ports = copyIntMap(m.ports)
		m.manifest.PIDs = sup.PIDMap()
		m.manifest.Status = runtimeview.ProcessRunning
		_ = rd.SaveManifest(m.manifest)
	}
	m.mu.Unlock()

	// Optional initial voucher purchase + circuit dial for 1-click live demos.
	if opts.AutoBuy > 0 && (profileUsesEVM(profile) || profile == ProfileSchemeALocal) {
		if _, err := m.clientBuyVouchers(ctx, runID, fmt.Sprintf("init-buy-%s", runID), uint32(opts.AutoBuy), "buyer"); err != nil {
			return fail(fmt.Errorf("initial auto-buy vouchers: %w", err))
		}
	}
	if opts.AutoConnect && profileUsesDataPlane(profile) {
		if _, err := m.clientConnect(ctx, runID, opts.GrantTTLSec, false, m.transfer.Grant); err != nil {
			return fail(fmt.Errorf("initial auto-connect client: %w", err))
		}
	}

	// Populate read-only cache once synchronously and start low-frequency background sampler.
	m.refreshSlowState(ctx)
	m.startBackgroundSampler(runID)

	m.bus.Publish(runID, runtimeview.EventProcessStateChanged, runtimeview.ScopeLab, "lab-manager", map[string]any{
		"name":    "run",
		"state":   runtimeview.ProcessRunning,
		"profile": profile,
	})
	m.bus.Publish(runID, runtimeview.EventDestInboxUpdated, runtimeview.ScopeDest, "lab-manager", map[string]any{
		"state": runtimeview.ProcessRunning,
	})
	m.appendAdminAudit("run.start", "info", opts.SeedAlice, fmt.Sprintf("启动环境 (%s) · 初始发行 %d μCR", profile, opts.SeedAlice))
	return nil
}

// StopRun gracefully shuts down ONLY this run's child processes in strict reverse
// order (client -> relays -> netns infra -> escrowd -> anvil) while preserving
// all run artifacts and report.json.
func (m *Manager) StopRun(runID string) error {
	if !m.op.TryLock() {
		return errBusy
	}
	defer m.op.Unlock()
	return m.stopRun(runID)
}

func (m *Manager) stopRun(runID string) error {

	m.mu.Lock()
	if m.runDir == nil || m.runDir.RunID != runID {
		m.mu.Unlock()
		return fmt.Errorf("run %q is not active", runID)
	}
	if m.runState == runtimeview.ProcessStopped || m.runState == runtimeview.ProcessFailed {
		m.mu.Unlock()
		return nil
	}
	m.runState = runtimeview.ProcessStopping
	dpCli := m.dpClient
	dpTok := m.dpControlToken
	sup := m.sup
	teleSrv := m.telemetrySrv
	rd := m.runDir
	m.dpReady = false
	m.mu.Unlock()

	m.settler.disconnecting()
	m.stopBackgroundSampler()
	// 1. Ask dp-agent inside unshare -Urnm to gracefully shut down client -> relays -> infra.
	if dpCli != nil && dpTok != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		var out map[string]any
		_ = doDPCall(ctx, dpCli, dpTok, "/shutdown", nil, &out)
		cancel()
	}

	settleErr := m.finishSettler(context.Background())
	// 2. Stop host-side managed subprocesses in reverse order (dp-agent -> escrowd -> anvil).
	if sup != nil {
		sup.StopAll()
	}

	// 3. Close UDS telemetry receiver.
	if teleSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = teleSrv.Close(ctx)
		cancel()
	}

	m.mu.Lock()
	m.cachedEscrowReach = "STOPPED"
	m.cachedPending = nil
	if m.cachedWallet != nil {
		cp := *m.cachedWallet
		cp.BalanceStatus, cp.RefundBalanceStatus, cp.GrantBalanceStatus = "STALE", "STALE", "STALE"
		m.cachedWallet = &cp
	}
	for id, v := range m.cachedRelayBals {
		v.status = "STALE"
		m.cachedRelayBals[id] = v
	}
	m.runState = runtimeview.ProcessStopped
	m.dpClient = nil
	m.clientReserved = false
	m.telemetrySrv = nil
	if m.clientSnap != nil {
		cp := *m.clientSnap
		cp.ProcessState = runtimeview.ProcessStopped
		cp.CircuitState = runtimeview.CircuitDisconnected
		cp.UpdatedAt = time.Now().UTC()
		m.clientSnap = &cp
	}
	for k, rs := range m.relaySnaps {
		if rs != nil {
			cp := *rs
			cp.ProcessState = runtimeview.ProcessStopped
			cp.UpdatedAt = time.Now().UTC()
			m.relaySnaps[k] = &cp
		}
	}
	if m.manifest != nil && rd != nil {
		m.manifest.Status = runtimeview.ProcessStopped
		_ = rd.SaveManifest(m.manifest)
	}
	m.mu.Unlock()

	m.bus.Publish(runID, runtimeview.EventProcessStateChanged, runtimeview.ScopeLab, "lab-manager", map[string]any{
		"name":  "run",
		"state": runtimeview.ProcessStopped,
	})
	m.bus.Publish(runID, runtimeview.EventDestInboxUpdated, runtimeview.ScopeDest, "lab-manager", map[string]any{
		"state": runtimeview.ProcessStopped,
	})
	return settleErr
}

// Close stops any active run during server shutdown (Ctrl+C).
func (m *Manager) Close() {
	m.op.Lock()
	defer m.op.Unlock()
	if rid := m.ActiveRunID(); rid != "" {
		_ = m.stopRun(rid)
	}
}

func (m *Manager) startEVMAndEscrow(ctx context.Context, rd *supervisor.RunDir, sup *supervisor.Supervisor, opts StartOptions) error {
	anvilPort, err := supervisor.AllocFreeTCPPort()
	if err != nil {
		return fmt.Errorf("alloc anvil port: %w", err)
	}
	escrowPort, err := supervisor.AllocFreeTCPPort()
	if err != nil {
		return fmt.Errorf("alloc escrow port: %w", err)
	}
	anvilBin, err := findFoundryBin("anvil")
	if err != nil {
		return err
	}
	rpcURL := fmt.Sprintf("http://127.0.0.1:%d", anvilPort)
	anvilState := filepath.Join(rd.EscrowDir, "anvil-state.json")

	external := os.Getenv("DVPN_LAB_RPC")
	if external != "" {
		rpcURL = external
		local, err := escrow.Anvil(ctx, rpcURL)
		if err != nil {
			return err
		}
		block, err := local.BlockNumber(ctx)
		if err != nil || block != 0 {
			return errors.New("external Anvil must be a fresh dedicated chain")
		}
		_, port, _ := net.SplitHostPort(strings.TrimPrefix(rpcURL, "http://"))
		anvilPort, err = strconv.Atoi(port)
		if err != nil {
			return err
		}
	} else {
		_, err = sup.StartProcess(supervisor.ProcessSpec{
			Name:   "anvil",
			Role:   "evm",
			Binary: anvilBin,
			Args: []string{
				"--host", "127.0.0.1",
				"--port", strconv.Itoa(anvilPort),
				"--chain-id", strconv.FormatUint(escrow.LocalAnvilChainID, 10),
				"--silent", "--preserve-historical-states",
				"--state", anvilState,
				"--state-interval", "2",
			},
			Dir:        rd.EscrowDir,
			Env:        cleanProxyEnv(os.Environ()),
			ListenAddr: fmt.Sprintf("127.0.0.1:%d", anvilPort),
			LogPath:    filepath.Join(rd.LogsDir, "anvil.log"),
		})
		if err != nil {
			return err
		}

		probe := escrow.NewEVMClient(rpcURL, 1)
		probe.SetExpectedChainID(escrow.LocalAnvilChainID)
		ready := false
		for i := 0; i < 60; i++ {
			if !sup.IsAlive("anvil") {
				return fmt.Errorf("anvil exited early; check %s", filepath.Join(rd.LogsDir, "anvil.log"))
			}
			pctx, pcancel := context.WithTimeout(ctx, 400*time.Millisecond)
			cid, cerr := probe.ChainID(pctx)
			pcancel()
			if cerr == nil && cid != nil && cid.Uint64() == escrow.LocalAnvilChainID {
				ready = true
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if !ready {
			return fmt.Errorf("anvil did not become ready at %s", rpcURL)
		}
		sup.MarkRunning("anvil")

	}
	evmCLI, err := escrow.Anvil(ctx, rpcURL)
	if err != nil {
		return err
	}
	// Load compiled DVPNVoucherTreasury bytecode (build with forge if artifact missing).
	bytecodeHex, err := m.loadTreasuryBytecode(ctx)
	if err != nil {
		return err
	}
	bytecodeHex, issuer, err := m.genesis(ctx, rd, opts.SeedAlice, bytecodeHex)
	if err != nil {
		return err
	}
	adminKey, _ := escrow.ParseEVMPrivateKeyHex(anvilAdminKeyHex)
	vvaKey, _ := escrow.ParseEVMPrivateKeyHex(anvilVVAKeyHex)
	graceSec := uint64(m.escrowGrace / time.Second)
	if graceSec == 0 {
		graceSec = 2
	}
	contractAddr, deployRcpt, err := escrow.DeployTreasuryOnChain(ctx, evmCLI, adminKey, bytecodeHex, adminKey.Address(), vvaKey.Address(), graceSec)
	if err != nil {
		return fmt.Errorf("deploy DVPNVoucherTreasury: %w", err)
	}
	evmManifest, err := escrow.BuildVerifiedDeploymentManifest(ctx, evmCLI, escrow.LocalAnvilChainID, contractAddr, deployRcpt, adminKey.Address(), vvaKey.Address(), graceSec)
	if err != nil {
		return fmt.Errorf("verify DVPNVoucherTreasury manifest: %w", err)
	}
	manifestPath := filepath.Join(rd.EscrowDir, "deployment-manifest.json")
	if err := escrow.SaveEVMDeploymentManifest(manifestPath, evmManifest); err != nil {
		return err
	}
	mRaw, _ := os.ReadFile(manifestPath)
	mSum := sha256.Sum256(mRaw)

	adminTok := randomHexOrPanic(24)
	userTok := randomHexOrPanic(24)
	keysDir := filepath.Join(rd.EscrowDir, "keys")
	dataDir := filepath.Join(rd.EscrowDir, "data")
	pubOut := filepath.Join(rd.EscrowDir, "escrow.pub")
	_ = os.MkdirAll(keysDir, 0o700)
	_ = os.MkdirAll(dataDir, 0o700)

	escrowURL := fmt.Sprintf("http://127.0.0.1:%d", escrowPort)
	if err = startReviewers(rd, sup, escrow.LabNetwork{RPC: rpcURL, Manifest: evmManifest, Issuer: escrowURL, EscrowPub: issuer}); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(rd.ClientDir, "issuer.token"), []byte(userTok), 0600); err != nil {
		return err
	}
	escrowEnv := append(cleanProxyEnv(os.Environ()),
		"DVPN_REVIEW_DIR="+rd.IPCDir,
		"DVPN_EVM_VVA_KEY="+anvilVVAKeyHex,
		"DVPN_EVM_ADMIN_KEY="+anvilAdminKeyHex,
		"DVPN_VVA_ADMIN_TOKEN="+adminTok,
		"DVPN_VVA_USER_TOKEN="+userTok,
	)
	_, err = sup.StartProcess(supervisor.ProcessSpec{
		Name:   "escrowd",
		Role:   "escrow",
		Binary: filepath.Join(rd.BinDir, "escrowd"),
		Args: []string{
			"-listen", fmt.Sprintf("127.0.0.1:%d", escrowPort),
			"-evm-rpc", rpcURL,
			"-lab-anvil-gas-cap=" + strconv.FormatBool(m.transfer.streaming()),
			"-evm-manifest", manifestPath,
			"-key-dir", keysDir,
			"-evm-data-dir", dataDir,
			"-denomination", strconv.FormatUint(m.transfer.Denomination, 10),
			"-key-ttl", "72h",
			"-grace", fmt.Sprintf("%ds", graceSec),
			"-pub-out", pubOut,
		},
		Dir:        rd.EscrowDir,
		Env:        escrowEnv,
		ListenAddr: fmt.Sprintf("127.0.0.1:%d", escrowPort),
		LogPath:    filepath.Join(rd.LogsDir, "escrowd.log"),
	})
	if err != nil {
		return err
	}

	if err := waitEscrowReady(ctx, sup, escrowURL, pubOut, filepath.Join(rd.LogsDir, "escrowd.log")); err != nil {
		return err
	}
	sup.MarkRunning("escrowd")
	pubRaw, err := os.ReadFile(pubOut)
	if err != nil {
		return err
	}
	escrowPubHex := strings.TrimSpace(string(pubRaw))

	m.mu.Lock()
	m.ports["anvil"] = anvilPort
	m.ports["escrowd"] = escrowPort
	m.escrowURL = escrowURL
	m.escrowPubHex = escrowPubHex
	m.escrowAdminToken = adminTok
	m.escrowUserToken = userTok
	m.evmManifest = evmManifest
	m.evmManifestPath = manifestPath
	m.evmInfo = &EVMRuntimeInfo{
		Enabled:         true,
		NetworkLabel:    "Local Anvil (ChainID 31337 · Test Only)",
		ChainID:         evmManifest.ChainID,
		RPCURL:          rpcURL,
		ContractAddress: evmManifest.ContractAddress,
		RuntimeCodeHash: evmManifest.RuntimeCodeHash,
		DeployBlock:     evmManifest.DeployBlock,
		DeployTxHash:    evmManifest.DeployTxHash,
		ManifestHash:    "0x" + hex.EncodeToString(mSum[:]),
		Scope:           evmManifest.Scope,
		AdminAddress:    evmManifest.Admin,
		VVAAddress:      evmManifest.VVA,
		Verified:        true,
	}
	m.mu.Unlock()

	return nil
}

func (m *Manager) startLocalEscrow(ctx context.Context, rd *supervisor.RunDir, sup *supervisor.Supervisor, opts StartOptions) error {
	escrowPort, err := supervisor.AllocFreeTCPPort()
	if err != nil {
		return fmt.Errorf("alloc escrow port: %w", err)
	}
	adminTok := randomHexOrPanic(24)
	userTok := randomHexOrPanic(24)
	keysDir := filepath.Join(rd.EscrowDir, "keys")
	statePath := filepath.Join(rd.EscrowDir, "escrow-state.json")
	pubOut := filepath.Join(rd.EscrowDir, "escrow.pub")
	_ = os.MkdirAll(keysDir, 0o700)
	graceSec := uint64(m.escrowGrace / time.Second)
	if graceSec == 0 {
		graceSec = 1
	}

	escrowEnv := append(cleanProxyEnv(os.Environ()),
		"DVPN_VVA_ADMIN_TOKEN="+adminTok,
		"DVPN_VVA_USER_TOKEN="+userTok,
	)
	_, err = sup.StartProcess(supervisor.ProcessSpec{
		Name:   "escrowd",
		Role:   "escrow",
		Binary: filepath.Join(rd.BinDir, "escrowd"),
		Args: []string{
			"-listen", fmt.Sprintf("127.0.0.1:%d", escrowPort),
			"-state", statePath,
			"-key-dir", keysDir,
			"-denomination", strconv.FormatUint(m.transfer.Denomination, 10),
			"-key-ttl", "72h",
			"-grace", fmt.Sprintf("%ds", graceSec),
			"-pub-out", pubOut,
		},
		Dir:        rd.EscrowDir,
		Env:        escrowEnv,
		ListenAddr: fmt.Sprintf("127.0.0.1:%d", escrowPort),
		LogPath:    filepath.Join(rd.LogsDir, "escrowd.log"),
	})
	if err != nil {
		return err
	}
	escrowURL := fmt.Sprintf("http://127.0.0.1:%d", escrowPort)
	if err := waitEscrowReady(ctx, sup, escrowURL, pubOut, filepath.Join(rd.LogsDir, "escrowd.log")); err != nil {
		return err
	}
	sup.MarkRunning("escrowd")
	pubRaw, err := os.ReadFile(pubOut)
	if err != nil {
		return err
	}
	escrowPubHex := strings.TrimSpace(string(pubRaw))

	m.mu.Lock()
	m.ports["escrowd"] = escrowPort
	m.escrowURL = escrowURL
	m.escrowPubHex = escrowPubHex
	m.escrowAdminToken = adminTok
	m.escrowUserToken = userTok
	m.mu.Unlock()

	seedAmt := opts.SeedAlice
	if seedAmt == 0 {
		seedAmt = 600_000
	}
	if _, err := m.adminIssueCredits(ctx, rd.RunID, "init-seed-alice-"+rd.RunID, "alice", seedAmt); err != nil {
		return fmt.Errorf("seed local alice credits: %w", err)
	}
	return nil
}

func (m *Manager) startDataPlaneAndRelays(
	ctx context.Context,
	rd *supervisor.RunDir,
	sup *supervisor.Supervisor,
	teleSrv *runtimeview.TelemetryServer,
	profile, paddingMode string,
) error {
	// Register unique per-process telemetry tokens (strict sender isolation!).
	teleTokens := make(map[string]string, 4)
	cliTok := randomHexOrPanic(24)
	teleTokens["client-alice"] = cliTok
	teleSrv.RegisterSender("client-alice", "client", cliTok)
	for _, rid := range DefaultRelayIDs {
		rtok := randomHexOrPanic(24)
		teleTokens[rid] = rtok
		teleSrv.RegisterSender(rid, "relay", rtok)
	}

	// If Escrow is active, open host UDS -> TCP bridge so relays inside unshare -Urnm reach host escrowd!
	var bridgeSock string
	var escrowPort int
	var escrowPub string
	requireEscrow := profile == ProfileSchemeALocal || profile == ProfileSchemeAEVMLocal
	if requireEscrow {
		m.mu.RLock()
		escrowPort = m.ports["escrowd"]
		escrowPub = m.escrowPubHex
		m.mu.RUnlock()
		bridgeSock = filepath.Join(rd.IPCDir, "esc.sock")
		if err := sup.StartUDSToTCPBridge(bridgeSock, fmt.Sprintf("127.0.0.1:%d", escrowPort)); err != nil {
			return fmt.Errorf("start escrow uds bridge: %w", err)
		}
	}

	dpSock := filepath.Join(rd.IPCDir, "dp.sock")
	dpTok := randomHexOrPanic(24)
	dpEnv := append(cleanProxyEnv(os.Environ()), DPControlTokenEnv+"="+dpTok)
	_, err := sup.StartProcess(supervisor.ProcessSpec{
		Name:    "dp-agent",
		Role:    "netns",
		Binary:  "unshare",
		Args:    []string{"-Urnm", m.cfg.SelfBin, "dp-agent", "-control-sock", dpSock, "-run-dir", rd.Path},
		Dir:     rd.Path,
		Env:     dpEnv,
		LogPath: filepath.Join(rd.LogsDir, "dp-agent.log"),
	})
	if err != nil {
		return fmt.Errorf("start dp-agent under unshare -Urnm: %w", err)
	}

	dpCLI := newUDSHTTPClient(dpSock, 45*time.Second)
	dpUp := false
	for i := 0; i < 60; i++ {
		if !sup.IsAlive("dp-agent") {
			return errors.New("dp-agent exited early, see local dp-agent.log")
		}
		var h map[string]any
		if callErr := doDPCall(ctx, dpCLI, dpTok, "/health", nil, &h); callErr == nil {
			dpUp = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !dpUp {
		return errors.New("dp-agent control socket did not become ready")
	}
	sup.MarkRunning("dp-agent")

	var infraResp DPStartInfraResp
	if err := doDPCall(ctx, dpCLI, dpTok, "/start-infra", DPStartInfraReq{
		BondedPool:        profile == ProfileSchemeAEVMLocal,
		Transfer:          m.transfer,
		RunID:             rd.RunID,
		PaddingMode:       paddingMode,
		RequireEscrow:     requireEscrow,
		EscrowPort:        escrowPort,
		EscrowBridgeSock:  bridgeSock,
		EscrowPubHex:      escrowPub,
		TelemetryEndpoint: teleSrv.Endpoint(),
		TelemetryTokens:   teleTokens,
	}, &infraResp); err != nil {
		return fmt.Errorf("dp-agent start-infra: %w", err)
	}

	if profile == ProfileSchemeAEVMLocal {
		if err := setupBonds(ctx, rd, infraResp.Relays); err != nil {
			return fmt.Errorf("preset stake: %w", err)
		}
	}
	var relaysResp struct {
		OK        bool                     `json:"ok"`
		Processes []supervisor.ProcessInfo `json:"processes"`
	}
	if err := doDPCall(ctx, dpCLI, dpTok, "/start-relays", nil, &relaysResp); err != nil {
		return fmt.Errorf("dp-agent start-relays: %w", err)
	}

	m.mu.Lock()
	m.dpControlSock = dpSock
	for _, tok := range teleTokens {
		m.reportSecrets = append(m.reportSecrets, tok)
	}
	m.dpControlToken = dpTok
	m.dpClient = dpCLI
	m.dpReady = true
	m.relayIdentities = infraResp.Relays
	m.ports["matrixgate"] = infraResp.GatePort
	m.ports["http_target"] = infraResp.HTTPPort
	if infraResp.HTTPSPort > 0 {
		m.ports["https_target"] = infraResp.HTTPSPort
	}
	m.clientSnap = &runtimeview.ClientSnapshot{
		RunID:        rd.RunID,
		ClientID:     "client-alice",
		Source:       "lab-supervisor",
		UpdatedAt:    time.Now().UTC(),
		ProcessState: runtimeview.ProcessStopped,
		CircuitState: runtimeview.CircuitDisconnected,
		HopCount:     len(infraResp.Hops),
		Hops:         infraResp.Hops,
		Transport:    "TLS1.3_ECH",
		PaddingMode:  paddingMode,
		ByteUnit:     onionmeter.ByteUnitOnionCellWire,
	}
	m.mu.Unlock()

	for _, p := range relaysResp.Processes {
		sup.MarkExternal(p)
	}
	return nil
}

// onTelemetryEnvelope handles authenticated real-time snapshots from onion-client and onion-relay.
// When MetricsOnly is true, cached Grants/Receipts slices are preserved so high-frequency
// counter updates remain O(1) without erasing detail tables.
func (m *Manager) onTelemetryEnvelope(env runtimeview.TelemetryEnvelope) {
	m.mu.Lock()
	if m.runDir == nil || m.runState == runtimeview.ProcessStopping || m.runState == runtimeview.ProcessStopped || m.runState == runtimeview.ProcessFailed || (env.RunID != "" && env.RunID != m.runDir.RunID) {
		m.mu.Unlock()
		return
	}
	runID := m.runDir.RunID
	switch env.Role {
	case "client":
		if env.Client != nil {
			if m.clientSnap != nil && env.Client.UpdatedAt.Before(m.clientSnap.UpdatedAt) {
				m.mu.Unlock()
				return
			}
			cp := *env.Client
			if cp.MetricsOnly && m.clientSnap != nil && cp.CircID == m.clientSnap.CircID {
				cp.Grants = m.clientSnap.Grants
				cp.Receipts = m.clientSnap.Receipts
				cp.GrantsTruncated = m.clientSnap.GrantsTruncated
				cp.ReceiptsTruncated = m.clientSnap.ReceiptsTruncated
				if cp.DetailsVersion == 0 {
					cp.DetailsVersion = m.clientSnap.DetailsVersion
				}
			}
			m.clientSnap = &cp
		}
	case "relay":
		if env.Relay != nil {
			cp := *env.Relay
			prev := m.relaySnaps[env.SenderID]
			if prev != nil && cp.UpdatedAt.Before(prev.UpdatedAt) {
				m.mu.Unlock()
				return
			}
			if cp.MetricsOnly && prev != nil {
				cp.Grants = prev.Grants
				cp.Receipts = prev.Receipts
				cp.GrantsTruncated = prev.GrantsTruncated
				cp.ReceiptsTruncated = prev.ReceiptsTruncated
				if cp.DetailsVersion == 0 {
					cp.DetailsVersion = prev.DetailsVersion
				}
				// Preserve full untruncated totals on MetricsOnly ticks unless the
				// snapshot carries authoritative updated aggregate fields.
				if cp.TotalConfirmedWireBytes > 0 || cp.TotalPendingEstimateAmount > 0 {
					m.cachedRelayTotals[env.SenderID] = cachedRelayTotals{
						confirmedWireBytes: cp.TotalConfirmedWireBytes,
						confirmedAmount:    cp.TotalPendingEstimateAmount,
					}
				} else {
					prevTotals := m.cachedRelayTotals[env.SenderID]
					cp.TotalConfirmedWireBytes = prevTotals.confirmedWireBytes
					cp.TotalPendingEstimateAmount = prevTotals.confirmedAmount
				}
			} else {
				// Always trust the data-plane full untruncated aggregates rather than
				// summing truncated UI summary slices (which cap at 50 items).
				m.cachedRelayTotals[env.SenderID] = cachedRelayTotals{
					confirmedWireBytes: cp.TotalConfirmedWireBytes,
					confirmedAmount:    cp.TotalPendingEstimateAmount,
				}
			}
			if len(cp.ObservedFrames) == 0 && prev != nil && len(prev.ObservedFrames) > 0 && cp.ObservedSeq >= prev.ObservedSeq {
				cp.ObservedFrames = prev.ObservedFrames
				if cp.ObservedSeq == 0 {
					cp.ObservedSeq = prev.ObservedSeq
				}
			}
			m.relaySnaps[env.SenderID] = &cp
		}
	}
	m.mu.Unlock()

	if env.Role == "client" && env.Client != nil {
		sseSnap := *env.Client
		sseSnap.Grants = nil
		sseSnap.Receipts = nil
		if payload, err := runtimeview.StructToSanitizedMap(&sseSnap); err == nil {
			m.bus.Publish(runID, env.EventType, runtimeview.ScopeClient, "onion-client", payload)
		}
	} else if env.Role == "relay" && env.Relay != nil {
		sseSnap := *env.Relay
		sseSnap.Grants = nil
		sseSnap.Receipts = nil
		sseSnap.ObservedFrames = nil
		if payload, err := runtimeview.StructToSanitizedMap(&sseSnap); err == nil {
			m.bus.Publish(runID, env.EventType, runtimeview.RelayScope(env.SenderID), "onion-relay", payload)
		}
	}
}

// -----------------------------------------------------------------------------
// Operator / Lab Actions (strictly RoleLab)
// -----------------------------------------------------------------------------

func (m *Manager) adminIssueCredits(ctx context.Context, runID, reqID, account string, amount uint64) (map[string]any, error) {
	m.mu.RLock()
	if m.runDir == nil || m.runDir.RunID != runID {
		m.mu.RUnlock()
		return nil, fmt.Errorf("run %q is not active", runID)
	}
	escrowURL := m.escrowURL
	adminTok := m.escrowAdminToken
	isEVM := profileUsesEVM(m.profile)
	m.mu.RUnlock()
	if escrowURL == "" {
		return nil, errors.New("active profile does not run escrowd")
	}
	if isEVM {
		return nil, errors.New("请由两位管理人分别签署发放提案")
	}
	if strings.TrimSpace(account) == "" {
		account = "alice"
	}
	if strings.TrimSpace(reqID) == "" {
		reqID = "lab-credit-" + randomHexOrPanic(8)
	}
	cli := escrow.NewHTTPClient(escrowURL)
	cli.AdminToken = adminTok
	bal, err := cli.AdminIssueCreditWithKey(ctx, reqID, account, amount)
	if err != nil {
		return nil, err
	}
	res := map[string]any{
		"ok":         true,
		"run_id":     runID,
		"request_id": reqID,
		"account":    account,
		"amount":     amount,
		"balance":    bal,
	}
	m.mu.Lock()
	m.lastError = ""
	m.walletLastError = ""
	m.mu.Unlock()
	m.refreshSlowState(ctx)
	acctShort := account
	if len(acctShort) > 14 {
		acctShort = acctShort[:6] + "…" + acctShort[len(acctShort)-4:]
	}
	m.appendAdminAudit("admin.issue_credits", "warn", amount, fmt.Sprintf("总控台额外发放积分 +%d μCR → %s", amount, acctShort))
	m.bus.Publish(runID, runtimeview.EventProcessStateChanged, runtimeview.ScopeLab, "escrowd", map[string]any{
		"action":     "credits_issued",
		"request_id": reqID,
		"amount":     amount,
	})
	return res, nil
}

func (m *Manager) adminSetPaused(ctx context.Context, runID string, paused bool) (map[string]any, error) {
	m.mu.RLock()
	if m.runDir == nil || m.runDir.RunID != runID {
		m.mu.RUnlock()
		return nil, fmt.Errorf("run %q is not active", runID)
	}
	escrowURL := m.escrowURL
	adminTok := m.escrowAdminToken
	evm := profileUsesEVM(m.profile)
	m.mu.RUnlock()
	if evm {
		return nil, errors.New("请由两位管理人分别签署暂停或恢复提案")
	}
	if escrowURL == "" {
		return nil, errors.New("active profile does not run escrowd")
	}
	cli := escrow.NewHTTPClient(escrowURL)
	cli.AdminToken = adminTok
	if err := cli.AdminSetPaused(ctx, paused); err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.lastError = ""
	m.mu.Unlock()
	m.refreshSlowState(ctx)
	if paused {
		m.appendAdminAudit("admin.pause", "warn", 0, "总控台暂停了全网账本（冻结交易与结算）")
	} else {
		m.appendAdminAudit("admin.resume", "ok", 0, "总控台恢复了全网账本")
	}
	res := map[string]any{"ok": true, "run_id": runID, "paused": paused}
	m.bus.Publish(runID, runtimeview.EventProcessStateChanged, runtimeview.ScopeLab, "escrowd", map[string]any{
		"action": "pause_changed",
		"paused": paused,
	})
	return res, nil
}

// -----------------------------------------------------------------------------
// Client Actions (strictly RoleClient; buyer keys stay inside Go!)
// -----------------------------------------------------------------------------

func (m *Manager) clientBuyVouchers(ctx context.Context, runID, reqID string, count uint32, source string) (map[string]any, error) {
	if count == 0 || count > 200 {
		return nil, errors.New("单次购券数量须在 1 到 200 张之间")
	}
	source = strings.ToLower(strings.TrimSpace(source))
	if source == "" {
		source = "buyer"
	}
	if source != "buyer" && source != "refund" {
		return nil, errors.New("购券扣款来源仅支持 buyer（主积分账户）或 refund（独立退款账户）")
	}
	m.mu.RLock()
	if m.clientReserved {
		m.mu.RUnlock()
		return nil, errOnline
	}
	if m.runDir == nil || (runID != "" && m.runDir.RunID != runID) {
		m.mu.RUnlock()
		return nil, errors.New("no active run")
	}
	rd := m.runDir
	profile := m.profile
	escrowURL := m.escrowURL
	userTok := m.escrowUserToken
	evmManifestPath := m.evmManifestPath
	evmInfo := m.evmInfo
	u := m.activeUserLocked()
	m.mu.RUnlock()

	if escrowURL == "" {
		return nil, errors.New("active profile does not use blind-voucher escrow")
	}
	userDir := u.dir
	if userDir == "" {
		userDir = rd.ClientDir
	}
	if err := os.MkdirAll(userDir, 0o700); err != nil {
		return nil, err
	}
	walletPath := filepath.Join(userDir, "wallet.json")
	reqID = strings.TrimSpace(reqID)
	if reqID == "" {
		return nil, errors.New("购券必须提供稳定的 request_id，重试时请沿用原编号")
	}

	buyerAcct := u.Account
	buyerKeyHex := u.buyerKeyHex
	buyerSubDir := "evm-buyer"
	if source == "refund" {
		buyerAcct = u.RefundDest
		buyerKeyHex = u.refundKeyHex
		buyerSubDir = "evm-buyer-refund"
	}

	if profileUsesEVM(profile) {
		if u.External {
			return nil, errors.New("请用自持钱包 dvpnctl buy 签名购买")
		}
		if evmInfo == nil || evmManifestPath == "" {
			return nil, errors.New("EVM environment is not initialized")
		}
		refundKey, err := escrow.ParseEVMPrivateKeyHex(u.refundKeyHex)
		if err != nil {
			return nil, err
		}
		res, err := escrow.BuyVoucherBatchEVM(ctx, escrow.BuyerBatchConfig{
			RPCURL:       evmInfo.RPCURL,
			ManifestPath: evmManifestPath,
			EscrowURL:    escrowURL,
			UserToken:    userTok,
			BuyerKeyHex:  buyerKeyHex, RefundKey: refundKey,
			Count:      count,
			RequestID:  reqID,
			BuyerDir:   filepath.Join(userDir, buyerSubDir),
			WalletPath: walletPath,
		})
		if err != nil {
			m.mu.Lock()
			m.walletLastStatus = "FAILED"
			m.walletLastError = runtimeview.SanitizeString(err.Error())
			m.mu.Unlock()
			return nil, err
		}
		m.mu.Lock()
		m.walletLastStatus = res.TxStatus
		m.walletLastBatchID = res.BatchID
		m.walletLastTxHash = res.TxHash
		m.walletLastError = ""
		m.mu.Unlock()
		m.refreshSlowState(ctx)
		out, err := runtimeview.StructToSanitizedMap(res)
		if err != nil {
			return nil, err
		}
		out["ok"] = true
		out["ledger_mode"] = "evm-anvil-31337"
		out["source"] = source
		out["user_id"] = u.ID
		m.bus.Publish(rd.RunID, runtimeview.EventClientWalletSummaryChanged, runtimeview.ScopeClient, "client-agent", out)
		return out, nil
	}

	wallet, ks, err := buyLocal(ctx, escrowURL, userTok, buyerAcct, walletPath, reqID, count)
	if err != nil {
		m.mu.Lock()
		m.walletLastStatus = "FAILED"
		m.walletLastError = runtimeview.SanitizeString(err.Error())
		m.mu.Unlock()
		m.refreshSlowState(ctx)
		return nil, err
	}
	avail := 0
	for _, e := range wallet.Entries {
		if e != nil && !e.Spent && !e.Pending {
			avail++
		}
	}
	res := map[string]any{
		"ok":               true,
		"ledger_mode":      "local-go-json",
		"request_id":       reqID,
		"buyer_address":    buyerAcct,
		"source":           source,
		"user_id":          u.ID,
		"key_id":           ks.KeyID,
		"count":            count,
		"denomination":     ks.Denomination,
		"total_cost":       uint64(count) * ks.Denomination,
		"tx_status":        "CONFIRMED_LOCAL",
		"wallet_available": avail,
		"wallet_total":     len(wallet.Entries),
	}
	m.mu.Lock()
	m.walletLastStatus = "CONFIRMED_LOCAL"
	m.walletLastBatchID = reqID
	m.walletLastTxHash = ""
	m.walletLastError = ""

	m.mu.Unlock()
	m.mu.Lock()
	m.walletLastError = ""
	m.mu.Unlock()
	m.refreshSlowState(ctx)
	m.bus.Publish(rd.RunID, runtimeview.EventClientWalletSummaryChanged, runtimeview.ScopeClient, "client-agent", res)
	return res, nil
}

func (m *Manager) clientConnect(ctx context.Context, runID string, grantTTLSec int, forceRefresh bool, capBytes uint64) (*DPConnectClientResp, error) {
	m.mu.RLock()
	if m.clientReserved {
		m.mu.RUnlock()
		return nil, errOnline
	}
	if m.runDir == nil || (runID != "" && m.runDir.RunID != runID) {
		m.mu.RUnlock()
		return nil, errors.New("no active run")
	}
	if !m.dpReady || m.dpClient == nil {
		m.mu.RUnlock()
		return nil, errors.New("data plane is not running in this profile")
	}
	rd := m.runDir
	dpCLI := m.dpClient
	dpTok := m.dpControlToken
	profile := m.profile
	refresh := forceRefresh || m.hasConnectedOnce
	if grantTTLSec <= 0 {
		grantTTLSec = m.grantTTLDefault
	}
	transfer := m.transfer
	u := m.activeUserLocked()
	m.mu.RUnlock()

	if profile == ProfileSchemeAEVMLocal {
		if err := m.refreshPool(ctx, true); err != nil {
			return nil, err
		}
		refresh = true
	}
	price := transfer.effectivePrice()
	maxBytes := uint64(1 << 20)
	if profile == ProfileSchemeALocal || profile == ProfileSchemeAEVMLocal {
		if capBytes == 0 {
			capBytes = transfer.Grant
		}
		if capBytes == 0 {
			capBytes = demoGrantBytes
		}
		maxBytes = capBytes
		if transfer.streaming() {
			maxBytes = transfer.Grant
			grantTTLSec = transfer.TTL
		} else if transfer.Denomination > 0 {
			maxAllowed := (transfer.Denomination / price / 1200) * 1200
			if maxAllowed > 0 && maxBytes > maxAllowed {
				maxBytes = maxAllowed
			}
			if maxBytes < 2400 || maxBytes%1200 != 0 {
				return nil, errors.New("单份授权容量须为 1200 B 的整数倍且至少 2400 B")
			}
		}
	}
	userDir := u.dir
	if userDir == "" {
		userDir = rd.ClientDir
	}
	req := DPConnectClientReq{
		RefreshRoute:   refresh,
		PayExitForward: transfer.PayExitForward,
		GrantTTLSec:    grantTTLSec,
		MaxBytes:       maxBytes,
		PricePerByte:   price,
	}
	if profile == ProfileSchemeALocal || profile == ProfileSchemeAEVMLocal {
		minV := transfer.minVouchers()
		walletPath := filepath.Join(userDir, "wallet.json")
		w, err := blindvoucher.LoadWalletJSON(walletPath)
		if err != nil {
			return nil, fmt.Errorf("当前用户（%s）尚无本地盲券，请先购买至少 %d 张盲券: %w", u.Name, minV, err)
		}
		avail := 0
		for _, e := range w.Entries {
			if e != nil && !e.Spent && !e.Pending {
				avail++
			}
		}
		if avail < minV {
			return nil, fmt.Errorf("建立三跳连接至少需要 %d 张可用盲券，当前仅有 %d 张", minV, avail)
		}
		req.VouchersPath = walletPath
		req.JournalPath = filepath.Join(userDir, "journal.json")
		// The redemption journal spans reconnects. Only the manager materializes funded-grants.json.
	}

	m.mu.Lock()
	if m.clientReserved {
		m.mu.Unlock()
		return nil, errOnline
	}
	m.clientReserved = true
	m.clientSnap, m.lastTraffic = nil, nil
	m.hasConnectedOnce = true // even a failed attempt may have used its tickets
	m.mu.Unlock()
	var resp DPConnectClientResp
	if err := doDPCall(ctx, dpCLI, dpTok, "/connect-client", req, &resp); err != nil || !resp.Connected || len(resp.Hops) != 3 {
		if err == nil {
			err = errors.New("三跳连接未确认")
		}
		cleanup, cancel := context.WithTimeout(context.Background(), 9*time.Second)
		defer cancel()
		return nil, errors.Join(err, m.clientDisconnect(cleanup, runID))
	}
	m.mu.Lock()
	m.clientGrantTTL = grantTTLSec
	m.walletLastError = ""
	if m.clientSnap == nil {
		m.clientSnap = &runtimeview.ClientSnapshot{RunID: runID, ClientID: "client-" + u.ID, Source: "lab-supervisor", ProcessState: runtimeview.ProcessRunning, CircuitState: runtimeview.CircuitEstablished, UpdatedAt: time.Now().UTC(), PaddingMode: m.paddingMode}
	}
	cp := *m.clientSnap
	cp.Hops = resp.Hops
	cp.HopCount = len(resp.Hops)
	cp.LastError = ""
	m.clientSnap = &cp
	m.mu.Unlock()
	m.startSettler()
	m.syncDPProcesses(ctx)
	m.wakeSampler()
	return &resp, nil
}

func (m *Manager) clientDisconnect(ctx context.Context, runID string) error {
	m.mu.RLock()
	if m.runDir == nil || (runID != "" && m.runDir.RunID != runID) {
		m.mu.RUnlock()
		return errors.New("no active run")
	}
	if !m.dpReady || m.dpClient == nil {
		m.mu.RUnlock()
		return errors.New("data plane is not running")
	}
	dpCLI := m.dpClient
	dpTok := m.dpControlToken
	m.mu.RUnlock()

	var out struct {
		OK        bool  `json:"ok"`
		Connected *bool `json:"connected"`
		ExitCode  *int  `json:"client_exit_code"`
	}
	m.settler.disconnecting()
	if err := doDPCall(ctx, dpCLI, dpTok, "/disconnect-client", nil, &out); err != nil {
		return err
	}
	if !out.OK || out.Connected == nil || *out.Connected {
		return errors.New("断开未确认，请重试")
	}
	m.mu.Lock()
	m.clientReserved = false
	m.walletLastError = ""
	if m.clientSnap != nil {
		cp := *m.clientSnap
		cp.ProcessState, cp.CircuitState = runtimeview.ProcessStopped, runtimeview.CircuitDisconnected
		cp.UpdatedAt = time.Now().UTC()
		if checkClientExit(out.ExitCode) == nil {
			cp.LastError = ""
		}
		m.clientSnap = &cp
	}
	m.mu.Unlock()
	m.syncDPProcesses(ctx)
	m.wakeSampler()
	return errors.Join(checkClientExit(out.ExitCode), m.finishSettler(ctx))
}

func checkClientExit(code *int) error {
	// A failed handshake can end before a process exists. A terminated
	// process with a nonzero status is never a clean acceptance run.
	if code != nil && *code != 0 {
		return fmt.Errorf("onion-client 异常退出，退出码 %d，连接已释放，请核对钱包日志", *code)
	}
	return nil
}

func (m *Manager) clientSendTraffic(ctx context.Context, runID string, payloadBytes int) (*DPTrafficResp, error) {
	return m.clientSendTrafficReq(ctx, runID, DPTrafficReq{PayloadBytes: payloadBytes, Target: "probe"})
}

func (m *Manager) clientSendTrafficReq(ctx context.Context, runID string, req DPTrafficReq) (*DPTrafficResp, error) {
	m.mu.RLock()
	if m.runDir == nil || (runID != "" && m.runDir.RunID != runID) {
		m.mu.RUnlock()
		return nil, errors.New("no active run")
	}
	if !m.dpReady || m.dpClient == nil {
		m.mu.RUnlock()
		return nil, errors.New("data plane is not running")
	}
	rd := m.runDir
	dpCLI := m.dpClient
	dpTok := m.dpControlToken
	m.mu.RUnlock()

	target := strings.ToLower(strings.TrimSpace(req.Target))
	if target == "" {
		target = "probe"
	}
	req.Target = target
	var resp DPTrafficResp
	err := doDPCall(ctx, dpCLI, dpTok, "/send-traffic", req, &resp)
	badProbe := target == "probe" && (req.PayloadBytes < 64 || req.PayloadBytes > 256*1024 || resp.PayloadBytes != req.PayloadBytes || resp.BodyBytes != len(probeBody(req.PayloadBytes)))
	badTarget := target != "probe" && resp.BodyBytes == 0
	if err != nil || !resp.OK || resp.HTTPStatus != http.StatusOK || badProbe || badTarget || resp.HeadersUS <= 0 || resp.TotalUS < resp.HeadersUS {
		m.mu.Lock()
		m.lastTraffic = nil
		m.mu.Unlock()
		if err == nil {
			err = errors.New("HTTP 返回内容或计时不匹配")
		}
		return nil, err
	}
	m.mu.Lock()
	m.lastTraffic = &resp
	m.walletLastError = ""
	if m.clientSnap != nil && m.clientSnap.LastError != "" {
		cp := *m.clientSnap
		cp.LastError = ""
		m.clientSnap = &cp
	}
	m.mu.Unlock()
	if target == "inbox" {
		m.syncInbox(ctx)
	}
	m.wakeSampler()
	if payload, err := runtimeview.StructToSanitizedMap(resp); err == nil {
		m.bus.Publish(rd.RunID, runtimeview.EventClientWalletSummaryChanged, runtimeview.ScopeClient, "traffic-probe", payload)
	}
	return &resp, nil
}

func (m *Manager) syncInbox(ctx context.Context) {
	m.mu.RLock()
	dpCLI := m.dpClient
	dpTok := m.dpControlToken
	dpReady := m.dpReady
	m.mu.RUnlock()
	if !dpReady || dpCLI == nil {
		return
	}
	qctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	var resp struct {
		OK        bool               `json:"ok"`
		Messages  []DeliveredMessage `json:"messages"`
		AutoReply string             `json:"auto_reply"`
	}
	if err := doDPCall(qctx, dpCLI, dpTok, "/inbox", nil, &resp); err == nil && resp.OK {
		m.mu.Lock()
		m.cachedInbox = resp.Messages
		if resp.AutoReply != "" {
			m.cachedDestReply = resp.AutoReply
		}
		runID := ""
		if m.runDir != nil {
			runID = m.runDir.RunID
		}
		m.mu.Unlock()
		if runID != "" {
			m.bus.Publish(runID, runtimeview.EventDestInboxUpdated, runtimeview.ScopeDest, "exit-mailroom", map[string]any{
				"count": len(resp.Messages),
			})
		}
	}
}

// DestUpdatePeerConfig updates Bob's custom reply text or clears Bob's chat history.
func (m *Manager) DestUpdatePeerConfig(ctx context.Context, runID, reply string, clear bool) (map[string]any, error) {
	if !m.op.TryLock() {
		return nil, errBusy
	}
	defer m.op.Unlock()
	m.mu.RLock()
	if m.runDir == nil || (runID != "" && m.runDir.RunID != runID) {
		m.mu.RUnlock()
		return nil, errors.New("no active run")
	}
	if !m.dpReady || m.dpClient == nil {
		m.mu.RUnlock()
		return nil, errors.New("data plane is not running")
	}
	dpCLI := m.dpClient
	dpTok := m.dpControlToken
	rid := m.runDir.RunID
	m.mu.RUnlock()

	var resp struct {
		OK        bool               `json:"ok"`
		AutoReply string             `json:"auto_reply"`
		Messages  []DeliveredMessage `json:"messages"`
	}
	if err := doDPCall(ctx, dpCLI, dpTok, "/dest-reply", map[string]any{"reply": reply, "clear": clear}, &resp); err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.cachedInbox = resp.Messages
	if resp.AutoReply != "" {
		m.cachedDestReply = resp.AutoReply
	}
	m.mu.Unlock()
	m.bus.Publish(rid, runtimeview.EventDestInboxUpdated, runtimeview.ScopeDest, "dest-peer", map[string]any{
		"count": len(resp.Messages),
	})
	return map[string]any{"ok": true, "auto_reply": resp.AutoReply, "count": len(resp.Messages)}, nil
}

func (m *Manager) clientRecoverWallet(ctx context.Context, runID string) (map[string]any, error) {
	m.mu.RLock()
	if m.clientReserved {
		m.mu.RUnlock()
		return nil, errOnline
	}
	if m.runDir == nil || (runID != "" && m.runDir.RunID != runID) {
		m.mu.RUnlock()
		return nil, errors.New("no active run")
	}
	rd := m.runDir
	escrowURL := m.escrowURL
	u := m.activeUserLocked()
	m.mu.RUnlock()
	if escrowURL == "" {
		return nil, errors.New("escrow is not enabled in this profile")
	}
	userDir := u.dir
	if userDir == "" {
		userDir = rd.ClientDir
	}
	journalPath := filepath.Join(userDir, "journal.json")
	walletPath := filepath.Join(userDir, "wallet.json")
	fundedPath := filepath.Join(userDir, "funded-grants.json")

	lock, err := blindvoucher.LockWallet(walletPath)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	journal, err := blindvoucher.OpenRedemptionJournal(journalPath)
	if err != nil {
		return nil, err
	}
	wallet, err := blindvoucher.LoadWalletJSON(walletPath)
	if err != nil {
		return nil, err
	}
	cli := escrow.NewHTTPClient(escrowURL)
	sum, err := journal.ReconcilePending(ctx, cli, wallet, walletPath)
	if err != nil {
		return nil, err
	}
	// Merge confirmed journal entries into funded-grants.json for refund tracking.
	confirmed := journal.ConfirmedEntries()
	if err := mergeConfirmedIntoFundedGrants(fundedPath, confirmed); err != nil {
		return nil, err
	}

	res := map[string]any{
		"ok":               true,
		"checked":          sum.Checked,
		"recovered_grants": sum.RecoveredGrants,
		"unlocked_unspent": sum.UnlockedUnspent,
		"synced_confirmed": sum.SyncedConfirmed,
		"confirmed_total":  len(confirmed),
	}
	m.mu.Lock()
	m.walletLastError = ""
	m.mu.Unlock()
	m.refreshSlowState(ctx)
	m.bus.Publish(rd.RunID, runtimeview.EventClientWalletSummaryChanged, runtimeview.ScopeClient, "client-agent", res)
	return res, nil
}

func (m *Manager) clientClaimRefunds(ctx context.Context, runID string) (*RefundOpResult, error) {
	m.mu.RLock()
	if m.clientReserved {
		m.mu.RUnlock()
		return nil, errOnline
	}
	if m.runDir == nil || (runID != "" && m.runDir.RunID != runID) {
		m.mu.RUnlock()
		return nil, errors.New("no active run")
	}
	rd := m.runDir
	escrowURL := m.escrowURL
	u := m.activeUserLocked()
	m.mu.RUnlock()

	if escrowURL == "" {
		return nil, errors.New("escrow is not enabled in this profile")
	}
	// Ensure journal is reconciled into funded-grants.json first.
	if _, err := m.clientRecoverWallet(ctx, runID); err != nil {
		return nil, err
	}

	userDir := u.dir
	if userDir == "" {
		userDir = rd.ClientDir
	}
	fundedPath := filepath.Join(userDir, "funded-grants.json")
	raw, err := os.ReadFile(fundedPath)
	if err != nil {
		return nil, fmt.Errorf("no funded grants recorded yet: %w", err)
	}
	var funded []*onioncircuit.ClientFundedGrant
	if err := json.Unmarshal(raw, &funded); err != nil {
		return nil, err
	}
	dest := u.RefundDest
	// Match each refund to its own pre-claim lock. Do not compare a user's
	// claim against the administrator's aggregate for all grants.
	grants := make([]*onionmeter.LinkGrant, 0, len(funded))
	for _, fg := range funded {
		if fg == nil || fg.Grant == nil || len(fg.RedeemPriv) != 64 {
			return nil, errUnverified
		}
		grants = append(grants, fg.Grant)
	}
	book, err := m.readBook(ctx, grants)
	if err != nil {
		return nil, err
	}
	cli := escrow.NewHTTPClient(escrowURL)
	res := &RefundOpResult{
		GrantsChecked: len(funded),
		Destination:   dest,
		Timestamp:     time.Now().UTC(),
	}
	for _, fg := range funded {
		row := book.rows[fg.Grant.GrantHash]
		if row.refunded || (row.blocked && !profileUsesEVM(m.profile)) || row.disputed {
			res.SkippedReasons = append(res.SkippedReasons, fg.Grant.GrantHash[:12]+": 已退款或不可退")
			continue
		}
		if !book.now.After(row.deadline) {
			remSec := int(row.deadline.Sub(book.now).Seconds()) + 1
			res.SkippedReasons = append(res.SkippedReasons, fmt.Sprintf("%s: 尚未超过有效期与宽限期（剩余约 %d 秒）", fg.Grant.GrantHash[:12], remSec))
			continue
		}
		if profileUsesEVM(m.profile) {
			if u.External {
				return nil, errors.New("请用自持钱包 dvpnctl refund 直接签名退款")
			}
			k, err := escrow.ParseEVMPrivateKeyHex(u.refundKeyHex)
			if err != nil {
				return nil, err
			}
			l, err := escrow.OpenLab(ctx, filepath.Join(rd.Path, "network.json"))
			if err != nil {
				return nil, err
			}
			if _, err = l.Refund(ctx, k, fg.Grant.GrantHash); err != nil {
				return nil, err
			}
			g, err := l.Client.ReadGrant(ctx, l.Contract, fg.Grant.GrantHash)
			if err != nil || !g.Refunded || g.RefundedTo != k.Address() || g.RefundedAmount != row.locked {
				return nil, errUnverified
			}
			res.GrantsRefunded++
			res.RefundedAmount += g.RefundedAmount
			continue
		}
		authSig, serr := blindvoucher.SignRefundAuthorization(fg.Grant.GrantHash, dest, fg.RedeemPriv)
		if serr != nil {
			res.SkippedReasons = append(res.SkippedReasons, fg.Grant.GrantHash[:12]+": "+serr.Error())
			continue
		}
		r, rerr := cli.ClaimGrantRefund(ctx, fg.Grant.GrantHash, authSig)
		if rerr != nil {
			res.SkippedReasons = append(res.SkippedReasons, fg.Grant.GrantHash[:12]+": "+rerr.Error())
			continue
		}
		if r == nil || r.TargetHash != fg.Grant.GrantHash || r.Kind != "GRANT_UNUSED" || r.DestAccount != dest || r.Amount != row.locked {
			return nil, errors.New("refund confirmation mismatch")
		}
		res.GrantsRefunded++
		res.RefundedAmount += r.Amount
	}
	m.refreshSlowState(ctx)
	m.mu.RLock()
	if m.cachedWallet != nil && m.cachedWallet.GrantBalanceStatus == "VERIFIED" {
		res.RemainingLocked = &m.cachedWallet.CurrentLocked
	}
	m.mu.RUnlock()
	m.mu.Lock()
	m.lastRefund = res
	m.walletLastError = ""
	m.mu.Unlock()
	if payload, err := runtimeview.StructToSanitizedMap(res); err == nil {
		m.bus.Publish(rd.RunID, runtimeview.EventClientWalletSummaryChanged, runtimeview.ScopeClient, "client-agent", payload)
	}
	return res, nil
}

// -----------------------------------------------------------------------------
// Relay Actions (strictly RoleRelay(relayID) — isolated per node!)
// -----------------------------------------------------------------------------

func (m *Manager) relayControl(ctx context.Context, runID, relayID, action string) error {
	if !isKnownRelay(relayID) {
		return fmt.Errorf("unknown relay %q", relayID)
	}
	m.mu.RLock()
	if m.runDir == nil || (runID != "" && m.runDir.RunID != runID) {
		m.mu.RUnlock()
		return errors.New("no active run")
	}
	if !m.dpReady || m.dpClient == nil {
		m.mu.RUnlock()
		return errors.New("data plane is not running")
	}
	dpCLI := m.dpClient
	dpTok := m.dpControlToken
	m.mu.RUnlock()

	var out map[string]any
	if err := doDPCall(ctx, dpCLI, dpTok, "/relay-action", DPRelayActionReq{RelayID: relayID, Action: action}, &out); err != nil {
		return err
	}
	m.syncDPProcesses(ctx)
	m.mu.Lock()
	if rs := m.relaySnaps[relayID]; rs != nil {
		cp := *rs
		cp.LastError = ""
		if action == "stop" {
			cp.ProcessState = runtimeview.ProcessStopped
			cp.UpdatedAt = time.Now().UTC()
		}
		m.relaySnaps[relayID] = &cp
	}
	m.mu.Unlock()
	if rid := m.ActiveRunID(); rid != "" {
		payload := map[string]any{"relay_id": relayID, "action": action}
		m.bus.Publish(rid, runtimeview.EventProcessStateChanged, runtimeview.ScopeLab, "dp-agent", payload)
		m.bus.Publish(rid, runtimeview.EventProcessStateChanged, runtimeview.RelayScope(relayID), "dp-agent", payload)
	}
	m.wakeSampler()
	return nil
}

// RelaySettle flushes receipts and submits ONLY relayID's own dual-signed
// LinkReceipts to Escrow (or local onion ledger in onion-local mode).
func (m *Manager) relaySettle(ctx context.Context, runID, relayID string) (*SettlementOpResult, error) {
	m.settleMu.Lock()
	defer m.settleMu.Unlock()
	if !m.knownRelay(relayID) {
		return nil, fmt.Errorf("unknown relay %q", relayID)
	}
	m.mu.RLock()
	if m.runDir == nil || (runID != "" && m.runDir.RunID != runID) {
		m.mu.RUnlock()
		return nil, errors.New("no active run")
	}
	rd := m.runDir
	profile := m.profile
	escrowURL := m.escrowURL
	dpCLI := m.dpClient
	dpTok := m.dpControlToken
	dpReady := m.dpReady
	ident := m.relayIdentities[relayID]
	m.mu.RUnlock()

	// Flush active receipts down the 3-hop chain so the relay's receipts.json is up to date.
	if dpReady && dpCLI != nil {
		var fOut map[string]any
		if err := doDPCall(ctx, dpCLI, dpTok, "/flush-receipts", nil, &fOut); err != nil {
			return nil, err
		}
	}

	relayDir := rd.RelayDir(relayID)
	receiptsPath := filepath.Join(relayDir, "receipts.json")
	rcpts, err := onionmeter.LoadReceiptsJSON(receiptsPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%s has no dual-signed receipts to settle yet (send traffic first)", relayID)
		}
		return nil, err
	}

	if len(rcpts) == 0 {
		return nil, errors.New("no dual-signed receipts for this relay")
	}
	for _, r := range rcpts {
		if r == nil || hex.EncodeToString(r.SenderPub) != ident.ReceiptPubHex || r.VerifyDualSigned() != nil {
			return nil, errors.New("invalid receipt or wrong relay sender")
		}
	}
	res := &SettlementOpResult{
		RelayID:           relayID,
		LedgerMode:        ledgerModeForProfile(profile),
		ReceiptsSubmitted: len(rcpts),
		BalanceStatus:     "UNKNOWN",
		Timestamp:         time.Now().UTC(),
	}

	if profile == ProfileOnionLocal {
		ledgerPath := filepath.Join(rd.ArtifactsDir, "onion-settlement-ledger.json")
		ledger, lerr := onionmeter.OpenSettlementLedger(ledgerPath)
		if lerr != nil {
			return nil, lerr
		}
		now := time.Now().UTC()
		// Register grants from this relay (and client/peers) so Grant-locked price is verified.
		grantPaths := []string{filepath.Join(rd.ClientDir, "grants-client.json")}
		for _, rid := range DefaultRelayIDs {
			grantPaths = append(grantPaths, filepath.Join(rd.RelayDir(rid), "grants.json"))
		}
		for _, gp := range grantPaths {
			if gs, gerr := onionmeter.LoadGrantsJSON(gp); gerr == nil {
				for _, g := range gs {
					_ = ledger.RegisterGrantWithGrace(g, nil, now, onionmeter.DefaultSettlementGrace)
				}
			}
		}
		for _, r := range rcpts {
			sres, serr := ledger.Settle(r, now, onionmeter.DefaultSettlementGrace)
			if serr != nil {
				return nil, fmt.Errorf("settle %s: %w", r.LinkKey(), serr)
			}
			if sres.Idempotent {
				res.ReceiptsIdempotent++
			} else {
				res.ReceiptsNew++
				res.DeltaBytes += sres.DeltaBytes
				res.DeltaAmount += sres.DeltaAmount
			}
		}
		sum := ledger.Summary()
		res.SettledBalance = sum.PayoutBySender[ident.ReceiptPubHex]
		res.BalanceStatus = "VERIFIED"
		now = time.Now().UTC()
		m.mu.Lock()
		m.onionSettledBal[relayID] = res.SettledBalance
		m.cachedRelayBals[relayID] = cachedRelayBal{
			balance:        res.SettledBalance,
			status:         res.BalanceStatus,
			hasVerified:    res.BalanceStatus == "VERIFIED",
			lastVerifiedAt: now,
			updatedAt:      now,
		}
		m.lastSettleByRelay[relayID] = res
		if rs := m.relaySnaps[relayID]; rs != nil && rs.LastError != "" {
			cp := *rs
			cp.LastError = ""
			m.relaySnaps[relayID] = &cp
		}
		m.mu.Unlock()
	} else {
		if escrowURL == "" {
			return nil, errors.New("escrowd is not running")
		}
		grants, err := m.allConfirmedGrants(rd)
		if err != nil {
			return nil, err
		}
		book, err := m.readBook(ctx, grants)
		if err != nil {
			return nil, err
		}
		rcpts, err = book.openReceipts(ident.ReceiptPubHex, rcpts)
		if err != nil {
			return nil, err
		}
		res.ReceiptsClosed = res.ReceiptsSubmitted - len(rcpts)
		res.ReceiptsSubmitted = len(rcpts)
		// Anonymous relay settlement: ZERO admin token, ZERO user token!
		cli := escrow.NewHTTPClient(escrowURL)
		for _, r := range rcpts {
			sres, serr := cli.SettleReceipt(ctx, r)
			if serr != nil {
				m.refreshSlowState(ctx)
				return nil, fmt.Errorf("escrow settle: %w", serr)
			}
			if sres.Idempotent {
				res.ReceiptsIdempotent++
			} else {
				res.ReceiptsNew++
				res.DeltaBytes += sres.DeltaBytes
				res.DeltaAmount += sres.DeltaAmount
			}
		}
		if ident.ReceiptPubHex != "" {
			if bal, berr := cli.RelayBalance(ctx, ident.ReceiptPubHex); berr == nil {
				res.SettledBalance = bal
				res.BalanceStatus = "VERIFIED"
			} else {
				res.BalanceStatus = "UNVERIFIED"
				res.Error = berr.Error()
			}
		}
		if off, oerr := cli.Offerings(ctx); oerr == nil && off != nil {
			c := off.Conservation.Conserved
			res.Conserved = &c
		}
		now := time.Now().UTC()
		m.mu.Lock()
		if res.BalanceStatus == "VERIFIED" {
			delete(m.cachedPending, relayID)
			m.cachedRelayBals[relayID] = cachedRelayBal{
				balance:        res.SettledBalance,
				status:         "VERIFIED",
				hasVerified:    true,
				lastVerifiedAt: now,
				updatedAt:      now,
			}
		} else if prev, hadPrev := m.cachedRelayBals[relayID]; hadPrev && prev.hasVerified {
			prev.status = "STALE"
			prev.updatedAt = now
			m.cachedRelayBals[relayID] = prev
		} else {
			m.cachedRelayBals[relayID] = cachedRelayBal{
				status:    "UNVERIFIED",
				updatedAt: now,
			}
		}
		m.lastSettleByRelay[relayID] = res
		if rs := m.relaySnaps[relayID]; rs != nil && rs.LastError != "" {
			cp := *rs
			cp.LastError = ""
			m.relaySnaps[relayID] = &cp
		}
		m.mu.Unlock()
		m.refreshSlowState(ctx)
	}

	if payload, err := runtimeview.StructToSanitizedMap(res); err == nil {
		m.bus.Publish(rd.RunID, runtimeview.EventSettlementCompleted, runtimeview.RelayScope(relayID), "settlement", payload)
	}
	return res, nil
}

// -----------------------------------------------------------------------------
// Automated End-to-End Scenario Runner (T0..T11 + report.json)
// -----------------------------------------------------------------------------

func (m *Manager) RunScenario(ctx context.Context, runID, scenarioName string) (*RunReport, error) {
	if !m.op.TryLock() {
		return nil, errBusy
	}
	defer m.op.Unlock()
	if scenarioName != "" && scenarioName != "full" && scenarioName != "measure" {
		return nil, errors.New("unknown Lab scenario")
	}
	cfg := m.transfer
	if cfg.streaming() && scenarioName == "measure" {
		return nil, errors.New("measure 仅支持默认 demo 模式")
	}
	if err := m.beginAction(runID, true); err != nil {
		return nil, err
	}
	m.mu.RLock()
	rd := m.runDir
	profile := m.profile
	paddingMode := m.paddingMode
	evmInfo := m.evmInfo
	m.mu.RUnlock()

	started := time.Now().UTC()
	rep := &RunReport{
		Schema:       "dvpn-lab-report/v1",
		RunID:        rd.RunID,
		RunDir:       rd.Path,
		Profile:      profile,
		TestCategory: testCategoryForProfile(profile),
		LedgerMode:   ledgerModeForProfile(profile),
		PaddingMode:  paddingMode,
		Environment:  "Local Simulation / Test Only",
		StartedAt:    started,
		EVM:          evmInfo,
		Summary:      make(map[string]any),
	}

	addCheck := func(id, name, cat string, passed bool, detail string, start time.Time) {
		rep.Checks = append(rep.Checks, CheckResult{
			ID:       id,
			Name:     name,
			Category: cat,
			Passed:   passed,
			Detail:   runtimeview.SanitizeString(detail),
			Duration: time.Since(start).Round(time.Millisecond).String(),
		})
	}

	allPassed := true
	record := func(id, name, cat string, err error, okDetail string, start time.Time) bool {
		if err != nil {
			allPassed = false
			addCheck(id, name, cat, false, err.Error(), start)
			return false
		}
		addCheck(id, name, cat, true, okDetail, start)
		return true
	}

	switch profile {
	case ProfileComponent:
		t0 := time.Now()
		cmd := exec.CommandContext(ctx, "go", "test", "-race", "-count=1",
			"./internal/runtimeview", "./internal/lab/...", "./internal/onionmeter", "./internal/blindvoucher", "./cmd/matrixlab")
		cmd.Dir = m.cfg.RepoRoot
		err := cmd.Run()
		record("T0", "Go component race tests", "component", err, "component tests passed", t0)

	case ProfileEVMLocal:
		t1 := time.Now()
		m.mu.RLock()
		evmOK := m.evmInfo != nil && m.evmInfo.Verified && m.evmInfo.ChainID == escrow.LocalAnvilChainID
		m.mu.RUnlock()
		if !evmOK {
			record("T1", "Local Anvil 31337 + Manifest verification", "evm-local", errors.New("EVM environment not started"), "", t1)
			break
		}
		record("T1", "Local Anvil 31337 + Manifest verification", "evm-local", nil,
			fmt.Sprintf("chain_id=%d contract=%s block=%d", evmInfo.ChainID, evmInfo.ContractAddress, evmInfo.DeployBlock), t1)

		// Buyer batch purchase + idempotent retry (T9).
		tBuy := time.Now()
		reqID := "scenario-evm-batch-" + rd.RunID
		r1, err := m.clientBuyVouchers(ctx, rd.RunID, reqID, 3, "buyer")
		if record("T5-EVM", "EVM Buyer batch purchase (buyVoucherBatch + RFC 9474 blind sigs)", "evm-local", err,
			fmt.Sprintf("batch_id=%v tx=%v count=3", r1["batch_id"], r1["tx_hash"]), tBuy) {
			tRetry := time.Now()
			r2, err2 := m.clientBuyVouchers(ctx, rd.RunID, reqID, 3, "buyer")
			if err2 == nil && r2["resumed"] != true {
				err2 = errors.New("retry did not resume existing batch")
			}
			record("T9-EVM", "Buyer batch idempotent retry (zero double-charge)", "evm-local", err2,
				fmt.Sprintf("resumed=%v already_on_chain=%v", r2["resumed"], r2["already_on_chain"]), tRetry)
		}
		// Conservation check.
		tCons := time.Now()
		st, err := m.fetchAdminEscrowStatus(ctx)
		if err == nil && !st.Conservation.Conserved {
			err = errors.New("on-chain conservation invariant violated")
		}
		if err == nil {
			record("T10-EVM", "On-chain Treasury conservation invariant", "evm-local", nil,
				fmt.Sprintf("deposited=%d accounts=%d reserve=%d locked=%d relays=%d staked=%d conserved=true",
					st.Conservation.TotalDeposited, st.Conservation.AccountsTotal, st.Conservation.IssuerReserve,
					st.Conservation.GrantLockedTotal, st.Conservation.RelayBalanceTotal, st.Conservation.Staked), tCons)
		} else {
			record("T10-EVM", "On-chain Treasury conservation invariant", "evm-local", err, "", tCons)
		}

	case ProfileOnionLocal, ProfileSchemeALocal, ProfileSchemeAEVMLocal:
		cat := testCategoryForProfile(profile)
		if profileUsesEVM(profile) {
			t1 := time.Now()
			var err error
			if evmInfo == nil || !evmInfo.Verified || evmInfo.ChainID != escrow.LocalAnvilChainID {
				record("T1", "Local Anvil verification", cat, errors.New("Anvil 31337 / manifest not verified"), "", t1)
				break
			}
			record("T1", "Local Anvil 31337 + LabTreasury v2 verification", cat, err,
				fmt.Sprintf("chain_id=%d contract=%s block=%d", evmInfo.ChainID, evmInfo.ContractAddress, evmInfo.DeployBlock), t1)
		}

		scheme := profile == ProfileSchemeALocal || profile == ProfileSchemeAEVMLocal
		ttl, payload, capBytes := 12, 6400, uint64(demoGrantBytes)
		if profileUsesEVM(profile) {
			ttl = 60
		}
		mode := "renewal-demo"
		if scenarioName == "measure" && scheme {
			payload, capBytes, mode = 3072, measurementGrantBytes, "short-transfer"
		}
		if cfg.streaming() {
			ttl, payload, capBytes, mode = cfg.TTL, cfg.Payload, cfg.Grant, cfg.Mode
			rep.Summary["transfer"] = cfg
		}
		var seed uint64
		if scheme {
			tBuy := time.Now()
			st, err := m.fetchAdminEscrowStatus(ctx)
			if err == nil {
				c := st.Conservation
				seed = c.TotalDeposited - c.Staked
				if !c.Conserved || c.AccountsTotal != seed || c.RelayBalanceTotal != 0 || c.GrantLockedTotal != 0 || c.IssuerReserve != 0 || seed < cfg.cost() {
					err = errors.New("fresh acceptance requires the full purchase budget and an unused ledger")
				}
			}
			if err == nil {
				_, err = m.clientBuyVouchers(ctx, rd.RunID, "scenario-buy-"+rd.RunID, uint32(cfg.Vouchers), "buyer")
			}
			if err == nil {
				m.mu.RLock()
				w := m.cachedWallet
				m.mu.RUnlock()
				if w == nil || w.AvailableVouchers != cfg.Vouchers || w.TotalVouchers != cfg.Vouchers || w.BalanceStatus != "VERIFIED" || w.Balance != seed-cfg.cost() {
					err = errors.New("wallet or purchase debit mismatch")
				}
			}
			if !record("T2-VOUCHER", "Fresh voucher purchase and debit", cat, err, fmt.Sprintf("%d vouchers, cost=%d", cfg.Vouchers, cfg.cost()), tBuy) {
				break
			}
		}

		t3 := time.Now()
		conn, err := m.clientConnect(ctx, rd.RunID, ttl, false, capBytes)
		if !record("T3", "3-hop PFS Onion circuit establishment (TLS 1.3 + ECH)", cat, err, fmt.Sprintf("hops=%d ttl=%ds", safeHopCount(conn), ttl), t3) {
			break
		}
		m.mu.RLock()
		activeRelays, unselectedRelays := selectedRelayIDs(conn.Hops, m.relayIdentities)
		m.mu.RUnlock()
		before, err := m.waitCounters(ctx, nil, activeRelays)
		t4 := time.Now()
		var tr *DPTrafficResp
		if err == nil {
			tr, err = m.clientSendTraffic(ctx, rd.RunID, payload)
		}
		if !record("T4", "Exact HTTP body over TUN", cat, err, fmt.Sprintf("http=%d body=%d B", safeHTTP(tr), safeBytes(tr)), t4) {
			// Failed transfers must not disappear from the experiment.
			// Preserve only aggregate observations, never a partial body.
			if cfg.streaming() {
				cleanup, cancel := context.WithTimeout(context.Background(), 12*time.Second)
				drainErr := m.clientDisconnect(cleanup, rd.RunID)
				cancel()
				rep.Summary["drain_confirmed"] = drainErr == nil
				rep.Summary["background"] = m.settler.snapshot()
				if metrics, e := loadStreamStats(rd); e == nil {
					rep.Summary["renewal"] = metrics
				}
				rep.Summary["relay_drops"] = m.relayDrops()
			}
			break
		}
		stats := probeMetrics{Payload: payload, Body: tr.BodyBytes, HeadersUS: tr.HeadersUS, TotalUS: tr.TotalUS, GrantCap: capBytes}
		t5 := time.Now()
		after, err := m.waitCounters(ctx, &before, activeRelays)
		if err == nil {
			err = m.clientDisconnect(ctx, rd.RunID)
		}
		if !record("T5", "Client and 3 selected relays: bidirectional increments and disconnect", cat, err, fmt.Sprintf("selected=%v unselected=%v client_fwd=%d B client_rev=%d B", activeRelays, unselectedRelays, after.client.fb-before.client.fb, after.client.rb-before.client.rb), t5) {
			break
		}
		var renewals onioncircuit.StreamStats
		var payments paymentStats
		if cfg.streaming() {
			payments = m.settler.measure(tr)
			rep.Summary["background"] = payments
			renewals, err = loadStreamStats(rd)
			rep.Summary["renewal"] = renewals
			if cfg.DoubleBuffer && (renewals.Forward.Prepared != renewals.Forward.Grants || renewals.Reverse.Prepared != renewals.Reverse.Grants) {
				err = errors.New("double buffering requested but funding was not staged")
			}
			if payload >= 65536 && cfg.Grant <= 33600 && (payments.DuringHTTP == 0 || renewals.Reverse.Rounds < 2) {
				err = errors.New("missing in-transfer payment or repeated reverse renewal")
			}
			if payments.Unpaid > 0 || payments.Expired > 0 || renewals.Forward.Failures+renewals.Reverse.Failures > 0 {
				err = errors.New("unpaid expired receipts or incomplete renewal")
			}
			if !record("T5-STREAM", "Background payment and renewal outcomes", cat, err, fmt.Sprintf("rounds=%d/%d online_paid=%d during_http=%d", renewals.Forward.Rounds, renewals.Reverse.Rounds, payments.OnlinePaid, payments.DuringHTTP), t5) {
				break
			}
		}
		var grants []*onionmeter.LinkGrant
		if scheme {
			t9 := time.Now()
			_, err = m.clientRecoverWallet(ctx, rd.RunID)
			if err == nil {
				j, jerr := blindvoucher.OpenRedemptionJournal(filepath.Join(rd.ClientDir, "journal.json"))
				if jerr != nil {
					err = jerr
				} else {
					grants, err = journalGrants(j)
				}
			}
			if err == nil {
				m.mu.RLock()
				w := m.cachedWallet
				m.mu.RUnlock()
				if w == nil || w.GrantBalanceStatus != "VERIFIED" || w.PendingVouchers != 0 || w.PendingJournalCount != 0 || w.SpentVouchers != len(grants) || w.TotalVouchers != cfg.Vouchers {
					err = errors.New("wallet and confirmed grants not reconciled")
				}
			}
			if err == nil {
				var book *grantBook
				book, err = m.readBook(ctx, grants)
				if err == nil {
					err = m.checkEvidence(rd, conn, before, book, &stats)
					if cfg.streaming() {
						rep.Summary["network"] = stats
						if err == nil {
							err = verifyStreamCoverage(stats, renewals, payments, before.client, after.client)
						}
					}
				}
			}
			if !record("T9", fmt.Sprintf("Reconciled journal, %d paid directions and dual-signed WAL", cfg.minVouchers()), cat, err, fmt.Sprintf("confirmed=%d renewed_grants=%d pending=0", len(grants), stats.Renewals), t9) {
				break
			}
			rep.Summary["network"] = stats
			rep.Summary["experiment"] = mode
		}
		t6 := time.Now()
		autoPaid := m.autoSettle || cfg.streaming()
		var totalPaid uint64
		for _, id := range activeRelays {
			var first, second *SettlementOpResult
			first, err = m.relaySettle(ctx, rd.RunID, id)
			if err == nil {
				second, err = m.relaySettle(ctx, rd.RunID, id)
			}
			if err == nil {
				if autoPaid {
					err = checkStreamPayments(first, second, stats.Relays[id])
				} else {
					err = checkPayments(first, second, stats.Relays[id])
				}
			}
			if err != nil {
				err = fmt.Errorf("%s settlement: %w", id, err)
				break
			}
			if autoPaid {
				totalPaid += first.SettledBalance
			} else {
				totalPaid += first.DeltaAmount
			}
		}
		if !record("T6", "Three relay payouts and exact idempotent replay", cat, err, fmt.Sprintf("paid=%d replay_delta=0", totalPaid), t6) {
			break
		}
		if scheme {
			t10 := time.Now()
			cons, err := m.checkRefund(ctx, rd, grants, stats, seed)
			if err == nil {
				rep.Summary["conservation"] = cons
			}
			record("T10", "Per-grant refund, recipient, journal and credit conservation", cat, err, fmt.Sprintf("refunded=%d locked=0 conserved=true", uint64(len(grants))*cfg.Denomination-totalPaid), t10)
		}
	}

	rep.Passed = allPassed
	out, err := m.finishReport(rd.ReportPath, rep)
	if err != nil || !out.Passed {
		_ = m.stopRun(rd.RunID)
	}
	return out, err
}

// -----------------------------------------------------------------------------
// Role-Isolated View Builders (100% Pure Read-Only In-Memory Snapshots — ZERO
// UDS, disk, or Escrow/RPC I/O inside HTTP GET handlers!)
// -----------------------------------------------------------------------------

func (m *Manager) LabStatusView(_ context.Context) map[string]any {
	m.mu.RLock()
	runID := ""
	runDirPath := ""
	if m.runDir != nil {
		runID = m.runDir.RunID
		runDirPath = m.runDir.Path
	}
	profile := m.profile
	paddingMode := m.paddingMode
	state := m.runState
	fresh := m.freshLocked()
	transfer, settler := m.transfer, m.settler
	grantTTL := m.grantTTLDefault
	startedAt := m.startedAt
	lastErr := m.lastError
	ports := copyIntMap(m.ports)
	evmInfo := m.evmInfo
	var procs []supervisor.ProcessInfo
	if m.sup != nil {
		procs = m.sup.Snapshot()
	}
	rep := m.lastReport
	escrowStatus := m.cachedEscrowStatus
	if escrowStatus != nil {
		// The pool publishes only public operator balances. Do not expose
		// wallet or unrelated account maps from the service here.
		cp := *escrowStatus
		cp.AccountBalances = nil
		cp.RelayBalances = nil
		escrowStatus = &cp
	}
	escrowReachable := m.cachedEscrowReach
	escrowUpdatedAt := m.cachedEscrowAt
	labAccounts := m.listLabAccountsLocked()
	pool := m.pool
	relayIDs := poolIDs(m.relayIdentities)
	autoSettle := m.autoSettle
	m.mu.RUnlock()

	if escrowReachable == "" {
		escrowReachable = "N/A"
	}
	updatedAt := escrowUpdatedAt
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}

	return map[string]any{
		"run_id":            runID,
		"run_dir":           runDirPath,
		"profile":           profile,
		"padding_mode":      paddingMode,
		"state":             state,
		"environment":       "Local Simulation / Test Only",
		"ledger_mode":       ledgerModeForProfile(profile),
		"started_at":        startedAt,
		"updated_at":        updatedAt,
		"escrow_updated_at": escrowUpdatedAt,
		"source":            "lab-supervisor-cache",
		"last_error":        lastErr,
		"ports":             ports,
		"processes":         procs,
		"evm":               evmInfo,
		"escrow_status":     escrowStatus,
		"escrow_reachable":  escrowReachable,
		"accounts":          labAccounts,
		"relay_ids":         relayIDs,
		"pool":              pool,
		"has_report":        rep != nil,
		"auto_settle":       autoSettle,
		"pay_exit_forward":  transfer.PayExitForward,
		"min_vouchers":      transfer.minVouchers(),
		"transfer":          transfer,
		"grant_ttl_sec":     grantTTL,
		"background":        settler.snapshot(),
		"scenario_ready":    fresh && state == runtimeview.ProcessRunning,
		"report_passed":     rep != nil && rep.Passed,
		"bus_stats":         m.bus.Stats(),
		"perf_metrics":      m.perf.Snapshot(),
		"profiles": []map[string]any{
			{"id": ProfileComponent, "label": "Component Tests (Go -race)", "ready": true, "needs_tun": false, "needs_evm": false},
			{"id": ProfileEVMLocal, "label": "EVM Local (Anvil 31337 + Treasury)", "ready": true, "needs_tun": false, "needs_evm": true},
			{"id": ProfileOnionLocal, "label": "Onion 3-Hop Local (TUN + TLS/ECH)", "ready": true, "needs_tun": true, "needs_evm": false},
			{"id": ProfileSchemeALocal, "label": "Scheme A Local (Blind Vouchers + 3-Hop + Escrow)", "ready": true, "needs_tun": true, "needs_evm": false},
			{"id": ProfileSchemeAEVMLocal, "label": "Scheme A EVM Full (Anvil 31337 + Buyer Batch + 3-Hop)", "ready": true, "needs_tun": true, "needs_evm": true},
		},
	}
}

func (m *Manager) ClientStateView(_ context.Context) map[string]any {
	m.mu.RLock()
	runID := ""
	if m.runDir != nil {
		runID = m.runDir.RunID
	}
	profile := m.profile
	paddingMode := m.paddingMode
	runState := m.runState
	cs := m.clientSnap
	cachedW := m.cachedWallet
	lastTraffic := m.lastTraffic
	lastRefund := m.lastRefund
	evmInfo := m.evmInfo
	reserved := m.clientReserved
	transfer := m.transfer
	grantTTL := m.clientGrantTTL
	if grantTTL == 0 {
		grantTTL = m.grantTTLDefault
	}
	activeUser := m.activeUserLocked()
	demoUsers := m.listDemoUsersLocked()
	relayPool := make([]DPRelayIdentity, 0, len(DefaultRelayIDs))
	for _, rid := range poolIDs(m.relayIdentities) {
		if ident, ok := m.relayIdentities[rid]; ok {
			relayPool = append(relayPool, ident)
		}
	}
	autoSettle := m.autoSettle
	var visibleInbox []DeliveredMessage
	inboxCounts := map[string]int{"bob": 0, "alice": 0, "public": 0}
	for _, dm := range m.cachedInbox {
		inboxCounts[dm.To]++
		if dm.To == activeUser.ID || dm.To == "public" || normalizeUserSlug(dm.FromLabel) == activeUser.ID {
			visibleInbox = append(visibleInbox, dm)
		}
	}
	m.mu.RUnlock()

	var wallet runtimeview.WalletSummary
	if cachedW != nil {
		wallet = *cachedW
	} else {
		wallet = runtimeview.WalletSummary{
			Account:       activeUser.Account,
			RefundDest:    activeUser.RefundDest,
			LedgerMode:    ledgerModeForProfile(profile),
			BalanceStatus: "UNAVAILABLE",
			Source:        "client-wallet-cache",
			UpdatedAt:     time.Now().UTC(),
		}
	}

	if cs == nil {
		cs = &runtimeview.ClientSnapshot{
			RunID:        runID,
			ClientID:     "client-" + activeUser.ID,
			Source:       "lab-supervisor-cache",
			UpdatedAt:    time.Now().UTC(),
			ProcessState: runtimeview.ProcessStopped,
			CircuitState: runtimeview.CircuitDisconnected,
			Transport:    "TLS1.3_ECH",
			PaddingMode:  paddingMode,
			ByteUnit:     onionmeter.ByteUnitOnionCellWire,
		}
	}
	var chainBadge string
	if evmInfo != nil && evmInfo.Enabled {
		chainBadge = evmInfo.NetworkLabel
	} else if profile == ProfileSchemeALocal {
		chainBadge = "Local Go JSON Escrow (Test Only)"
	} else {
		chainBadge = "Local Simulation (No Escrow)"
	}

	return map[string]any{
		"run_id":           runID,
		"profile":          profile,
		"run_state":        runState,
		"environment":      "Local Simulation / Test Only",
		"chain_badge":      chainBadge,
		"ledger_mode":      ledgerModeForProfile(profile),
		"transfer":         transfer,
		"auto_settle":      autoSettle,
		"pay_exit_forward": transfer.PayExitForward,
		"min_vouchers":     transfer.minVouchers(),
		"grant_ttl_sec":    grantTTL,
		"wallet_in_use":    reserved,
		"active_user":      activeUser.DemoUser,
		"users":            demoUsers,
		"relay_pool":       relayPool,
		"inbox":            visibleInbox,
		"inbox_counts":     inboxCounts,
		"client":           cs,
		"wallet":           wallet,
		"last_traffic":     lastTraffic,
		"last_refund":      lastRefund,
		"updated_at":       cs.UpdatedAt,
		"source":           "client-agent-cache",
	}
}

// DestStateView returns strictly exit-side destination inbox state (Bob / Alice /
// public mailroom messages that genuinely emerged from the 3-hop onion tunnel).
// It NEVER exposes client buyer accounts, wallets, private keys, or relay routes.
func (m *Manager) DestStateView(_ context.Context) map[string]any {
	m.mu.RLock()
	runID := ""
	if m.runDir != nil {
		runID = m.runDir.RunID
	}
	profile := m.profile
	runState := m.runState
	evmInfo := m.evmInfo
	httpPort := m.ports["http_target"]
	httpsPort := m.ports["https_target"]
	autoReply := m.cachedDestReply
	msgs := make([]DeliveredMessage, len(m.cachedInbox))
	copy(msgs, m.cachedInbox)
	m.mu.RUnlock()

	if autoReply == "" {
		autoReply = "收到！"
	}

	if httpPort <= 0 {
		httpPort = 18981
	}
	if httpsPort <= 0 {
		httpsPort = 18982
	}
	counts := map[string]int{
		"bob":    0,
		"alice":  0,
		"public": 0,
	}
	for _, dm := range msgs {
		counts[dm.To]++
	}
	chainBadge := "Local Simulation (Test Only)"
	if evmInfo != nil && evmInfo.Enabled {
		chainBadge = evmInfo.NetworkLabel
	} else if profile == ProfileSchemeALocal {
		chainBadge = "Local Go JSON Escrow (Test Only)"
	}

	return map[string]any{
		"run_id":            runID,
		"profile":           profile,
		"run_state":         runState,
		"environment":       "Local Simulation / Test Only",
		"chain_badge":       chainBadge,
		"exit_service_addr": fmt.Sprintf("10.97.0.1:%d", httpPort),
		"exit_https_addr":   fmt.Sprintf("10.97.0.1:%d", httpsPort),
		"auto_reply":        autoReply,
		"messages":          msgs,
		"total_messages":    len(msgs),
		"recipient_counts":  counts,
		"updated_at":        time.Now().UTC(),
		"source":            "exit-mailroom-cache",
	}
}

// RelayStateView returns strictly isolated state for ONE relay (relay-1..3)
// from in-memory caches (ZERO disk I/O, ZERO Escrow/RPC calls).
// Never includes client accounts, wallets, buyer identities, or other relays!
func (m *Manager) RelayStateView(_ context.Context, relayID string) (map[string]any, error) {
	if !m.knownRelay(relayID) {
		return nil, fmt.Errorf("unknown relay %q", relayID)
	}
	m.mu.RLock()
	runID := ""
	if m.runDir != nil {
		runID = m.runDir.RunID
	}
	profile := m.profile
	paddingMode := m.paddingMode
	runState := m.runState
	transferMode := m.transfer.Mode
	payExitForward := m.transfer.PayExitForward
	autoSettle := m.autoSettle
	ident := m.relayIdentities[relayID]
	rs := m.relaySnaps[relayID]
	lastSettle := m.lastSettleByRelay[relayID]
	onionBal := m.onionSettledBal[relayID]
	cachedBal, hasBal := m.cachedRelayBals[relayID]
	totals := m.cachedRelayTotals[relayID]
	pending, ok := m.cachedPending[relayID]
	var incremental *uint64
	if ok && pending.confirmed == totals.confirmedWireBytes && runState == runtimeview.ProcessRunning && m.cachedEscrowReach == "VERIFIED" {
		incremental = &pending.amount
	}
	evmInfo := m.evmInfo
	m.mu.RUnlock()

	if rs == nil {
		rs = &runtimeview.RelaySnapshot{
			RunID:        runID,
			RelayID:      relayID,
			NodePubHex:   ident.ReceiptPubHex,
			X25519PubHex: ident.X25519PubHex,
			ListenAddr:   ident.ListenAddr,
			Source:       "lab-supervisor-cache",
			UpdatedAt:    time.Now().UTC(),
			ProcessState: runtimeview.ProcessStopped,
			PaddingMode:  paddingMode,
			ByteUnit:     onionmeter.ByteUnitOnionCellWire,
		}
	}

	var settledBal uint64
	balStatus := "UNAVAILABLE"
	var balUpdatedAt time.Time
	if profile == ProfileOnionLocal {
		settledBal = onionBal
		balStatus = "VERIFIED"
		balUpdatedAt = rs.UpdatedAt
	} else if hasBal {
		settledBal = cachedBal.balance
		balStatus = cachedBal.status
		balUpdatedAt = cachedBal.updatedAt
	}

	chainBadge := "Local Simulation (Test Only)"
	if evmInfo != nil && evmInfo.Enabled {
		chainBadge = evmInfo.NetworkLabel
	} else if profile == ProfileSchemeALocal {
		chainBadge = "Local Go JSON Escrow (Test Only)"
	}

	return map[string]any{
		"run_id":                  runID,
		"relay_id":                relayID,
		"transfer_mode":           transferMode,
		"pay_exit_forward":        payExitForward,
		"auto_settle":             autoSettle,
		"profile":                 profile,
		"run_state":               runState,
		"environment":             "Local Simulation / Test Only",
		"chain_badge":             chainBadge,
		"ledger_mode":             ledgerModeForProfile(profile),
		"identity":                ident,
		"relay":                   rs,
		"confirmed_wire_bytes":    totals.confirmedWireBytes,
		"confirmed_amount":        totals.confirmedAmount,
		"settleable_amount":       incremental,
		"settled_balance":         settledBal,
		"settled_balance_status":  balStatus,
		"settled_balance_updated": balUpdatedAt,
		"last_settlement":         lastSettle,
		"updated_at":              rs.UpdatedAt,
		"source":                  "onion-relay-cache",
	}, nil
}

func (m *Manager) GetReport(runID string) (*RunReport, error) {
	m.mu.RLock()
	if m.runDir != nil && m.runDir.RunID == runID && m.lastReport != nil {
		raw, err := json.Marshal(m.lastReport)
		m.mu.RUnlock()
		if err != nil || runtimeview.AuditNoSecrets(json.RawMessage(raw), m.reportLiterals()...) != nil {
			return failedAudit(), nil
		}
		return decodeReport(raw)
	}
	m.mu.RUnlock()

	dir, err := supervisor.VerifyRunMarker(m.cfg.RunRoot, runID)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(dir, "report.json"))
	if err != nil {
		return nil, err
	}
	if runtimeview.AuditNoSecrets(json.RawMessage(raw), m.reportLiterals()...) != nil {
		return failedAudit(), nil
	}
	return decodeReport(raw)
}

// -----------------------------------------------------------------------------
// Background Cache Sampler & Helpers
// -----------------------------------------------------------------------------

func (m *Manager) startBackgroundSampler(runID string) {
	m.stopBackgroundSampler()
	bgCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	m.mu.Lock()
	m.samplerCancel = cancel
	m.samplerDone = done
	m.mu.Unlock()

	go func() {
		defer close(done)
		procTicker := time.NewTicker(2 * time.Second)
		slowTicker := time.NewTicker(4 * time.Second)
		defer procTicker.Stop()
		defer slowTicker.Stop()
		for {
			select {
			case <-bgCtx.Done():
				return
			case <-procTicker.C:
				if m.ActiveRunID() != runID {
					return
				}
				m.syncDPProcesses(bgCtx)
			case <-slowTicker.C:
				if m.ActiveRunID() != runID {
					return
				}
				m.refreshSlowState(bgCtx)
			case <-m.samplerWake:
				if m.ActiveRunID() != runID {
					return
				}
				m.refreshSlowState(bgCtx)
			}
		}
	}()
}

func (m *Manager) stopBackgroundSampler() {
	m.mu.Lock()
	cancel := m.samplerCancel
	done := m.samplerDone
	m.samplerCancel = nil
	m.samplerDone = nil
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	}
}

func (m *Manager) wakeSampler() {
	select {
	case m.samplerWake <- struct{}{}:
	default:
	}
}

// refreshSlowState updates cached Escrow AdminStatus, Client WalletSummary, and
// per-relay balances strictly off the HTTP GET critical path. On transient RPC
// failure, last known good values are preserved and marked STALE/UNVERIFIED.
func (m *Manager) refreshSlowState(ctx context.Context) {
	m.sampleMu.Lock()
	defer m.sampleMu.Unlock()
	_ = m.refreshPool(ctx, false)
	m.mu.RLock()
	escrowURL := m.escrowURL
	adminTok := m.escrowAdminToken
	profile := m.profile
	idents := make(map[string]DPRelayIdentity, len(m.relayIdentities))
	for k, v := range m.relayIdentities {
		idents[k] = v
	}
	m.mu.RUnlock()

	if escrowURL != "" {
		cli := escrow.NewHTTPClient(escrowURL)
		cli.AdminToken = adminTok
		qctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		st, err := cli.AdminStatus(qctx)
		cancel()
		var notifyLabRunID string
		m.mu.Lock()
		prevCons := escrow.ConservationReport{}
		hadPrev := m.cachedEscrowStatus != nil
		if hadPrev {
			prevCons = m.cachedEscrowStatus.Conservation
		}
		if err == nil && st != nil {
			m.cachedEscrowStatus = st
			m.cachedEscrowReach = "VERIFIED"
			m.cachedEscrowAt = time.Now().UTC()
			if m.runDir != nil && (!hadPrev || st.Conservation != prevCons) {
				notifyLabRunID = m.runDir.RunID
			}
		} else if m.cachedEscrowStatus != nil {
			m.cachedEscrowReach = "STALE"
		} else {
			m.cachedEscrowReach = "UNVERIFIED"
		}
		m.mu.Unlock()
		if notifyLabRunID != "" {
			// Strictly identity-free aggregate hint so Lab Console refreshes its
			// 4-color conservation bar promptly after client purchases, refunds, or settlements.
			m.bus.Publish(notifyLabRunID, runtimeview.EventProcessStateChanged, runtimeview.ScopeLab, "escrowd", map[string]any{
				"action": "conservation_updated",
			})
			m.bus.Publish(notifyLabRunID, runtimeview.EventProcessStateChanged, runtimeview.ScopeAuditor, "auditor", map[string]any{
				"action": "conservation_updated",
			})
		}
	}

	m.refreshAuditorOnChain(ctx)
	_ = m.refreshWalletSummary(ctx)

	if profile != ProfileOnionLocal && escrowURL != "" {
		cli := escrow.NewHTTPClient(escrowURL)
		for _, rid := range poolIDs(idents) {
			ident, ok := idents[rid]
			if !ok || ident.ReceiptPubHex == "" {
				continue
			}
			qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			bal, err := cli.RelayBalance(qctx, ident.ReceiptPubHex)
			cancel()
			now := time.Now().UTC()
			m.mu.Lock()
			prev, hadPrev := m.cachedRelayBals[rid]
			if err == nil {
				m.cachedRelayBals[rid] = cachedRelayBal{
					balance:        bal,
					status:         "VERIFIED",
					hasVerified:    true,
					lastVerifiedAt: now,
					updatedAt:      now,
				}
			} else if hadPrev && prev.hasVerified {
				prev.status = "STALE"
				prev.updatedAt = now
				m.cachedRelayBals[rid] = prev
			} else {
				m.cachedRelayBals[rid] = cachedRelayBal{
					status:    "UNVERIFIED",
					updatedAt: now,
				}
			}
			m.mu.Unlock()
		}
	}
}

func walletFilesSignature(clientDir string) string {
	var b strings.Builder
	for _, name := range []string{"wallet.json", "journal.json", "funded-grants.json"} {
		st, err := os.Stat(filepath.Join(clientDir, name))
		if err != nil {
			b.WriteString(name + ":missing|")
			continue
		}
		fmt.Fprintf(&b, "%s:%d:%d|", name, st.ModTime().UnixNano(), st.Size())
	}
	return b.String()
}

func (m *Manager) refreshWalletSummary(ctx context.Context) runtimeview.WalletSummary {
	m.mu.RLock()
	rd := m.runDir
	profile := m.profile
	escrowURL := m.escrowURL
	userTok := m.escrowUserToken
	grace := m.escrowGrace
	lastStatus := m.walletLastStatus
	lastBatch := m.walletLastBatchID
	lastTx := m.walletLastTxHash
	lastErr := m.walletLastError
	prevSig := m.cachedWalletFileSig
	prevDisk := m.cachedWalletDisk
	grants := m.cachedGrants
	ids := m.relayIdentities
	rpcState := m.cachedWalletRPC
	u := m.activeUserLocked()
	multiUser := len(m.demoUserOrder) > 1
	m.mu.RUnlock()

	acct := u.Account
	refundDest := u.RefundDest
	userDir := u.dir
	if userDir == "" && rd != nil {
		userDir = rd.ClientDir
	}
	sum := runtimeview.WalletSummary{
		Account:            acct,
		RefundDest:         refundDest,
		LedgerMode:         ledgerModeForProfile(profile),
		BalanceStatus:      "UNAVAILABLE",
		LastPurchaseStatus: lastStatus,
		LastBatchID:        lastBatch,
		LastTxHash:         lastTx,
		LastError:          lastErr,
		Source:             "client-wallet-cache",
		UpdatedAt:          time.Now().UTC(),
	}
	if rd == nil {
		return sum
	}

	// Only re-read wallet/journal/funded-grants from disk when file mtime/size changed!
	curSig := u.ID + "|" + walletFilesSignature(userDir)
	if curSig == prevSig && prevDisk != nil {
		sum.AvailableVouchers = prevDisk.AvailableVouchers
		sum.PendingVouchers = prevDisk.PendingVouchers
		sum.SpentVouchers = prevDisk.SpentVouchers
		sum.TotalVouchers = prevDisk.TotalVouchers
		sum.Denomination = prevDisk.Denomination
		sum.ActiveKeyID = prevDisk.ActiveKeyID
		sum.FundedGrantsTotal = prevDisk.FundedGrantsTotal
		sum.InitialFunding = prevDisk.InitialFunding
		sum.PendingJournalCount = prevDisk.PendingJournalCount
		sum.ConfirmedJournalCount = prevDisk.ConfirmedJournalCount
		sum.GrantBalanceStatus = prevDisk.GrantBalanceStatus
	} else {
		w, werr := blindvoucher.LoadWalletJSON(filepath.Join(userDir, "wallet.json"))
		j, jerr := blindvoucher.OpenRedemptionJournal(filepath.Join(userDir, "journal.json"))
		var err error
		grants, err = journalGrants(j)
		runtimeview.PopulateWalletCounts(&sum, w, j, nil, grace, time.Now().UTC())
		for _, g := range grants {
			sum.InitialFunding += g.FundedAmount
		}
		sum.FundedGrantsTotal = len(grants)
		if err != nil || jerr != nil || (werr != nil && (!errors.Is(werr, os.ErrNotExist) || len(grants) > 0)) || sum.PendingJournalCount > 0 || sum.SpentVouchers != len(grants) {
			sum.GrantBalanceStatus = "INCOMPLETE"
		}
		diskCopy := sum
		m.mu.Lock()
		m.cachedWalletFileSig = curSig
		m.cachedWalletDisk = &diskCopy
		m.cachedGrants = grants
		m.mu.Unlock()
	}
	var pending map[string]pendingSample
	if sum.GrantBalanceStatus != "INCOMPLETE" && (profile == ProfileSchemeALocal || profile == ProfileSchemeAEVMLocal) {
		bctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		if b, err := m.readBook(bctx, grants); err == nil {
			b.wallet(&sum)
			rpcState.hasGrantBook = true
			rpcState.currentLocked = sum.CurrentLocked
			rpcState.refundedGrantsCount = sum.RefundedGrantsCount
			rpcState.refundedAmount = sum.RefundedAmount
			rpcState.refundableGrantsCount = sum.RefundableGrantsCount
			rpcState.refundableAmount = sum.RefundableAmount
			if !multiUser {
				pending = b.pending(rd, ids)
			} else if allGrants, gerr := m.allConfirmedGrants(rd); gerr == nil {
				if allBook, berr := m.readBook(bctx, allGrants); berr == nil {
					pending = allBook.pending(rd, ids)
				}
			}
		} else if rpcState.hasGrantBook {
			// Preserve last verified Grant book figures on transient RPC/block-tick races!
			sum.GrantBalanceStatus = "STALE"
			sum.CurrentLocked = rpcState.currentLocked
			sum.RefundedGrantsCount = rpcState.refundedGrantsCount
			sum.RefundedAmount = rpcState.refundedAmount
			sum.RefundableGrantsCount = rpcState.refundableGrantsCount
			sum.RefundableAmount = rpcState.refundableAmount
		} else {
			sum.GrantBalanceStatus = "UNVERIFIED"
		}
		cancel()
	}
	sum.RefundBalanceStatus = "UNVERIFIED"
	if escrowURL != "" {
		cli := escrow.NewHTTPClient(escrowURL)
		cli.AuthToken = userTok
		qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		now := time.Now().UTC()
		if bal, err := cli.AccountBalance(qctx, acct); err == nil {
			rpcState.hasBalance = true
			rpcState.balance = bal
			rpcState.balanceAt = now
			sum.Balance = bal
			sum.BalanceStatus = "VERIFIED"
		} else if rpcState.hasBalance {
			sum.Balance = rpcState.balance
			sum.BalanceStatus = "STALE"
		} else {
			sum.Balance = 0
			sum.BalanceStatus = "UNVERIFIED"
		}
		if rbal, err := cli.AccountBalance(qctx, refundDest); err == nil {
			sum.RefundBalanceStatus = "VERIFIED"
			rpcState.hasRefundBal = true
			rpcState.refundBalance = rbal
			sum.RefundBalance = rbal
		} else if rpcState.hasRefundBal {
			sum.RefundBalanceStatus = "STALE"
			sum.RefundBalance = rpcState.refundBalance
		}
		if off, err := cli.Offerings(qctx); err == nil && off != nil {
			for _, ks := range off.KeySets {
				if ks.Status == blindvoucher.KeyStatusActive {
					rpcState.hasOfferings = true
					rpcState.activeKeyID = ks.KeyID
					rpcState.denomination = ks.Denomination
					rpcState.keySetStatus = ks.Status
					sum.ActiveKeyID = ks.KeyID
					sum.Denomination = ks.Denomination
					sum.KeySetStatus = ks.Status
					break
				}
			}
		} else if rpcState.hasOfferings {
			sum.ActiveKeyID = rpcState.activeKeyID
			sum.Denomination = rpcState.denomination
			sum.KeySetStatus = rpcState.keySetStatus
		}
	}

	cachedCopy := sum
	m.mu.Lock()
	prev, prevPending := m.cachedWallet, m.cachedPending
	m.cachedPending = pending
	m.cachedWalletRPC = rpcState
	m.cachedWallet = &cachedCopy
	m.mu.Unlock()
	// Invalidate only the affected view. Even a clock-only eligibility change
	// matters, but a periodic timestamp change does not warrant a fresh GET.
	if prev != nil {
		compare := sum
		compare.UpdatedAt = prev.UpdatedAt
		if compare != *prev {
			m.bus.Publish(rd.RunID, runtimeview.EventClientWalletSummaryChanged, runtimeview.ScopeClient, "wallet", nil)
		}
	}
	for id := range ids {
		now, ok := pending[id]
		old, had := prevPending[id]
		if ok != had || now != old {
			m.bus.Publish(rd.RunID, runtimeview.EventGrantStateChanged, runtimeview.RelayScope(id), "settlement", nil)
		}
	}
	return sum
}

func (m *Manager) fetchAdminEscrowStatus(ctx context.Context) (*escrow.StatusResponse, error) {
	m.mu.RLock()
	url := m.escrowURL
	tok := m.escrowAdminToken
	m.mu.RUnlock()
	if url == "" {
		return nil, errors.New("escrow not running")
	}
	cli := escrow.NewHTTPClient(url)
	cli.AdminToken = tok
	return cli.AdminStatus(ctx)
}

func (m *Manager) syncDPProcesses(ctx context.Context) {
	m.mu.RLock()
	dpCLI := m.dpClient
	dpTok := m.dpControlToken
	dpReady := m.dpReady
	sup := m.sup
	m.mu.RUnlock()
	if !dpReady || dpCLI == nil || sup == nil {
		return
	}
	qctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	var resp struct {
		Processes []supervisor.ProcessInfo `json:"processes"`
	}
	if err := doDPCall(qctx, dpCLI, dpTok, "/status", nil, &resp); err == nil {
		for _, p := range resp.Processes {
			sup.MarkExternal(p)
			if p.Name == "onion-client" && (p.State == runtimeview.ProcessFailed || p.State == runtimeview.ProcessStopped) {
				m.mu.Lock()
				// A process crash may leave an old ESTABLISHED snapshot. Keep
				// wallet reservation until explicit disconnect also releases TUN.
				if c := m.clientSnap; m.clientReserved && c != nil && p.StoppedAt.After(c.UpdatedAt) {
					cp := *c
					cp.ProcessState, cp.CircuitState = p.State, runtimeview.CircuitDisconnected
					cp.UpdatedAt = p.StoppedAt
					cp.LastError = "客户端已退出，请先断开连接并恢复日志"
					m.clientSnap = &cp
				}
				m.mu.Unlock()
			}
		}
	}
}

func (m *Manager) loadTreasuryBytecode(ctx context.Context) (string, error) {
	outDir := os.Getenv("FOUNDRY_OUT")
	if !filepath.IsAbs(outDir) {
		if outDir == "" {
			outDir = "out"
		}
		outDir = filepath.Join(m.cfg.RepoRoot, "contracts", outDir)
	}
	artifact := filepath.Join(outDir, "LabTreasury.sol", "LabTreasury.json")
	{ // refresh the artifact even after a source change
		forgeBin, ferr := findFoundryBin("forge")
		if ferr != nil {
			return "", ferr
		}
		cmd := exec.CommandContext(ctx, forgeBin, "build", "--out", outDir)
		cmd.Dir = filepath.Join(m.cfg.RepoRoot, "contracts")
		out, berr := cmd.CombinedOutput()
		if berr != nil {
			return "", fmt.Errorf("forge build failed: %w: %s", berr, strings.TrimSpace(string(out)))
		}
	}
	raw, err := os.ReadFile(artifact)
	if err != nil {
		return "", fmt.Errorf("read compiled treasury artifact: %w", err)
	}
	var doc struct {
		Bytecode struct {
			Object string `json:"object"`
		} `json:"bytecode"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", err
	}
	if strings.TrimSpace(doc.Bytecode.Object) == "" {
		return "", errors.New("empty bytecode in DVPNVoucherTreasury.json")
	}
	return doc.Bytecode.Object, nil
}

func (m *Manager) runPreflight(profile string) error {
	if m.preflightFn != nil {
		return m.preflightFn(profile)
	}
	return PreflightCheck(profile)
}

// PreflightCheck verifies all OS/tool prerequisites before starting a profile.
func PreflightCheck(profile string) error {
	if _, err := exec.LookPath("go"); err != nil {
		return errors.New("missing required tool: go")
	}
	if profileUsesEVM(profile) {
		for _, tool := range []string{"anvil", "forge"} {
			if _, err := findFoundryBin(tool); err != nil {
				return fmt.Errorf("EVM profile requires Foundry %s: %w", tool, err)
			}
		}
	}
	if profileUsesDataPlane(profile) {
		fi, err := os.Stat("/dev/net/tun")
		if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
			return errors.New("/dev/net/tun is unavailable (real Linux TUN device required for 3-hop onion data plane)")
		}
		for _, tool := range []string{"ip", "nsenter", "unshare"} {
			if _, err := exec.LookPath(tool); err != nil {
				return fmt.Errorf("data-plane profile requires %s", tool)
			}
		}
		if err := exec.Command("unshare", "-Urnm", "true").Run(); err != nil {
			return fmt.Errorf("unshare -Urnm failed (Linux user+netns permission required): %w", err)
		}
	}
	return nil
}

func findFoundryBin(name string) (string, error) {
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	if home, err := os.UserHomeDir(); err == nil {
		cand := filepath.Join(home, ".foundry", "bin", name)
		if st, serr := os.Stat(cand); serr == nil && !st.IsDir() {
			return cand, nil
		}
	}
	return "", fmt.Errorf("missing tool %q (install Foundry or add ~/.foundry/bin to PATH)", name)
}

func waitEscrowReady(ctx context.Context, sup *supervisor.Supervisor, baseURL, pubOut, logPath string) error {
	cli := escrow.NewHTTPClient(baseURL)
	for i := 0; i < 80; i++ {
		if !sup.IsAlive("escrowd") {
			return fmt.Errorf("escrowd exited early, see local %s", filepath.Base(logPath))
		}
		qctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		off, err := cli.Offerings(qctx)
		cancel()
		if err == nil && off != nil && len(off.KeySets) > 0 {
			if st, serr := os.Stat(pubOut); serr == nil && st.Size() > 0 {
				return nil
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("escrowd did not become ready at %s", baseURL)
}

func newUDSHTTPClient(sockPath string, timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", sockPath)
		},
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

func doDPCall(ctx context.Context, cli *http.Client, token, path string, reqBody, respBody any) error {
	var body io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(DPControlTokenHeader, token)
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &e) == nil && e.Error != "" {
			return errors.New(e.Error)
		}
		return fmt.Errorf("dp-agent %s status %d", path, resp.StatusCode)
	}
	if respBody != nil {
		return json.Unmarshal(raw, respBody)
	}
	return nil
}

func mergeConfirmedIntoFundedGrants(fundedPath string, confirmed []*blindvoucher.JournalEntry) error {
	seen := make(map[string]bool)
	var out []*onioncircuit.ClientFundedGrant
	if existingRaw, err := os.ReadFile(fundedPath); err == nil {
		var existing []*onioncircuit.ClientFundedGrant
		if err := json.Unmarshal(existingRaw, &existing); err != nil {
			return err
		} else {
			for _, fg := range existing {
				if fg != nil && fg.Grant != nil && !seen[fg.Grant.GrantHash] {
					seen[fg.Grant.GrantHash] = true
					out = append(out, fg)
				}
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, e := range confirmed {
		if e == nil || len(e.GrantJSON) == 0 || seen[e.GrantHash] {
			continue
		}
		var g onionmeter.LinkGrant
		if json.Unmarshal(e.GrantJSON, &g) != nil || g.GrantHash != e.GrantHash {
			return errors.New("invalid confirmed grant in redemption journal")
		}
		seen[g.GrantHash] = true
		out = append(out, &onioncircuit.ClientFundedGrant{
			Hop:        e.Hop,
			Grant:      &g,
			RedeemPriv: append([]byte(nil), e.RedeemPriv...),
		})
	}
	if len(out) > 0 {
		return saveJSON(fundedPath, out)
	}
	return nil
}

func anvilMineAfterWait(ctx context.Context, rpcURL string, seconds uint64) error {
	postRPC := func(method string, params ...any) error {
		if params == nil {
			params = []any{}
		}
		payload, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, rpcURL, bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = nil
		defer tr.CloseIdleConnections()
		resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		var result struct {
			ID     int             `json:"id"`
			Error  json.RawMessage `json:"error"`
			Result json.RawMessage `json:"result"`
		}
		if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&result) != nil || result.ID != 1 || len(result.Error) != 0 || len(result.Result) == 0 || string(result.Result) == "null" {
			return fmt.Errorf("%s: Anvil rejected clock operation", method)
		}
		return nil
	}
	if err := postRPC("evm_increaseTime", seconds); err != nil {
		return err
	}
	return postRPC("evm_mine")
}

func normalizeProfile(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case ProfileComponent:
		return ProfileComponent
	case ProfileEVMLocal:
		return ProfileEVMLocal
	case ProfileOnionLocal:
		return ProfileOnionLocal
	case ProfileSchemeALocal:
		return ProfileSchemeALocal
	case ProfileSchemeAEVMLocal:
		return ProfileSchemeAEVMLocal
	default:
		return ""
	}
}

func profileUsesEVM(p string) bool {
	return p == ProfileEVMLocal || p == ProfileSchemeAEVMLocal
}

func profileUsesDataPlane(p string) bool {
	return p == ProfileOnionLocal || p == ProfileSchemeALocal || p == ProfileSchemeAEVMLocal
}

func ledgerModeForProfile(p string) string {
	switch p {
	case ProfileEVMLocal, ProfileSchemeAEVMLocal:
		return "evm-anvil-31337"
	case ProfileSchemeALocal:
		return "local-go-json"
	case ProfileOnionLocal:
		return "local-onion-settlement"
	default:
		return "none"
	}
}

func testCategoryForProfile(p string) string {
	switch p {
	case ProfileComponent:
		return "component"
	case ProfileEVMLocal:
		return "evm-local"
	case ProfileOnionLocal:
		return "tun-3hop-onion-local"
	case ProfileSchemeALocal:
		return "tun-3hop-scheme-a-local"
	case ProfileSchemeAEVMLocal:
		return "tun-3hop-scheme-a-evm-local"
	default:
		return "unknown"
	}
}

func isKnownRelay(id string) bool {
	for _, r := range DefaultRelayIDs {
		if r == id {
			return true
		}
	}
	return false
}

func copyIntMap(in map[string]int) map[string]int {
	out := make(map[string]int, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func randomHexOrPanic(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func safeHopCount(r *DPConnectClientResp) int {
	if r == nil {
		return 0
	}
	return len(r.Hops)
}
func safeHTTP(r *DPTrafficResp) int {
	if r == nil {
		return 0
	}
	return r.HTTPStatus
}
func safeBytes(r *DPTrafficResp) int {
	if r == nil {
		return 0
	}
	return r.BodyBytes
}

// SortedRelayIDs returns the canonical relay list.
func SortedRelayIDs() []string {
	cp := append([]string(nil), DefaultRelayIDs...)
	sort.Strings(cp)
	return cp
}
