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

// DefaultRelayIDs are the three generic isolated relay instances managed by Lab.
var DefaultRelayIDs = []string{"relay-1", "relay-2", "relay-3"}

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
	RemainingLocked uint64    `json:"remaining_locked"`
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
	hasBalance    bool
	balance       uint64
	balanceAt     time.Time
	hasRefundBal  bool
	refundBalance uint64
	hasOfferings  bool
	activeKeyID   string
	denomination  uint64
	keySetStatus  string
}

type cachedRelayTotals struct {
	confirmedWireBytes uint64
	pendingEstAmount   uint64
}

// Manager coordinates isolated runs, Anvil/escrowd, the unshare -Urnm dp-agent,
// live telemetry snapshots, and role-isolated Client/Relay/Lab APIs.
type Manager struct {
	cfg         ManagerConfig
	bus         *events.Bus
	auth        *auth.Manager
	perf        *apiPerfTracker
	preflightFn func(string) error

	mu                   sync.RWMutex
	runDir               *supervisor.RunDir
	sup                  *supervisor.Supervisor
	telemetrySrv         *runtimeview.TelemetryServer
	profile              string
	paddingMode          string
	runState             string // IDLE | STARTING | RUNNING | STOPPING | STOPPED | FAILED
	startedAt            time.Time
	lastError            string
	manifest             *supervisor.RunManifest
	ports                map[string]int
	evmInfo              *EVMRuntimeInfo
	evmManifest          *escrow.EVMDeploymentManifest
	evmManifestPath      string
	escrowURL            string
	escrowPubHex         string
	escrowGrace          time.Duration
	escrowAdminToken     string
	escrowUserToken      string
	dpControlSock        string
	dpControlToken       string
	dpClient             *http.Client
	dpReady              bool
	relayIdentities      map[string]DPRelayIdentity
	clientSnap           *runtimeview.ClientSnapshot
	relaySnaps           map[string]*runtimeview.RelaySnapshot
	walletLastStatus     string
	walletLastBatchID    string
	walletLastTxHash     string
	walletLastError      string
	lastTraffic          *DPTrafficResp
	lastRefund           *RefundOpResult
	lastSettleByRelay    map[string]*SettlementOpResult
	onionSettledBal      map[string]uint64
	lastReport           *RunReport
	grantTTLDefault      int
	hasConnectedOnce     bool
	clientGrantTTL       int
	idemCache            map[string]any
	cachedEscrowStatus   *escrow.StatusResponse
	cachedEscrowReach    string
	cachedEscrowAt       time.Time
	cachedWallet         *runtimeview.WalletSummary
	cachedWalletDisk     *runtimeview.WalletSummary
	cachedWalletFileSig  string
	cachedFundedExpiries []int64
	cachedWalletRPC      walletRPCState
	cachedRelayBals      map[string]cachedRelayBal
	cachedRelayTotals    map[string]cachedRelayTotals
	samplerCancel        context.CancelFunc
	samplerDone          chan struct{}
	samplerWake          chan struct{}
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
		grantTTLDefault:   120,
		idemCache:         make(map[string]any),
		cachedEscrowReach: "N/A",
		cachedRelayBals:   make(map[string]cachedRelayBal),
		cachedRelayTotals: make(map[string]cachedRelayTotals),
		samplerWake:       make(chan struct{}, 1),
	}, nil
}

func (m *Manager) Bus() *events.Bus      { return m.bus }
func (m *Manager) Auth() *auth.Manager   { return m.auth }
func (m *Manager) Config() ManagerConfig { return m.cfg }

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

	// Stop any previously active run cleanly before switching to a fresh run dir.
	if prev := m.ActiveRunID(); prev != "" {
		_ = m.StopRun(prev)
	}

	rd, err := supervisor.CreateRunDir(m.cfg.RunRoot, profile, paddingMode)
	if err != nil {
		return nil, err
	}
	// Write 0600 role access tokens strictly under keys/ (never served via HTTP).
	_ = m.auth.WriteAccessFile0600(filepath.Join(rd.KeysDir, "ui-access.json"))

	manifest := &supervisor.RunManifest{
		Schema:      "dvpn-lab-manifest/v1",
		RunID:       rd.RunID,
		Profile:     profile,
		PaddingMode: paddingMode,
		RunDir:      rd.Path,
		CreatedAt:   time.Now().UTC(),
		UIAddr:      m.cfg.UIAddr,
		Ports:       make(map[string]int),
		PIDs:        make(map[string]int),
		Status:      "CREATED",
	}
	_ = rd.SaveManifest(manifest)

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
	m.escrowGrace = m.cfg.DefaultGrace
	m.escrowAdminToken = ""
	m.escrowUserToken = ""
	m.dpControlSock = ""
	m.dpControlToken = ""
	m.dpClient = nil
	m.dpReady = false
	m.relayIdentities = make(map[string]DPRelayIdentity)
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
	m.idemCache = make(map[string]any)
	m.cachedEscrowStatus = nil
	m.cachedEscrowReach = "N/A"
	m.cachedEscrowAt = time.Time{}
	m.cachedWallet = nil
	m.cachedWalletDisk = nil
	m.cachedWalletFileSig = ""
	m.cachedFundedExpiries = nil
	m.cachedWalletRPC = walletRPCState{}
	m.cachedRelayBals = make(map[string]cachedRelayBal)
	m.cachedRelayTotals = make(map[string]cachedRelayTotals)
	m.mu.Unlock()

	m.bus.Publish(rd.RunID, runtimeview.EventProcessStateChanged, runtimeview.ScopeLab, "lab-manager", map[string]any{
		"name":    "run",
		"state":   "CREATED",
		"profile": profile,
		"run_id":  rd.RunID,
	})
	return manifest, nil
}

// StartOptions customize a StartRun call.
type StartOptions struct {
	Profile     string `json:"profile,omitempty"`
	PaddingMode string `json:"padding_mode,omitempty"`
	SeedAlice   uint64 `json:"seed_alice,omitempty"`
	GrantTTLSec int    `json:"grant_ttl_sec,omitempty"`
	GraceSec    uint64 `json:"grace_sec,omitempty"`
	AutoBuy     int    `json:"auto_buy,omitempty"`
	AutoConnect bool   `json:"auto_connect,omitempty"`
}

// StartRun launches all infrastructure & services required by the selected profile.
func (m *Manager) StartRun(ctx context.Context, runID string, opts StartOptions) error {
	m.mu.Lock()
	if m.runDir == nil || m.runDir.RunID != runID {
		m.mu.Unlock()
		return fmt.Errorf("run %q is not the active run", runID)
	}
	if opts.Profile != "" {
		if p := normalizeProfile(opts.Profile); p != "" {
			m.profile = p
		}
	}
	if opts.PaddingMode != "" {
		m.paddingMode = opts.PaddingMode
	}
	if opts.GrantTTLSec > 0 {
		m.grantTTLDefault = opts.GrantTTLSec
	}
	if opts.GraceSec > 0 {
		m.escrowGrace = time.Duration(opts.GraceSec) * time.Second
	}
	profile := m.profile
	paddingMode := m.paddingMode
	rd := m.runDir
	sup := m.sup
	m.runState = runtimeview.ProcessStarting
	m.lastError = ""
	m.mu.Unlock()

	fail := func(err error) error {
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
		if _, err := m.ClientBuyVouchers(ctx, runID, fmt.Sprintf("init-buy-%s", runID), uint32(opts.AutoBuy)); err != nil {
			return fail(fmt.Errorf("initial auto-buy vouchers: %w", err))
		}
	}
	if opts.AutoConnect && profileUsesDataPlane(profile) {
		if _, err := m.ClientConnect(ctx, runID, opts.GrantTTLSec, false); err != nil {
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
	return nil
}

// StopRun gracefully shuts down ONLY this run's child processes in strict reverse
// order (client -> relays -> netns infra -> escrowd -> anvil) while preserving
// all run artifacts and report.json.
func (m *Manager) StopRun(runID string) error {
	m.stopBackgroundSampler()

	m.mu.Lock()
	if m.runDir == nil || m.runDir.RunID != runID {
		m.mu.Unlock()
		return fmt.Errorf("run %q is not active", runID)
	}
	m.runState = runtimeview.ProcessStopping
	dpCli := m.dpClient
	dpTok := m.dpControlToken
	sup := m.sup
	teleSrv := m.telemetrySrv
	rd := m.runDir
	m.dpReady = false
	m.mu.Unlock()

	// 1. Ask dp-agent inside unshare -Urnm to gracefully shut down client -> relays -> infra.
	if dpCli != nil && dpTok != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		var out map[string]any
		_ = doDPCall(ctx, dpCli, dpTok, "/shutdown", nil, &out)
		cancel()
	}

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
	m.runState = runtimeview.ProcessStopped
	m.dpClient = nil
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
	return nil
}

// Close stops any active run during server shutdown (Ctrl+C).
func (m *Manager) Close() {
	if rid := m.ActiveRunID(); rid != "" {
		_ = m.StopRun(rid)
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

	_, err = sup.StartProcess(supervisor.ProcessSpec{
		Name:   "anvil",
		Role:   "evm",
		Binary: anvilBin,
		Args: []string{
			"--host", "127.0.0.1",
			"--port", strconv.Itoa(anvilPort),
			"--chain-id", strconv.FormatUint(escrow.LocalAnvilChainID, 10),
			"--preserve-historical-states",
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

	evmCLI := escrow.NewEVMClient(rpcURL, 1)
	evmCLI.SetExpectedChainID(escrow.LocalAnvilChainID)
	ready := false
	for i := 0; i < 60; i++ {
		if !sup.IsAlive("anvil") {
			return fmt.Errorf("anvil exited early; check %s", filepath.Join(rd.LogsDir, "anvil.log"))
		}
		pctx, pcancel := context.WithTimeout(ctx, 400*time.Millisecond)
		cid, cerr := evmCLI.ChainID(pctx)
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

	// Load compiled DVPNVoucherTreasury bytecode (build with forge if artifact missing).
	bytecodeHex, err := m.loadTreasuryBytecode(ctx)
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

	escrowEnv := append(cleanProxyEnv(os.Environ()),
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
			"-evm-manifest", manifestPath,
			"-key-dir", keysDir,
			"-evm-data-dir", dataDir,
			"-denomination", strconv.FormatUint(defaultVoucherDen, 10),
			"-key-ttl", "24h",
			"-grace", fmt.Sprintf("%ds", graceSec),
			"-pub-out", pubOut,
			"-evm-init-keyset",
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

	// Seed Alice with initial local test credits if requested (default 600,000 = 10 vouchers).
	seedAmt := opts.SeedAlice
	if seedAmt == 0 {
		seedAmt = 600_000
	}
	if _, err := m.AdminIssueCredits(ctx, rd.RunID, "init-seed-alice-"+rd.RunID, anvilAliceAddr, seedAmt); err != nil {
		return fmt.Errorf("seed alice initial credits: %w", err)
	}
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
			"-denomination", strconv.FormatUint(defaultVoucherDen, 10),
			"-key-ttl", "24h",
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
	if _, err := m.AdminIssueCredits(ctx, rd.RunID, "init-seed-alice-"+rd.RunID, "alice", seedAmt); err != nil {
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
			raw, _ := os.ReadFile(filepath.Join(rd.LogsDir, "dp-agent.log"))
			return fmt.Errorf("dp-agent exited early: %s", runtimeview.SanitizeString(strings.TrimSpace(string(raw))))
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

	var relaysResp struct {
		OK        bool                     `json:"ok"`
		Processes []supervisor.ProcessInfo `json:"processes"`
	}
	if err := doDPCall(ctx, dpCLI, dpTok, "/start-relays", nil, &relaysResp); err != nil {
		return fmt.Errorf("dp-agent start-relays: %w", err)
	}

	m.mu.Lock()
	m.dpControlSock = dpSock
	m.dpControlToken = dpTok
	m.dpClient = dpCLI
	m.dpReady = true
	m.relayIdentities = infraResp.Relays
	m.ports["matrixgate"] = infraResp.GatePort
	m.ports["http_target"] = infraResp.HTTPPort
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
	if m.runDir == nil || (env.RunID != "" && env.RunID != m.runDir.RunID) {
		m.mu.Unlock()
		return
	}
	runID := m.runDir.RunID
	switch env.Role {
	case "client":
		if env.Client != nil {
			cp := *env.Client
			if cp.MetricsOnly && m.clientSnap != nil {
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
						pendingEstAmount:   cp.TotalPendingEstimateAmount,
					}
				} else {
					prevTotals := m.cachedRelayTotals[env.SenderID]
					cp.TotalConfirmedWireBytes = prevTotals.confirmedWireBytes
					cp.TotalPendingEstimateAmount = prevTotals.pendingEstAmount
				}
			} else {
				// Always trust the data-plane full untruncated aggregates rather than
				// summing truncated UI summary slices (which cap at 50 items).
				m.cachedRelayTotals[env.SenderID] = cachedRelayTotals{
					confirmedWireBytes: cp.TotalConfirmedWireBytes,
					pendingEstAmount:   cp.TotalPendingEstimateAmount,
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
		if payload, err := runtimeview.StructToSanitizedMap(&sseSnap); err == nil {
			m.bus.Publish(runID, env.EventType, runtimeview.RelayScope(env.SenderID), "onion-relay", payload)
		}
	}
}

// -----------------------------------------------------------------------------
// Operator / Lab Actions (strictly RoleLab)
// -----------------------------------------------------------------------------

func (m *Manager) AdminIssueCredits(ctx context.Context, runID, reqID, account string, amount uint64) (map[string]any, error) {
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
	if strings.TrimSpace(account) == "" {
		if isEVM {
			account = anvilAliceAddr
		} else {
			account = "alice"
		}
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
	m.refreshSlowState(ctx)
	m.bus.Publish(runID, runtimeview.EventClientWalletSummaryChanged, runtimeview.ScopeClient, "escrowd", map[string]any{
		"account": account,
		"balance": bal,
	})
	m.bus.Publish(runID, runtimeview.EventProcessStateChanged, runtimeview.ScopeLab, "escrowd", map[string]any{
		"action":     "credits_issued",
		"request_id": reqID,
		"amount":     amount,
	})
	return res, nil
}

func (m *Manager) AdminSetPaused(ctx context.Context, runID string, paused bool) (map[string]any, error) {
	m.mu.RLock()
	if m.runDir == nil || m.runDir.RunID != runID {
		m.mu.RUnlock()
		return nil, fmt.Errorf("run %q is not active", runID)
	}
	escrowURL := m.escrowURL
	adminTok := m.escrowAdminToken
	m.mu.RUnlock()
	if escrowURL == "" {
		return nil, errors.New("active profile does not run escrowd")
	}
	cli := escrow.NewHTTPClient(escrowURL)
	cli.AdminToken = adminTok
	if err := cli.AdminSetPaused(ctx, paused); err != nil {
		return nil, err
	}
	m.refreshSlowState(ctx)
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

func (m *Manager) ClientBuyVouchers(ctx context.Context, runID, reqID string, count uint32) (map[string]any, error) {
	if count == 0 || count > 50 {
		return nil, errors.New("voucher count must be between 1 and 50")
	}
	m.mu.RLock()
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
	m.mu.RUnlock()

	if escrowURL == "" {
		return nil, errors.New("active profile does not use blind-voucher escrow")
	}
	walletPath := filepath.Join(rd.ClientDir, "wallet.json")
	if strings.TrimSpace(reqID) == "" {
		reqID = "client-buy-" + randomHexOrPanic(8)
	}

	if profileUsesEVM(profile) {
		if evmInfo == nil || evmManifestPath == "" {
			return nil, errors.New("EVM environment is not initialized")
		}
		res, err := escrow.BuyVoucherBatchEVM(ctx, escrow.BuyerBatchConfig{
			RPCURL:       evmInfo.RPCURL,
			ManifestPath: evmManifestPath,
			EscrowURL:    escrowURL,
			UserToken:    userTok,
			BuyerKeyHex:  anvilAliceKeyHex,
			Count:        count,
			RequestID:    reqID,
			BuyerDir:     filepath.Join(rd.ClientDir, "evm-buyer"),
			WalletPath:   walletPath,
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
		out, _ := runtimeview.StructToSanitizedMap(res)
		out["ok"] = true
		out["ledger_mode"] = "evm-anvil-31337"
		m.bus.Publish(rd.RunID, runtimeview.EventClientWalletSummaryChanged, runtimeview.ScopeClient, "client-agent", out)
		return out, nil
	}

	// Local Go JSON Escrow mode: real RFC 9474 client-side blinding + /v1/vouchers/mint-blind.
	m.mu.Lock()
	if cached, ok := m.idemCache["buy:"+reqID]; ok {
		m.mu.Unlock()
		return cached.(map[string]any), nil
	}
	m.mu.Unlock()

	cli := escrow.NewHTTPClient(escrowURL)
	cli.AuthToken = userTok
	off, err := cli.Offerings(ctx)
	if err != nil {
		return nil, err
	}
	var ks *blindvoucher.PublicKeySet
	for _, c := range off.KeySets {
		if c.Status == blindvoucher.KeyStatusActive {
			ks = c
			break
		}
	}
	if ks == nil {
		return nil, errors.New("no ACTIVE issuer keyset in escrowd")
	}

	wallet, err := blindvoucher.LoadWalletJSON(walletPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			wallet = &blindvoucher.Wallet{}
		} else {
			return nil, err
		}
	}
	wallet.EscrowPub = append([]byte(nil), off.EscrowPub...)
	now := time.Now().UTC()
	for i := uint32(0); i < count; i++ {
		blinded, bst, berr := blindvoucher.PrepareAndBlind(ks)
		if berr != nil {
			return nil, berr
		}
		bsig, merr := cli.MintBlindVoucher(ctx, "alice", ks.KeyID, blinded)
		if merr != nil {
			return nil, merr
		}
		v, ferr := blindvoucher.Finalize(ks, bst, bsig, now)
		if ferr != nil {
			return nil, ferr
		}
		wallet.Entries = append(wallet.Entries, &blindvoucher.WalletEntry{
			Voucher:    v,
			RedeemPriv: append([]byte(nil), bst.RedeemPriv...),
		})
	}
	if err := blindvoucher.SaveWalletJSON(walletPath, wallet); err != nil {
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
		"buyer_address":    "alice",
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
	m.idemCache["buy:"+reqID] = res
	m.mu.Unlock()
	m.refreshSlowState(ctx)
	m.bus.Publish(rd.RunID, runtimeview.EventClientWalletSummaryChanged, runtimeview.ScopeClient, "client-agent", res)
	return res, nil
}

func (m *Manager) ClientConnect(ctx context.Context, runID string, grantTTLSec int, forceRefresh bool) (*DPConnectClientResp, error) {
	m.mu.RLock()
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
	m.mu.RUnlock()

	maxBytes := uint64(1 << 20)
	if profile == ProfileSchemeALocal || profile == ProfileSchemeAEVMLocal {
		maxBytes = 9600 // Small Grant cap intentionally exercises live Scheme A AutoRenew.
	}
	req := DPConnectClientReq{
		RefreshRoute: refresh,
		GrantTTLSec:  grantTTLSec,
		MaxBytes:     maxBytes,
		PricePerByte: 3,
	}
	if profile == ProfileSchemeALocal || profile == ProfileSchemeAEVMLocal {
		walletPath := filepath.Join(rd.ClientDir, "wallet.json")
		w, err := blindvoucher.LoadWalletJSON(walletPath)
		if err != nil {
			return nil, fmt.Errorf("client wallet missing (purchase at least 5 blind vouchers first): %w", err)
		}
		avail := 0
		for _, e := range w.Entries {
			if e != nil && !e.Spent && !e.Pending {
				avail++
			}
		}
		if avail < 5 {
			return nil, fmt.Errorf("need at least 5 available blind vouchers to fund 3-hop circuit (have %d)", avail)
		}
		req.VouchersPath = walletPath
		req.JournalPath = filepath.Join(rd.ClientDir, "journal.json")
		req.FundedOut = filepath.Join(rd.ClientDir, "funded-grants.json")
	}

	var resp DPConnectClientResp
	if err := doDPCall(ctx, dpCLI, dpTok, "/connect-client", req, &resp); err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.hasConnectedOnce = true
	m.clientGrantTTL = grantTTLSec
	if m.clientSnap != nil {
		cp := *m.clientSnap
		cp.Hops = resp.Hops
		cp.HopCount = len(resp.Hops)
		m.clientSnap = &cp
	}
	m.mu.Unlock()
	m.syncDPProcesses(ctx)
	m.wakeSampler()
	return &resp, nil
}

func (m *Manager) ClientDisconnect(ctx context.Context, runID string) error {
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
	if err := doDPCall(ctx, dpCLI, dpTok, "/disconnect-client", nil, &out); err != nil {
		return err
	}
	m.syncDPProcesses(ctx)
	m.wakeSampler()
	return nil
}

func (m *Manager) ClientSendTraffic(ctx context.Context, runID string, payloadBytes int) (*DPTrafficResp, error) {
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

	var resp DPTrafficResp
	if err := doDPCall(ctx, dpCLI, dpTok, "/send-traffic", DPTrafficReq{PayloadBytes: payloadBytes}, &resp); err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.lastTraffic = &resp
	m.mu.Unlock()
	m.wakeSampler()
	if payload, err := runtimeview.StructToSanitizedMap(resp); err == nil {
		m.bus.Publish(rd.RunID, runtimeview.EventClientWalletSummaryChanged, runtimeview.ScopeClient, "traffic-probe", payload)
	}
	return &resp, nil
}

func (m *Manager) ClientRecoverWallet(ctx context.Context, runID string) (map[string]any, error) {
	m.mu.RLock()
	if m.runDir == nil || (runID != "" && m.runDir.RunID != runID) {
		m.mu.RUnlock()
		return nil, errors.New("no active run")
	}
	rd := m.runDir
	escrowURL := m.escrowURL
	m.mu.RUnlock()
	if escrowURL == "" {
		return nil, errors.New("escrow is not enabled in this profile")
	}
	journalPath := filepath.Join(rd.ClientDir, "journal.json")
	walletPath := filepath.Join(rd.ClientDir, "wallet.json")
	fundedPath := filepath.Join(rd.ClientDir, "funded-grants.json")

	journal, err := blindvoucher.OpenRedemptionJournal(journalPath)
	if err != nil {
		return nil, err
	}
	var wallet *blindvoucher.Wallet
	if w, werr := blindvoucher.LoadWalletJSON(walletPath); werr == nil {
		wallet = w
	}
	cli := escrow.NewHTTPClient(escrowURL)
	sum, err := journal.ReconcilePending(ctx, cli, wallet, walletPath)
	if err != nil {
		return nil, err
	}
	// Merge confirmed journal entries into funded-grants.json for refund tracking.
	confirmed := journal.ConfirmedEntries()
	mergeConfirmedIntoFundedGrants(fundedPath, confirmed)

	res := map[string]any{
		"ok":               true,
		"checked":          sum.Checked,
		"recovered_grants": sum.RecoveredGrants,
		"unlocked_unspent": sum.UnlockedUnspent,
		"synced_confirmed": sum.SyncedConfirmed,
		"confirmed_total":  len(confirmed),
	}
	m.refreshSlowState(ctx)
	m.bus.Publish(rd.RunID, runtimeview.EventClientWalletSummaryChanged, runtimeview.ScopeClient, "client-agent", res)
	return res, nil
}

func (m *Manager) ClientClaimRefunds(ctx context.Context, runID string) (*RefundOpResult, error) {
	m.mu.RLock()
	if m.runDir == nil || (runID != "" && m.runDir.RunID != runID) {
		m.mu.RUnlock()
		return nil, errors.New("no active run")
	}
	rd := m.runDir
	escrowURL := m.escrowURL
	adminTok := m.escrowAdminToken
	isEVM := profileUsesEVM(m.profile)
	m.mu.RUnlock()

	if escrowURL == "" {
		return nil, errors.New("escrow is not enabled in this profile")
	}
	// Ensure journal is reconciled into funded-grants.json first.
	_, _ = m.ClientRecoverWallet(ctx, runID)

	fundedPath := filepath.Join(rd.ClientDir, "funded-grants.json")
	raw, err := os.ReadFile(fundedPath)
	if err != nil {
		return nil, fmt.Errorf("no funded grants recorded yet: %w", err)
	}
	var funded []*onioncircuit.ClientFundedGrant
	if err := json.Unmarshal(raw, &funded); err != nil {
		return nil, err
	}
	dest := "alice-refund"
	if isEVM {
		dest = anvilRefundAddr
	}
	cli := escrow.NewHTTPClient(escrowURL)
	cli.AdminToken = adminTok

	res := &RefundOpResult{
		GrantsChecked: len(funded),
		Destination:   dest,
		Timestamp:     time.Now().UTC(),
	}
	for _, fg := range funded {
		if fg == nil || fg.Grant == nil || len(fg.RedeemPriv) == 0 {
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
		res.GrantsRefunded++
		res.RefundedAmount += r.Amount
	}
	if st, serr := cli.Status(ctx); serr == nil && st != nil {
		c := st.Conservation.Conserved
		res.Conserved = &c
		res.RemainingLocked = st.Conservation.GrantLockedTotal
	}
	m.mu.Lock()
	m.lastRefund = res
	m.mu.Unlock()
	m.refreshSlowState(ctx)
	if payload, err := runtimeview.StructToSanitizedMap(res); err == nil {
		m.bus.Publish(rd.RunID, runtimeview.EventClientWalletSummaryChanged, runtimeview.ScopeClient, "client-agent", payload)
	}
	return res, nil
}

// -----------------------------------------------------------------------------
// Relay Actions (strictly RoleRelay(relayID) — isolated per node!)
// -----------------------------------------------------------------------------

func (m *Manager) RelayControl(ctx context.Context, runID, relayID, action string) error {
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
	if action == "stop" {
		m.mu.Lock()
		if rs := m.relaySnaps[relayID]; rs != nil {
			cp := *rs
			cp.ProcessState = runtimeview.ProcessStopped
			cp.UpdatedAt = time.Now().UTC()
			m.relaySnaps[relayID] = &cp
		}
		m.mu.Unlock()
	}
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
func (m *Manager) RelaySettle(ctx context.Context, runID, relayID string) (*SettlementOpResult, error) {
	if !isKnownRelay(relayID) {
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
		_ = doDPCall(ctx, dpCLI, dpTok, "/flush-receipts", nil, &fOut)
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
		for _, gp := range append(
			[]string{filepath.Join(rd.ClientDir, "grants-client.json")},
			filepath.Join(rd.RelayDir("relay-1"), "grants.json"),
			filepath.Join(rd.RelayDir("relay-2"), "grants.json"),
			filepath.Join(rd.RelayDir("relay-3"), "grants.json"),
		) {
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
		m.mu.Unlock()
	} else {
		if escrowURL == "" {
			return nil, errors.New("escrowd is not running")
		}
		// Anonymous relay settlement: ZERO admin token, ZERO user token!
		cli := escrow.NewHTTPClient(escrowURL)
		for _, r := range rcpts {
			sres, serr := cli.SettleReceipt(ctx, r)
			if serr != nil {
				return nil, fmt.Errorf("escrow settle %s: %w", r.LinkKey(), serr)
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
	m.mu.RLock()
	if m.runDir == nil || (runID != "" && m.runDir.RunID != runID) {
		m.mu.RUnlock()
		return nil, fmt.Errorf("run %q is not active", runID)
	}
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
		out, err := cmd.CombinedOutput()
		record("T0", "Go component race tests", "component", err, strings.TrimSpace(string(out)), t0)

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
		r1, err := m.ClientBuyVouchers(ctx, rd.RunID, reqID, 3)
		if record("T5-EVM", "EVM Buyer batch purchase (buyVoucherBatch + RFC 9474 blind sigs)", "evm-local", err,
			fmt.Sprintf("batch_id=%v tx=%v count=3", r1["batch_id"], r1["tx_hash"]), tBuy) {
			tRetry := time.Now()
			r2, err2 := m.ClientBuyVouchers(ctx, rd.RunID, reqID, 3)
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
				fmt.Sprintf("deposited=%d accounts=%d reserve=%d locked=%d relays=%d conserved=true",
					st.Conservation.TotalDeposited, st.Conservation.AccountsTotal, st.Conservation.IssuerReserve,
					st.Conservation.GrantLockedTotal, st.Conservation.RelayBalanceTotal), tCons)
		} else {
			record("T10-EVM", "On-chain Treasury conservation invariant", "evm-local", err, "", tCons)
		}

	case ProfileOnionLocal, ProfileSchemeALocal, ProfileSchemeAEVMLocal:
		cat := testCategoryForProfile(profile)
		if profileUsesEVM(profile) {
			t1 := time.Now()
			var err error
			if evmInfo == nil || !evmInfo.Verified {
				err = errors.New("Anvil 31337 / manifest not verified")
			}
			record("T1", "Local Anvil 31337 + DVPNVoucherTreasury verification", cat, err,
				fmt.Sprintf("chain_id=%d contract=%s block=%d", evmInfo.ChainID, evmInfo.ContractAddress, evmInfo.DeployBlock), t1)
		}

		// Ensure enough blind vouchers for Escrow profiles (10 vouchers = initial 5 + live AutoRenew).
		if profile == ProfileSchemeALocal || profile == ProfileSchemeAEVMLocal {
			tBuy := time.Now()
			wsum := m.refreshWalletSummary(ctx)
			need := 10 - wsum.AvailableVouchers
			if need > 0 {
				res, err := m.ClientBuyVouchers(ctx, rd.RunID, "scenario-buy-"+rd.RunID, uint32(need))
				if !record("T2-VOUCHER", "Blind voucher batch purchase (RFC 9474)", cat, err,
					fmt.Sprintf("bought=%d available=%v tx=%v", need, res["wallet_available"], res["tx_hash"]), tBuy) {
					break
				}
			} else {
				record("T2-VOUCHER", "Blind voucher wallet ready", cat, nil,
					fmt.Sprintf("available=%d", wsum.AvailableVouchers), tBuy)
			}
		}

		// T3: Establish 3-hop PFS circuit over TLS 1.3 + ECH.
		// Note: Anvil advances block.timestamp by >=1s per mined tx, so EVM mode
		// uses a 45s GrantTTL (plenty of headroom across initial 5 + AutoRenew txs)
		// and advances local Anvil block time in T10 for fast post-expiry refund testing.
		t3 := time.Now()
		ttl := 6
		if profileUsesEVM(profile) {
			ttl = 45
		} else if scenarioName == "interactive" {
			ttl = 60
		}
		connResp, err := m.ClientConnect(ctx, rd.RunID, ttl, false)
		if !record("T3", "3-hop PFS Onion circuit establishment (TLS 1.3 + ECH)", cat, err,
			fmt.Sprintf("entry=%s hops=%d", safeEntry(connResp), safeHopCount(connResp)), t3) {
			break
		}

		// T4: Real bidirectional HTTP traffic through Client TUN -> 3 Relays -> Exit TUN -> HTTP target.
		t4 := time.Now()
		trResp, err := m.ClientSendTraffic(ctx, rd.RunID, 6400)
		if err == nil && (trResp == nil || !trResp.OK || trResp.BodyBytes < 6400) {
			err = fmt.Errorf("unexpected traffic response: %+v", trResp)
		}
		if !record("T4", "Bidirectional HTTP transfer over 3-hop TUN tunnel", cat, err,
			fmt.Sprintf("http=%d body_bytes=%d latency=%dms", safeHTTP(trResp), safeBytes(trResp), safeLat(trResp)), t4) {
			break
		}

		// Wait briefly for telemetry snapshots to arrive and verify Client + all 3 Relays saw FWD/REV frames.
		time.Sleep(500 * time.Millisecond)
		t5 := time.Now()
		m.mu.RLock()
		cs := m.clientSnap
		rSnaps := make(map[string]*runtimeview.RelaySnapshot, 3)
		for _, rid := range DefaultRelayIDs {
			rSnaps[rid] = m.relaySnaps[rid]
		}
		m.mu.RUnlock()
		var meterErr error
		if cs == nil || cs.ForwardWireBytes == 0 || cs.ReverseWireBytes == 0 {
			meterErr = errors.New("client telemetry did not report non-zero FWD/REV onion_cell_wire_bytes")
		}
		for _, rid := range DefaultRelayIDs {
			rs := rSnaps[rid]
			if rs == nil || rs.ForwardFrames == 0 || rs.ReverseFrames == 0 {
				meterErr = fmt.Errorf("%s telemetry missing FWD/REV frames", rid)
				break
			}
			if rs.DroppedAuth != 0 {
				meterErr = fmt.Errorf("%s had non-zero dropped_auth=%d", rid, rs.DroppedAuth)
				break
			}
		}
		record("T5", "Live structured telemetry & dual-signed metering (onion_cell_wire_bytes)", cat, meterErr,
			fmt.Sprintf("client_fwd=%dB client_rev=%dB relays_verified=3", safeU64(cs, true), safeU64(cs, false)), t5)

		// Disconnect client cleanly to flush final receipts before settlement + refund.
		_ = m.ClientDisconnect(ctx, rd.RunID)

		// T6 + T8: Settle all 3 relays TWICE -> verify positive payout on pass 1 and strict idempotency on pass 2!
		t6 := time.Now()
		var totalPaid uint64
		var settleErr error
		for _, rid := range DefaultRelayIDs {
			s1, serr := m.RelaySettle(ctx, rd.RunID, rid)
			if serr != nil {
				settleErr = fmt.Errorf("%s settle #1: %w", rid, serr)
				break
			}
			if s1.SettledBalance == 0 {
				settleErr = fmt.Errorf("%s settled_balance=0 after settlement", rid)
				break
			}
			totalPaid += s1.SettledBalance
			s2, serr2 := m.RelaySettle(ctx, rd.RunID, rid)
			if serr2 != nil {
				settleErr = fmt.Errorf("%s idempotent replay #2: %w", rid, serr2)
				break
			}
			if s2.ReceiptsNew != 0 || s2.DeltaAmount != 0 {
				settleErr = fmt.Errorf("%s replay was NOT idempotent: new=%d delta=%d", rid, s2.ReceiptsNew, s2.DeltaAmount)
				break
			}
		}
		record("T6", "3-Relay Receipt settlement & idempotent replay", cat, settleErr,
			fmt.Sprintf("relays_paid=3 total_relay_payout=%d idempotent_replay_delta=0", totalPaid), t6)

		// T9 + T10: Journal recovery + post-expiry refund + conservation check (Escrow profiles).
		if profile == ProfileSchemeALocal || profile == ProfileSchemeAEVMLocal {
			t9 := time.Now()
			recOut, recErr := m.ClientRecoverWallet(ctx, rd.RunID)
			record("T9", "Client redemption journal reconciliation", cat, recErr,
				fmt.Sprintf("confirmed_total=%v", recOut["confirmed_total"]), t9)

			t10 := time.Now()
			graceSec := uint64(m.escrowGrace / time.Second)
			if graceSec == 0 {
				graceSec = 2
			}
			var waitErr error
			if profileUsesEVM(profile) && evmInfo != nil {
				// Local Anvil 31337: deterministically warp chain clock past Grant expiry + grace.
				waitErr = anvilMineAfterWait(ctx, evmInfo.RPCURL, uint64(ttl)+graceSec+15)
			} else {
				waitSec := ttl + int(graceSec) + 2
				select {
				case <-ctx.Done():
					waitErr = ctx.Err()
				case <-time.After(time.Duration(waitSec) * time.Second):
				}
			}
			if waitErr != nil {
				record("T10", "Post-expiry Grant refund & conservation", cat, waitErr, "", t10)
			} else {
				refRes, refErr := m.ClientClaimRefunds(ctx, rd.RunID)
				if refErr == nil {
					if st, serr := m.fetchAdminEscrowStatus(ctx); serr != nil {
						refErr = serr
					} else if !st.Conservation.Conserved {
						refErr = errors.New("conservation invariant violated after refund")
					} else if st.Conservation.GrantLockedTotal != 0 {
						refErr = fmt.Errorf("expected grant_locked_total=0 after refund, got %d", st.Conservation.GrantLockedTotal)
					} else {
						rep.Summary["conservation"] = st.Conservation
					}
				}
				record("T10", "Post-expiry Grant refund & conservation invariant", cat, refErr,
					fmt.Sprintf("refunded_grants=%d refunded_amount=%d dest=%s conserved=true",
						safeRefGrants(refRes), safeRefAmt(refRes), safeRefDest(refRes)), t10)
			}
		}
	}

	// T11: Verify zero secret leakage in final report before saving.
	t11 := time.Now()
	rep.FinishedAt = time.Now().UTC()
	rep.Passed = allPassed
	secretsToCheck := append([]string{anvilAdminKeyHex, anvilVVAKeyHex, anvilAliceKeyHex}, m.auth.AllSecretTokens()...)
	if m.escrowAdminToken != "" {
		secretsToCheck = append(secretsToCheck, m.escrowAdminToken, m.escrowUserToken)
	}
	auditErr := runtimeview.AuditNoSecrets(rep, secretsToCheck...)
	record("T11-AUDIT", "Report secret-leakage audit", rep.TestCategory, auditErr, "zero private keys, blinding factors, or bearer tokens in report", t11)
	rep.Passed = allPassed && auditErr == nil
	rep.FinishedAt = time.Now().UTC()

	raw, _ := json.MarshalIndent(rep, "", "  ")
	_ = os.WriteFile(rd.ReportPath, append(raw, '\n'), 0o600)

	m.mu.Lock()
	m.lastReport = rep
	m.mu.Unlock()
	return rep, nil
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
	escrowReachable := m.cachedEscrowReach
	escrowUpdatedAt := m.cachedEscrowAt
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
		"has_report":        rep != nil,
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
	grantTTL := m.clientGrantTTL
	if grantTTL == 0 {
		grantTTL = m.grantTTLDefault
	}
	m.mu.RUnlock()

	var wallet runtimeview.WalletSummary
	if cachedW != nil {
		wallet = *cachedW
	} else {
		acct := "alice"
		refundDest := "alice-refund"
		if profileUsesEVM(profile) {
			acct = anvilAliceAddr
			refundDest = anvilRefundAddr
		}
		wallet = runtimeview.WalletSummary{
			Account:       acct,
			RefundDest:    refundDest,
			LedgerMode:    ledgerModeForProfile(profile),
			BalanceStatus: "UNAVAILABLE",
			Source:        "client-wallet-cache",
			UpdatedAt:     time.Now().UTC(),
		}
	}

	if cs == nil {
		cs = &runtimeview.ClientSnapshot{
			RunID:        runID,
			ClientID:     "client-alice",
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
		"run_id":        runID,
		"profile":       profile,
		"run_state":     runState,
		"environment":   "Local Simulation / Test Only",
		"chain_badge":   chainBadge,
		"ledger_mode":   ledgerModeForProfile(profile),
		"grant_ttl_sec": grantTTL,
		"client":        cs,
		"wallet":        wallet,
		"last_traffic":  lastTraffic,
		"last_refund":   lastRefund,
		"updated_at":    cs.UpdatedAt,
		"source":        "client-agent-cache",
	}
}

// RelayStateView returns strictly isolated state for ONE relay (relay-1..3)
// from in-memory caches (ZERO disk I/O, ZERO Escrow/RPC calls).
// Never includes client accounts, wallets, buyer identities, or other relays!
func (m *Manager) RelayStateView(_ context.Context, relayID string) (map[string]any, error) {
	if !isKnownRelay(relayID) {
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
	ident := m.relayIdentities[relayID]
	rs := m.relaySnaps[relayID]
	lastSettle := m.lastSettleByRelay[relayID]
	onionBal := m.onionSettledBal[relayID]
	cachedBal, hasBal := m.cachedRelayBals[relayID]
	totals := m.cachedRelayTotals[relayID]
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
		"profile":                 profile,
		"run_state":               runState,
		"environment":             "Local Simulation / Test Only",
		"chain_badge":             chainBadge,
		"ledger_mode":             ledgerModeForProfile(profile),
		"identity":                ident,
		"relay":                   rs,
		"confirmed_wire_bytes":    totals.confirmedWireBytes,
		"pending_estimate_amount": totals.pendingEstAmount,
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
		cp := *m.lastReport
		m.mu.RUnlock()
		return &cp, nil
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
	var rep RunReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return nil, err
	}
	return &rep, nil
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
		m.mu.Lock()
		if err == nil && st != nil {
			m.cachedEscrowStatus = st
			m.cachedEscrowReach = "VERIFIED"
			m.cachedEscrowAt = time.Now().UTC()
		} else if m.cachedEscrowStatus != nil {
			m.cachedEscrowReach = "STALE"
		} else {
			m.cachedEscrowReach = "UNVERIFIED"
		}
		m.mu.Unlock()
	}

	_ = m.refreshWalletSummary(ctx)

	if profile != ProfileOnionLocal && escrowURL != "" {
		cli := escrow.NewHTTPClient(escrowURL)
		for _, rid := range DefaultRelayIDs {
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
	prevExpiries := m.cachedFundedExpiries
	rpcState := m.cachedWalletRPC
	m.mu.RUnlock()

	acct := "alice"
	refundDest := "alice-refund"
	if profileUsesEVM(profile) {
		acct = anvilAliceAddr
		refundDest = anvilRefundAddr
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
	curSig := walletFilesSignature(rd.ClientDir)
	if curSig == prevSig && prevDisk != nil {
		sum.AvailableVouchers = prevDisk.AvailableVouchers
		sum.PendingVouchers = prevDisk.PendingVouchers
		sum.SpentVouchers = prevDisk.SpentVouchers
		sum.TotalVouchers = prevDisk.TotalVouchers
		sum.Denomination = prevDisk.Denomination
		sum.ActiveKeyID = prevDisk.ActiveKeyID
		sum.FundedGrantsTotal = prevDisk.FundedGrantsTotal
		sum.LockedBudgetEstimate = prevDisk.LockedBudgetEstimate
		sum.PendingJournalCount = prevDisk.PendingJournalCount
		sum.ConfirmedJournalCount = prevDisk.ConfirmedJournalCount
		nowUnix := time.Now().UTC().Unix()
		graceSec := int64(grace / time.Second)
		refundable := 0
		for _, exp := range prevExpiries {
			if exp > 0 && nowUnix >= exp+graceSec {
				refundable++
			}
		}
		sum.RefundableGrantsCount = refundable
	} else {
		var w *blindvoucher.Wallet
		if loaded, err := blindvoucher.LoadWalletJSON(filepath.Join(rd.ClientDir, "wallet.json")); err == nil {
			w = loaded
		}
		var j *blindvoucher.RedemptionJournal
		if loaded, err := blindvoucher.OpenRedemptionJournal(filepath.Join(rd.ClientDir, "journal.json")); err == nil {
			j = loaded
		}
		var funded []*onioncircuit.ClientFundedGrant
		if raw, err := os.ReadFile(filepath.Join(rd.ClientDir, "funded-grants.json")); err == nil {
			_ = json.Unmarshal(raw, &funded)
		}
		runtimeview.PopulateWalletCounts(&sum, w, j, funded, grace, time.Now().UTC())
		expiries := make([]int64, 0, len(funded))
		for _, fg := range funded {
			if fg != nil && fg.Grant != nil && fg.Grant.ExpiresAt > 0 {
				expiries = append(expiries, fg.Grant.ExpiresAt)
			}
		}
		diskCopy := sum
		m.mu.Lock()
		m.cachedWalletFileSig = curSig
		m.cachedWalletDisk = &diskCopy
		m.cachedFundedExpiries = expiries
		m.mu.Unlock()
	}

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
			rpcState.hasRefundBal = true
			rpcState.refundBalance = rbal
			sum.RefundBalance = rbal
		} else if rpcState.hasRefundBal {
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
	m.cachedWalletRPC = rpcState
	m.cachedWallet = &cachedCopy
	m.mu.Unlock()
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
		}
	}
}

func (m *Manager) loadTreasuryBytecode(ctx context.Context) (string, error) {
	artifact := filepath.Join(m.cfg.RepoRoot, "contracts", "out", "DVPNVoucherTreasury.sol", "DVPNVoucherTreasury.json")
	if _, err := os.Stat(artifact); errors.Is(err, os.ErrNotExist) {
		forgeBin, ferr := findFoundryBin("forge")
		if ferr != nil {
			return "", ferr
		}
		cmd := exec.CommandContext(ctx, forgeBin, "build")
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
			raw, _ := os.ReadFile(logPath)
			return fmt.Errorf("escrowd exited early: %s", runtimeview.SanitizeString(strings.TrimSpace(string(raw))))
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
	raw, _ := os.ReadFile(logPath)
	return fmt.Errorf("escrowd did not become ready at %s: %s", baseURL, runtimeview.SanitizeString(strings.TrimSpace(string(raw))))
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
		return fmt.Errorf("dp-agent %s status %d: %s", path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if respBody != nil && len(raw) > 0 {
		return json.Unmarshal(raw, respBody)
	}
	return nil
}

func mergeConfirmedIntoFundedGrants(fundedPath string, confirmed []*blindvoucher.JournalEntry) {
	seen := make(map[string]bool)
	var out []*onioncircuit.ClientFundedGrant
	if existingRaw, err := os.ReadFile(fundedPath); err == nil {
		var existing []*onioncircuit.ClientFundedGrant
		if json.Unmarshal(existingRaw, &existing) == nil {
			for _, fg := range existing {
				if fg != nil && fg.Grant != nil && !seen[fg.Grant.GrantHash] {
					seen[fg.Grant.GrantHash] = true
					out = append(out, fg)
				}
			}
		}
	}
	for _, e := range confirmed {
		if e == nil || len(e.GrantJSON) == 0 || seen[e.GrantHash] {
			continue
		}
		var g onionmeter.LinkGrant
		if json.Unmarshal(e.GrantJSON, &g) != nil {
			continue
		}
		seen[g.GrantHash] = true
		out = append(out, &onioncircuit.ClientFundedGrant{
			Hop:        e.Hop,
			Grant:      &g,
			RedeemPriv: append([]byte(nil), e.RedeemPriv...),
		})
	}
	if len(out) > 0 {
		raw, _ := json.MarshalIndent(out, "", "  ")
		_ = os.WriteFile(fundedPath, append(raw, '\n'), 0o600)
	}
}

func anvilMineAfterWait(ctx context.Context, rpcURL string, seconds uint64) error {
	postRPC := func(method string, params ...any) error {
		payload, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": method, "params": params,
		})
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, rpcURL, bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = nil
		resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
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

func safeEntry(r *DPConnectClientResp) string {
	if r == nil {
		return ""
	}
	return r.EntryAddr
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
func safeLat(r *DPTrafficResp) int64 {
	if r == nil {
		return 0
	}
	return r.LatencyMS
}
func safeU64(cs *runtimeview.ClientSnapshot, fwd bool) uint64 {
	if cs == nil {
		return 0
	}
	if fwd {
		return cs.ForwardWireBytes
	}
	return cs.ReverseWireBytes
}
func safeRefGrants(r *RefundOpResult) int {
	if r == nil {
		return 0
	}
	return r.GrantsRefunded
}
func safeRefAmt(r *RefundOpResult) uint64 {
	if r == nil {
		return 0
	}
	return r.RefundedAmount
}
func safeRefDest(r *RefundOpResult) string {
	if r == nil {
		return ""
	}
	return r.Destination
}

// SortedRelayIDs returns the canonical relay list.
func SortedRelayIDs() []string {
	cp := append([]string(nil), DefaultRelayIDs...)
	sort.Strings(cp)
	return cp
}
