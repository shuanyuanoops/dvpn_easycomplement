package escrow

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/onionmeter"
)

const (
	// EVMCustodyScope explicitly documents the hybrid trust boundary of EVM v1:
	// Solidity is authoritative for balances/reserves/nullifiers/locks/settlement,
	// while Go VVA performs off-chain RSA blind-voucher and Ed25519 verification.
	EVMCustodyScope = "evm-treasury-v1 (authoritative on-chain virtual test-credit ledger; hybrid Go VVA cryptographic verification; no on-chain disputes)"

	defaultKeySetLogChunkSize    = uint64(2000)
	defaultKeySetScanMaxAttempts = 3
	defaultEVMTxTimeout          = 45 * time.Second
)

// ErrKeySetScanUnstable is returned when segmented KeySetRegistered scanning
// observes a changing canonical block hash across repeated attempts and cannot
// produce a consistent on-chain KeySet inventory.
var ErrKeySetScanUnstable = errors.New("escrow/evm: KeySetRegistered scan chain view unstable (block hash changed during scan)")

var (
	topicCreditDeposited     = Keccak256([]byte("CreditDeposited(address,uint256,uint256)"))
	topicKeySetRegistered    = Keccak256([]byte("KeySetRegistered(bytes16,uint64,uint64,uint64,bytes32)"))
	topicGrantFunded         = Keccak256([]byte("GrantFunded(bytes32,bytes32,bytes16,bytes32,bytes32,uint64,uint64,uint64,(bytes16,bytes16,uint64,uint64,uint64,bytes32,bytes32))"))
	topicReceiptSettled      = Keccak256([]byte("ReceiptSettled(bytes32,bytes32,uint64,bytes32,uint64,uint64,uint64,uint64)"))
	topicGrantRefunded       = Keccak256([]byte("GrantRefunded(bytes32,bytes32,address,uint64)"))
	topicUnusedVoucherRefund = Keccak256([]byte("UnusedVoucherRefunded(bytes32,bytes16,address,uint64)"))
)

// KeySetScanCheckpoint persists the last verified KeySetRegistered log scan
// range and canonical block hash so restarts resume incrementally without
// rescanning millions of historical blocks on public testnets (Base Sepolia).
type KeySetScanCheckpoint struct {
	ChainID          uint64   `json:"chain_id"`
	ContractAddress  string   `json:"contract_address"`
	DeployBlock      uint64   `json:"deploy_block"`
	ScannedFromBlock uint64   `json:"scanned_from_block"`
	ScannedToBlock   uint64   `json:"scanned_to_block"`
	ScannedToHash    string   `json:"scanned_to_block_hash"`
	DiscoveredKeyIDs []string `json:"discovered_key_ids"`
	UpdatedAt        int64    `json:"updated_at"`
}

// KeySetRecoveryReport summarizes bidirectional local <-> on-chain KeySet
// integrity checks executed at startup (EVM-3 F1).
type KeySetRecoveryReport struct {
	RecoveredActive      []string `json:"recovered_active,omitempty"`
	RecoveredRetired     []string `json:"recovered_retired,omitempty"`
	RecoveredRevoked     []string `json:"recovered_revoked,omitempty"`
	MissingActive        []string `json:"missing_active,omitempty"`
	MissingRetired       []string `json:"missing_retired,omitempty"`
	MissingRevoked       []string `json:"missing_revoked,omitempty"`
	PendingOrOrphanLocal []string `json:"pending_or_orphan_local,omitempty"`
	PromotedFromPending  []string `json:"promoted_from_pending,omitempty"`
	ScannedFromBlock     uint64   `json:"scanned_from_block"`
	ScannedToBlock       uint64   `json:"scanned_to_block"`
	ScannedToBlockHash   string   `json:"scanned_to_block_hash,omitempty"`
	ChunkCount           int      `json:"chunk_count"`
	ScanAttempts         int      `json:"scan_attempts"`
	CheckpointPersisted  bool     `json:"checkpoint_persisted"`
	CheckpointDegraded   bool     `json:"checkpoint_degraded,omitempty"`
	CheckpointError      string   `json:"checkpoint_error,omitempty"`
}

// OnChainKeySet mirrors DVPNVoucherTreasury.KeySet.
type OnChainKeySet struct {
	Denomination   uint64
	NotBefore      uint64
	ExpiresAt      uint64
	Status         string // "", ACTIVE, RETIRED, REVOKED
	PubKeyHash     [32]byte
	ReserveBalance uint64
}

// OnChainMintBatch mirrors DVPNVoucherTreasury.MintBatch.
type OnChainMintBatch struct {
	Buyer      EVMAddress
	KeyID      [16]byte
	Count      uint32
	TotalCost  uint64
	Commitment [32]byte
}

// OnChainGrant mirrors DVPNVoucherTreasury.GrantRecord.
type OnChainGrant struct {
	Nullifier       [32]byte
	NodePub         [32]byte
	RedeemPub       [32]byte
	LastDigest      [32]byte
	KeyID           [16]byte
	FundedAmount    uint64
	LockedBalance   uint64
	MaxBytes        uint64
	PricePerByte    uint64
	ExpiresAt       uint64
	SettlementGrace uint64
	CreatedBlock    uint64
	LastSeq         uint64
	PaidBytes       uint64
	PaidPackets     uint64
	RefundedTo      EVMAddress
	RefundedAmount  uint64
	Refunded        bool
	Exists          bool
}

// GrantFundedEventData holds decoded recovery metadata emitted by GrantFunded.
type GrantFundedEventData struct {
	Nullifier        [32]byte
	GrantHash        [32]byte
	KeyID            [16]byte
	NodePub          [32]byte
	RedeemPub        [32]byte
	MaxBytes         uint64
	PricePerByte     uint64
	FundedAmount     uint64
	GrantID          [16]byte
	CircID           [16]byte
	IssuedAt         uint64
	ExpiresAt        uint64
	SettlementGrace  uint64
	IssuerPub        [32]byte
	RedeemAuthDigest [32]byte
}

// EVMBackendConfig configures EVMTreasuryBackend.
type EVMBackendConfig struct {
	ReviewDir               string
	LabAnvilGasCap          bool
	RPCURL                  string
	ContractAddr            string
	ExpectedChainID         uint64             // Required on non-local chains (e.g. 84532 for Base Sepolia); 0 allowed only for local Anvil 31337
	ExpectedCodeHash        string             // Required on non-local chains; 32-byte hex Keccak256 of expected runtime bytecode
	ExpectedAdminAddr       string             // Optional explicit on-chain admin() address to verify even when AdminKeyHex is omitted
	VVAKeyHex               string             // ECDSA private key for onlyVva contract calls
	AdminKeyHex             string             // Optional ECDSA private key for onlyAdmin governance calls
	Confirmations           uint64             // Block confirmations to wait for tx finality (default 1)
	ReorgWindow             uint64             // Fallback +/- block range when querying GrantFunded logs (default 16)
	DeployBlock             uint64             // Starting block for segmented KeySetRegistered historical log scan (default 0)
	LogChunkSize            uint64             // Max block span per eth_getLogs chunk (default 2000)
	KeySetScanMaxAttempts   int                // Max consistent-snapshot retry attempts on mid-scan reorg (default 3)
	DataDir                 string             // Restricted 0700 directory for VVA writer flock, 4-state TxJournal, and log scan checkpoint
	RequireStrictDeployment bool               // Force strict ChainID + CodeHash checks even on Anvil
	AllowMissingRetiredKeys bool               // Default false: missing local key for on-chain RETIRED KeySet blocks startup
	TxTimeout               time.Duration      // Per-transaction confirmation timeout (default 45s)
	InitialPollDelay        time.Duration      // Optional override for receipt poll initial delay
	MaxPollDelay            time.Duration      // Optional override for receipt poll max delay
	KeyStore                KeyStore           // Optional external KeyStore for Ed25519 + bidirectional RSA KeySet recovery
	EscrowPriv              ed25519.PrivateKey // Optional explicit Ed25519 signing key (used when KeyStore == nil)
}

// EVMTreasuryBackend implements TreasuryBackend against DVPNVoucherTreasury.sol
// via JSON-RPC while keeping all RSA blind-voucher and Ed25519 verification in Go.
type EVMTreasuryBackend struct {
	reviewDir       string
	mu              sync.Mutex
	client          *EVMClient
	contractAddr    EVMAddress
	chainID         uint64
	vvaKey          *EVMKey
	adminKey        *EVMKey
	reorgWindow     uint64
	deployBlock     uint64
	logChunkSize    uint64
	scanMaxAttempts int
	dataDir         string
	txTimeout       time.Duration

	allowMissingRetired bool
	writerLock          *ProcessLock
	journal             *TxJournal
	recoveryReport      KeySetRecoveryReport

	keyStore             KeyStore
	escrowPriv           ed25519.PrivateKey
	historicalEscrowKeys map[string]ed25519.PrivateKey // lowercase hex pub -> priv (survives key rotation)

	keySets        map[string]*blindvoucher.IssuerKeySet // lowercase keyID -> keyset metadata (+ optional priv)
	rsaCache       map[string]*rsa.PrivateKey            // lowercase keyID -> RSA private key
	pendingKeySets map[string]KeySetManifestEntry        // lowercase keyID -> local PENDING keyset metadata

	// Deterministic test hooks for crash-recovery fault injection (tests only).
	afterOnChainRedeemHook    func() error
	beforeKeySetBroadcastHook func() error
	afterKeySetBroadcastHook  func() error
}

// NewEVMTreasuryBackend initializes an EVM-backed Scheme A TreasuryBackend.
func NewEVMTreasuryBackend(cfg EVMBackendConfig) (*EVMTreasuryBackend, error) {
	if strings.TrimSpace(cfg.RPCURL) == "" {
		return nil, errors.New("escrow/evm: rpc URL is required")
	}
	contractAddr, _, err := ParseCanonicalEVMAddress(cfg.ContractAddr)
	if err != nil {
		return nil, fmt.Errorf("escrow/evm: contract address: %w", err)
	}
	vvaKey, err := ParseEVMPrivateKeyHex(cfg.VVAKeyHex)
	if err != nil {
		return nil, fmt.Errorf("escrow/evm: vva key: %w", err)
	}
	var adminKey *EVMKey
	if strings.TrimSpace(cfg.AdminKeyHex) != "" {
		adminKey, err = ParseEVMPrivateKeyHex(cfg.AdminKeyHex)
		if err != nil {
			return nil, fmt.Errorf("escrow/evm: admin key: %w", err)
		}
	}
	var expectedAdmin *EVMAddress
	if strings.TrimSpace(cfg.ExpectedAdminAddr) != "" {
		admAddr, _, aerr := ParseCanonicalEVMAddress(cfg.ExpectedAdminAddr)
		if aerr != nil {
			return nil, fmt.Errorf("escrow/evm: expected admin address: %w", aerr)
		}
		if adminKey != nil && adminKey.Address() != admAddr {
			return nil, fmt.Errorf("escrow/evm: configured admin key %s != expected admin address %s", adminKey.AddressHex(), admAddr.Hex())
		}
		expectedAdmin = &admAddr
	}

	var ePriv ed25519.PrivateKey
	switch {
	case len(cfg.EscrowPriv) == ed25519.PrivateKeySize:
		ePriv = ed25519.PrivateKey(append([]byte(nil), cfg.EscrowPriv...))
	case cfg.KeyStore != nil:
		_, priv, kerr := cfg.KeyStore.LoadOrCreateEscrowKey()
		if kerr != nil {
			return nil, kerr
		}
		ePriv = priv
	default:
		_, priv, gerr := ed25519.GenerateKey(rand.Reader)
		if gerr != nil {
			return nil, gerr
		}
		ePriv = priv
	}

	reorgWin := cfg.ReorgWindow
	if reorgWin == 0 {
		reorgWin = 16
	}
	chunkSize := cfg.LogChunkSize
	if chunkSize == 0 {
		chunkSize = defaultKeySetLogChunkSize
	}
	scanMaxAttempts := cfg.KeySetScanMaxAttempts
	if scanMaxAttempts <= 0 {
		scanMaxAttempts = defaultKeySetScanMaxAttempts
	}
	txTimeout := cfg.TxTimeout
	if txTimeout <= 0 {
		txTimeout = defaultEVMTxTimeout
	}
	client := NewEVMClient(cfg.RPCURL, cfg.Confirmations)
	if cfg.LabAnvilGasCap {
		if !isLocalRPCURL(cfg.RPCURL) || cfg.ExpectedChainID != LocalAnvilChainID {
			return nil, errors.New("escrow/evm: Lab gas cap requires loopback Anvil 31337")
		}
		client.labAnvilGasCap = true
	}
	client.SetExpectedChainID(cfg.ExpectedChainID)
	if cfg.InitialPollDelay > 0 || cfg.MaxPollDelay > 0 {
		client.SetPollBackoff(cfg.InitialPollDelay, cfg.MaxPollDelay)
	}

	pubHex := hex.EncodeToString(ePriv.Public().(ed25519.PublicKey))
	b := &EVMTreasuryBackend{
		client:       client,
		contractAddr: contractAddr, reviewDir: cfg.ReviewDir,
		vvaKey:               vvaKey,
		adminKey:             adminKey,
		reorgWindow:          reorgWin,
		deployBlock:          cfg.DeployBlock,
		logChunkSize:         chunkSize,
		scanMaxAttempts:      scanMaxAttempts,
		dataDir:              strings.TrimSpace(cfg.DataDir),
		txTimeout:            txTimeout,
		allowMissingRetired:  cfg.AllowMissingRetiredKeys,
		journal:              client.Journal(),
		keyStore:             cfg.KeyStore,
		escrowPriv:           ePriv,
		historicalEscrowKeys: map[string]ed25519.PrivateKey{pubHex: ePriv},
		keySets:              make(map[string]*blindvoucher.IssuerKeySet),
		rsaCache:             make(map[string]*rsa.PrivateKey),
		pendingKeySets:       make(map[string]KeySetManifestEntry),
	}

	cleanupOnErr := func() {
		_ = b.Close()
	}

	initCtx, cancel := context.WithTimeout(context.Background(), txTimeout)
	defer cancel()
	if err := b.verifyDeploymentOnChain(initCtx, cfg.ExpectedChainID, cfg.ExpectedCodeHash, expectedAdmin, cfg.RequireStrictDeployment); err != nil {
		cleanupOnErr()
		return nil, err
	}

	if b.dataDir != "" {
		lock, err := AcquireVVAProcessLock(b.dataDir, b.chainID, vvaKey.Address())
		if err != nil {
			cleanupOnErr()
			return nil, err
		}
		b.writerLock = lock

		jPath := filepath.Join(b.dataDir, "evm-tx-journal.json")
		j, err := OpenTxJournal(jPath)
		if err != nil {
			cleanupOnErr()
			return nil, err
		}
		b.journal = j
		b.client.SetJournal(j)

		// Reconcile open UNKNOWN/BROADCAST records at startup so already-mined
		// transactions transition cleanly to CONFIRMED/REVERTED without blindly
		// rebroadcasting; propagate RPC/persistence errors instead of misreporting Ready.
		if err := b.client.ReconcileSignerJournal(initCtx, vvaKey.Address(), false); err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("escrow/evm: startup vva tx journal reconcile: %w", err)
		}
		if adminKey != nil && adminKey.Address() != vvaKey.Address() {
			if err := b.client.ReconcileSignerJournal(initCtx, adminKey.Address(), false); err != nil {
				cleanupOnErr()
				return nil, fmt.Errorf("escrow/evm: startup admin tx journal reconcile: %w", err)
			}
		}
	}

	if err := b.recoverIssuerKeysFromKeyStore(initCtx); err != nil {
		cleanupOnErr()
		return nil, err
	}
	return b, nil
}

// Close releases the single-writer VVA OS process lock if held.
func (b *EVMTreasuryBackend) Close() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	lock := b.writerLock
	b.writerLock = nil
	b.mu.Unlock()
	if lock != nil {
		return lock.Release()
	}
	return nil
}

// ChainID returns the verified Ethereum chain ID bound at startup.
func (b *EVMTreasuryBackend) ChainID() uint64 { return b.chainID }

// Journal returns the backend's 4-state Transaction Journal.
func (b *EVMTreasuryBackend) Journal() *TxJournal { return b.journal }

// KeySetRecoveryReport returns the last startup bidirectional KeySet audit report.
func (b *EVMTreasuryBackend) KeySetRecoveryReport() KeySetRecoveryReport {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.recoveryReport
}

// PendingKeySets returns local PENDING KeySets that have not yet been confirmed on-chain.
func (b *EVMTreasuryBackend) PendingKeySets() []KeySetManifestEntry {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]KeySetManifestEntry, 0, len(b.pendingKeySets))
	for _, e := range b.pendingKeySets {
		out = append(out, e)
	}
	sort.Slice(out, func(i, k int) bool { return out[i].KeyID < out[k].KeyID })
	return out
}

func (b *EVMTreasuryBackend) txContext() (context.Context, context.CancelFunc) {
	d := b.txTimeout
	if d <= 0 {
		d = defaultEVMTxTimeout
	}
	return context.WithTimeout(context.Background(), d)
}

func (b *EVMTreasuryBackend) IsEVMBackend() bool { return true }

// verifyDeploymentOnChain validates at startup that the RPC endpoint matches
// ExpectedChainID, the target address holds deployed contract bytecode (matching
// ExpectedCodeHash when configured or on any non-local chain), contract SCOPE()
// matches DVPNVoucherTreasury v1, and on-chain vva()/admin() match config.
func (b *EVMTreasuryBackend) verifyDeploymentOnChain(
	ctx context.Context,
	expectedChainID uint64,
	expectedCodeHash string,
	expectedAdmin *EVMAddress,
	strict bool,
) error {
	if strict && expectedChainID == 0 {
		return errors.New("escrow/evm: ExpectedChainID must be non-zero in strict deployment mode")
	}
	chainIDBig, err := b.client.VerifyChainID(ctx, expectedChainID)
	if err != nil {
		return err
	}
	if !chainIDBig.IsUint64() {
		return fmt.Errorf("escrow/evm: chain_id %s overflows uint64", chainIDBig.String())
	}
	chainID := chainIDBig.Uint64()
	isNonLocal := chainID != LocalAnvilChainID

	// Public / non-local chains (including Base Sepolia 84532) MUST pin ChainID and CodeHash.
	if isNonLocal && expectedChainID == 0 {
		return fmt.Errorf("escrow/evm: non-local chain_id %d requires explicit ExpectedChainID configuration (0 is disallowed)", chainID)
	}
	if (isNonLocal || strict) && strings.TrimSpace(expectedCodeHash) == "" {
		return fmt.Errorf("escrow/evm: chain_id %d requires explicit ExpectedCodeHash configuration", chainID)
	}
	if isNonLocal && b.adminKey != nil && b.adminKey.Address() == b.vvaKey.Address() {
		return errors.New("escrow/evm: admin and vva keys must be distinct on non-local chains")
	}

	code, err := b.client.GetCode(ctx, b.contractAddr)
	if err != nil {
		return fmt.Errorf("escrow/evm: eth_getCode failed: %w", err)
	}
	if len(code) == 0 {
		return fmt.Errorf("escrow/evm: no contract bytecode deployed at %s", b.contractAddr.Hex())
	}
	if strings.TrimSpace(expectedCodeHash) != "" {
		wantHash, err := parseHexBytes32(expectedCodeHash)
		if err != nil {
			return fmt.Errorf("escrow/evm: invalid expected_code_hash: %w", err)
		}
		gotHash := Keccak256(code)
		if gotHash != wantHash {
			return fmt.Errorf("escrow/evm: contract runtime bytecode hash %x != expected %x", gotHash, wantHash)
		}
	}

	scopeRaw, err := b.client.Call(ctx, nil, b.contractAddr, abiEncodeCall("SCOPE()"))
	if err != nil {
		return fmt.Errorf("escrow/evm: failed to read contract SCOPE(): %w", err)
	}
	gotScope, err := decodeABIString(scopeRaw)
	if err != nil {
		return fmt.Errorf("escrow/evm: decode SCOPE(): %w", err)
	}
	scope := ExpectedTreasuryScope
	if b.reviewDir != "" {
		scope = LabScope
		if !isLocalRPCURL(b.client.rpcURL) || expectedChainID != LocalAnvilChainID {
			return errors.New("committee requires local Anvil")
		}
	}
	if gotScope != scope {
		return fmt.Errorf("escrow/evm: contract SCOPE() %q != expected %q", gotScope, scope)
	}

	vvaRaw, err := b.client.Call(ctx, nil, b.contractAddr, abiEncodeCall("vva()"))
	if err != nil {
		return fmt.Errorf("escrow/evm: failed to read contract vva(): %w", err)
	}
	onChainVVA, err := decodeWordAddress(vvaRaw, 0)
	if err != nil {
		return fmt.Errorf("escrow/evm: decode vva(): %w", err)
	}
	if onChainVVA != b.vvaKey.Address() {
		return fmt.Errorf("escrow/evm: on-chain vva %s != configured vva key %s", onChainVVA.Hex(), b.vvaKey.AddressHex())
	}

	admRaw, err := b.client.Call(ctx, nil, b.contractAddr, abiEncodeCall("admin()"))
	if err != nil {
		return fmt.Errorf("escrow/evm: failed to read contract admin(): %w", err)
	}
	onChainAdmin, err := decodeWordAddress(admRaw, 0)
	if err != nil {
		return fmt.Errorf("escrow/evm: decode admin(): %w", err)
	}
	if isNonLocal && onChainAdmin == onChainVVA {
		return fmt.Errorf("escrow/evm: on-chain admin and vva (%s) must be distinct on non-local chains", onChainAdmin.Hex())
	}
	if expectedAdmin != nil && onChainAdmin != *expectedAdmin {
		return fmt.Errorf("escrow/evm: on-chain admin %s != expected admin %s", onChainAdmin.Hex(), expectedAdmin.Hex())
	}
	if b.adminKey != nil && onChainAdmin != b.adminKey.Address() {
		return fmt.Errorf("escrow/evm: on-chain admin %s != configured admin key %s", onChainAdmin.Hex(), b.adminKey.AddressHex())
	}

	b.chainID = chainID
	b.client.SetExpectedChainID(chainID)
	return nil
}

func (b *EVMTreasuryBackend) scanCheckpointPath() string {
	if b.dataDir == "" {
		return ""
	}
	return filepath.Join(b.dataDir, "keyset-scan-checkpoint.json")
}

func (b *EVMTreasuryBackend) loadScanCheckpoint() (*KeySetScanCheckpoint, error) {
	p := b.scanCheckpointPath()
	if p == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var cp KeySetScanCheckpoint
	if err := json.Unmarshal(raw, &cp); err != nil {
		return nil, nil // treat corrupt checkpoint as stale -> rescan from DeployBlock
	}
	return &cp, nil
}

func (b *EVMTreasuryBackend) saveScanCheckpoint(cp *KeySetScanCheckpoint) error {
	p := b.scanCheckpointPath()
	if p == "" || cp == nil {
		return nil
	}
	raw, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writeFileAtomic0600(p, raw)
}

type keySetScanResult struct {
	KeyIDs              []string
	ScannedFromBlock    uint64
	ScannedToBlock      uint64
	ScannedToBlockHash  string
	ChunkCount          int
	Attempts            int
	CheckpointPersisted bool
	CheckpointDegraded  bool
	CheckpointError     string
}

// scanOnChainRegisteredKeyIDs performs a segmented eth_getLogs scan for
// KeySetRegistered events pinned to a single consistent canonical chain view:
//  1. Captures (snapshotTip, snapshotHashBefore) BEFORE scanning;
//  2. Scans in bounded chunks strictly up to snapshotTip (validating contract
//     address, block range, topic0, and skipping Removed logs);
//  3. Re-reads snapshotHashAfter at the exact same snapshotTip (plus any used
//     checkpoint anchor block) AFTER all chunks finish;
//  4. Accepts results ONLY when snapshotHashBefore == snapshotHashAfter; on
//     mismatch discards all results and retries up to scanMaxAttempts before
//     failing closed with ErrKeySetScanUnstable;
//  5. Explicitly surfaces checkpoint persistence failure as a degraded state
//     rather than silently pretending checkpoint durability succeeded.
func (b *EVMTreasuryBackend) scanOnChainRegisteredKeyIDs(ctx context.Context) (*keySetScanResult, error) {
	maxAttempts := b.scanMaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = defaultKeySetScanMaxAttempts
	}
	chunkSize := b.logChunkSize
	if chunkSize == 0 {
		chunkSize = defaultKeySetLogChunkSize
	}
	wantTopic0 := "0x" + hex.EncodeToString(topicKeySetRegistered[:])
	topics := []any{wantTopic0}
	var lastTip uint64

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if attempt > 1 {
			select {
			case <-ctx.Done():
				return nil, fmt.Errorf("escrow/evm: keyset scan retry canceled: %w", ctx.Err())
			case <-time.After(50 * time.Millisecond):
			}
		}

		// 1. Pin snapshotTip and snapshotHashBefore BEFORE any eth_getLogs call.
		snapshotTip, err := b.client.BlockNumber(ctx)
		if err != nil {
			return nil, fmt.Errorf("escrow/evm: eth_blockNumber for keyset scan: %w", err)
		}
		lastTip = snapshotTip
		if b.deployBlock > snapshotTip {
			return nil, fmt.Errorf("escrow/evm: configured deploy_block %d > chain tip %d", b.deployBlock, snapshotTip)
		}
		snapshotHashBefore, err := b.client.BlockHashByNumber(ctx, snapshotTip)
		if err != nil {
			return nil, fmt.Errorf("escrow/evm: fetch snapshot block %d hash before keyset scan: %w", snapshotTip, err)
		}
		if snapshotHashBefore == "" {
			return nil, fmt.Errorf("escrow/evm: empty block hash at snapshot tip %d before keyset scan", snapshotTip)
		}

		discovered := make(map[string]struct{})
		scanStart := b.deployBlock
		usedCheckpoint := false
		var cpAnchorBlock uint64
		var cpAnchorHash string

		if cp, err := b.loadScanCheckpoint(); err == nil && cp != nil {
			if cp.ChainID == b.chainID &&
				strings.EqualFold(cp.ContractAddress, b.contractAddr.Hex()) &&
				cp.DeployBlock == b.deployBlock &&
				cp.ScannedToBlock <= snapshotTip &&
				cp.ScannedToHash != "" {
				gotHash, hErr := b.client.BlockHashByNumber(ctx, cp.ScannedToBlock)
				if hErr == nil && strings.EqualFold(gotHash, cp.ScannedToHash) &&
					(cp.ScannedToBlock != snapshotTip || strings.EqualFold(gotHash, snapshotHashBefore)) {
					for _, kid := range cp.DiscoveredKeyIDs {
						clean := strings.ToLower(strings.TrimSpace(kid))
						if clean != "" {
							discovered[clean] = struct{}{}
						}
					}
					scanStart = cp.ScannedToBlock + 1
					usedCheckpoint = true
					cpAnchorBlock = cp.ScannedToBlock
					cpAnchorHash = cp.ScannedToHash
				}
			}
		}

		// 2. Segmented eth_getLogs strictly bounded to [scanStart..snapshotTip].
		chunks := 0
		for from := scanStart; from <= snapshotTip; {
			to := from + chunkSize - 1
			if to > snapshotTip || to < from {
				to = snapshotTip
			}
			logs, err := b.client.GetLogs(ctx, from, to, b.contractAddr, topics)
			if err != nil {
				return nil, fmt.Errorf("escrow/evm: KeySetRegistered log scan [%d..%d]: %w", from, to, err)
			}
			chunks++
			for _, lg := range logs {
				if lg.Removed {
					continue
				}
				if !strings.EqualFold(strings.TrimSpace(lg.Address), b.contractAddr.Hex()) {
					return nil, fmt.Errorf("escrow/evm: KeySetRegistered log address %q != treasury %s", lg.Address, b.contractAddr.Hex())
				}
				lgBlk, bErr := parseHexUint64(lg.BlockNumber)
				if bErr != nil || lgBlk < from || lgBlk > to || lgBlk > snapshotTip {
					return nil, fmt.Errorf("escrow/evm: KeySetRegistered log block %q outside scanned chunk [%d..%d] (snapshot tip %d)", lg.BlockNumber, from, to, snapshotTip)
				}
				if len(lg.Topics) < 2 || !strings.EqualFold(strings.TrimSpace(lg.Topics[0]), wantTopic0) {
					continue
				}
				word, perr := parseHexBytes32(lg.Topics[1])
				if perr != nil {
					return nil, fmt.Errorf("escrow/evm: invalid KeySetRegistered topic[1] %q: %w", lg.Topics[1], perr)
				}
				kidHex := hex.EncodeToString(word[:16])
				discovered[kidHex] = struct{}{}
			}
			if to == snapshotTip {
				break
			}
			from = to + 1
		}

		// 3. Re-verify canonical hash at exact snapshotTip (and checkpoint anchor if used).
		snapshotHashAfter, err := b.client.BlockHashByNumber(ctx, snapshotTip)
		if err != nil {
			return nil, fmt.Errorf("escrow/evm: fetch snapshot block %d hash after keyset scan: %w", snapshotTip, err)
		}
		consistent := snapshotHashAfter != "" && strings.EqualFold(snapshotHashBefore, snapshotHashAfter)
		if consistent && usedCheckpoint && cpAnchorBlock < snapshotTip {
			anchorAfter, aErr := b.client.BlockHashByNumber(ctx, cpAnchorBlock)
			if aErr != nil {
				return nil, fmt.Errorf("escrow/evm: re-verify checkpoint anchor block %d hash: %w", cpAnchorBlock, aErr)
			}
			consistent = anchorAfter != "" && strings.EqualFold(anchorAfter, cpAnchorHash)
		}
		if !consistent {
			// Discard ALL discovered KeyIDs from this attempt and retry.
			log.Printf("escrow/evm: WARNING: KeySetRegistered scan attempt %d/%d observed chain-view change at block %d (before=%s after=%s); discarding partial results and retrying",
				attempt, maxAttempts, snapshotTip, snapshotHashBefore, snapshotHashAfter)
			continue
		}

		ids := make([]string, 0, len(discovered))
		for kid := range discovered {
			ids = append(ids, kid)
		}
		sort.Strings(ids)

		res := &keySetScanResult{
			KeyIDs:             ids,
			ScannedFromBlock:   scanStart,
			ScannedToBlock:     snapshotTip,
			ScannedToBlockHash: snapshotHashAfter,
			ChunkCount:         chunks,
			Attempts:           attempt,
		}
		if res.ScannedFromBlock > snapshotTip {
			res.ScannedFromBlock = snapshotTip
		}

		if b.dataDir != "" {
			cpErr := b.saveScanCheckpoint(&KeySetScanCheckpoint{
				ChainID:          b.chainID,
				ContractAddress:  b.contractAddr.Hex(),
				DeployBlock:      b.deployBlock,
				ScannedFromBlock: b.deployBlock,
				ScannedToBlock:   snapshotTip,
				ScannedToHash:    snapshotHashAfter,
				DiscoveredKeyIDs: ids,
				UpdatedAt:        time.Now().UTC().Unix(),
			})
			if cpErr != nil {
				res.CheckpointPersisted = false
				res.CheckpointDegraded = true
				res.CheckpointError = fmt.Sprintf("scan succeeded at block %d (%s), but checkpoint was not persisted (next startup will rescan from deploy_block %d): %v",
					snapshotTip, snapshotHashAfter, b.deployBlock, cpErr)
				log.Printf("escrow/evm: WARNING: %s", res.CheckpointError)
			} else {
				res.CheckpointPersisted = true
			}
		}
		return res, nil
	}

	return nil, fmt.Errorf("%w after %d attempts (last snapshot block %d)", ErrKeySetScanUnstable, maxAttempts, lastTip)
}

// recoverIssuerKeysFromKeyStore performs bidirectional KeySet verification (F1/F2):
//  1. Local -> On-Chain: loads local RSA keys + manifest, checks SHA-256 pubKeyHash
//     and promotes confirmed PENDING entries; keeps unconfirmed local-only keys
//     as PENDING/orphan (never active).
//  2. On-Chain -> Local: scans KeySetRegistered events in bounded chunks, reads
//     authoritative on-chain getKeySet(keyId), and blocks Ready if any ACTIVE
//     (or by default RETIRED) on-chain KeySet is missing its local private key.
func (b *EVMTreasuryBackend) recoverIssuerKeysFromKeyStore(ctx context.Context) error {
	if b.keyStore == nil {
		return nil
	}
	var manifest map[string]KeySetManifestEntry
	mStore, hasManifest := b.keyStore.(KeySetManifestStore)
	if hasManifest {
		var merr error
		manifest, merr = mStore.LoadKeySetManifest()
		if merr != nil {
			return fmt.Errorf("escrow/evm: load keyset manifest: %w", merr)
		}
	}

	ids, err := b.keyStore.ListIssuerKeys()
	if err != nil {
		return fmt.Errorf("escrow/evm: list keystore issuer keys: %w", err)
	}
	sort.Strings(ids)

	report := KeySetRecoveryReport{}
	localVerified := make(map[string]bool)

	for _, kid := range ids {
		privDER, err := b.keyStore.LoadIssuerKey(kid)
		if err != nil {
			return fmt.Errorf("escrow/evm: load issuer key %s: %w", kid, err)
		}
		rsaPriv, err := x509.ParsePKCS1PrivateKey(privDER)
		if err != nil {
			return fmt.Errorf("escrow/evm: parse RSA private key %s: %w", kid, err)
		}
		rsaPriv.Precompute()
		pubDER, err := x509.MarshalPKIXPublicKey(&rsaPriv.PublicKey)
		if err != nil {
			return fmt.Errorf("escrow/evm: marshal RSA public key %s: %w", kid, err)
		}
		pubHash := sha256.Sum256(pubDER)

		entry, inManifest := manifest[kid]
		onChain, err := b.GetKeySetOnChain(ctx, kid)
		if err != nil {
			return fmt.Errorf("escrow/evm: query on-chain keyset %s: %w", kid, err)
		}

		// If PENDING locally and not yet visible on-chain, try reconciling its original
		// journal tx first (in case the previous process crashed mid-broadcast).
		if onChain.Status == "" && inManifest && entry.Status == KeySetManifestStatusPending && entry.RequestID != "" && b.journal != nil {
			if jrec, ok := b.journal.Get(entry.RequestID); ok && (jrec.Status == TxStatusUnknown || jrec.Status == TxStatusBroadcast) {
				if signerAddr, _, serr := ParseCanonicalEVMAddress(jrec.SignerAddress); serr == nil {
					if rErr := b.client.ReconcileSignerJournal(ctx, signerAddr, false); rErr != nil {
						return fmt.Errorf("escrow/evm: reconcile pending keyset %s journal tx: %w", kid, rErr)
					}
					refreshed, qerr := b.GetKeySetOnChain(ctx, kid)
					if qerr != nil {
						return fmt.Errorf("escrow/evm: re-query pending keyset %s on-chain: %w", kid, qerr)
					}
					onChain = refreshed
				}
			}
		}

		if onChain.Status == "" {
			// Local-only PENDING or orphan key: NEVER load as an active registered KeySet.
			report.PendingOrOrphanLocal = append(report.PendingOrOrphanLocal, kid)
			if inManifest {
				b.mu.Lock()
				b.pendingKeySets[kid] = entry
				b.mu.Unlock()
			}
			continue
		}

		if onChain.PubKeyHash != ([32]byte{}) && onChain.PubKeyHash != pubHash {
			return fmt.Errorf("escrow/evm: issuer key %s pubkey hash mismatch (local %x != on-chain %x)", kid, pubHash, onChain.PubKeyHash)
		}
		if inManifest && entry.Status == KeySetManifestStatusPending {
			if entry.PubKeyHashHex != "" && !strings.EqualFold(entry.PubKeyHashHex, hex.EncodeToString(pubHash[:])) {
				return fmt.Errorf("escrow/evm: pending manifest pubkey hash mismatch for %s", kid)
			}
			if (entry.Denomination > 0 && onChain.Denomination != entry.Denomination) ||
				(entry.NotBefore > 0 && int64(onChain.NotBefore) != entry.NotBefore) ||
				(entry.ExpiresAt > 0 && int64(onChain.ExpiresAt) != entry.ExpiresAt) {
				return fmt.Errorf("escrow/evm: pending keyset %s on-chain parameters mismatch local manifest", kid)
			}
			txHash := entry.TxHash
			if entry.RequestID != "" && b.journal != nil {
				if jrec, ok := b.journal.Get(entry.RequestID); ok && jrec.TransactionHash != "" {
					txHash = jrec.TransactionHash
				}
			}
			if hasManifest {
				if err := mStore.MarkKeySetRegistered(kid, txHash); err != nil {
					return fmt.Errorf("escrow/evm: promote pending keyset %s to REGISTERED: %w", kid, err)
				}
			}
			report.PromotedFromPending = append(report.PromotedFromPending, kid)
		}

		pubKS := blindvoucher.PublicKeySet{
			KeyID:        kid,
			Denomination: onChain.Denomination,
			NotBefore:    int64(onChain.NotBefore),
			ExpiresAt:    int64(onChain.ExpiresAt),
			Status:       onChain.Status,
			PubDER:       pubDER,
		}
		b.mu.Lock()
		b.keySets[kid] = &blindvoucher.IssuerKeySet{Public: pubKS}
		if onChain.Status != blindvoucher.KeyStatusRevoked {
			b.rsaCache[kid] = rsaPriv
		}
		b.mu.Unlock()
		localVerified[kid] = true

		switch onChain.Status {
		case blindvoucher.KeyStatusActive:
			report.RecoveredActive = append(report.RecoveredActive, kid)
		case blindvoucher.KeyStatusRetired:
			report.RecoveredRetired = append(report.RecoveredRetired, kid)
		case blindvoucher.KeyStatusRevoked:
			report.RecoveredRevoked = append(report.RecoveredRevoked, kid)
		}
	}

	// Reverse On-Chain -> Local check via consistent-snapshot segmented KeySetRegistered log scan.
	scanRes, err := b.scanOnChainRegisteredKeyIDs(ctx)
	if err != nil {
		return err
	}
	report.ScannedFromBlock = scanRes.ScannedFromBlock
	report.ScannedToBlock = scanRes.ScannedToBlock
	report.ScannedToBlockHash = scanRes.ScannedToBlockHash
	report.ChunkCount = scanRes.ChunkCount
	report.ScanAttempts = scanRes.Attempts
	report.CheckpointPersisted = scanRes.CheckpointPersisted
	report.CheckpointDegraded = scanRes.CheckpointDegraded
	report.CheckpointError = scanRes.CheckpointError

	for _, kid := range scanRes.KeyIDs {
		if localVerified[kid] {
			continue
		}
		onChain, err := b.GetKeySetOnChain(ctx, kid)
		if err != nil {
			return fmt.Errorf("escrow/evm: verify on-chain keyset %s during reverse scan: %w", kid, err)
		}
		switch onChain.Status {
		case blindvoucher.KeyStatusActive:
			report.MissingActive = append(report.MissingActive, kid)
		case blindvoucher.KeyStatusRetired:
			report.MissingRetired = append(report.MissingRetired, kid)
		case blindvoucher.KeyStatusRevoked:
			report.MissingRevoked = append(report.MissingRevoked, kid)
		}
	}

	b.mu.Lock()
	b.recoveryReport = report
	b.mu.Unlock()

	if len(report.MissingActive) > 0 {
		return fmt.Errorf("escrow/evm: missing local RSA private key(s) for on-chain ACTIVE KeySet(s): %s (refusing to enter Ready)", strings.Join(report.MissingActive, ", "))
	}
	if len(report.MissingRetired) > 0 && !b.allowMissingRetired {
		return fmt.Errorf("escrow/evm: missing local RSA private key(s) for on-chain RETIRED KeySet(s): %s (historical voucher verification/redemption/refund would fail; restore key material or pass explicit override)", strings.Join(report.MissingRetired, ", "))
	}
	return nil
}

// Client returns the underlying EVMClient (useful for testing & read-only queries).
func (b *EVMTreasuryBackend) Client() *EVMClient { return b.client }

// ContractAddress returns the bound DVPNVoucherTreasury contract address.
func (b *EVMTreasuryBackend) ContractAddress() EVMAddress { return b.contractAddr }

// VVAAddress returns the Ethereum address derived from VVA's ECDSA key.
func (b *EVMTreasuryBackend) VVAAddress() EVMAddress { return b.vvaKey.Address() }

// RotateEscrowKey switches the active Ed25519 LinkGrant signing key while
// retaining the previous key in memory so historical on-chain Grants remain
// 100% recoverable and verifiable after key rotation.
func (b *EVMTreasuryBackend) RotateEscrowKey(newPriv ed25519.PrivateKey) error {
	if len(newPriv) != ed25519.PrivateKeySize {
		return errors.New("escrow/evm: invalid new Ed25519 private key")
	}
	cp := ed25519.PrivateKey(append([]byte(nil), newPriv...))
	pubHex := hex.EncodeToString(cp.Public().(ed25519.PublicKey))
	b.mu.Lock()
	defer b.mu.Unlock()
	b.escrowPriv = cp
	b.historicalEscrowKeys[pubHex] = cp
	return nil
}

// AddHistoricalEscrowKey registers an older Ed25519 key in the recovery keyring
// (e.g. when starting a fresh stateless VVA instance that must recover Grants
// issued before an earlier Ed25519 key rotation).
func (b *EVMTreasuryBackend) AddHistoricalEscrowKey(priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("escrow/evm: invalid historical Ed25519 private key")
	}
	cp := ed25519.PrivateKey(append([]byte(nil), priv...))
	pubHex := hex.EncodeToString(cp.Public().(ed25519.PublicKey))
	b.mu.Lock()
	defer b.mu.Unlock()
	b.historicalEscrowKeys[pubHex] = cp
	return nil
}

// LoadIssuerKeySet attaches an already-registered on-chain RSA IssuerKeySet to
// this VVA instance (used after a stateless VVA restart to reload RSA key material
// without re-calling on-chain registerKeySet).
func (b *EVMTreasuryBackend) LoadIssuerKeySet(ks *blindvoucher.IssuerKeySet) error {
	if ks == nil {
		return blindvoucher.ErrInvalidKeySet
	}
	if err := ks.Public.Validate(); err != nil {
		return err
	}
	priv, err := ks.ParseRSAPrivateKey()
	if err != nil {
		return err
	}
	kid := strings.ToLower(strings.TrimSpace(ks.Public.KeyID))
	b.mu.Lock()
	defer b.mu.Unlock()
	b.keySets[kid] = &blindvoucher.IssuerKeySet{
		Public: *ks.Public.Clone(),
	}
	b.rsaCache[kid] = priv
	return nil
}

func (b *EVMTreasuryBackend) EscrowPub() ed25519.PublicKey {
	b.mu.Lock()
	defer b.mu.Unlock()
	return ed25519.PublicKey(append([]byte(nil), b.escrowPriv.Public().(ed25519.PublicKey)...))
}

func (b *EVMTreasuryBackend) requireAdminKey() (*EVMKey, error) {
	if b.adminKey == nil {
		return nil, errors.New("escrow/evm: admin EVM key not configured")
	}
	return b.adminKey, nil
}

func randomHex16() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (b *EVMTreasuryBackend) checkWritable(reqID string) error {
	if b == nil || b.client == nil {
		return nil
	}
	return b.client.checkJournalWritable(reqID)
}

func (b *EVMTreasuryBackend) SetPaused(paused bool) error {
	if err := b.checkWritable(""); err != nil {
		return err
	}
	adm, err := b.requireAdminKey()
	if err != nil {
		return err
	}
	ctx, cancel := b.txContext()
	defer cancel()
	data := abiEncodeCall("setPaused(bool)", abiWordBool(paused))
	reqID := "set-paused:" + randomHex16()
	pHash := ComputeTxPayloadHash("SetPaused", b.chainID, b.contractAddr, adm.Address(), strconv.FormatBool(paused))
	_, _, err = b.client.SendManagedTx(ctx, ManagedTxRequest{
		RequestID:     reqID,
		OperationType: "SetPaused",
		PayloadHash:   pHash,
		Signer:        adm,
		To:            &b.contractAddr,
		Data:          data,
	})
	return err
}

func (b *EVMTreasuryBackend) RegisterKeySet(ks *blindvoucher.IssuerKeySet) error {
	if ks == nil {
		return blindvoucher.ErrInvalidKeySet
	}
	if err := ks.Public.Validate(); err != nil {
		return err
	}
	priv, err := ks.ParseRSAPrivateKey()
	if err != nil {
		return err
	}
	adm, err := b.requireAdminKey()
	if err != nil {
		return err
	}
	kid := strings.ToLower(strings.TrimSpace(ks.Public.KeyID))
	kidBytes, err := parseHexBytes16(kid)
	if err != nil {
		return err
	}
	pubHash := sha256.Sum256(ks.Public.PubDER)
	pubHashHex := hex.EncodeToString(pubHash[:])
	reqID := "register-keyset:" + kid
	if err := b.checkWritable(reqID); err != nil {
		return err
	}

	// Write-before-TX (F2):
	// 1. Persist RSA private key (0600 + file Sync + atomic rename + dir Sync).
	// 2. Persist PENDING KeySet manifest entry BEFORE broadcasting on-chain tx.
	if b.keyStore != nil {
		if err := b.keyStore.SaveIssuerKey(kid, ks.PrivDER); err != nil {
			return fmt.Errorf("escrow/evm: pre-persist issuer key %s: %w", kid, err)
		}
		if mStore, ok := b.keyStore.(KeySetManifestStore); ok {
			entry := KeySetManifestEntry{
				KeyID:         kid,
				Operation:     "register",
				Status:        KeySetManifestStatusPending,
				Denomination:  ks.Public.Denomination,
				NotBefore:     ks.Public.NotBefore,
				ExpiresAt:     ks.Public.ExpiresAt,
				PubKeyHashHex: pubHashHex,
				RequestID:     reqID,
			}
			if err := mStore.SaveKeySetManifestEntry(entry); err != nil {
				return fmt.Errorf("escrow/evm: persist pending keyset manifest %s: %w", kid, err)
			}
			b.mu.Lock()
			b.pendingKeySets[kid] = entry
			b.mu.Unlock()
		}
	}

	b.mu.Lock()
	preHook := b.beforeKeySetBroadcastHook
	postHook := b.afterKeySetBroadcastHook
	b.mu.Unlock()
	if preHook != nil {
		if err := preHook(); err != nil {
			return err
		}
	}

	data := abiEncodeCall(
		"registerKeySet(bytes16,uint64,uint64,uint64,bytes32)",
		abiWordBytes16(kidBytes),
		abiWordUint64(ks.Public.Denomination),
		abiWordUint64(uint64(ks.Public.NotBefore)),
		abiWordUint64(uint64(ks.Public.ExpiresAt)),
		abiWordBytes32(pubHash),
	)
	pHash := ComputeTxPayloadHash(
		"RegisterKeySet", b.chainID, b.contractAddr, adm.Address(),
		kid,
		strconv.FormatUint(ks.Public.Denomination, 10),
		strconv.FormatInt(ks.Public.NotBefore, 10),
		strconv.FormatInt(ks.Public.ExpiresAt, 10),
		pubHashHex,
	)
	ctx, cancel := b.txContext()
	defer cancel()
	_, jrec, err := b.client.SendManagedTx(ctx, ManagedTxRequest{
		RequestID:     reqID,
		OperationType: "RegisterKeySet",
		PayloadHash:   pHash,
		Signer:        adm,
		To:            &b.contractAddr,
		Data:          data,
	})
	if err != nil {
		return err
	}
	if postHook != nil {
		if err := postHook(); err != nil {
			return err
		}
	}

	onChain, err := b.GetKeySetOnChain(ctx, kid)
	if err != nil {
		return fmt.Errorf("escrow/evm: verify registered keyset %s: %w", kid, err)
	}
	if onChain.PubKeyHash != pubHash ||
		onChain.Denomination != ks.Public.Denomination ||
		int64(onChain.NotBefore) != ks.Public.NotBefore ||
		int64(onChain.ExpiresAt) != ks.Public.ExpiresAt {
		return fmt.Errorf("escrow/evm: registered keyset %s on-chain metadata mismatch", kid)
	}
	if mStore, ok := b.keyStore.(KeySetManifestStore); ok {
		txHash := ""
		if jrec != nil {
			txHash = jrec.TransactionHash
		}
		if err := mStore.MarkKeySetRegistered(kid, txHash); err != nil {
			return fmt.Errorf("escrow/evm: mark keyset %s registered: %w", kid, err)
		}
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.pendingKeySets, kid)
	b.keySets[kid] = &blindvoucher.IssuerKeySet{Public: *ks.Public.Clone()}
	b.rsaCache[kid] = priv
	return nil
}

// ResumePendingKeySet resumes a previously pre-written PENDING KeySet (register
// or rotate) using the exact same RSA private key, KeyID, and Journal RequestID,
// ensuring a crash before or during broadcast never generates an orphan KeyID.
func (b *EVMTreasuryBackend) ResumePendingKeySet(keyID string) error {
	if b.keyStore == nil {
		return errors.New("escrow/evm: keystore is required to resume pending keyset")
	}
	kid := strings.ToLower(strings.TrimSpace(keyID))
	b.mu.Lock()
	entry, ok := b.pendingKeySets[kid]
	b.mu.Unlock()
	if !ok {
		mStore, hasManifest := b.keyStore.(KeySetManifestStore)
		if !hasManifest {
			return fmt.Errorf("escrow/evm: pending keyset %s not found", kid)
		}
		m, err := mStore.LoadKeySetManifest()
		if err != nil {
			return err
		}
		entry, ok = m[kid]
		if !ok || entry.Status != KeySetManifestStatusPending {
			return fmt.Errorf("escrow/evm: keyset %s is not in PENDING state", kid)
		}
	}
	privDER, err := b.keyStore.LoadIssuerKey(kid)
	if err != nil {
		return fmt.Errorf("escrow/evm: load pending issuer key %s: %w", kid, err)
	}
	rsaPriv, err := x509.ParsePKCS1PrivateKey(privDER)
	if err != nil {
		return fmt.Errorf("escrow/evm: parse pending issuer key %s: %w", kid, err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&rsaPriv.PublicKey)
	if err != nil {
		return err
	}
	pubHash := sha256.Sum256(pubDER)
	if entry.PubKeyHashHex != "" && !strings.EqualFold(entry.PubKeyHashHex, hex.EncodeToString(pubHash[:])) {
		return fmt.Errorf("escrow/evm: pending keyset %s local private key does not match manifest pubkey hash", kid)
	}
	ks := &blindvoucher.IssuerKeySet{
		Public: blindvoucher.PublicKeySet{
			KeyID:        kid,
			Denomination: entry.Denomination,
			NotBefore:    entry.NotBefore,
			ExpiresAt:    entry.ExpiresAt,
			Status:       blindvoucher.KeyStatusActive,
			PubDER:       pubDER,
		},
		PrivDER: privDER,
	}
	if entry.Operation == "rotate" && entry.OldKeyID != "" {
		return b.RotateKeySet(entry.OldKeyID, ks)
	}
	return b.RegisterKeySet(ks)
}

func (b *EVMTreasuryBackend) RotateKeySet(oldKeyID string, newKS *blindvoucher.IssuerKeySet) error {
	if newKS == nil {
		return blindvoucher.ErrInvalidKeySet
	}
	if err := newKS.Public.Validate(); err != nil {
		return err
	}
	priv, err := newKS.ParseRSAPrivateKey()
	if err != nil {
		return err
	}
	adm, err := b.requireAdminKey()
	if err != nil {
		return err
	}
	oldID := strings.ToLower(strings.TrimSpace(oldKeyID))
	newID := strings.ToLower(strings.TrimSpace(newKS.Public.KeyID))
	oldBytes, err := parseHexBytes16(oldID)
	if err != nil {
		return err
	}
	newBytes, err := parseHexBytes16(newID)
	if err != nil {
		return err
	}
	pubHash := sha256.Sum256(newKS.Public.PubDER)
	pubHashHex := hex.EncodeToString(pubHash[:])
	reqID := "rotate-keyset:" + oldID + "->" + newID
	if err := b.checkWritable(reqID); err != nil {
		return err
	}

	// Write-before-TX: persist new RSA private key + PENDING manifest BEFORE broadcast.
	// Old private key is NEVER deleted prior to confirmed rotation (and remains needed for historical vouchers).
	if b.keyStore != nil {
		if err := b.keyStore.SaveIssuerKey(newID, newKS.PrivDER); err != nil {
			return fmt.Errorf("escrow/evm: pre-persist rotated issuer key %s: %w", newID, err)
		}
		if mStore, ok := b.keyStore.(KeySetManifestStore); ok {
			entry := KeySetManifestEntry{
				KeyID:         newID,
				Operation:     "rotate",
				OldKeyID:      oldID,
				Status:        KeySetManifestStatusPending,
				Denomination:  newKS.Public.Denomination,
				NotBefore:     newKS.Public.NotBefore,
				ExpiresAt:     newKS.Public.ExpiresAt,
				PubKeyHashHex: pubHashHex,
				RequestID:     reqID,
			}
			if err := mStore.SaveKeySetManifestEntry(entry); err != nil {
				return fmt.Errorf("escrow/evm: persist pending rotate manifest %s: %w", newID, err)
			}
			b.mu.Lock()
			b.pendingKeySets[newID] = entry
			b.mu.Unlock()
		}
	}

	b.mu.Lock()
	preHook := b.beforeKeySetBroadcastHook
	postHook := b.afterKeySetBroadcastHook
	b.mu.Unlock()
	if preHook != nil {
		if err := preHook(); err != nil {
			return err
		}
	}

	data := abiEncodeCall(
		"rotateKeySet(bytes16,bytes16,uint64,uint64,uint64,bytes32)",
		abiWordBytes16(oldBytes),
		abiWordBytes16(newBytes),
		abiWordUint64(newKS.Public.Denomination),
		abiWordUint64(uint64(newKS.Public.NotBefore)),
		abiWordUint64(uint64(newKS.Public.ExpiresAt)),
		abiWordBytes32(pubHash),
	)
	pHash := ComputeTxPayloadHash(
		"RotateKeySet", b.chainID, b.contractAddr, adm.Address(),
		oldID, newID,
		strconv.FormatUint(newKS.Public.Denomination, 10),
		strconv.FormatInt(newKS.Public.NotBefore, 10),
		strconv.FormatInt(newKS.Public.ExpiresAt, 10),
		pubHashHex,
	)
	ctx, cancel := b.txContext()
	defer cancel()
	_, jrec, err := b.client.SendManagedTx(ctx, ManagedTxRequest{
		RequestID:     reqID,
		OperationType: "RotateKeySet",
		PayloadHash:   pHash,
		Signer:        adm,
		To:            &b.contractAddr,
		Data:          data,
	})
	if err != nil {
		return err
	}
	if postHook != nil {
		if err := postHook(); err != nil {
			return err
		}
	}

	onChain, err := b.GetKeySetOnChain(ctx, newID)
	if err != nil {
		return fmt.Errorf("escrow/evm: verify rotated keyset %s: %w", newID, err)
	}
	if onChain.PubKeyHash != pubHash {
		return fmt.Errorf("escrow/evm: rotated keyset %s pubkey hash mismatch", newID)
	}
	if mStore, ok := b.keyStore.(KeySetManifestStore); ok {
		txHash := ""
		if jrec != nil {
			txHash = jrec.TransactionHash
		}
		if err := mStore.MarkKeySetRegistered(newID, txHash); err != nil {
			return fmt.Errorf("escrow/evm: mark rotated keyset %s registered: %w", newID, err)
		}
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.pendingKeySets, newID)
	if rec, ok := b.keySets[oldID]; ok {
		rec.Public.Status = blindvoucher.KeyStatusRetired
	}
	b.keySets[newID] = &blindvoucher.IssuerKeySet{Public: *newKS.Public.Clone()}
	b.rsaCache[newID] = priv
	return nil
}

func (b *EVMTreasuryBackend) RevokeKeySet(keyID string) error {
	adm, err := b.requireAdminKey()
	if err != nil {
		return err
	}
	kid := strings.ToLower(strings.TrimSpace(keyID))
	kidBytes, err := parseHexBytes16(kid)
	if err != nil {
		return err
	}
	data := abiEncodeCall("revokeKeySet(bytes16)", abiWordBytes16(kidBytes))
	reqID := "revoke-keyset:" + kid
	if err := b.checkWritable(reqID); err != nil {
		return err
	}
	pHash := ComputeTxPayloadHash("RevokeKeySet", b.chainID, b.contractAddr, adm.Address(), kid)
	ctx, cancel := b.txContext()
	defer cancel()
	if _, _, err := b.client.SendManagedTx(ctx, ManagedTxRequest{
		RequestID:     reqID,
		OperationType: "RevokeKeySet",
		PayloadHash:   pHash,
		Signer:        adm,
		To:            &b.contractAddr,
		Data:          data,
	}); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if rec, ok := b.keySets[kid]; ok {
		rec.Public.Status = blindvoucher.KeyStatusRevoked
	}
	delete(b.rsaCache, kid)
	return nil
}

func (b *EVMTreasuryBackend) PublicKeySets() []*blindvoucher.PublicKeySet {
	b.mu.Lock()
	ids := make([]string, 0, len(b.keySets))
	clones := make(map[string]*blindvoucher.PublicKeySet, len(b.keySets))
	for k, v := range b.keySets {
		ids = append(ids, k)
		clones[k] = v.Public.Clone()
	}
	b.mu.Unlock()

	sort.Strings(ids)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out := make([]*blindvoucher.PublicKeySet, 0, len(ids))
	for _, k := range ids {
		pub := clones[k]
		if onChain, err := b.GetKeySetOnChain(ctx, k); err == nil && onChain.Status != "" {
			pub.Status = onChain.Status
			pub.Denomination = onChain.Denomination
			pub.NotBefore = int64(onChain.NotBefore)
			pub.ExpiresAt = int64(onChain.ExpiresAt)
		}
		out = append(out, pub)
	}
	return out
}

// DepositWithRequestID issues virtual test credits to account under a durable
// business RequestID + PayloadHash idempotency key backed by the 4-state Journal.
// Retrying with the same (requestID, account, amount) recovers the original tx
// and NEVER double-credits; reusing requestID with different account or amount
// fails with ErrIdempotencyConflict.
func (b *EVMTreasuryBackend) DepositWithRequestID(ctx context.Context, requestID, account string, amount uint64) (uint64, error) {
	reqID := strings.TrimSpace(requestID)
	if reqID == "" {
		return 0, ErrMissingIdempotencyKey
	}
	if err := b.checkWritable(reqID); err != nil {
		return 0, err
	}
	if amount == 0 {
		return 0, errors.New("escrow/evm: deposit amount must be positive")
	}
	addr, addrHex, err := ParseCanonicalEVMAddress(account)
	if err != nil {
		return 0, err
	}
	adm, err := b.requireAdminKey()
	if err != nil {
		return 0, err
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = b.txContext()
		defer cancel()
	}
	data := abiEncodeCall("depositCredit(address,uint256)", abiWordAddress(addr), abiWordUint64(amount))
	pHash := ComputeTxPayloadHash("Deposit", b.chainID, b.contractAddr, adm.Address(), addrHex, strconv.FormatUint(amount, 10))
	rcpt, jrec, err := b.client.SendManagedTx(ctx, ManagedTxRequest{
		RequestID:     reqID,
		OperationType: "Deposit",
		PayloadHash:   pHash,
		Signer:        adm,
		To:            &b.contractAddr,
		Data:          data,
	})
	if err != nil {
		return 0, err
	}

	// 1. Decode authoritative newBalance directly from the confirmed CreditDeposited log.
	if rcpt != nil {
		wantTopic := "0x" + hex.EncodeToString(topicCreditDeposited[:])
		for _, lg := range rcpt.Logs {
			if len(lg.Topics) >= 2 && strings.EqualFold(lg.Topics[0], wantTopic) {
				raw, derr := hex.DecodeString(strings.TrimPrefix(lg.Data, "0x"))
				if derr == nil && len(raw) >= 2*32 {
					if newBal, uerr := decodeWordUint64(raw, 1); uerr == nil {
						if jrec != nil && b.journal != nil {
							balStr := strconv.FormatUint(newBal, 10)
							if jrec.ResultMeta == nil || jrec.ResultMeta["new_balance"] != balStr {
								updated := jrec.Clone()
								if updated.ResultMeta == nil {
									updated.ResultMeta = make(map[string]string)
								}
								updated.ResultMeta["new_balance"] = balStr
								if perr := b.journal.Put(updated); perr != nil {
									return 0, wrapJournalPersistErr(jrec, TxStatusConfirmed, "persist_deposit_result_meta", perr)
								}
							}
						}
						return newBal, nil
					}
				}
			}
		}
	}

	// 2. If replaying an already-CONFIRMED record whose receipt logs were unavailable,
	// return the persisted confirmed new_balance if recorded.
	if jrec != nil && jrec.ResultMeta != nil {
		if rawBal, ok := jrec.ResultMeta["new_balance"]; ok {
			if parsed, perr := strconv.ParseUint(rawBal, 10, 64); perr == nil {
				return parsed, nil
			}
		}
	}

	// 3. Fallback balance lookup: NEVER report 0 or pretend the deposit failed!
	bal, berr := b.AccountBalanceChecked(ctx, addrHex)
	if berr != nil {
		txHash := ""
		if rcpt != nil {
			txHash = rcpt.TransactionHash
		} else if jrec != nil {
			txHash = jrec.TransactionHash
		}
		return 0, &DepositBalanceLookupError{TxHash: txHash, Err: berr}
	}
	return bal, nil
}

func (b *EVMTreasuryBackend) Deposit(account string, amount uint64) (uint64, error) {
	ctx, cancel := b.txContext()
	defer cancel()
	return b.DepositWithRequestID(ctx, "deposit:"+randomHex16(), account, amount)
}

func (b *EVMTreasuryBackend) AccountBalanceChecked(ctx context.Context, account string) (uint64, error) {
	addr, _, err := ParseCanonicalEVMAddress(account)
	if err != nil {
		return 0, err
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
	}
	data := abiEncodeCall("accounts(address)", abiWordAddress(addr))
	raw, err := b.client.Call(ctx, nil, b.contractAddr, data)
	if err != nil {
		return 0, err
	}
	return decodeWordUint64(raw, 0)
}

// Deprecated: cannot distinguish a genuine zero balance from an RPC/decode error.
// Use AccountBalanceChecked on all error-sensitive paths.
func (b *EVMTreasuryBackend) AccountBalance(account string) uint64 {
	v, err := b.AccountBalanceChecked(context.Background(), account)
	if err != nil {
		return 0
	}
	return v
}

func (b *EVMTreasuryBackend) RelayBalanceChecked(ctx context.Context, relayPub ed25519.PublicKey) (uint64, error) {
	pub32, err := bytesToFixed32(relayPub)
	if err != nil {
		return 0, err
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
	}
	data := abiEncodeCall("relayBalances(bytes32)", abiWordBytes32(pub32))
	raw, err := b.client.Call(ctx, nil, b.contractAddr, data)
	if err != nil {
		return 0, err
	}
	return decodeWordUint64(raw, 0)
}

// Deprecated: cannot distinguish a genuine zero balance from an RPC/decode error.
// Use RelayBalanceChecked on all error-sensitive paths.
func (b *EVMTreasuryBackend) RelayBalance(relayPub ed25519.PublicKey) uint64 {
	v, err := b.RelayBalanceChecked(context.Background(), relayPub)
	if err != nil {
		return 0
	}
	return v
}

// BuyVoucherBatchOnChain submits the user-direct `buyVoucherBatch` transaction
// signed by the buyer's own Ethereum key (`msg.sender == buyer`).
func (b *EVMTreasuryBackend) BuyVoucherBatchOnChain(
	ctx context.Context,
	buyerKey *EVMKey,
	keyID string,
	count uint32,
	batchIDHex string,
	commitmentHex string,
) (*EVMTxReceipt, error) {
	if err := b.checkWritable(""); err != nil {
		return nil, err
	}
	if buyerKey == nil {
		return nil, errors.New("escrow/evm: buyer EVM key is required")
	}
	kidBytes, err := parseHexBytes16(keyID)
	if err != nil {
		return nil, err
	}
	bidBytes, err := parseHexBytes32(batchIDHex)
	if err != nil {
		return nil, err
	}
	commBytes, err := parseHexBytes32(commitmentHex)
	if err != nil {
		return nil, err
	}
	data := abiEncodeCall(
		"buyVoucherBatch(bytes16,uint32,bytes32,bytes32)",
		abiWordBytes16(kidBytes),
		abiWordUint32(count),
		abiWordBytes32(bidBytes),
		abiWordBytes32(commBytes),
	)
	return b.client.SendTx(ctx, buyerKey, &b.contractAddr, data)
}

func (b *EVMTreasuryBackend) MintBlindVoucher(_, _ string, _ []byte, _ time.Time) ([]byte, error) {
	return nil, ErrSingleMintUnsupportedOnEVM
}

// MintBatchItem verifies that blindedMsg at `index` belongs to the on-chain
// purchased MintBatch commitment (binding buyer, count, and ordered leaf hashes)
// and returns the deterministic RFC 9474 RSA blind signature.
//
// Security & recovery properties:
//   - Zero VVA local disk state required for crash recovery.
//   - Re-requesting the same (batchID, index, blindedMsg) returns the exact same
//     deterministic blind signature without charging the buyer again.
//   - Swapping blindedMsg at the same index breaks sha256(blindedMsg)==leafHashes[index]
//     or keccak256(leafHashes)==onChain.Commitment and is strictly rejected.
//   - Requesting index >= batch.Count is strictly rejected.
func (b *EVMTreasuryBackend) MintBatchItem(
	ctx context.Context,
	buyerAccount string,
	batchID string,
	leafHashes [][]byte,
	index uint32,
	blindedMsg []byte,
) ([]byte, error) {
	buyerAddr, _, err := ParseCanonicalEVMAddress(buyerAccount)
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
	}

	paused, err := b.isPausedOnChain(ctx)
	if err != nil {
		return nil, err
	}
	if paused {
		return nil, ErrPaused
	}

	batch, err := b.GetMintBatchOnChain(ctx, batchID)
	if err != nil {
		return nil, err
	}
	if batch.Buyer.IsZero() || batch.Count == 0 {
		return nil, errors.New("escrow/evm: mint batch not found on-chain")
	}
	if batch.Buyer != buyerAddr {
		return nil, errors.New("escrow/evm: buyer address does not match on-chain mint batch owner")
	}
	if uint32(len(leafHashes)) != batch.Count {
		return nil, fmt.Errorf("escrow/evm: leaf_hashes length %d != on-chain batch count %d", len(leafHashes), batch.Count)
	}
	if index >= batch.Count {
		return nil, fmt.Errorf("escrow/evm: batch index %d >= batch count %d", index, batch.Count)
	}
	gotComm, err := blindvoucher.ComputeBatchCommitment(leafHashes)
	if err != nil {
		return nil, err
	}
	if gotComm != batch.Commitment {
		return nil, errors.New("escrow/evm: leaf hashes do not match on-chain batch commitment")
	}
	gotLeaf := sha256.Sum256(blindedMsg)
	if !bytes.Equal(gotLeaf[:], leafHashes[index]) {
		return nil, fmt.Errorf("escrow/evm: blinded_msg sha256 mismatch at batch index %d", index)
	}

	kidHex := hex.EncodeToString(batch.KeyID[:])
	onChainKS, err := b.GetKeySetOnChain(ctx, kidHex)
	if err != nil {
		return nil, err
	}
	if onChainKS.Status == "" {
		return nil, fmt.Errorf("%w: %s", ErrKeySetNotFound, kidHex)
	}
	if onChainKS.Status == blindvoucher.KeyStatusRevoked {
		return nil, blindvoucher.ErrKeySetRevoked
	}

	b.mu.Lock()
	priv := b.rsaCache[kidHex]
	b.mu.Unlock()
	if priv == nil {
		return nil, fmt.Errorf("%w: RSA private key not loaded for %s", ErrKeySetNotFound, kidHex)
	}
	return blindvoucher.BlindSign(priv, blindedMsg)
}

func (b *EVMTreasuryBackend) RedeemVoucherForGrant(
	voucher *blindvoucher.BlindVoucher,
	auth *blindvoucher.RedeemAuthorization,
	circID string,
	now time.Time,
) (*onionmeter.LinkGrant, error) {
	if voucher == nil || auth == nil {
		return nil, errors.New("escrow/evm: voucher and redeem_auth are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	kid := strings.ToLower(strings.TrimSpace(voucher.KeyID))
	nullKey := strings.ToLower(strings.TrimSpace(voucher.Nullifier))
	cidNorm := strings.ToLower(strings.TrimSpace(circID))
	if err := b.checkWritable("redeem:" + nullKey); err != nil {
		return nil, err
	}

	ctx, cancel := b.txContext()
	defer cancel()

	// 1. Verify RSA blind signature against local RSA pub + authoritative on-chain KeySet state.
	ksPub, err := b.verifiedPublicKeySet(ctx, kid)
	if err != nil {
		return nil, err
	}
	if err := voucher.Verify(ksPub, now); err != nil {
		return nil, err
	}
	if err := auth.Verify(voucher); err != nil {
		return nil, err
	}

	// 2. Check on-chain Nullifier state BEFORE creating a new Grant (idempotent recovery!).
	nStatus, existingGH, existingGrant, err := b.GetGrantByNullifierOnChain(ctx, nullKey)
	if err != nil {
		return nil, err
	}
	switch nStatus {
	case "GRANT":
		recGrant, err := b.recoverGrantFromOnChain(ctx, voucher, auth, existingGH, existingGrant)
		if err != nil {
			return nil, err
		}
		if !strings.EqualFold(recGrant.CircID, cidNorm) {
			return nil, fmt.Errorf("%w: circ_id mismatch on already-redeemed nullifier", ErrNullifierAlreadyUsed)
		}
		return recGrant, nil
	case "REFUNDED":
		return nil, fmt.Errorf("%w: nullifier already refunded", ErrNullifierAlreadyUsed)
	}

	// 2b. Check Journal BEFORE generating a fresh random GrantID so retries of an
	// UNKNOWN/BROADCAST redeem tx recover the exact original RawSignedTransaction
	// without colliding on GrantID or allocating a second nonce.
	authDigestHex := computeRedeemAuthDigest(voucher, auth)
	reqID := "redeem:" + nullKey
	pHash := ComputeTxPayloadHash(
		"Redeem", b.chainID, b.contractAddr, b.vvaKey.Address(),
		nullKey, kid, cidNorm,
		strconv.FormatUint(auth.Epoch, 10),
		string(auth.Direction),
		hex.EncodeToString(auth.NodePub),
		hex.EncodeToString(auth.PeerPub),
		hex.EncodeToString(voucher.RedeemPub),
		strconv.FormatUint(auth.MaxBytes, 10),
		strconv.FormatUint(auth.PricePerByte, 10),
		strconv.FormatInt(auth.ExpiresAt, 10),
		authDigestHex,
	)
	if b.journal != nil {
		if existingRec, ok := b.journal.Get(reqID); ok {
			if !strings.EqualFold(existingRec.PayloadHash, pHash) {
				return nil, fmt.Errorf("%w: conflicting redeem authorization in tx journal", ErrNullifierAlreadyUsed)
			}
			if _, _, err := b.client.SendManagedTx(ctx, ManagedTxRequest{
				RequestID:     reqID,
				OperationType: "Redeem",
				PayloadHash:   pHash,
				Signer:        b.vvaKey,
				To:            &b.contractAddr,
			}); err != nil {
				return nil, err
			}
			// Reconstruct the exact confirmed Grant from authoritative on-chain state + event!
			nStatus2, gh2, onChainG2, err := b.GetGrantByNullifierOnChain(ctx, nullKey)
			if err != nil {
				return nil, err
			}
			if nStatus2 != "GRANT" {
				return nil, fmt.Errorf("escrow/evm: expected GRANT after journal recovery, got %s", nStatus2)
			}
			return b.recoverGrantFromOnChain(ctx, voucher, auth, gh2, onChainG2)
		}
	}

	// 3. Construct fresh Go LinkGrant using real issuance timestamp.
	b.mu.Lock()
	ePriv := b.escrowPriv
	hook := b.afterOnChainRedeemHook
	b.mu.Unlock()

	grant, err := onionmeter.NewLinkGrant(
		auth.Epoch,
		cidNorm,
		auth.Direction,
		ed25519.PublicKey(auth.NodePub),
		ed25519.PublicKey(auth.PeerPub),
		auth.MaxBytes,
		auth.PricePerByte,
		now,
		time.Unix(auth.ExpiresAt, 0).UTC(),
		ePriv,
	)
	if err != nil {
		return nil, err
	}
	if err := grant.AttachEscrowBacking(nullKey, voucher.Denomination, ePriv); err != nil {
		return nil, err
	}

	// 4. Submit authoritative on-chain redeemGrant (emits GrantRecoveryMeta without peerPub).
	null32, err := parseHexBytes32(nullKey)
	if err != nil {
		return nil, err
	}
	gh32, err := parseHexBytes32(grant.GrantHash)
	if err != nil {
		return nil, err
	}
	kid16, err := parseHexBytes16(kid)
	if err != nil {
		return nil, err
	}
	node32, err := bytesToFixed32(auth.NodePub)
	if err != nil {
		return nil, err
	}
	redeem32, err := bytesToFixed32(voucher.RedeemPub)
	if err != nil {
		return nil, err
	}
	issuer32, err := bytesToFixed32(grant.IssuerPub)
	if err != nil {
		return nil, err
	}
	gid16, err := parseHexBytes16(grant.GrantID)
	if err != nil {
		return nil, err
	}
	cid16, err := parseHexBytes16(grant.CircID)
	if err != nil {
		return nil, err
	}
	authDigest32, err := parseHexBytes32(authDigestHex)
	if err != nil {
		return nil, err
	}

	data := abiEncodeCall(
		"redeemGrant((bytes32,bytes32,bytes16,bytes32,bytes32,bytes32,uint64,uint64,uint64,uint64,bytes16,bytes16,bytes32))",
		abiWordBytes32(null32),
		abiWordBytes32(gh32),
		abiWordBytes16(kid16),
		abiWordBytes32(node32),
		abiWordBytes32(redeem32),
		abiWordBytes32(issuer32),
		abiWordUint64(grant.MaxBytes),
		abiWordUint64(grant.PricePerByte),
		abiWordUint64(uint64(grant.IssuedAt)),
		abiWordUint64(uint64(grant.ExpiresAt)),
		abiWordBytes16(gid16),
		abiWordBytes16(cid16),
		abiWordBytes32(authDigest32),
	)
	data, err = b.attest(ctx, data, serviceEvidence{Voucher: voucher, Key: ksPub, Grant: grant, Auth: auth})
	if err != nil {
		return nil, err
	}
	if _, _, err := b.client.SendManagedTx(ctx, ManagedTxRequest{
		RequestID:     reqID,
		OperationType: "Redeem",
		PayloadHash:   pHash,
		Signer:        b.vvaKey,
		To:            &b.contractAddr,
		Data:          data,
	}); err != nil {
		return nil, err
	}
	if hook != nil {
		if err := hook(); err != nil {
			return nil, err
		}
	}
	return grant.Clone(), nil
}

// RecoverGrantByVoucher performs completely stateless crash recovery from the
// EVM ledger + GrantFunded event log, reconstructing all 17 LinkGrant fields
// (including IssuerSig & EscrowSig, even after Ed25519 key rotation).
func (b *EVMTreasuryBackend) RecoverGrantByVoucher(
	voucher *blindvoucher.BlindVoucher,
	auth *blindvoucher.RedeemAuthorization,
) (*onionmeter.LinkGrant, bool, error) {
	if voucher == nil || auth == nil {
		return nil, false, errors.New("escrow/evm: voucher and redeem_auth are required")
	}
	kid := strings.ToLower(strings.TrimSpace(voucher.KeyID))
	nullKey := strings.ToLower(strings.TrimSpace(voucher.Nullifier))

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ksPub, err := b.verifiedPublicKeySet(ctx, kid)
	if err != nil {
		return nil, false, err
	}
	if ksPub.Status == blindvoucher.KeyStatusRevoked {
		return nil, false, blindvoucher.ErrKeySetRevoked
	}
	if err := verifyVoucherIgnoringExpiry(voucher, ksPub); err != nil {
		return nil, false, err
	}
	if err := auth.Verify(voucher); err != nil {
		return nil, false, err
	}

	nStatus, gh32, onChainGrant, err := b.GetGrantByNullifierOnChain(ctx, nullKey)
	if err != nil {
		return nil, false, err
	}
	switch nStatus {
	case "UNUSED":
		return nil, false, nil
	case "REFUNDED":
		return nil, false, fmt.Errorf("%w: nullifier consumed for REFUND", ErrNullifierAlreadyUsed)
	case "GRANT":
		recGrant, err := b.recoverGrantFromOnChain(ctx, voucher, auth, gh32, onChainGrant)
		if err != nil {
			return nil, false, err
		}
		return recGrant, true, nil
	default:
		return nil, false, fmt.Errorf("escrow/evm: unknown nullifier status %q", nStatus)
	}
}

func (b *EVMTreasuryBackend) recoverGrantFromOnChain(
	ctx context.Context,
	voucher *blindvoucher.BlindVoucher,
	auth *blindvoucher.RedeemAuthorization,
	grantHash32 [32]byte,
	onChainGrant *OnChainGrant,
) (*onionmeter.LinkGrant, error) {
	if onChainGrant == nil || !onChainGrant.Exists {
		return nil, ErrGrantNotFound
	}
	null32, err := parseHexBytes32(voucher.Nullifier)
	if err != nil {
		return nil, err
	}
	ev, err := b.findGrantFundedEvent(ctx, null32, grantHash32, onChainGrant.CreatedBlock)
	if err != nil {
		return nil, err
	}

	wantDigestHex := computeRedeemAuthDigest(voucher, auth)
	gotDigestHex := hex.EncodeToString(ev.RedeemAuthDigest[:])
	if !strings.EqualFold(wantDigestHex, gotDigestHex) {
		return nil, fmt.Errorf("%w: conflicting authorization on recovered grant", ErrNullifierAlreadyUsed)
	}
	if !bytes.Equal(ev.NodePub[:], auth.NodePub) ||
		!bytes.Equal(ev.RedeemPub[:], voucher.RedeemPub) ||
		ev.MaxBytes != auth.MaxBytes ||
		ev.PricePerByte != auth.PricePerByte ||
		ev.FundedAmount != voucher.Denomination ||
		int64(ev.ExpiresAt) != auth.ExpiresAt {
		return nil, fmt.Errorf("%w: on-chain grant metadata mismatch", ErrNullifierAlreadyUsed)
	}

	issuerPubHex := hex.EncodeToString(ev.IssuerPub[:])
	b.mu.Lock()
	issuerPriv, ok := b.historicalEscrowKeys[issuerPubHex]
	b.mu.Unlock()
	if !ok || len(issuerPriv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("escrow/evm: Ed25519 signing key for issuer_pub %s not present in recovery keyring", issuerPubHex[:16])
	}

	cidHex := hex.EncodeToString(ev.CircID[:])
	gidHex := hex.EncodeToString(ev.GrantID[:])
	linkID, err := onionmeter.ComputeLinkID(auth.Epoch, cidHex, auth.Direction, auth.NodePub, auth.PeerPub)
	if err != nil {
		return nil, err
	}
	g := &onionmeter.LinkGrant{
		Format:       onionmeter.LinkGrantFormat,
		GrantID:      gidHex,
		Epoch:        auth.Epoch,
		CircID:       cidHex,
		LinkID:       linkID,
		Direction:    auth.Direction,
		NodePub:      append([]byte(nil), auth.NodePub...),
		PeerPub:      append([]byte(nil), auth.PeerPub...),
		ByteUnit:     onionmeter.ByteUnitOnionCellWire,
		MaxBytes:     ev.MaxBytes,
		PricePerByte: ev.PricePerByte,
		IssuedAt:     int64(ev.IssuedAt),
		ExpiresAt:    int64(ev.ExpiresAt),
		IssuerPub:    append([]byte(nil), ev.IssuerPub[:]...),
	}
	digest, err := g.Digest()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(digest, grantHash32[:]) {
		return nil, fmt.Errorf("escrow/evm: reconstructed grant_hash %x != on-chain %x", digest, grantHash32[:])
	}
	g.GrantHash = hex.EncodeToString(digest)
	// RFC 8032 Ed25519 signing is strictly deterministic -> produces exact original signatures.
	g.IssuerSig = ed25519.Sign(issuerPriv, digest)
	if err := g.AttachEscrowBacking(strings.ToLower(strings.TrimSpace(voucher.Nullifier)), ev.FundedAmount, issuerPriv); err != nil {
		return nil, err
	}
	if err := g.VerifySignature(); err != nil {
		return nil, fmt.Errorf("escrow/evm: recovered grant failed signature verification: %w", err)
	}
	if err := g.VerifyEscrowBacking(ed25519.PublicKey(ev.IssuerPub[:])); err != nil {
		return nil, fmt.Errorf("escrow/evm: recovered grant failed escrow backing verification: %w", err)
	}
	return g, nil
}

// findGrantFundedEvent locates the GrantFunded log for (nullifier, grantHash),
// trying O(1) single-block lookup at createdBlock first and falling back to a
// bounded +/- reorgWindow scan if an RPC node just experienced a reorg.
func (b *EVMTreasuryBackend) findGrantFundedEvent(
	ctx context.Context,
	nullifier [32]byte,
	grantHash [32]byte,
	createdBlock uint64,
) (*GrantFundedEventData, error) {
	topics := []any{
		"0x" + hex.EncodeToString(topicGrantFunded[:]),
		"0x" + hex.EncodeToString(nullifier[:]),
		"0x" + hex.EncodeToString(grantHash[:]),
	}
	decodeLogs := func(logs []EVMLog) (*GrantFundedEventData, error) {
		for _, lg := range logs {
			if lg.Removed {
				continue
			}
			ev, err := decodeGrantFundedLog(lg)
			if err == nil && ev.Nullifier == nullifier && ev.GrantHash == grantHash {
				return ev, nil
			}
		}
		return nil, nil
	}

	if logs, err := b.client.GetLogs(ctx, createdBlock, createdBlock, b.contractAddr, topics); err == nil {
		if ev, _ := decodeLogs(logs); ev != nil {
			return ev, nil
		}
	}

	// Reorg-safe bounded window fallback.
	fromBlk := uint64(0)
	if createdBlock > b.reorgWindow {
		fromBlk = createdBlock - b.reorgWindow
	}
	toBlk := createdBlock + b.reorgWindow
	if tip, err := b.client.BlockNumber(ctx); err == nil && toBlk > tip {
		toBlk = tip
	}
	logs, err := b.client.GetLogs(ctx, fromBlk, toBlk, b.contractAddr, topics)
	if err != nil {
		return nil, err
	}
	if ev, _ := decodeLogs(logs); ev != nil {
		return ev, nil
	}
	return nil, fmt.Errorf("escrow/evm: GrantFunded event not found for grant %x around block %d", grantHash[:6], createdBlock)
}

func (b *EVMTreasuryBackend) SettleReceipt(r *onionmeter.LinkReceipt, now time.Time) (*onionmeter.SettlementResult, error) {
	if r == nil {
		return nil, errors.New("escrow/evm: nil receipt")
	}
	if err := r.VerifyDualSigned(); err != nil {
		return nil, err
	}
	digestBytes, err := r.Digest()
	if err != nil {
		return nil, err
	}
	digest32, err := bytesToFixed32(digestBytes)
	if err != nil {
		return nil, err
	}
	ghNorm := strings.ToLower(strings.TrimSpace(r.GrantHash))
	if err := b.checkWritable(fmt.Sprintf("settle:%s:%d", ghNorm, r.Seq)); err != nil {
		return nil, err
	}
	gh32, err := parseHexBytes32(ghNorm)
	if err != nil {
		return nil, err
	}

	ctx, cancel := b.txContext()
	defer cancel()

	// Cross-check receipt identity & bounds against authoritative on-chain GrantRecord.
	onChainGrant, err := b.GetGrantOnChain(ctx, ghNorm)
	if err != nil {
		return nil, err
	}
	if !onChainGrant.Exists {
		return nil, fmt.Errorf("%w: %s", ErrGrantNotFound, ghNorm)
	}
	if !bytes.Equal(r.SenderPub, onChainGrant.NodePub[:]) {
		return nil, errors.New("escrow/evm: receipt sender_pub does not match on-chain grant node_pub")
	}
	if r.MaxBytes != onChainGrant.MaxBytes {
		return nil, fmt.Errorf("escrow/evm: receipt max_bytes %d != on-chain grant max_bytes %d", r.MaxBytes, onChainGrant.MaxBytes)
	}
	if r.CumBytes > onChainGrant.MaxBytes {
		return nil, fmt.Errorf("%w: cum_bytes %d > grant max_bytes %d", onionmeter.ErrQuotaExceeded, r.CumBytes, onChainGrant.MaxBytes)
	}
	if onChainGrant.Refunded {
		return nil, ErrAlreadyRefunded
	}
	if blockTS, tsErr := b.client.BlockTimestamp(ctx); tsErr == nil && blockTS > onChainGrant.ExpiresAt+onChainGrant.SettlementGrace {
		return nil, errors.New("escrow/evm: settlement window closed")
	}

	// Enforce authoritative on-chain monotonic sequence/replay semantics BEFORE
	// consulting the local tx journal (mirrors DVPNVoucherTreasury.settleReceipt).
	if onChainGrant.LastSeq > 0 {
		if r.Seq == onChainGrant.LastSeq &&
			bytes.Equal(digest32[:], onChainGrant.LastDigest[:]) &&
			r.CumBytes == onChainGrant.PaidBytes &&
			r.CumPackets == onChainGrant.PaidPackets {
			totalAmt, err := safeMulU64(onChainGrant.PaidBytes, onChainGrant.PricePerByte)
			if err != nil {
				return nil, err
			}
			return &onionmeter.SettlementResult{
				GrantHash:    ghNorm,
				LinkKey:      r.LinkKey(),
				SenderPub:    hex.EncodeToString(r.SenderPub),
				PricePerByte: onChainGrant.PricePerByte,
				DeltaBytes:   0,
				DeltaPackets: 0,
				DeltaAmount:  0,
				TotalBytes:   onChainGrant.PaidBytes,
				TotalAmount:  totalAmt,
				Idempotent:   true,
				Scope:        EVMCustodyScope,
			}, nil
		}
		if r.Seq == onChainGrant.LastSeq {
			return nil, errors.New("escrow/evm: conflicting receipt at seq")
		}
		if r.Seq < onChainGrant.LastSeq {
			return nil, errors.New("escrow/evm: stale receipt seq")
		}
		if r.CumBytes < onChainGrant.PaidBytes || r.CumPackets < onChainGrant.PaidPackets {
			return nil, errors.New("escrow/evm: receipt regresses below settled totals")
		}
		if r.CumBytes == onChainGrant.PaidBytes {
			return nil, errors.New("escrow/evm: receipt has zero incremental bytes to settle")
		}
	}

	data := abiEncodeCall(
		"settleReceipt(bytes32,uint64,bytes32,uint64,uint64)",
		abiWordBytes32(gh32),
		abiWordUint64(r.Seq),
		abiWordBytes32(digest32),
		abiWordUint64(r.CumBytes),
		abiWordUint64(r.CumPackets),
	)
	reqID := fmt.Sprintf("settle:%s:%d", ghNorm, r.Seq)
	pHash := ComputeTxPayloadHash(
		"Settle", b.chainID, b.contractAddr, b.vvaKey.Address(),
		ghNorm,
		strconv.FormatUint(r.Seq, 10),
		hex.EncodeToString(digest32[:]),
		strconv.FormatUint(r.CumBytes, 10),
		strconv.FormatUint(r.CumPackets, 10),
	)
	data, err = b.attest(ctx, data, serviceEvidence{Receipt: r})
	if err != nil {
		return nil, err
	}
	rcpt, _, err := b.client.SendManagedTx(ctx, ManagedTxRequest{
		RequestID:     reqID,
		OperationType: "Settle",
		PayloadHash:   pHash,
		Signer:        b.vvaKey,
		To:            &b.contractAddr,
		Data:          data,
	})
	if err != nil {
		return nil, err
	}

	senderHex := hex.EncodeToString(r.SenderPub)
	// Parse authoritative ReceiptSettled event from receipt logs. If absent on a
	// succeeded tx, Solidity took the exact-replay idempotent branch (0 delta).
	if rcpt != nil {
		for _, lg := range rcpt.Logs {
			if len(lg.Topics) >= 3 && strings.EqualFold(lg.Topics[0], "0x"+hex.EncodeToString(topicReceiptSettled[:])) {
				raw, derr := hex.DecodeString(strings.TrimPrefix(lg.Data, "0x"))
				if derr != nil || len(raw) < 6*32 {
					return nil, fmt.Errorf("escrow/evm: malformed ReceiptSettled log data")
				}
				deltaBytes, uerr := decodeWordUint64(raw, 2)
				if uerr != nil {
					return nil, uerr
				}
				deltaAmount, uerr := decodeWordUint64(raw, 3)
				if uerr != nil {
					return nil, uerr
				}
				totalBytes, uerr := decodeWordUint64(raw, 4)
				if uerr != nil {
					return nil, uerr
				}
				totalPackets, uerr := decodeWordUint64(raw, 5)
				if uerr != nil {
					return nil, uerr
				}
				totalAmt, err := safeMulU64(totalBytes, onChainGrant.PricePerByte)
				if err != nil {
					return nil, err
				}
				deltaPackets := uint64(0)
				if totalPackets >= onChainGrant.PaidPackets {
					deltaPackets = totalPackets - onChainGrant.PaidPackets
				}
				return &onionmeter.SettlementResult{
					GrantHash:    ghNorm,
					LinkKey:      r.LinkKey(),
					SenderPub:    senderHex,
					PricePerByte: onChainGrant.PricePerByte,
					DeltaBytes:   deltaBytes,
					DeltaPackets: deltaPackets,
					DeltaAmount:  deltaAmount,
					TotalBytes:   totalBytes,
					TotalAmount:  totalAmt,
					Idempotent:   false,
					Scope:        EVMCustodyScope,
				}, nil
			}
		}
	}

	totalAmt, err := safeMulU64(onChainGrant.PaidBytes, onChainGrant.PricePerByte)
	if err != nil {
		return nil, err
	}
	return &onionmeter.SettlementResult{
		GrantHash:    ghNorm,
		LinkKey:      r.LinkKey(),
		SenderPub:    senderHex,
		PricePerByte: onChainGrant.PricePerByte,
		DeltaBytes:   0,
		DeltaPackets: 0,
		DeltaAmount:  0,
		TotalBytes:   onChainGrant.PaidBytes,
		TotalAmount:  totalAmt,
		Idempotent:   true,
		Scope:        EVMCustodyScope,
	}, nil
}

func (b *EVMTreasuryBackend) RecordDispute(_, _, _ string, _ *onionmeter.LinkReceipt, _ uint64, _ time.Time) (*onionmeter.DisputeRecord, error) {
	return nil, ErrDisputeUnsupportedOnEVM
}

func (b *EVMTreasuryBackend) ResolveDispute(_ string, _ uint64) error {
	return ErrDisputeUnsupportedOnEVM
}

func (b *EVMTreasuryBackend) ClaimGrantRefund(
	grantHash string,
	refundAuth *blindvoucher.RefundAuthorization,
	_ time.Time,
) (*RefundResult, error) {
	ghNorm := strings.ToLower(strings.TrimSpace(grantHash))
	if ghNorm == "" || refundAuth == nil {
		return nil, errors.New("escrow/evm: grant_hash and refund_auth are required")
	}
	if err := b.checkWritable("refund-grant:" + ghNorm); err != nil {
		return nil, err
	}
	gh32, err := parseHexBytes32(ghNorm)
	if err != nil {
		return nil, err
	}
	ctx, cancel := b.txContext()
	defer cancel()

	// Fetch authoritative on-chain GrantRecord (including ephemeral redeemPub)
	// so verification works even after a stateless VVA restart.
	g, err := b.GetGrantOnChain(ctx, ghNorm)
	if err != nil {
		return nil, err
	}
	if !g.Exists {
		return nil, fmt.Errorf("%w: %s", ErrGrantNotFound, ghNorm)
	}
	if g.Refunded {
		return nil, ErrAlreadyRefunded
	}

	// Verify Ed25519 RefundAuthorization BEFORE parsing recipient, binding the
	// exact DestAccount signed by client redeemPriv.
	if err := refundAuth.Verify(ghNorm, ed25519.PublicKey(g.RedeemPub[:])); err != nil {
		return nil, err
	}
	recipient, recipientHex, err := ParseCanonicalEVMAddress(refundAuth.DestAccount)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", blindvoucher.ErrInvalidRefundAuth, err)
	}

	data := abiEncodeCall(
		"claimGrantRefund(bytes32,address)",
		abiWordBytes32(gh32),
		abiWordAddress(recipient),
	)
	reqID := "refund-grant:" + ghNorm
	pHash := ComputeTxPayloadHash("ClaimGrantRefund", b.chainID, b.contractAddr, b.vvaKey.Address(), ghNorm, recipientHex)
	rcpt, _, err := b.client.SendManagedTx(ctx, ManagedTxRequest{
		RequestID:     reqID,
		OperationType: "ClaimGrantRefund",
		PayloadHash:   pHash,
		Signer:        b.vvaKey,
		To:            &b.contractAddr,
		Data:          data,
	})
	if err != nil {
		return nil, err
	}

	var amount uint64
	parsedLog := false
	if rcpt != nil {
		for _, lg := range rcpt.Logs {
			if len(lg.Topics) >= 4 && strings.EqualFold(lg.Topics[0], "0x"+hex.EncodeToString(topicGrantRefunded[:])) {
				raw, derr := hex.DecodeString(strings.TrimPrefix(lg.Data, "0x"))
				if derr != nil || len(raw) < 32 {
					return nil, errors.New("escrow/evm: malformed GrantRefunded log data")
				}
				amt, uerr := decodeWordUint64(raw, 0)
				if uerr != nil {
					return nil, uerr
				}
				amount = amt
				parsedLog = true
			}
		}
	}
	if !parsedLog {
		refreshed, rErr := b.GetGrantOnChain(ctx, ghNorm)
		if rErr != nil {
			return nil, fmt.Errorf("escrow/evm: grant refund confirmed, but state refresh failed: %w", rErr)
		}
		amount = refreshed.RefundedAmount
	}
	return &RefundResult{
		TargetHash:  ghNorm,
		DestAccount: recipientHex,
		Amount:      amount,
		Kind:        "GRANT_UNUSED",
	}, nil
}

func (b *EVMTreasuryBackend) RefundUnusedVoucher(
	voucher *blindvoucher.BlindVoucher,
	refundAuth *blindvoucher.RefundAuthorization,
	_ time.Time,
) (*RefundResult, error) {
	if voucher == nil || refundAuth == nil {
		return nil, errors.New("escrow/evm: voucher and refund_auth are required")
	}
	kid := strings.ToLower(strings.TrimSpace(voucher.KeyID))
	nullKey := strings.ToLower(strings.TrimSpace(voucher.Nullifier))
	if err := b.checkWritable("refund-voucher:" + nullKey); err != nil {
		return nil, err
	}

	ctx, cancel := b.txContext()
	defer cancel()

	ksPub, err := b.verifiedPublicKeySet(ctx, kid)
	if err != nil {
		return nil, err
	}
	if ksPub.Status == blindvoucher.KeyStatusRevoked {
		return nil, blindvoucher.ErrKeySetRevoked
	}
	if err := verifyVoucherIgnoringExpiry(voucher, ksPub); err != nil {
		return nil, err
	}
	if err := refundAuth.Verify(nullKey, ed25519.PublicKey(voucher.RedeemPub)); err != nil {
		return nil, err
	}
	recipient, recipientHex, err := ParseCanonicalEVMAddress(refundAuth.DestAccount)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", blindvoucher.ErrInvalidRefundAuth, err)
	}
	null32, err := parseHexBytes32(nullKey)
	if err != nil {
		return nil, err
	}
	kid16, err := parseHexBytes16(kid)
	if err != nil {
		return nil, err
	}
	nStatus, _, _, err := b.GetGrantByNullifierOnChain(ctx, nullKey)
	if err != nil {
		return nil, err
	}
	if nStatus != "UNUSED" {
		return nil, fmt.Errorf("%w: nullifier status is %s", ErrNullifierAlreadyUsed, nStatus)
	}

	data := abiEncodeCall(
		"refundUnusedVoucher(bytes32,bytes16,address)",
		abiWordBytes32(null32),
		abiWordBytes16(kid16),
		abiWordAddress(recipient),
	)
	reqID := "refund-voucher:" + nullKey
	pHash := ComputeTxPayloadHash("RefundUnusedVoucher", b.chainID, b.contractAddr, b.vvaKey.Address(), nullKey, kid, recipientHex)
	data, err = b.attest(ctx, data, serviceEvidence{Voucher: voucher, Key: ksPub, Refund: refundAuth})
	if err != nil {
		return nil, err
	}
	rcpt, _, err := b.client.SendManagedTx(ctx, ManagedTxRequest{
		RequestID:     reqID,
		OperationType: "RefundUnusedVoucher",
		PayloadHash:   pHash,
		Signer:        b.vvaKey,
		To:            &b.contractAddr,
		Data:          data,
	})
	if err != nil {
		return nil, err
	}
	var amount uint64
	parsedLog := false
	if rcpt != nil {
		for _, lg := range rcpt.Logs {
			if len(lg.Topics) >= 4 && strings.EqualFold(lg.Topics[0], "0x"+hex.EncodeToString(topicUnusedVoucherRefund[:])) {
				raw, derr := hex.DecodeString(strings.TrimPrefix(lg.Data, "0x"))
				if derr != nil || len(raw) < 32 {
					return nil, errors.New("escrow/evm: malformed UnusedVoucherRefunded log data")
				}
				amt, uerr := decodeWordUint64(raw, 0)
				if uerr != nil {
					return nil, uerr
				}
				amount = amt
				parsedLog = true
			}
		}
	}
	if !parsedLog {
		amount = ksPub.Denomination
	}
	return &RefundResult{
		TargetHash:  nullKey,
		DestAccount: recipientHex,
		Amount:      amount,
		Kind:        "UNUSED_VOUCHER",
	}, nil
}

// VerifyGrantOnChain lets a relay independently verify authoritative on-chain
// Grant locking via a zero-gas read-only eth_call before forwarding traffic.
func (b *EVMTreasuryBackend) VerifyGrantOnChain(ctx context.Context, g *onionmeter.LinkGrant) (bool, uint64, uint64, error) {
	if g == nil {
		return false, 0, 0, errors.New("escrow/evm: nil grant")
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
	}
	gh32, err := parseHexBytes32(g.GrantHash)
	if err != nil {
		return false, 0, 0, err
	}
	null32, err := parseHexBytes32(g.VoucherNullifier)
	if err != nil {
		return false, 0, 0, err
	}
	node32, err := bytesToFixed32(g.NodePub)
	if err != nil {
		return false, 0, 0, err
	}
	data := abiEncodeCall(
		"verifyGrantBacking(bytes32,bytes32,bytes32,uint64,uint64,uint64)",
		abiWordBytes32(gh32),
		abiWordBytes32(null32),
		abiWordBytes32(node32),
		abiWordUint64(g.MaxBytes),
		abiWordUint64(g.PricePerByte),
		abiWordUint64(uint64(g.ExpiresAt)),
	)
	raw, err := b.client.Call(ctx, nil, b.contractAddr, data)
	if err != nil {
		return false, 0, 0, err
	}
	valid, err := decodeWordBool(raw, 0)
	if err != nil {
		return false, 0, 0, err
	}
	locked, err := decodeWordUint64(raw, 1)
	if err != nil {
		return false, 0, 0, err
	}
	grace, err := decodeWordUint64(raw, 2)
	if err != nil {
		return false, 0, 0, err
	}
	return valid, locked, grace, nil
}

func (b *EVMTreasuryBackend) AuditConservation() ConservationReport {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rep := ConservationReport{Scope: EVMCustodyScope}
	paused, err := b.isPausedOnChain(ctx)
	if err == nil {
		rep.Paused = paused
	}
	data := abiEncodeCall("conservationStatus()")
	raw, err := b.client.Call(ctx, nil, b.contractAddr, data)
	if err != nil {
		rep.AuditError = err.Error()
		return rep
	}
	conserved, err := decodeWordBool(raw, 0)
	if err != nil {
		rep.AuditError = err.Error()
		return rep
	}
	issued, err := decodeWordUint64(raw, 1)
	if err != nil {
		rep.AuditError = err.Error()
		return rep
	}
	accts, err := decodeWordUint64(raw, 2)
	if err != nil {
		rep.AuditError = err.Error()
		return rep
	}
	reserve, err := decodeWordUint64(raw, 3)
	if err != nil {
		rep.AuditError = err.Error()
		return rep
	}
	locked, err := decodeWordUint64(raw, 4)
	if err != nil {
		rep.AuditError = err.Error()
		return rep
	}
	relays, err := decodeWordUint64(raw, 5)
	if err != nil {
		rep.AuditError = err.Error()
		return rep
	}
	if b.reviewDir != "" {
		raw, err := b.client.Call(ctx, nil, b.contractAddr, abiEncodeCall("totalStaked()"))
		if err != nil {
			rep.AuditError = err.Error()
			return rep
		}
		if rep.Staked, err = decodeWordUint64(raw, 0); err != nil {
			rep.AuditError = err.Error()
			return rep
		}
		rep.Scope = LabScope
	}
	rep.Conserved = conserved
	rep.TotalDeposited = issued
	rep.AccountsTotal = accts
	rep.IssuerReserve = reserve
	rep.GrantLockedTotal = locked
	rep.RelayBalanceTotal = relays
	rep.SumCheck = accts + reserve + locked + relays + rep.Staked
	rep.Conserved = rep.Conserved && rep.SumCheck == issued
	return rep
}

func (b *EVMTreasuryBackend) PublicOfferings() PublicOfferingsResponse {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	grace, _ := b.defaultGraceOnChain(ctx)
	cons := b.AuditConservation()
	return PublicOfferingsResponse{
		Scope:           EVMCustodyScope,
		Paused:          cons.Paused,
		EscrowPub:       b.EscrowPub(),
		SettlementGrace: int64(grace),
		KeySets:         b.PublicKeySets(),
		Conservation:    cons,
		TotalPaidAmount: cons.RelayBalanceTotal,
	}
}

func (b *EVMTreasuryBackend) Status() StatusResponse {
	off := b.PublicOfferings()
	return StatusResponse{
		Scope:           off.Scope,
		Paused:          off.Paused,
		EscrowPub:       off.EscrowPub,
		SettlementGrace: off.SettlementGrace,
		KeySets:         off.KeySets,
		Conservation:    off.Conservation,
		TotalPaidAmount: off.TotalPaidAmount,
	}
}

// -----------------------------------------------------------------------------
// Authoritative On-Chain View Queries & Log Decoders
// -----------------------------------------------------------------------------

func (b *EVMTreasuryBackend) verifiedPublicKeySet(ctx context.Context, keyID string) (*blindvoucher.PublicKeySet, error) {
	b.mu.Lock()
	local, ok := b.keySets[keyID]
	b.mu.Unlock()
	if !ok || local == nil {
		return nil, fmt.Errorf("%w: %s", ErrKeySetNotFound, keyID)
	}
	onChain, err := b.GetKeySetOnChain(ctx, keyID)
	if err != nil {
		return nil, err
	}
	if onChain.Status == "" {
		return nil, fmt.Errorf("%w: %s", ErrKeySetNotFound, keyID)
	}
	pub := local.Public.Clone()
	pub.Status = onChain.Status
	pub.Denomination = onChain.Denomination
	pub.NotBefore = int64(onChain.NotBefore)
	pub.ExpiresAt = int64(onChain.ExpiresAt)
	return pub, nil
}

func (b *EVMTreasuryBackend) isPausedOnChain(ctx context.Context) (bool, error) {
	return b.client.TreasuryPaused(ctx, b.contractAddr)
}

func (c *EVMClient) TreasuryPaused(ctx context.Context, contract EVMAddress) (bool, error) {
	raw, err := c.Call(ctx, nil, contract, abiEncodeCall("paused()"))
	if err != nil {
		return false, err
	}
	return decodeWordBool(raw, 0)
}

func (b *EVMTreasuryBackend) defaultGraceOnChain(ctx context.Context) (uint64, error) {
	raw, err := b.client.Call(ctx, nil, b.contractAddr, abiEncodeCall("defaultSettlementGrace()"))
	if err != nil {
		return 0, err
	}
	return decodeWordUint64(raw, 0)
}

func decodeKeyStatus(code uint64) string {
	switch code {
	case 1:
		return blindvoucher.KeyStatusActive
	case 2:
		return blindvoucher.KeyStatusRetired
	case 3:
		return blindvoucher.KeyStatusRevoked
	default:
		return ""
	}
}

func decodeNullifierStatus(code uint64) string {
	switch code {
	case 0:
		return "UNUSED"
	case 1:
		return "GRANT"
	case 2:
		return "REFUNDED"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", code)
	}
}

func (b *EVMTreasuryBackend) GetKeySetOnChain(ctx context.Context, keyID string) (*OnChainKeySet, error) {
	kid16, err := parseHexBytes16(keyID)
	if err != nil {
		return nil, err
	}
	raw, err := b.client.Call(ctx, nil, b.contractAddr, abiEncodeCall("getKeySet(bytes16)", abiWordBytes16(kid16)))
	if err != nil {
		return nil, err
	}
	if len(raw) < 6*32 {
		return nil, fmt.Errorf("escrow/evm: short getKeySet response (%d bytes)", len(raw))
	}
	denom, err := decodeWordUint64(raw, 0)
	if err != nil {
		return nil, err
	}
	nbf, err := decodeWordUint64(raw, 1)
	if err != nil {
		return nil, err
	}
	exp, err := decodeWordUint64(raw, 2)
	if err != nil {
		return nil, err
	}
	st, err := decodeWordUint64(raw, 3)
	if err != nil {
		return nil, err
	}
	pkh, err := decodeWordBytes32(raw, 4)
	if err != nil {
		return nil, err
	}
	res, err := decodeWordUint64(raw, 5)
	if err != nil {
		return nil, err
	}
	return &OnChainKeySet{
		Denomination:   denom,
		NotBefore:      nbf,
		ExpiresAt:      exp,
		Status:         decodeKeyStatus(st),
		PubKeyHash:     pkh,
		ReserveBalance: res,
	}, nil
}

func (b *EVMTreasuryBackend) GetMintBatchOnChain(ctx context.Context, batchID string) (*OnChainMintBatch, error) {
	bid32, err := parseHexBytes32(batchID)
	if err != nil {
		return nil, err
	}
	raw, err := b.client.Call(ctx, nil, b.contractAddr, abiEncodeCall("getMintBatch(bytes32)", abiWordBytes32(bid32)))
	if err != nil {
		return nil, err
	}
	if len(raw) < 5*32 {
		return nil, fmt.Errorf("escrow/evm: short getMintBatch response (%d bytes)", len(raw))
	}
	buyer, err := decodeWordAddress(raw, 0)
	if err != nil {
		return nil, err
	}
	kid, err := decodeWordBytes16(raw, 1)
	if err != nil {
		return nil, err
	}
	cnt, err := decodeWordUint32(raw, 2)
	if err != nil {
		return nil, err
	}
	cost, err := decodeWordUint64(raw, 3)
	if err != nil {
		return nil, err
	}
	comm, err := decodeWordBytes32(raw, 4)
	if err != nil {
		return nil, err
	}
	return &OnChainMintBatch{
		Buyer:      buyer,
		KeyID:      kid,
		Count:      cnt,
		TotalCost:  cost,
		Commitment: comm,
	}, nil
}

func decodeGrantRecordWords(raw []byte, startWord int) (*OnChainGrant, error) {
	if (startWord+19)*32 > len(raw) {
		return nil, fmt.Errorf("escrow/evm: short GrantRecord response (%d bytes)", len(raw))
	}
	var g OnChainGrant
	var err error
	if g.Nullifier, err = decodeWordBytes32(raw, startWord+0); err != nil {
		return nil, err
	}
	if g.NodePub, err = decodeWordBytes32(raw, startWord+1); err != nil {
		return nil, err
	}
	if g.RedeemPub, err = decodeWordBytes32(raw, startWord+2); err != nil {
		return nil, err
	}
	if g.LastDigest, err = decodeWordBytes32(raw, startWord+3); err != nil {
		return nil, err
	}
	if g.KeyID, err = decodeWordBytes16(raw, startWord+4); err != nil {
		return nil, err
	}
	if g.FundedAmount, err = decodeWordUint64(raw, startWord+5); err != nil {
		return nil, err
	}
	if g.LockedBalance, err = decodeWordUint64(raw, startWord+6); err != nil {
		return nil, err
	}
	if g.MaxBytes, err = decodeWordUint64(raw, startWord+7); err != nil {
		return nil, err
	}
	if g.PricePerByte, err = decodeWordUint64(raw, startWord+8); err != nil {
		return nil, err
	}
	if g.ExpiresAt, err = decodeWordUint64(raw, startWord+9); err != nil {
		return nil, err
	}
	if g.SettlementGrace, err = decodeWordUint64(raw, startWord+10); err != nil {
		return nil, err
	}
	if g.CreatedBlock, err = decodeWordUint64(raw, startWord+11); err != nil {
		return nil, err
	}
	if g.LastSeq, err = decodeWordUint64(raw, startWord+12); err != nil {
		return nil, err
	}
	if g.PaidBytes, err = decodeWordUint64(raw, startWord+13); err != nil {
		return nil, err
	}
	if g.PaidPackets, err = decodeWordUint64(raw, startWord+14); err != nil {
		return nil, err
	}
	if g.RefundedTo, err = decodeWordAddress(raw, startWord+15); err != nil {
		return nil, err
	}
	if g.RefundedAmount, err = decodeWordUint64(raw, startWord+16); err != nil {
		return nil, err
	}
	if g.Refunded, err = decodeWordBool(raw, startWord+17); err != nil {
		return nil, err
	}
	if g.Exists, err = decodeWordBool(raw, startWord+18); err != nil {
		return nil, err
	}
	return &g, nil
}

func (b *EVMTreasuryBackend) GetGrantOnChain(ctx context.Context, grantHash string) (*OnChainGrant, error) {
	return b.client.ReadGrant(ctx, b.contractAddr, grantHash)
}

// ReadGrant is the same read-only Treasury lookup without a writer key or journal.
func (c *EVMClient) ReadGrant(ctx context.Context, contract EVMAddress, grantHash string) (*OnChainGrant, error) {
	gh32, err := parseHexBytes32(grantHash)
	if err != nil {
		return nil, err
	}
	raw, err := c.Call(ctx, nil, contract, abiEncodeCall("getGrant(bytes32)", abiWordBytes32(gh32)))
	if err != nil {
		return nil, err
	}
	return decodeGrantRecordWords(raw, 0)
}

func (b *EVMTreasuryBackend) GetGrantByNullifierOnChain(ctx context.Context, nullifier string) (string, [32]byte, *OnChainGrant, error) {
	null32, err := parseHexBytes32(nullifier)
	if err != nil {
		return "", [32]byte{}, nil, err
	}
	raw, err := b.client.Call(ctx, nil, b.contractAddr, abiEncodeCall("getGrantByNullifier(bytes32)", abiWordBytes32(null32)))
	if err != nil {
		return "", [32]byte{}, nil, err
	}
	stCode, err := decodeWordUint64(raw, 0)
	if err != nil {
		return "", [32]byte{}, nil, err
	}
	gh32, err := decodeWordBytes32(raw, 1)
	if err != nil {
		return "", [32]byte{}, nil, err
	}
	g, err := decodeGrantRecordWords(raw, 2)
	if err != nil {
		return "", [32]byte{}, nil, err
	}
	return decodeNullifierStatus(stCode), gh32, g, nil
}

func decodeGrantFundedLog(lg EVMLog) (*GrantFundedEventData, error) {
	if len(lg.Topics) < 4 {
		return nil, errors.New("escrow/evm: GrantFunded log missing indexed topics")
	}
	null32, err := parseHexBytes32(lg.Topics[1])
	if err != nil {
		return nil, err
	}
	gh32, err := parseHexBytes32(lg.Topics[2])
	if err != nil {
		return nil, err
	}
	kidWord, err := parseHexBytes32(lg.Topics[3])
	if err != nil {
		return nil, err
	}
	var kid16 [16]byte
	copy(kid16[:], kidWord[:16]) // bytes16 indexed topic is left-aligned in 32-byte word

	dataBytes, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(lg.Data), "0x"))
	if err != nil {
		return nil, err
	}
	// Non-indexed words: 5 scalar fields + 7 fields of static struct GrantRecoveryMeta = 12 words.
	if len(dataBytes) < 12*32 {
		return nil, fmt.Errorf("escrow/evm: GrantFunded log data too short (%d bytes)", len(dataBytes))
	}
	ev := &GrantFundedEventData{
		Nullifier: null32,
		GrantHash: gh32,
		KeyID:     kid16,
	}
	if ev.NodePub, err = decodeWordBytes32(dataBytes, 0); err != nil {
		return nil, err
	}
	if ev.RedeemPub, err = decodeWordBytes32(dataBytes, 1); err != nil {
		return nil, err
	}
	if ev.MaxBytes, err = decodeWordUint64(dataBytes, 2); err != nil {
		return nil, err
	}
	if ev.PricePerByte, err = decodeWordUint64(dataBytes, 3); err != nil {
		return nil, err
	}
	if ev.FundedAmount, err = decodeWordUint64(dataBytes, 4); err != nil {
		return nil, err
	}
	if ev.GrantID, err = decodeWordBytes16(dataBytes, 5); err != nil {
		return nil, err
	}
	if ev.CircID, err = decodeWordBytes16(dataBytes, 6); err != nil {
		return nil, err
	}
	if ev.IssuedAt, err = decodeWordUint64(dataBytes, 7); err != nil {
		return nil, err
	}
	if ev.ExpiresAt, err = decodeWordUint64(dataBytes, 8); err != nil {
		return nil, err
	}
	if ev.SettlementGrace, err = decodeWordUint64(dataBytes, 9); err != nil {
		return nil, err
	}
	if ev.IssuerPub, err = decodeWordBytes32(dataBytes, 10); err != nil {
		return nil, err
	}
	if ev.RedeemAuthDigest, err = decodeWordBytes32(dataBytes, 11); err != nil {
		return nil, err
	}
	return ev, nil
}

// DeployTreasuryOnChain deploys DVPNVoucherTreasury(admin, vva, graceSec) from
// compiled creation bytecode hex (e.g. from contracts/out/.../DVPNVoucherTreasury.json).
func DeployTreasuryOnChain(
	ctx context.Context,
	client *EVMClient,
	deployerKey *EVMKey,
	creationBytecodeHex string,
	adminAddr EVMAddress,
	vvaAddr EVMAddress,
	settlementGraceSec uint64,
) (EVMAddress, *EVMTxReceipt, error) {
	clean := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(creationBytecodeHex), "0x"), "0X")
	bytecode, err := hex.DecodeString(clean)
	if err != nil || len(bytecode) == 0 {
		return EVMAddress{}, nil, errors.New("escrow/evm: invalid creation bytecode hex")
	}
	w0 := abiWordAddress(adminAddr)
	w1 := abiWordAddress(vvaAddr)
	w2 := abiWordUint64(settlementGraceSec)
	initData := make([]byte, 0, len(bytecode)+96)
	initData = append(initData, bytecode...)
	initData = append(initData, w0[:]...)
	initData = append(initData, w1[:]...)
	initData = append(initData, w2[:]...)

	rcpt, err := client.SendTx(ctx, deployerKey, nil, initData)
	if err != nil {
		return EVMAddress{}, rcpt, err
	}
	addr, _, err := ParseCanonicalEVMAddress(rcpt.ContractAddress)
	if err != nil {
		return EVMAddress{}, rcpt, fmt.Errorf("escrow/evm: deployed contract address missing: %w", err)
	}
	return addr, rcpt, nil
}

// Ensure big import stays used cleanly if needed in future extensions.
var _ = (*big.Int)(nil)
