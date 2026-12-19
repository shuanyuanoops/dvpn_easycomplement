package escrow

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/onionmeter"
)

// programmableRPCProxy sits in front of live local Anvil to deterministically
// inject public-RPC faults (429, 503, disconnects, reorg block hashes,
// post-broadcast timeouts, chainId overrides, SCOPE tampering) without mocks
// replacing real Solidity execution.
type programmableRPCProxy struct {
	upstreamURL string
	client      *http.Client
	server      *httptest.Server

	mu      sync.Mutex
	handler func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte)
	counts  map[string]int
}

func newProgrammableRPCProxy(t *testing.T, upstreamURL string) *programmableRPCProxy {
	t.Helper()
	p := &programmableRPCProxy{
		upstreamURL: upstreamURL,
		client: &http.Client{
			Timeout:   15 * time.Second,
			Transport: &http.Transport{Proxy: nil},
		},
		counts: make(map[string]int),
	}
	p.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var req struct {
			JSONRPC string            `json:"jsonrpc"`
			ID      json.RawMessage   `json:"id"`
			Method  string            `json:"method"`
			Params  []json.RawMessage `json:"params"`
		}
		_ = json.Unmarshal(body, &req)

		p.mu.Lock()
		p.counts[req.Method]++
		h := p.handler
		p.mu.Unlock()

		forward := func() (int, []byte) {
			upReq, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, p.upstreamURL, bytes.NewReader(body))
			upReq.Header.Set("Content-Type", "application/json")
			resp, err := p.client.Do(upReq)
			if err != nil {
				return http.StatusBadGateway, []byte(err.Error())
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, raw
		}

		var status int
		var out []byte
		if h != nil {
			status, out = h(req.Method, req.Params, forward)
		} else {
			status, out = forward()
		}
		if status == 0 {
			// Simulate abrupt TCP disconnect (EOF).
			if hj, ok := w.(http.Hijacker); ok {
				conn, _, herr := hj.Hijack()
				if herr == nil {
					_ = conn.Close()
					return
				}
			}
			http.Error(w, "connection reset", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(out)
	}))
	t.Cleanup(p.server.Close)
	return p
}

func (p *programmableRPCProxy) SetHandler(fn func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte)) {
	p.mu.Lock()
	p.handler = fn
	p.mu.Unlock()
}

func (p *programmableRPCProxy) Count(method string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.counts[method]
}

func (p *programmableRPCProxy) ResetCounts() {
	p.mu.Lock()
	p.counts = make(map[string]int)
	p.mu.Unlock()
}

func deployTestTreasury(t *testing.T, rpcURL string, graceSec uint64) (EVMAddress, string, uint64) {
	t.Helper()
	bytecodeHex := loadCompiledTreasuryBytecode(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	adminKey, _ := ParseEVMPrivateKeyHex(anvilAdminKeyHex)
	vvaKey, _ := ParseEVMPrivateKeyHex(anvilVVAKeyHex)
	cli := NewEVMClient(rpcURL, 1)
	addr, rcpt, err := DeployTreasuryOnChain(ctx, cli, adminKey, bytecodeHex, adminKey.Address(), vvaKey.Address(), graceSec)
	if err != nil {
		t.Fatalf("DeployTreasuryOnChain: %v", err)
	}
	code, err := cli.GetCode(ctx, addr)
	if err != nil || len(code) == 0 {
		t.Fatalf("GetCode: len=%d err=%v", len(code), err)
	}
	blk, _ := parseHexUint64(rcpt.BlockNumber)
	return addr, ComputeRuntimeCodeHash(code), blk
}

// TestEVM3B_BidirectionalKeySetRecoveryAndMissingKeyGuards exercises F1:
// multi-KeySet (ACTIVE/RETIRED/REVOKED) recovery, segmented log scanning with
// checkpoint persistence + reorg fallback, missing ACTIVE/RETIRED/REVOKED
// startup policies, pubKeyHash mismatch rejection, and orphan local keys.
func TestEVM3B_BidirectionalKeySetRecoveryAndMissingKeyGuards(t *testing.T) {
	rpcURL := startLocalAnvil(t)
	contractAddr, codeHash, deployBlk := deployTestTreasury(t, rpcURL, 60)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	evmCli := NewEVMClient(rpcURL, 1)

	keyDir := filepath.Join(t.TempDir(), "keys")
	dataDir := filepath.Join(t.TempDir(), "data")
	ksStore, err := NewExternalDirKeyStore(keyDir)
	if err != nil {
		t.Fatal(err)
	}

	be1, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:           rpcURL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  LocalAnvilChainID,
		ExpectedCodeHash: codeHash,
		VVAKeyHex:        anvilVVAKeyHex,
		AdminKeyHex:      anvilAdminKeyHex,
		DeployBlock:      deployBlk,
		LogChunkSize:     2, // force multi-chunk segmented scanning
		DataDir:          dataDir,
		KeyStore:         ksStore,
	})
	if err != nil {
		t.Fatalf("NewEVMTreasuryBackend(1): %v", err)
	}

	chainTS, _ := evmCli.BlockTimestamp(ctx)
	now := time.Unix(int64(chainTS), 0).UTC()

	ks1, _ := blindvoucher.GenerateIssuerKeySet(20_000, now.Add(-time.Minute), now.Add(time.Hour))
	ks2, _ := blindvoucher.GenerateIssuerKeySet(30_000, now.Add(-time.Minute), now.Add(time.Hour))
	ks3, _ := blindvoucher.GenerateIssuerKeySet(40_000, now.Add(-time.Minute), now.Add(time.Hour))
	orphanKS, _ := blindvoucher.GenerateIssuerKeySet(50_000, now.Add(-time.Minute), now.Add(time.Hour))

	if err := be1.RegisterKeySet(ks1); err != nil {
		t.Fatalf("RegisterKeySet(ks1): %v", err)
	}
	if err := be1.RotateKeySet(ks1.Public.KeyID, ks2); err != nil {
		t.Fatalf("RotateKeySet(ks1->ks2): %v", err)
	}
	if err := be1.RegisterKeySet(ks3); err != nil {
		t.Fatalf("RegisterKeySet(ks3): %v", err)
	}
	if err := be1.RevokeKeySet(ks3.Public.KeyID); err != nil {
		t.Fatalf("RevokeKeySet(ks3): %v", err)
	}
	// Save an unregistered local-only orphan key directly to KeyStore.
	if err := ksStore.SaveIssuerKey(orphanKS.Public.KeyID, orphanKS.PrivDER); err != nil {
		t.Fatal(err)
	}
	if err := be1.Close(); err != nil {
		t.Fatal(err)
	}

	// 1. Restart -> must recover ACTIVE (ks2), RETIRED (ks1), REVOKED (ks3),
	//    and leave orphanKS out of PublicKeySets while reporting it in PendingOrOrphanLocal.
	be2, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:           rpcURL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  LocalAnvilChainID,
		ExpectedCodeHash: codeHash,
		VVAKeyHex:        anvilVVAKeyHex,
		DeployBlock:      deployBlk,
		LogChunkSize:     2,
		DataDir:          dataDir,
		KeyStore:         ksStore,
	})
	if err != nil {
		t.Fatalf("NewEVMTreasuryBackend(2): %v", err)
	}
	rep2 := be2.KeySetRecoveryReport()
	if len(rep2.RecoveredActive) != 1 || rep2.RecoveredActive[0] != ks2.Public.KeyID {
		t.Fatalf("unexpected RecoveredActive: %+v", rep2)
	}
	if len(rep2.RecoveredRetired) != 1 || rep2.RecoveredRetired[0] != ks1.Public.KeyID {
		t.Fatalf("unexpected RecoveredRetired: %+v", rep2)
	}
	if len(rep2.RecoveredRevoked) != 1 || rep2.RecoveredRevoked[0] != ks3.Public.KeyID {
		t.Fatalf("unexpected RecoveredRevoked: %+v", rep2)
	}
	if len(rep2.PendingOrOrphanLocal) != 1 || rep2.PendingOrOrphanLocal[0] != orphanKS.Public.KeyID {
		t.Fatalf("unexpected PendingOrOrphanLocal: %+v", rep2)
	}
	if rep2.ChunkCount < 2 {
		t.Fatalf("expected segmented log scan across >=2 chunks, got %d", rep2.ChunkCount)
	}
	for _, pks := range be2.PublicKeySets() {
		if pks.KeyID == orphanKS.Public.KeyID {
			t.Fatal("orphan local key must NEVER be loaded as an active registered KeySet")
		}
	}
	_ = be2.Close()

	// 2. Restart again without new blocks -> checkpoint hits (ChunkCount == 0)!
	be2b, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:           rpcURL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  LocalAnvilChainID,
		ExpectedCodeHash: codeHash,
		VVAKeyHex:        anvilVVAKeyHex,
		DeployBlock:      deployBlk,
		LogChunkSize:     2,
		DataDir:          dataDir,
		KeyStore:         ksStore,
	})
	if err != nil {
		t.Fatalf("NewEVMTreasuryBackend(2b checkpoint hit): %v", err)
	}
	if be2b.KeySetRecoveryReport().ChunkCount != 0 {
		t.Fatalf("expected incremental checkpoint hit with 0 chunks, got %d", be2b.KeySetRecoveryReport().ChunkCount)
	}
	_ = be2b.Close()

	// 3. Remove REVOKED ks3 local key -> startup ALLOWED with audit record in MissingRevoked!
	ks3Path := filepath.Join(keyDir, "issuer-"+ks3.Public.KeyID+".pkcs1.der")
	ks3Raw, _ := os.ReadFile(ks3Path)
	_ = os.Remove(ks3Path)
	be3, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:           rpcURL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  LocalAnvilChainID,
		ExpectedCodeHash: codeHash,
		VVAKeyHex:        anvilVVAKeyHex,
		DeployBlock:      deployBlk,
		LogChunkSize:     2,
		DataDir:          dataDir,
		KeyStore:         ksStore,
	})
	if err != nil {
		t.Fatalf("expected missing REVOKED local key to be allowed with audit warning, got err=%v", err)
	}
	if rep := be3.KeySetRecoveryReport(); len(rep.MissingRevoked) != 1 || rep.MissingRevoked[0] != ks3.Public.KeyID {
		t.Fatalf("expected ks3 in MissingRevoked audit report, got %+v", rep)
	}
	_ = be3.Close()
	_ = os.WriteFile(ks3Path, ks3Raw, 0o600)

	// 4. Remove RETIRED ks1 local key -> startup REJECTED by default!
	ks1Path := filepath.Join(keyDir, "issuer-"+ks1.Public.KeyID+".pkcs1.der")
	ks1Raw, _ := os.ReadFile(ks1Path)
	_ = os.Remove(ks1Path)
	if _, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:           rpcURL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  LocalAnvilChainID,
		ExpectedCodeHash: codeHash,
		VVAKeyHex:        anvilVVAKeyHex,
		DeployBlock:      deployBlk,
		LogChunkSize:     2,
		DataDir:          dataDir,
		KeyStore:         ksStore,
	}); err == nil || !strings.Contains(err.Error(), "RETIRED") {
		t.Fatalf("expected startup failure on missing RETIRED keyset, got %v", err)
	}
	// Explicit AllowMissingRetiredKeys override allows startup and reports MissingRetired.
	be4, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:                  rpcURL,
		ContractAddr:            contractAddr.Hex(),
		ExpectedChainID:         LocalAnvilChainID,
		ExpectedCodeHash:        codeHash,
		VVAKeyHex:               anvilVVAKeyHex,
		DeployBlock:             deployBlk,
		LogChunkSize:            2,
		DataDir:                 dataDir,
		AllowMissingRetiredKeys: true,
		KeyStore:                ksStore,
	})
	if err != nil {
		t.Fatalf("expected AllowMissingRetiredKeys override to succeed, got %v", err)
	}
	if rep := be4.KeySetRecoveryReport(); len(rep.MissingRetired) != 1 || rep.MissingRetired[0] != ks1.Public.KeyID {
		t.Fatalf("expected ks1 in MissingRetired, got %+v", rep)
	}
	_ = be4.Close()
	_ = os.WriteFile(ks1Path, ks1Raw, 0o600)

	// 5. Remove ACTIVE ks2 local key -> startup ALWAYS REJECTED (even with AllowMissingRetiredKeys)!
	ks2Path := filepath.Join(keyDir, "issuer-"+ks2.Public.KeyID+".pkcs1.der")
	ks2Raw, _ := os.ReadFile(ks2Path)
	_ = os.Remove(ks2Path)
	if _, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:                  rpcURL,
		ContractAddr:            contractAddr.Hex(),
		ExpectedChainID:         LocalAnvilChainID,
		ExpectedCodeHash:        codeHash,
		VVAKeyHex:               anvilVVAKeyHex,
		DeployBlock:             deployBlk,
		LogChunkSize:            2,
		DataDir:                 dataDir,
		AllowMissingRetiredKeys: true,
		KeyStore:                ksStore,
	}); err == nil || !strings.Contains(err.Error(), "ACTIVE") {
		t.Fatalf("expected startup failure on missing ACTIVE keyset, got %v", err)
	}

	// 6. Replace ks2 local private key with a DIFFERENT RSA key -> pubkey hash mismatch MUST fail startup!
	wrongKS, _ := blindvoucher.GenerateIssuerKeySet(30_000, now.Add(-time.Minute), now.Add(time.Hour))
	_ = os.WriteFile(ks2Path, wrongKS.PrivDER, 0o600)
	if _, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:           rpcURL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  LocalAnvilChainID,
		ExpectedCodeHash: codeHash,
		VVAKeyHex:        anvilVVAKeyHex,
		DeployBlock:      deployBlk,
		LogChunkSize:     2,
		DataDir:          dataDir,
		KeyStore:         ksStore,
	}); err == nil || !strings.Contains(err.Error(), "pubkey hash mismatch") {
		t.Fatalf("expected startup failure on local RSA pubkey hash mismatch, got %v", err)
	}
	_ = os.WriteFile(ks2Path, ks2Raw, 0o600)
}

// TestEVM3B_PendingKeySetCrashRecoveryBeforeAndAfterBroadcast exercises F2:
//   - Crash after pre-write PENDING manifest, BEFORE tx signing/broadcast
//   - Crash after Journal UNKNOWN persistence, BEFORE eth_sendRawTransaction
//   - Crash after on-chain confirmation, BEFORE manifest promotion to REGISTERED
func TestEVM3B_PendingKeySetCrashRecoveryBeforeAndAfterBroadcast(t *testing.T) {
	rpcURL := startLocalAnvil(t)
	contractAddr, codeHash, deployBlk := deployTestTreasury(t, rpcURL, 60)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	evmCli := NewEVMClient(rpcURL, 1)
	chainTS, _ := evmCli.BlockTimestamp(ctx)
	now := time.Unix(int64(chainTS), 0).UTC()

	keyDir := filepath.Join(t.TempDir(), "keys")
	dataDir := filepath.Join(t.TempDir(), "data")
	ksStore, _ := NewExternalDirKeyStore(keyDir)

	openBE := func() *EVMTreasuryBackend {
		be, err := NewEVMTreasuryBackend(EVMBackendConfig{
			RPCURL:           rpcURL,
			ContractAddr:     contractAddr.Hex(),
			ExpectedChainID:  LocalAnvilChainID,
			ExpectedCodeHash: codeHash,
			VVAKeyHex:        anvilVVAKeyHex,
			AdminKeyHex:      anvilAdminKeyHex,
			DeployBlock:      deployBlk,
			DataDir:          dataDir,
			KeyStore:         ksStore,
		})
		if err != nil {
			t.Fatalf("NewEVMTreasuryBackend: %v", err)
		}
		return be
	}

	// Subcase A: Crash right after pre-writing private key + PENDING manifest (before broadcast).
	beA := openBE()
	ksA, _ := blindvoucher.GenerateIssuerKeySet(25_000, now.Add(-time.Minute), now.Add(time.Hour))
	crashPre := errors.New("simulated crash after PENDING pre-write before broadcast")
	beA.beforeKeySetBroadcastHook = func() error { return crashPre }
	if err := beA.RegisterKeySet(ksA); !errors.Is(err, crashPre) {
		t.Fatalf("expected crashPre, got %v", err)
	}
	_ = beA.Close()

	// Restart -> ksA must be PENDING (NOT active), then ResumePendingKeySet registers THAT exact KeyID!
	beA2 := openBE()
	if len(beA2.PublicKeySets()) != 0 {
		t.Fatalf("unbroadcast PENDING keyset must not be active, got %+v", beA2.PublicKeySets())
	}
	pending := beA2.PendingKeySets()
	if len(pending) != 1 || pending[0].KeyID != ksA.Public.KeyID || pending[0].Status != KeySetManifestStatusPending {
		t.Fatalf("expected 1 PENDING keyset %s, got %+v", ksA.Public.KeyID, pending)
	}
	if err := beA2.ResumePendingKeySet(ksA.Public.KeyID); err != nil {
		t.Fatalf("ResumePendingKeySet(ksA): %v", err)
	}
	manifest, _ := ksStore.LoadKeySetManifest()
	if manifest[ksA.Public.KeyID].Status != KeySetManifestStatusRegistered {
		t.Fatalf("expected REGISTERED manifest after resume, got %+v", manifest[ksA.Public.KeyID])
	}
	_ = beA2.Close()

	// Subcase B: Crash AFTER Journal UNKNOWN persistence (before eth_sendRawTransaction),
	// then restart and resume -> MUST broadcast exact same RawSignedTransaction (same TxHash & Nonce)!
	beB := openBE()
	ksB, _ := blindvoucher.GenerateIssuerKeySet(35_000, now.Add(-time.Minute), now.Add(time.Hour))
	var prePersistHash string
	var prePersistNonce uint64
	crashJournal := errors.New("simulated crash after tx journal UNKNOWN persist before RPC broadcast")
	beB.Client().beforeBroadcastHook = func(rec *TxJournalRecord) error {
		prePersistHash = rec.TransactionHash
		prePersistNonce = rec.Nonce
		return crashJournal
	}
	if err := beB.RegisterKeySet(ksB); !errors.Is(err, crashJournal) {
		t.Fatalf("expected crashJournal, got %v", err)
	}
	_ = beB.Close()

	beB2 := openBE()
	if err := beB2.ResumePendingKeySet(ksB.Public.KeyID); err != nil {
		t.Fatalf("ResumePendingKeySet(ksB): %v", err)
	}
	jrecB, ok := beB2.Journal().Get("register-keyset:" + ksB.Public.KeyID)
	if !ok || jrecB.Status != TxStatusConfirmed || jrecB.TransactionHash != prePersistHash || jrecB.Nonce != prePersistNonce {
		t.Fatalf("expected exact same tx hash/nonce recovery: got %+v want hash=%s nonce=%d", jrecB, prePersistHash, prePersistNonce)
	}
	_ = beB2.Close()

	// Subcase C: Crash AFTER on-chain confirmation, BEFORE local manifest promotion to REGISTERED.
	beC := openBE()
	ksC, _ := blindvoucher.GenerateIssuerKeySet(45_000, now.Add(-time.Minute), now.Add(time.Hour))
	crashPost := errors.New("simulated crash after on-chain confirmation before MarkKeySetRegistered")
	beC.afterKeySetBroadcastHook = func() error { return crashPost }
	if err := beC.RegisterKeySet(ksC); !errors.Is(err, crashPost) {
		t.Fatalf("expected crashPost, got %v", err)
	}
	_ = beC.Close()

	// Restart -> startup recovery MUST verify on-chain PubKeyHash & auto-promote manifest to REGISTERED!
	beC2 := openBE()
	defer beC2.Close()
	repC := beC2.KeySetRecoveryReport()
	if len(repC.PromotedFromPending) != 1 || repC.PromotedFromPending[0] != ksC.Public.KeyID {
		t.Fatalf("expected ksC promoted from PENDING on restart, got %+v", repC)
	}
	manifestC, _ := ksStore.LoadKeySetManifest()
	if manifestC[ksC.Public.KeyID].Status != KeySetManifestStatusRegistered {
		t.Fatalf("expected ksC manifest status REGISTERED, got %+v", manifestC[ksC.Public.KeyID])
	}
}

// TestEVM3B_TxJournalUnknownRecoveryAndAdminDepositIdempotency exercises F5, F7, F8:
//   - Broadcast timeout AFTER node mines tx -> UNKNOWN -> restart & retry recovers exact tx (ZERO double credit!)
//   - Broadcast drop BEFORE node receives tx -> UNKNOWN -> retry rebroadcasts identical RawSignedTx (ZERO new nonce!)
//   - Same RequestID + same params -> idempotent; same RequestID + different params -> 409 conflict
//   - HTTP Admin vs User separation + required Idempotency-Key
//   - Confirmed deposit + balance RPC failure -> DepositBalanceLookupError (never silent 0!)
func TestEVM3B_TxJournalUnknownRecoveryAndAdminDepositIdempotency(t *testing.T) {
	anvilURL := startLocalAnvil(t)
	contractAddr, codeHash, deployBlk := deployTestTreasury(t, anvilURL, 60)
	proxy := newProgrammableRPCProxy(t, anvilURL)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	adminKey, _ := ParseEVMPrivateKeyHex(anvilAdminKeyHex)
	rawAnvilCli := NewEVMClient(anvilURL, 1)

	keyDir := filepath.Join(t.TempDir(), "keys")
	dataDir := filepath.Join(t.TempDir(), "data")
	ksStore, _ := NewExternalDirKeyStore(keyDir)

	openBE := func() *EVMTreasuryBackend {
		be, err := NewEVMTreasuryBackend(EVMBackendConfig{
			RPCURL:           proxy.server.URL,
			ContractAddr:     contractAddr.Hex(),
			ExpectedChainID:  LocalAnvilChainID,
			ExpectedCodeHash: codeHash,
			VVAKeyHex:        anvilVVAKeyHex,
			AdminKeyHex:      anvilAdminKeyHex,
			DeployBlock:      deployBlk,
			DataDir:          dataDir,
			TxTimeout:        5 * time.Second,
			InitialPollDelay: 20 * time.Millisecond,
			MaxPollDelay:     100 * time.Millisecond,
			KeyStore:         ksStore,
		})
		if err != nil {
			t.Fatalf("NewEVMTreasuryBackend: %v", err)
		}
		return be
	}

	// 1. Broadcast timeout AFTER Anvil mined depositCredit -> Journal stays UNKNOWN,
	//    restart + retry with same RequestID recovers exact tx with ZERO double-credit!
	be1 := openBE()
	startAdminNonce, _ := rawAnvilCli.LatestNonce(ctx, adminKey.Address())

	var minedButDropped atomic.Bool
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_sendRawTransaction" && !minedButDropped.Swap(true) {
			// Forward to Anvil so tx IS mined, then abruptly disconnect!
			_, _ = forward()
			return 0, nil
		}
		if minedButDropped.Load() && (method == "eth_getTransactionReceipt" || method == "eth_getTransactionByHash") {
			// Simulate node still unreachable during the immediate post-broadcast check.
			return http.StatusServiceUnavailable, []byte("rpc temporarily down")
		}
		return forward()
	})

	_, err := be1.DepositWithRequestID(ctx, "dep-mined-timeout-1", anvilAliceAddr, 50_000)
	var rpcVerErr *TxRPCVerificationError
	var toErr *TxTimeoutError
	if !errors.As(err, &rpcVerErr) || rpcVerErr.TxHash == "" {
		t.Fatalf("expected TxRPCVerificationError with preserved TxHash when post-broadcast receipt lookup returns 503, got %v", err)
	}
	rec1, ok := be1.Journal().Get("dep-mined-timeout-1")
	if !ok || rec1.Status != TxStatusUnknown || rec1.TransactionHash != rpcVerErr.TxHash {
		t.Fatalf("expected UNKNOWN journal record matching TxHash, got %+v", rec1)
	}
	// Verify journal file has 0600 permissions and contains NO private keys.
	fi, err := os.Stat(be1.Journal().Path())
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("journal file permissions want 0600, got %v err=%v", fi.Mode().Perm(), err)
	}
	jBytes, _ := os.ReadFile(be1.Journal().Path())
	if strings.Contains(strings.ToLower(string(jBytes)), strings.TrimPrefix(strings.ToLower(anvilAdminKeyHex), "0x")) {
		t.Fatal("CRITICAL: tx journal must NEVER persist plaintext private key!")
	}
	_ = be1.Close()

	// Restore RPC and restart fresh backend on same DataDir!
	proxy.SetHandler(nil)
	be2 := openBE()
	bal1, err := be2.DepositWithRequestID(ctx, "dep-mined-timeout-1", anvilAliceAddr, 50_000)
	if err != nil || bal1 != 50_000 {
		t.Fatalf("recovery of mined-timeout deposit failed: bal=%d err=%v", bal1, err)
	}
	// Assert on-chain balance is EXACTLY 50,000 (ZERO double-credit) and nonce advanced by 1!
	gotBal, err := be2.AccountBalanceChecked(ctx, anvilAliceAddr)
	if err != nil || gotBal != 50_000 {
		t.Fatalf("double-credit check failed: on-chain bal=%d err=%v", gotBal, err)
	}
	afterNonce1, _ := rawAnvilCli.LatestNonce(ctx, adminKey.Address())
	if afterNonce1 != startAdminNonce+1 {
		t.Fatalf("expected admin nonce %d, got %d (second tx must not have been sent!)", startAdminNonce+1, afterNonce1)
	}

	// 2. Broadcast dropped BEFORE reaching Anvil -> UNKNOWN -> retry rebroadcasts
	//    exact same RawSignedTransaction (same TxHash & Nonce, ZERO new nonce)!
	var droppedBeforeNode atomic.Bool
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_sendRawTransaction" && !droppedBeforeNode.Swap(true) {
			return http.StatusServiceUnavailable, []byte("dropped before mempool")
		}
		return forward()
	})
	_, err = be2.DepositWithRequestID(ctx, "dep-dropped-before-node-2", anvilAliceAddr, 30_000)
	if !errors.As(err, &toErr) {
		t.Fatalf("expected TxTimeoutError on dropped broadcast, got %v", err)
	}
	rec2Before, ok := be2.Journal().Get("dep-dropped-before-node-2")
	if !ok || rec2Before.Status != TxStatusUnknown {
		t.Fatalf("expected UNKNOWN journal record, got %+v", rec2Before)
	}

	proxy.SetHandler(nil)
	bal2, err := be2.DepositWithRequestID(ctx, "dep-dropped-before-node-2", anvilAliceAddr, 30_000)
	if err != nil || bal2 != 80_000 {
		t.Fatalf("rebroadcast recovery failed: bal=%d err=%v", bal2, err)
	}
	rec2After, _ := be2.Journal().Get("dep-dropped-before-node-2")
	if rec2After.Status != TxStatusConfirmed || rec2After.TransactionHash != rec2Before.TransactionHash || rec2After.Nonce != rec2Before.Nonce {
		t.Fatalf("rebroadcast created a different tx/nonce! before=%+v after=%+v", rec2Before, rec2After)
	}
	afterNonce2, _ := rawAnvilCli.LatestNonce(ctx, adminKey.Address())
	if afterNonce2 != startAdminNonce+2 {
		t.Fatalf("expected admin nonce %d, got %d", startAdminNonce+2, afterNonce2)
	}

	// 3. Same RequestID + same params -> idempotent; different amount/account -> ErrIdempotencyConflict!
	bal2Replay, err := be2.DepositWithRequestID(ctx, "dep-dropped-before-node-2", anvilAliceAddr, 30_000)
	if err != nil || bal2Replay != 80_000 {
		t.Fatalf("idempotent replay failed: bal=%d err=%v", bal2Replay, err)
	}
	if _, err := be2.DepositWithRequestID(ctx, "dep-dropped-before-node-2", anvilAliceAddr, 99_999); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict on different amount, got %v", err)
	}
	if _, err := be2.DepositWithRequestID(ctx, "dep-dropped-before-node-2", anvilRefundAddr, 30_000); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict on different account, got %v", err)
	}

	// 4. HTTP Admin/User auth separation & Idempotency-Key enforcement!
	ts := httptest.NewServer(HTTPHandlerWithBackend(be2, HTTPConfig{
		AdminAuthToken:  "adm-secret",
		UserAuthToken:   "usr-secret",
		RequireUserAuth: true,
	}))
	defer ts.Close()

	httpCli := NewHTTPClient(ts.URL)
	httpCli.AuthToken = "usr-secret"
	httpCli.AdminToken = "adm-secret"

	// User token calling /v1/credits/deposit on EVM -> 403!
	if _, err := httpCli.Deposit(ctx, anvilAliceAddr, 10_000); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for user token on EVM deposit, got %v", err)
	}
	// Admin token calling /v1/admin/credits/issue WITHOUT Idempotency-Key -> 400!
	if _, err := httpCli.AdminIssueCreditWithKey(ctx, "", anvilAliceAddr, 10_000); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("expected 400 for missing Idempotency-Key, got %v", err)
	}
	// Admin token WITH Idempotency-Key -> 200, exact replay -> 200, conflicting amount -> 409!
	if bal, err := httpCli.AdminIssueCreditWithKey(ctx, "http-idem-1", anvilAliceAddr, 10_000); err != nil || bal != 90_000 {
		t.Fatalf("AdminIssueCreditWithKey failed: bal=%d err=%v", bal, err)
	}
	if bal, err := httpCli.AdminIssueCreditWithKey(ctx, "http-idem-1", anvilAliceAddr, 10_000); err != nil || bal != 90_000 {
		t.Fatalf("AdminIssueCreditWithKey replay failed: bal=%d err=%v", bal, err)
	}
	if _, err := httpCli.AdminIssueCreditWithKey(ctx, "http-idem-1", anvilAliceAddr, 20_000); err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("expected 409 on conflicting payload for Idempotency-Key, got %v", err)
	}

	// 5. Confirmed deposit + post-tx balance query error MUST return DepositBalanceLookupError
	//    (distinguishable from deposit failure and NEVER silent 0!).
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_getTransactionReceipt" {
			code, raw := forward()
			var resp map[string]any
			if json.Unmarshal(raw, &resp) == nil {
				if res, ok := resp["result"].(map[string]any); ok && res != nil {
					res["logs"] = []any{} // force fallback AccountBalanceChecked path
					out, _ := json.Marshal(resp)
					return code, out
				}
			}
			return code, raw
		}
		if method == "eth_call" {
			return http.StatusServiceUnavailable, []byte("balance rpc down")
		}
		return forward()
	})
	_, err = be2.DepositWithRequestID(ctx, "dep-bal-lookup-fail-3", anvilAliceAddr, 5_000)
	var dblErr *DepositBalanceLookupError
	if !errors.As(err, &dblErr) || dblErr.TxHash == "" {
		t.Fatalf("expected DepositBalanceLookupError with TxHash, got %v", err)
	}
	// Also verify RelayBalanceChecked & AccountBalanceChecked NEVER silently return 0 on RPC errors!
	relayPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := be2.AccountBalanceChecked(ctx, anvilAliceAddr); err == nil {
		t.Fatal("AccountBalanceChecked swallowed RPC error")
	}
	if _, err := be2.RelayBalanceChecked(ctx, relayPub); err == nil {
		t.Fatal("RelayBalanceChecked swallowed RPC error")
	}

	proxy.SetHandler(nil)
	if bal, err := be2.AccountBalanceChecked(ctx, anvilAliceAddr); err != nil || bal != 95_000 {
		t.Fatalf("expected confirmed deposit balance 95000, got bal=%d err=%v", bal, err)
	}
	_ = be2.Close()
}

// TestEVM3B_ReorgBlockHashCheckSingleAndMultiConfirmationsAndRPCFaults exercises F4 & F10:
//   - Single-confirmation (confirmations=1) BlockHash mismatch detection
//   - Multi-confirmation (confirmations=2) BlockNumber error & BlockHash mismatch detection
//   - HTTP 429 & HTTP 503 exponential backoff recovery
//   - Deterministic Solidity revert is NEVER retried (exact 1 attempt)
func TestEVM3B_ReorgBlockHashCheckSingleAndMultiConfirmationsAndRPCFaults(t *testing.T) {
	anvilURL := startLocalAnvil(t)
	contractAddr, _, _ := deployTestTreasury(t, anvilURL, 60)
	proxy := newProgrammableRPCProxy(t, anvilURL)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	adminKey, _ := ParseEVMPrivateKeyHex(anvilAdminKeyHex)
	aliceAddr, _, _ := ParseCanonicalEVMAddress(anvilAliceAddr)

	// 1. Single-confirmation (confirmations=1) MUST still verify canonical BlockHash!
	var fakeHashRemaining atomic.Int32
	fakeHashRemaining.Store(2)
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_getBlockByNumber" && fakeHashRemaining.Add(-1) >= 0 {
			code, raw := forward()
			var resp map[string]any
			if json.Unmarshal(raw, &resp) == nil {
				if blk, ok := resp["result"].(map[string]any); ok && blk != nil {
					blk["hash"] = "0x" + strings.Repeat("de", 32) // simulated reorg hash mismatch!
					out, _ := json.Marshal(resp)
					return code, out
				}
			}
			return code, raw
		}
		return forward()
	})

	cli1 := NewEVMClient(proxy.server.URL, 1)
	cli1.SetExpectedChainID(LocalAnvilChainID)
	cli1.SetPollBackoff(15*time.Millisecond, 50*time.Millisecond)
	proxy.ResetCounts()

	data := abiEncodeCall("depositCredit(address,uint256)", abiWordAddress(aliceAddr), abiWordUint64(10_000))
	rcpt1, err := cli1.SendTx(ctx, adminKey, &contractAddr, data)
	if err != nil || rcpt1 == nil {
		t.Fatalf("1-conf tx after transient reorg hash mismatch failed: %v", err)
	}
	if proxy.Count("eth_getBlockByNumber") < 3 {
		t.Fatalf("expected >=3 eth_getBlockByNumber calls (2 mismatched + 1 canonical) for 1-conf check, got %d", proxy.Count("eth_getBlockByNumber"))
	}

	// 2. Multi-confirmation (confirmations=2): eth_blockNumber RPC error + reorg hash mismatch!
	var blkNumFails atomic.Int32
	blkNumFails.Store(1)
	var multiFakeHash atomic.Int32
	multiFakeHash.Store(1)
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_blockNumber" && blkNumFails.Add(-1) >= 0 {
			return http.StatusInternalServerError, []byte("blockNumber error")
		}
		if method == "eth_getBlockByNumber" && multiFakeHash.Add(-1) >= 0 {
			code, raw := forward()
			var resp map[string]any
			if json.Unmarshal(raw, &resp) == nil {
				if blk, ok := resp["result"].(map[string]any); ok && blk != nil {
					blk["hash"] = "0x" + strings.Repeat("ba", 32)
					out, _ := json.Marshal(resp)
					return code, out
				}
			}
			return code, raw
		}
		return forward()
	})

	cli2 := NewEVMClient(proxy.server.URL, 2)
	cli2.SetExpectedChainID(LocalAnvilChainID)
	cli2.SetPollBackoff(20*time.Millisecond, 60*time.Millisecond)

	// Mine an extra block shortly after broadcast so confirmations=2 becomes reachable!
	rawAnvil := NewEVMClient(anvilURL, 1)
	go func() {
		time.Sleep(120 * time.Millisecond)
		_, _ = rawAnvil.rpcCall(context.Background(), "evm_mine")
	}()
	rcpt2, err := cli2.SendTx(ctx, adminKey, &contractAddr, data)
	if err != nil || rcpt2 == nil {
		t.Fatalf("2-conf tx failed: %v", err)
	}

	// 3. Public RPC 429 & 503 retry with exponential backoff!
	var fail429 atomic.Int32
	fail429.Store(2)
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_blockNumber" && fail429.Add(-1) >= 0 {
			return http.StatusTooManyRequests, []byte("rate limit exceeded")
		}
		return forward()
	})
	cli1.rpcBaseBackoff = 10 * time.Millisecond
	proxy.ResetCounts()
	if _, err := cli1.BlockNumber(ctx); err != nil {
		t.Fatalf("expected 429 backoff retry to succeed, got %v", err)
	}
	if proxy.Count("eth_blockNumber") != 3 {
		t.Fatalf("expected 3 attempts (2x 429 + 1 success), got %d", proxy.Count("eth_blockNumber"))
	}

	var fail503 atomic.Int32
	fail503.Store(2)
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_blockNumber" && fail503.Add(-1) >= 0 {
			return http.StatusServiceUnavailable, []byte("backend overloaded")
		}
		return forward()
	})
	proxy.ResetCounts()
	if _, err := cli1.BlockNumber(ctx); err != nil {
		t.Fatalf("expected 503 backoff retry to succeed, got %v", err)
	}
	if proxy.Count("eth_blockNumber") != 3 {
		t.Fatalf("expected 3 attempts (2x 503 + 1 success), got %d", proxy.Count("eth_blockNumber"))
	}

	// 4. Deterministic Solidity revert MUST NOT be retried (exact 1 attempt)!
	proxy.SetHandler(nil)
	proxy.ResetCounts()
	zeroAmtData := abiEncodeCall("depositCredit(address,uint256)", abiWordAddress(aliceAddr), abiWordUint64(0))
	_, err = cli1.SendTx(ctx, adminKey, &contractAddr, zeroAmtData)
	var revErr *SolidityRevertError
	if !errors.As(err, &revErr) {
		t.Fatalf("expected SolidityRevertError on ZeroAmount(), got %v", err)
	}
	if proxy.Count("eth_estimateGas") != 1 {
		t.Fatalf("deterministic Solidity revert MUST NOT be retried; eth_estimateGas called %d times", proxy.Count("eth_estimateGas"))
	}
}

// TestEVM3B_StrictPublicChainGuardsAndDeploymentManifest exercises F3 & F9
// simulating Base Sepolia (Chain ID 84532) over a proxy in front of live Anvil.
func TestEVM3B_StrictPublicChainGuardsAndDeploymentManifest(t *testing.T) {
	anvilURL := startLocalAnvil(t)
	contractAddr, codeHash, deployBlk := deployTestTreasury(t, anvilURL, 60)
	proxy := newProgrammableRPCProxy(t, anvilURL)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	adminKey, _ := ParseEVMPrivateKeyHex(anvilAdminKeyHex)
	vvaKey, _ := ParseEVMPrivateKeyHex(anvilVVAKeyHex)

	// Override eth_chainId to 84532 (0x14a34 = Base Sepolia).
	var tamperScope atomic.Bool
	scopeSelHex := "0x" + hex.EncodeToString(abiEncodeCall("SCOPE()"))
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_chainId" {
			return http.StatusOK, []byte(`{"jsonrpc":"2.0","id":1,"result":"0x14a34"}`)
		}
		if tamperScope.Load() && method == "eth_call" && len(params) > 0 && strings.Contains(strings.ToLower(string(params[0])), scopeSelHex) {
			// Return ABI-encoded string "wrong-scope"
			wrong := make([]byte, 96)
			wrong[31] = 32
			wrong[63] = 11
			copy(wrong[64:], "wrong-scope")
			return http.StatusOK, []byte(`{"jsonrpc":"2.0","id":1,"result":"0x` + hex.EncodeToString(wrong) + `"}`)
		}
		return forward()
	})

	// 1. Base Sepolia with ExpectedChainID=0 -> MUST fail!
	if _, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:           proxy.server.URL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  0,
		ExpectedCodeHash: codeHash,
		VVAKeyHex:        anvilVVAKeyHex,
	}); err == nil {
		t.Fatal("expected failure when ExpectedChainID=0 on non-local chain 84532")
	}

	// 2. Base Sepolia with empty ExpectedCodeHash -> MUST fail!
	if _, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:           proxy.server.URL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  BaseSepoliaChainID,
		ExpectedCodeHash: "",
		VVAKeyHex:        anvilVVAKeyHex,
	}); err == nil {
		t.Fatal("expected failure when ExpectedCodeHash is empty on Base Sepolia 84532")
	}

	// 3. Tampered SCOPE() -> MUST fail!
	tamperScope.Store(true)
	if _, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:            proxy.server.URL,
		ContractAddr:      contractAddr.Hex(),
		ExpectedChainID:   BaseSepoliaChainID,
		ExpectedCodeHash:  codeHash,
		ExpectedAdminAddr: adminKey.AddressHex(),
		VVAKeyHex:         anvilVVAKeyHex,
	}); err == nil || !strings.Contains(err.Error(), "SCOPE") {
		t.Fatalf("expected SCOPE mismatch rejection, got %v", err)
	}
	tamperScope.Store(false)

	// 4. Wrong ExpectedAdminAddr -> MUST fail (even without AdminKeyHex)!
	if _, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:            proxy.server.URL,
		ContractAddr:      contractAddr.Hex(),
		ExpectedChainID:   BaseSepoliaChainID,
		ExpectedCodeHash:  codeHash,
		ExpectedAdminAddr: anvilAliceAddr,
		VVAKeyHex:         anvilVVAKeyHex,
	}); err == nil || !strings.Contains(err.Error(), "admin") {
		t.Fatalf("expected ExpectedAdminAddr mismatch rejection, got %v", err)
	}

	// 5. Valid Base Sepolia strict config -> SUCCEEDS!
	be, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:            proxy.server.URL,
		ContractAddr:      contractAddr.Hex(),
		ExpectedChainID:   BaseSepoliaChainID,
		ExpectedCodeHash:  codeHash,
		ExpectedAdminAddr: adminKey.AddressHex(),
		VVAKeyHex:         anvilVVAKeyHex,
		DeployBlock:       deployBlk,
	})
	if err != nil {
		t.Fatalf("valid Base Sepolia strict config failed: %v", err)
	}
	defer be.Close()

	// 6. Deployment manifest save/load/live verification!
	deployHash, _ := be.Client().BlockHashByNumber(ctx, deployBlk)
	manifestPath := filepath.Join(t.TempDir(), "base-sepolia-manifest.json")
	m := &EVMDeploymentManifest{
		ChainID:            BaseSepoliaChainID,
		ContractAddress:    contractAddr.Hex(),
		RuntimeCodeHash:    codeHash,
		Scope:              ExpectedTreasuryScope,
		SolcVersion:        "0.8.24",
		Optimizer:          true,
		OptimizerRuns:      200,
		Admin:              adminKey.AddressHex(),
		VVA:                vvaKey.AddressHex(),
		Deployer:           adminKey.AddressHex(),
		DeployBlock:        deployBlk,
		DeployBlockHash:    deployHash,
		Confirmations:      2,
		SettlementGraceSec: 60,
		DeployedAt:         time.Now().UTC().Format(time.RFC3339),
	}
	if err := SaveEVMDeploymentManifest(manifestPath, m); err != nil {
		t.Fatalf("SaveEVMDeploymentManifest: %v", err)
	}
	loaded, err := LoadEVMDeploymentManifest(manifestPath)
	if err != nil {
		t.Fatalf("LoadEVMDeploymentManifest: %v", err)
	}
	if err := VerifyDeploymentManifest(ctx, be.Client(), loaded); err != nil {
		t.Fatalf("VerifyDeploymentManifest: %v", err)
	}
	// Tampering RuntimeCodeHash in manifest must fail VerifyDeploymentManifest!
	loaded.RuntimeCodeHash = "0x" + strings.Repeat("11", 32)
	if err := VerifyDeploymentManifest(ctx, be.Client(), loaded); err == nil {
		t.Fatal("expected VerifyDeploymentManifest to reject tampered code hash")
	}
}

// TestEVM3B_SingleWriterVVAProcessLockContention exercises F6:
// two instances targeting the same DataDir + VVA account MUST mutually exclude
// via OS advisory flock; closing the first immediately unlocks the second.
func TestEVM3B_SingleWriterVVAProcessLockContention(t *testing.T) {
	rpcURL := startLocalAnvil(t)
	contractAddr, codeHash, deployBlk := deployTestTreasury(t, rpcURL, 60)

	dataDir := filepath.Join(t.TempDir(), "vva-data")
	cfg := EVMBackendConfig{
		RPCURL:           rpcURL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  LocalAnvilChainID,
		ExpectedCodeHash: codeHash,
		VVAKeyHex:        anvilVVAKeyHex,
		DeployBlock:      deployBlk,
		DataDir:          dataDir,
	}

	be1, err := NewEVMTreasuryBackend(cfg)
	if err != nil {
		t.Fatalf("first backend failed: %v", err)
	}

	// Second concurrent backend on same VVA account MUST fail with ErrWriterLockHeld!
	if _, err := NewEVMTreasuryBackend(cfg); !errors.Is(err, ErrWriterLockHeld) {
		t.Fatalf("expected ErrWriterLockHeld for competing VVA writer, got %v", err)
	}

	// Release first lock -> third backend MUST succeed!
	if err := be1.Close(); err != nil {
		t.Fatalf("be1.Close: %v", err)
	}
	be3, err := NewEVMTreasuryBackend(cfg)
	if err != nil {
		t.Fatalf("expected third backend to acquire lock after be1.Close, got %v", err)
	}
	_ = be3.Close()
}

// TestEVM3B_JournalRedeemUnknownRecoveryAndFullConservation verifies that even
// VVA's RedeemVoucherForGrant recovers cleanly from an UNKNOWN pre-broadcast
// crash via the Journal using the exact original RawSignedTransaction & GrantID,
// followed by Settle + Replay + Conflict + Refund + Conservation!
func TestEVM3B_JournalRedeemUnknownRecoveryAndFullConservation(t *testing.T) {
	rpcURL := startLocalAnvil(t)
	contractAddr, codeHash, deployBlk := deployTestTreasury(t, rpcURL, 30)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	aliceKey, _ := ParseEVMPrivateKeyHex(anvilAliceKeyHex)
	vvaKey, _ := ParseEVMPrivateKeyHex(anvilVVAKeyHex)
	rawCli := NewEVMClient(rpcURL, 1)

	keyDir := filepath.Join(t.TempDir(), "keys")
	dataDir := filepath.Join(t.TempDir(), "data")
	ksStore, _ := NewExternalDirKeyStore(keyDir)

	openBE := func() *EVMTreasuryBackend {
		be, err := NewEVMTreasuryBackend(EVMBackendConfig{
			RPCURL:           rpcURL,
			ContractAddr:     contractAddr.Hex(),
			ExpectedChainID:  LocalAnvilChainID,
			ExpectedCodeHash: codeHash,
			VVAKeyHex:        anvilVVAKeyHex,
			AdminKeyHex:      anvilAdminKeyHex,
			DeployBlock:      deployBlk,
			DataDir:          dataDir,
			KeyStore:         ksStore,
		})
		if err != nil {
			t.Fatalf("NewEVMTreasuryBackend: %v", err)
		}
		return be
	}

	be1 := openBE()
	chainTS, _ := rawCli.BlockTimestamp(ctx)
	now := time.Unix(int64(chainTS), 0).UTC()

	ks, _ := blindvoucher.GenerateIssuerKeySet(30_000, now.Add(-time.Minute), now.Add(time.Hour))
	if err := be1.RegisterKeySet(ks); err != nil {
		t.Fatal(err)
	}
	if _, err := be1.DepositWithRequestID(ctx, "dep-redeem-test", anvilAliceAddr, 30_000); err != nil {
		t.Fatal(err)
	}
	bj, _ := blindvoucher.PrepareVoucherBatch(&ks.Public, anvilAliceAddr, 1)
	if _, err := be1.BuyVoucherBatchOnChain(ctx, aliceKey, bj.KeyID, bj.Count, bj.BatchID, bj.Commitment); err != nil {
		t.Fatal(err)
	}
	leaves, _ := bj.LeafHashesBytes()
	sig, err := be1.MintBatchItem(ctx, anvilAliceAddr, bj.BatchID, leaves, 0, bj.Items[0].BlindedMsg)
	if err != nil {
		t.Fatal(err)
	}
	we, err := bj.FinalizeItem(&ks.Public, 0, sig, now)
	if err != nil {
		t.Fatal(err)
	}

	relayPub, relayPriv, _ := ed25519.GenerateKey(rand.Reader)
	peerPub, peerPriv, _ := ed25519.GenerateKey(rand.Reader)
	cid := hex.EncodeToString(bytes.Repeat([]byte{0x77}, 16))
	rPriv, _ := we.PrivateKey()
	auth, _ := blindvoucher.SignRedeemAuthorization(we.Voucher, rPriv, 1, onionmeter.DirectionForward, relayPub, peerPub, 10_000, 3, now.Add(2*time.Minute))

	// Crash RIGHT AFTER Journal persists UNKNOWN for redeemGrant (before RPC broadcast)!
	var savedRedeemHash string
	var savedRedeemNonce uint64
	crashRedeem := errors.New("crash after redeem UNKNOWN journal persist")
	be1.Client().beforeBroadcastHook = func(rec *TxJournalRecord) error {
		savedRedeemHash = rec.TransactionHash
		savedRedeemNonce = rec.Nonce
		return crashRedeem
	}
	if _, err := be1.RedeemVoucherForGrant(we.Voucher, auth, cid, now); !errors.Is(err, crashRedeem) {
		t.Fatalf("expected crashRedeem, got %v", err)
	}
	_ = be1.Close()

	// Restart into brand-new backend and retry RedeemVoucherForGrant -> must recover
	// exact original RawSignedTransaction (same TxHash & Nonce) and reconstruct exact LinkGrant!
	be2 := openBE()
	defer be2.Close()
	grant, err := be2.RedeemVoucherForGrant(we.Voucher, auth, cid, now)
	if err != nil {
		t.Fatalf("RedeemVoucherForGrant recovery failed: %v", err)
	}
	jrec, ok := be2.Journal().Get("redeem:" + strings.ToLower(we.Voucher.Nullifier))
	if !ok || jrec.Status != TxStatusConfirmed || jrec.TransactionHash != savedRedeemHash || jrec.Nonce != savedRedeemNonce {
		t.Fatalf("redeem journal mismatch: got %+v want hash=%s nonce=%d", jrec, savedRedeemHash, savedRedeemNonce)
	}
	vvaNonceAfterRedeem, _ := rawCli.LatestNonce(ctx, vvaKey.Address())
	if vvaNonceAfterRedeem != savedRedeemNonce+1 {
		t.Fatalf("expected VVA nonce %d after single redeem, got %d", savedRedeemNonce+1, vvaNonceAfterRedeem)
	}

	// Settle -> exact replay -> conflicting receipt -> warp -> refund -> conservation!
	sm, _ := onionmeter.NewSenderMeterForGrant(grant, onionmeter.CreditWindowConfig{MinWindowBytes: 64 << 10, MaxWindowBytes: 64 << 10}, relayPriv)
	rm, _ := onionmeter.NewReceiverMeterForGrant(grant, 2000, peerPriv)
	resv, _ := sm.TryReserve(2000)
	_ = sm.MarkSent(resv)
	ack, _ := rm.RecordReceived(2000)
	rcpt, _ := sm.AcceptReceiverAck(ack)

	sres, err := be2.SettleReceipt(rcpt, now)
	if err != nil || sres.DeltaAmount != 6_000 || sres.Idempotent {
		t.Fatalf("SettleReceipt failed: res=%+v err=%v", sres, err)
	}
	sresRep, err := be2.SettleReceipt(rcpt, now)
	if err != nil || !sresRep.Idempotent || sresRep.DeltaAmount != 0 {
		t.Fatalf("SettleReceipt exact replay failed: res=%+v err=%v", sresRep, err)
	}
	// Conflicting receipt at same seq -> must fail!
	conflictRcpt := rcpt.Clone()
	conflictRcpt.CumBytes += 100
	conflictRcpt.ReceiverSig = nil
	conflictRcpt.SenderSig = nil
	_ = conflictRcpt.SignReceiver(peerPriv)
	_ = conflictRcpt.CountersignSender(relayPriv)
	if _, err := be2.SettleReceipt(conflictRcpt, now); err == nil {
		t.Fatal("expected conflicting receipt at same seq to be rejected")
	}

	anvilWarpAndMine(t, rawCli, 160)
	rfAuth, _ := blindvoucher.SignRefundAuthorization(grant.GrantHash, anvilRefundAddr, rPriv)
	rfRes, err := be2.ClaimGrantRefund(grant.GrantHash, rfAuth, now)
	if err != nil || rfRes.Amount != 24_000 {
		t.Fatalf("ClaimGrantRefund failed: res=%+v err=%v", rfRes, err)
	}
	cons := assertEVMConserved(t, be2)
	if cons.TotalDeposited != 30_000 || cons.RelayBalanceTotal != 6_000 || cons.AccountsTotal != 24_000 || cons.GrantLockedTotal != 0 {
		t.Fatalf("unexpected final conservation: %+v", cons)
	}
}

// TestEVM3B_JournalRevertedStateAndKeySetScanReorgFallback verifies:
//   - A mined transaction with receipt status=0 transitions Journal to REVERTED
//     and retrying the same RequestID returns TxRevertedError without a new nonce.
//   - When a persisted KeySet scan checkpoint's block hash no longer matches the
//     chain (reorg), startup invalidates the checkpoint and rescans from DeployBlock.
func TestEVM3B_JournalRevertedStateAndKeySetScanReorgFallback(t *testing.T) {
	anvilURL := startLocalAnvil(t)
	contractAddr, codeHash, deployBlk := deployTestTreasury(t, anvilURL, 60)
	proxy := newProgrammableRPCProxy(t, anvilURL)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	adminKey, _ := ParseEVMPrivateKeyHex(anvilAdminKeyHex)
	aliceAddr, _, _ := ParseCanonicalEVMAddress(anvilAliceAddr)

	keyDir := filepath.Join(t.TempDir(), "keys")
	dataDir := filepath.Join(t.TempDir(), "data")
	ksStore, _ := NewExternalDirKeyStore(keyDir)

	// 1. Verify REVERTED (status=0) journal transition & no-new-nonce retry behavior.
	jPath := filepath.Join(t.TempDir(), "revert-journal.json")
	j, err := OpenTxJournal(jPath)
	if err != nil {
		t.Fatal(err)
	}
	cli := NewEVMClient(proxy.server.URL, 1)
	cli.SetExpectedChainID(LocalAnvilChainID)
	cli.SetJournal(j)
	cli.SetPollBackoff(15*time.Millisecond, 50*time.Millisecond)

	// Simulate an on-chain mined receipt with status == 0x0 (e.g. race/out-of-gas revert after inclusion).
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_getTransactionReceipt" {
			code, raw := forward()
			var resp map[string]any
			if json.Unmarshal(raw, &resp) == nil {
				if res, ok := resp["result"].(map[string]any); ok && res != nil {
					res["status"] = "0x0"
					out, _ := json.Marshal(resp)
					return code, out
				}
			}
			return code, raw
		}
		return forward()
	})
	data := abiEncodeCall("depositCredit(address,uint256)", abiWordAddress(aliceAddr), abiWordUint64(1000))
	pHash := ComputeTxPayloadHash("Deposit", LocalAnvilChainID, contractAddr, adminKey.Address(), aliceAddr.Hex(), "1000")
	_, rec, err := cli.SendManagedTx(ctx, ManagedTxRequest{
		RequestID:     "revert-req-1",
		OperationType: "Deposit",
		PayloadHash:   pHash,
		Signer:        adminKey,
		To:            &contractAddr,
		Data:          data,
	})
	var revErr *TxRevertedError
	if !errors.As(err, &revErr) || rec == nil || rec.Status != TxStatusReverted || rec.ReceiptStatus == nil || *rec.ReceiptStatus != 0 {
		t.Fatalf("expected REVERTED journal state, got rec=%+v err=%v", rec, err)
	}
	// Retrying the same RequestID MUST return TxRevertedError without broadcasting another tx!
	proxy.ResetCounts()
	_, _, err2 := cli.SendManagedTx(ctx, ManagedTxRequest{
		RequestID:     "revert-req-1",
		OperationType: "Deposit",
		PayloadHash:   pHash,
		Signer:        adminKey,
		To:            &contractAddr,
		Data:          data,
	})
	if !errors.As(err2, &revErr) {
		t.Fatalf("expected TxRevertedError on retry of REVERTED request, got %v", err2)
	}
	if proxy.Count("eth_sendRawTransaction") != 0 {
		t.Fatalf("retrying REVERTED request must NOT broadcast a new tx; count=%d", proxy.Count("eth_sendRawTransaction"))
	}

	// 2. Verify KeySet scan checkpoint reorg invalidation triggers full rescan from DeployBlock.
	proxy.SetHandler(nil)
	be1, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:           proxy.server.URL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  LocalAnvilChainID,
		ExpectedCodeHash: codeHash,
		VVAKeyHex:        anvilVVAKeyHex,
		AdminKeyHex:      anvilAdminKeyHex,
		DeployBlock:      deployBlk,
		LogChunkSize:     2,
		DataDir:          dataDir,
		KeyStore:         ksStore,
	})
	if err != nil {
		t.Fatal(err)
	}
	chainTS, _ := cli.BlockTimestamp(ctx)
	now := time.Unix(int64(chainTS), 0).UTC()
	ks, _ := blindvoucher.GenerateIssuerKeySet(10_000, now.Add(-time.Minute), now.Add(time.Hour))
	if err := be1.RegisterKeySet(ks); err != nil {
		t.Fatal(err)
	}
	_ = be1.Close()

	// Seed checkpoint cleanly via restart #1.
	be2, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:           proxy.server.URL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  LocalAnvilChainID,
		ExpectedCodeHash: codeHash,
		VVAKeyHex:        anvilVVAKeyHex,
		DeployBlock:      deployBlk,
		LogChunkSize:     2,
		DataDir:          dataDir,
		KeyStore:         ksStore,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = be2.Close()

	// Tamper the saved checkpoint's block hash (simulating reorg at checkpoint block).
	cpPath := filepath.Join(dataDir, "keyset-scan-checkpoint.json")
	rawCP, err := os.ReadFile(cpPath)
	if err != nil {
		t.Fatal(err)
	}
	var cp KeySetScanCheckpoint
	if err := json.Unmarshal(rawCP, &cp); err != nil {
		t.Fatal(err)
	}
	cp.ScannedToHash = "0x" + strings.Repeat("ff", 32)
	cp.DiscoveredKeyIDs = nil // ensure rescan must rediscover ks from logs!
	updatedCP, _ := json.MarshalIndent(&cp, "", "  ")
	if err := os.WriteFile(cpPath, updatedCP, 0o600); err != nil {
		t.Fatal(err)
	}

	be3, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:           proxy.server.URL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  LocalAnvilChainID,
		ExpectedCodeHash: codeHash,
		VVAKeyHex:        anvilVVAKeyHex,
		DeployBlock:      deployBlk,
		LogChunkSize:     2,
		DataDir:          dataDir,
		KeyStore:         ksStore,
	})
	if err != nil {
		t.Fatalf("restart after checkpoint reorg failed: %v", err)
	}
	defer be3.Close()
	rep3 := be3.KeySetRecoveryReport()
	if rep3.ChunkCount == 0 || rep3.ScannedFromBlock != deployBlk {
		t.Fatalf("expected full rescan from deployBlk=%d after checkpoint hash mismatch, got %+v", deployBlk, rep3)
	}
}

// TestEVM3B_P1_KeySetScanConsistentSnapshotRetryUnstableAndDegradedCheckpoint
// verifies all P1 requirements:
//   - Mid-scan block hash change between chunks discards partial/stale results and retries
//   - Removed=true logs are never counted into KeySet inventory
//   - Persistent block hash instability across maxAttempts fails startup (never Ready)
//   - Checkpoint persistence failure is explicitly surfaced as degraded (never silent success)
func TestEVM3B_P1_KeySetScanConsistentSnapshotRetryUnstableAndDegradedCheckpoint(t *testing.T) {
	anvilURL := startLocalAnvil(t)
	contractAddr, codeHash, deployBlk := deployTestTreasury(t, anvilURL, 60)
	proxy := newProgrammableRPCProxy(t, anvilURL)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rawCli := NewEVMClient(anvilURL, 1)
	chainTS, _ := rawCli.BlockTimestamp(ctx)
	now := time.Unix(int64(chainTS), 0).UTC()

	keyDir := filepath.Join(t.TempDir(), "keys")
	dataDir := filepath.Join(t.TempDir(), "data")
	ksStore, _ := NewExternalDirKeyStore(keyDir)

	// Register 2 KeySets across separate blocks so LogChunkSize=1 spans >= 2 chunks.
	beSeed, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:           anvilURL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  LocalAnvilChainID,
		ExpectedCodeHash: codeHash,
		VVAKeyHex:        anvilVVAKeyHex,
		AdminKeyHex:      anvilAdminKeyHex,
		DeployBlock:      deployBlk,
		KeyStore:         ksStore,
	})
	if err != nil {
		t.Fatal(err)
	}
	ks1, _ := blindvoucher.GenerateIssuerKeySet(10_000, now.Add(-time.Minute), now.Add(time.Hour))
	ks2, _ := blindvoucher.GenerateIssuerKeySet(20_000, now.Add(-time.Minute), now.Add(time.Hour))
	if err := beSeed.RegisterKeySet(ks1); err != nil {
		t.Fatal(err)
	}
	if err := beSeed.RegisterKeySet(ks2); err != nil {
		t.Fatal(err)
	}
	_ = beSeed.Close()

	// 1. Mid-scan reorg: during attempt 1, inject a fake stale KeySet log in chunk 1
	//    AND mutate snapshotTip's hash on the post-scan eth_getBlockByNumber check.
	//    Also inject a Removed=true log on attempt 2 to ensure Removed logs are ignored.
	//    Attempt 1 results MUST be discarded, attempt 2 MUST succeed cleanly!
	fakeStaleTopic := "0x" + strings.Repeat("aa", 16) + strings.Repeat("00", 16)
	fakeRemovedTopic := "0x" + strings.Repeat("bb", 16) + strings.Repeat("00", 16)
	keySetTopic0 := "0x" + hex.EncodeToString(topicKeySetRegistered[:])

	var blockByNumCalls atomic.Int32
	var getLogsCalls atomic.Int32
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_getLogs" {
			n := getLogsCalls.Add(1)
			code, raw := forward()
			if n == 1 || n == 4 {
				// n==1: attempt 1 chunk 1 -> inject fake stale KeyID (must be discarded when post-scan hash mismatches)
				// n==4: attempt 2 chunk -> inject Removed=true log (must be ignored even on consistent chain)
				var resp map[string]any
				if json.Unmarshal(raw, &resp) == nil {
					logs, _ := resp["result"].([]any)
					var filter struct {
						FromBlock string `json:"fromBlock"`
					}
					if len(params) > 0 {
						_ = json.Unmarshal(params[0], &filter)
					}
					injected := map[string]any{
						"address":     contractAddr.Hex(),
						"topics":      []string{keySetTopic0, fakeStaleTopic},
						"data":        "0x",
						"blockNumber": filter.FromBlock,
						"removed":     false,
					}
					if n == 4 {
						injected["topics"] = []string{keySetTopic0, fakeRemovedTopic}
						injected["removed"] = true
					}
					resp["result"] = append(logs, injected)
					out, _ := json.Marshal(resp)
					return code, out
				}
			}
			return code, raw
		}
		if method == "eth_getBlockByNumber" {
			n := blockByNumCalls.Add(1)
			code, raw := forward()
			// Call 1 = attempt 1 snapshotHashBefore; Call 2 = attempt 1 snapshotHashAfter -> mutate to simulate reorg!
			if n == 2 {
				var resp map[string]any
				if json.Unmarshal(raw, &resp) == nil {
					if blk, ok := resp["result"].(map[string]any); ok && blk != nil {
						blk["hash"] = "0x" + strings.Repeat("99", 32)
						out, _ := json.Marshal(resp)
						return code, out
					}
				}
			}
			return code, raw
		}
		return forward()
	})

	be1, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:                proxy.server.URL,
		ContractAddr:          contractAddr.Hex(),
		ExpectedChainID:       LocalAnvilChainID,
		ExpectedCodeHash:      codeHash,
		VVAKeyHex:             anvilVVAKeyHex,
		DeployBlock:           deployBlk,
		LogChunkSize:          1,
		KeySetScanMaxAttempts: 3,
		DataDir:               dataDir,
		KeyStore:              ksStore,
	})
	if err != nil {
		t.Fatalf("expected scan to discard attempt 1 and succeed on attempt 2, got %v", err)
	}
	rep1 := be1.KeySetRecoveryReport()
	if rep1.ScanAttempts != 2 {
		t.Fatalf("expected ScanAttempts=2 after mid-scan reorg retry, got %+v", rep1)
	}
	if !rep1.CheckpointPersisted || rep1.CheckpointDegraded {
		t.Fatalf("expected checkpoint persisted cleanly, got %+v", rep1)
	}
	if len(rep1.RecoveredActive) != 2 || len(rep1.MissingActive) != 0 {
		t.Fatalf("stale/removed key leaked into recovery report: %+v", rep1)
	}
	_ = be1.Close()

	// 2. Persistent chain-view instability across all attempts -> MUST fail startup with ErrKeySetScanUnstable!
	unstableDataDir := filepath.Join(t.TempDir(), "unstable-data")
	var unstableBlockCalls atomic.Int32
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_getBlockByNumber" {
			n := unstableBlockCalls.Add(1)
			code, raw := forward()
			// Every even call is snapshotHashAfter -> always return a different hash!
			if n%2 == 0 {
				var resp map[string]any
				if json.Unmarshal(raw, &resp) == nil {
					if blk, ok := resp["result"].(map[string]any); ok && blk != nil {
						blk["hash"] = "0x" + strings.Repeat("77", 32)
						out, _ := json.Marshal(resp)
						return code, out
					}
				}
			}
			return code, raw
		}
		return forward()
	})
	if _, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:                proxy.server.URL,
		ContractAddr:          contractAddr.Hex(),
		ExpectedChainID:       LocalAnvilChainID,
		ExpectedCodeHash:      codeHash,
		VVAKeyHex:             anvilVVAKeyHex,
		DeployBlock:           deployBlk,
		LogChunkSize:          1,
		KeySetScanMaxAttempts: 3,
		DataDir:               unstableDataDir,
		KeyStore:              ksStore,
	}); !errors.Is(err, ErrKeySetScanUnstable) {
		t.Fatalf("expected ErrKeySetScanUnstable when chain view changes on every attempt, got %v", err)
	}

	// 3. Checkpoint persistence failure MUST NOT silently look successful -> report CheckpointDegraded!
	proxy.SetHandler(nil)
	degradedDataDir := filepath.Join(t.TempDir(), "degraded-data")
	if err := os.MkdirAll(filepath.Join(degradedDataDir, "keyset-scan-checkpoint.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	beDeg, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:           proxy.server.URL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  LocalAnvilChainID,
		ExpectedCodeHash: codeHash,
		VVAKeyHex:        anvilVVAKeyHex,
		DeployBlock:      deployBlk,
		LogChunkSize:     1,
		DataDir:          degradedDataDir,
		KeyStore:         ksStore,
	})
	if err != nil {
		t.Fatalf("degraded checkpoint should still finish verified scan, got %v", err)
	}
	repDeg := beDeg.KeySetRecoveryReport()
	if repDeg.CheckpointPersisted || !repDeg.CheckpointDegraded || repDeg.CheckpointError == "" {
		t.Fatalf("expected explicit CheckpointDegraded state when checkpoint save fails, got %+v", repDeg)
	}
	_ = beDeg.Close()

	// Remove blocking directory -> next startup rescans cleanly and persists checkpoint!
	_ = os.Remove(filepath.Join(degradedDataDir, "keyset-scan-checkpoint.json"))
	beClean, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:           proxy.server.URL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  LocalAnvilChainID,
		ExpectedCodeHash: codeHash,
		VVAKeyHex:        anvilVVAKeyHex,
		DeployBlock:      deployBlk,
		LogChunkSize:     1,
		DataDir:          degradedDataDir,
		KeyStore:         ksStore,
	})
	if err != nil {
		t.Fatalf("restart after clearing checkpoint block failed: %v", err)
	}
	defer beClean.Close()
	repClean := beClean.KeySetRecoveryReport()
	if !repClean.CheckpointPersisted || repClean.CheckpointDegraded || repClean.ChunkCount == 0 {
		t.Fatalf("expected rescan and clean checkpoint persist, got %+v", repClean)
	}
}

// TestEVM3B_P2_ConfirmedJournalReceiptReverification verifies all P2 requirements:
//   - Existing CONFIRMED record with valid canonical receipt returns success
//   - Receipt RPC error returns explicit TxRPCVerificationError (never nil error)
//   - Missing (null) receipt demotes CONFIRMED -> UNKNOWN and recovers exact original RawSignedTx (no new nonce)
//   - Mismatched BlockHash demotes CONFIRMED -> BROADCAST and waits/re-verifies original TxHash (no new nonce)
//   - Insufficient confirmations demotes CONFIRMED -> BROADCAST and does not falsely return confirmed
func TestEVM3B_P2_ConfirmedJournalReceiptReverification(t *testing.T) {
	anvilURL := startLocalAnvil(t)
	contractAddr, codeHash, deployBlk := deployTestTreasury(t, anvilURL, 60)
	proxy := newProgrammableRPCProxy(t, anvilURL)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	adminKey, _ := ParseEVMPrivateKeyHex(anvilAdminKeyHex)
	rawCli := NewEVMClient(anvilURL, 1)

	keyDir := filepath.Join(t.TempDir(), "keys")
	dataDir := filepath.Join(t.TempDir(), "data")
	ksStore, _ := NewExternalDirKeyStore(keyDir)

	be, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:           proxy.server.URL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  LocalAnvilChainID,
		ExpectedCodeHash: codeHash,
		VVAKeyHex:        anvilVVAKeyHex,
		AdminKeyHex:      anvilAdminKeyHex,
		DeployBlock:      deployBlk,
		DataDir:          dataDir,
		Confirmations:    1,
		TxTimeout:        5 * time.Second,
		InitialPollDelay: 15 * time.Millisecond,
		MaxPollDelay:     50 * time.Millisecond,
		KeyStore:         ksStore,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	// Seed a genuine CONFIRMED deposit in the journal.
	bal, err := be.DepositWithRequestID(ctx, "p2-dep-1", anvilAliceAddr, 50_000)
	if err != nil || bal != 50_000 {
		t.Fatalf("initial deposit failed: bal=%d err=%v", bal, err)
	}
	origRec, ok := be.Journal().Get("p2-dep-1")
	if !ok || origRec.Status != TxStatusConfirmed {
		t.Fatalf("expected CONFIRMED record, got %+v", origRec)
	}
	nonceAfter1, _ := rawCli.LatestNonce(ctx, adminKey.Address())

	// 1. Healthy canonical CONFIRMED replay -> succeeds with exact balance, zero extra tx.
	proxy.ResetCounts()
	balRep, err := be.DepositWithRequestID(ctx, "p2-dep-1", anvilAliceAddr, 50_000)
	if err != nil || balRep != 50_000 || proxy.Count("eth_sendRawTransaction") != 0 {
		t.Fatalf("healthy CONFIRMED replay failed: bal=%d err=%v sends=%d", balRep, err, proxy.Count("eth_sendRawTransaction"))
	}

	// 2. Receipt RPC error on CONFIRMED replay -> MUST return TxRPCVerificationError (never nil)!
	proxy.ResetCounts()
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_getTransactionReceipt" {
			return http.StatusServiceUnavailable, []byte("rpc receipt unavailable")
		}
		return forward()
	})
	_, err = be.DepositWithRequestID(ctx, "p2-dep-1", anvilAliceAddr, 50_000)
	var rpcVerErr *TxRPCVerificationError
	if !errors.As(err, &rpcVerErr) || rpcVerErr.TxHash != origRec.TransactionHash {
		t.Fatalf("expected TxRPCVerificationError with original TxHash, got %v", err)
	}
	if proxy.Count("eth_sendRawTransaction") != 0 {
		t.Fatalf("RPC verification failure must not broadcast a new tx; sends=%d", proxy.Count("eth_sendRawTransaction"))
	}

	// 3. Receipt returns null (reorg evicted) -> demotes CONFIRMED to UNKNOWN and re-broadcasts
	//    EXACT SAME RawSignedTransaction (NEVER allocating a new nonce or different hash)!
	proxy.ResetCounts()
	var nullReceiptLeft atomic.Int32
	nullReceiptLeft.Store(2) // call 1: reverifyConfirmedTxLocked; call 2: recoverManagedTxLocked pre-check; call 3: post-rebroadcast waitReceipt
	var rebroadcastRaw string
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_getTransactionReceipt" && nullReceiptLeft.Add(-1) >= 0 {
			return http.StatusOK, []byte(`{"jsonrpc":"2.0","id":1,"result":null}`)
		}
		if method == "eth_getTransactionByHash" {
			return http.StatusOK, []byte(`{"jsonrpc":"2.0","id":1,"result":null}`)
		}
		if method == "eth_getTransactionCount" {
			// Pretend chain rolled back to origRec.Nonce so recovery exercises exact RawSignedTx rebroadcast!
			return http.StatusOK, []byte(`{"jsonrpc":"2.0","id":1,"result":"` + "0x" + hex.EncodeToString([]byte{byte(origRec.Nonce)}) + `"}`)
		}
		if method == "eth_sendRawTransaction" {
			if len(params) > 0 {
				_ = json.Unmarshal(params[0], &rebroadcastRaw)
			}
			// Simulate node already knowing or accepting exact original raw tx; subsequent GetReceipt finds it!
			return http.StatusOK, []byte(`{"jsonrpc":"2.0","id":1,"result":"` + origRec.TransactionHash + `"}`)
		}
		return forward()
	})
	balNullRec, err := be.DepositWithRequestID(ctx, "p2-dep-1", anvilAliceAddr, 50_000)
	if err != nil || balNullRec != 50_000 {
		t.Fatalf("missing-receipt recovery failed: bal=%d err=%v", balNullRec, err)
	}
	if !strings.EqualFold(rebroadcastRaw, origRec.RawSignedTransaction) {
		t.Fatalf("recovery did not rebroadcast exact original RawSignedTransaction!")
	}
	afterNullRec, _ := be.Journal().Get("p2-dep-1")
	if afterNullRec.Status != TxStatusConfirmed || afterNullRec.TransactionHash != origRec.TransactionHash || afterNullRec.Nonce != origRec.Nonce {
		t.Fatalf("missing-receipt recovery mutated tx identity: before=%+v after=%+v", origRec, afterNullRec)
	}

	// 4. Receipt BlockHash mismatches canonical chain -> MUST NOT return success while mismatched;
	//    demotes to BROADCAST and waits for canonical hash (or times out with TxTimeoutError), ZERO new tx!
	proxy.ResetCounts()
	var mismatchLeft atomic.Int32
	mismatchLeft.Store(2)
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_getBlockByNumber" && mismatchLeft.Add(-1) >= 0 {
			code, raw := forward()
			var resp map[string]any
			if json.Unmarshal(raw, &resp) == nil {
				if blk, ok := resp["result"].(map[string]any); ok && blk != nil {
					blk["hash"] = "0x" + strings.Repeat("ee", 32)
					out, _ := json.Marshal(resp)
					return code, out
				}
			}
			return code, raw
		}
		return forward()
	})
	balReorg, err := be.DepositWithRequestID(ctx, "p2-dep-1", anvilAliceAddr, 50_000)
	if err != nil || balReorg != 50_000 {
		t.Fatalf("transient blockhash mismatch recovery failed: bal=%d err=%v", balReorg, err)
	}
	if proxy.Count("eth_getBlockByNumber") < 3 {
		t.Fatalf("expected >=3 eth_getBlockByNumber checks (2 mismatched + 1 canonical), got %d", proxy.Count("eth_getBlockByNumber"))
	}
	if proxy.Count("eth_sendRawTransaction") != 0 {
		t.Fatalf("blockhash mismatch recovery must not broadcast a new tx; sends=%d", proxy.Count("eth_sendRawTransaction"))
	}

	// 5. Insufficient confirmations on CONFIRMED replay -> MUST NOT return success;
	//    demotes to BROADCAST and returns TxTimeoutError preserving original TxHash!
	be.Client().txMu.Lock()
	be.Client().confirmations = 3
	be.Client().txMu.Unlock()
	proxy.ResetCounts()
	proxy.SetHandler(nil) // Anvil hasn't mined 2 extra blocks yet -> confirmations < 3!

	shortCtx, shortCancel := context.WithTimeout(ctx, 180*time.Millisecond)
	defer shortCancel()
	_, err = be.DepositWithRequestID(shortCtx, "p2-dep-1", anvilAliceAddr, 50_000)
	var toErr *TxTimeoutError
	if !errors.As(err, &toErr) || toErr.TxHash != origRec.TransactionHash {
		t.Fatalf("expected TxTimeoutError with original TxHash under insufficient confirmations, got %v", err)
	}
	if proxy.Count("eth_sendRawTransaction") != 0 {
		t.Fatalf("insufficient confirmations must not broadcast a new tx; sends=%d", proxy.Count("eth_sendRawTransaction"))
	}
	demotedRec, _ := be.Journal().Get("p2-dep-1")
	if demotedRec.Status != TxStatusBroadcast {
		t.Fatalf("expected demoted BROADCAST status while awaiting confirmations, got %+v", demotedRec)
	}

	// Mine 2 extra blocks -> now 3 confirmations reached -> replay confirms cleanly!
	_, _ = rawCli.rpcCall(ctx, "evm_mine")
	_, _ = rawCli.rpcCall(ctx, "evm_mine")
	balConf3, err := be.DepositWithRequestID(ctx, "p2-dep-1", anvilAliceAddr, 50_000)
	if err != nil || balConf3 != 50_000 {
		t.Fatalf("re-confirmation after reaching 3 blocks failed: bal=%d err=%v", balConf3, err)
	}

	// Final invariant: Alice's balance is STILL 50,000 and Admin nonce NEVER advanced!
	finalBal, err := be.AccountBalanceChecked(ctx, anvilAliceAddr)
	if err != nil || finalBal != 50_000 {
		t.Fatalf("expected unchanged Alice balance 50000, got %d err=%v", finalBal, err)
	}
	finalNonce, _ := rawCli.LatestNonce(ctx, adminKey.Address())
	if finalNonce != nonceAfter1 {
		t.Fatalf("P2 recovery must never allocate a new nonce: start=%d final=%d", nonceAfter1, finalNonce)
	}
}

// TestEVM3B_P3_JournalPersistenceErrorsNeverSwallowed verifies all P3 requirements:
//   - UNKNOWN pre-broadcast persist failure forbids eth_sendRawTransaction
//   - BROADCAST persist failure preserves recoverable UNKNOWN record on disk & recovers cleanly
//   - CONFIRMED persist failure returns JournalPersistError with TxHash & OnChainState=CONFIRMED,
//     never leaks private key or RawSignedTransaction, and recovers on restart without double-credit
//   - REVERTED persist failure never reports success (joins TxRevertedError + JournalPersistError)
//   - Startup ReconcileSignerJournal errors fail startup instead of misreporting Ready
func TestEVM3B_P3_JournalPersistenceErrorsNeverSwallowed(t *testing.T) {
	anvilURL := startLocalAnvil(t)
	contractAddr, codeHash, deployBlk := deployTestTreasury(t, anvilURL, 60)
	proxy := newProgrammableRPCProxy(t, anvilURL)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	adminKey, _ := ParseEVMPrivateKeyHex(anvilAdminKeyHex)
	aliceAddr, _, _ := ParseCanonicalEVMAddress(anvilAliceAddr)
	rawCli := NewEVMClient(anvilURL, 1)

	keyDir := filepath.Join(t.TempDir(), "keys")
	dataDir := filepath.Join(t.TempDir(), "data")
	ksStore, _ := NewExternalDirKeyStore(keyDir)

	openBE := func(rpc string) *EVMTreasuryBackend {
		be, err := NewEVMTreasuryBackend(EVMBackendConfig{
			RPCURL:           rpc,
			ContractAddr:     contractAddr.Hex(),
			ExpectedChainID:  LocalAnvilChainID,
			ExpectedCodeHash: codeHash,
			VVAKeyHex:        anvilVVAKeyHex,
			AdminKeyHex:      anvilAdminKeyHex,
			DeployBlock:      deployBlk,
			DataDir:          dataDir,
			TxTimeout:        5 * time.Second,
			InitialPollDelay: 15 * time.Millisecond,
			MaxPollDelay:     50 * time.Millisecond,
			KeyStore:         ksStore,
		})
		if err != nil {
			t.Fatalf("NewEVMTreasuryBackend: %v", err)
		}
		return be
	}

	be1 := openBE(proxy.server.URL)
	startNonce, _ := rawCli.LatestNonce(ctx, adminKey.Address())

	// 1. UNKNOWN write fails -> MUST forbid broadcast!
	proxy.ResetCounts()
	be1.Journal().persistHook = func(rec *TxJournalRecord) error {
		if rec.Status == TxStatusUnknown {
			return errors.New("simulated disk full on UNKNOWN persist")
		}
		return nil
	}
	_, err := be1.DepositWithRequestID(ctx, "p3-unknown-fail", anvilAliceAddr, 10_000)
	var jpErr *JournalPersistError
	if !errors.As(err, &jpErr) || jpErr.Stage != "persist_unknown" || jpErr.OnChainState != "PRE_BROADCAST" || jpErr.RequestID != "p3-unknown-fail" || jpErr.TxHash == "" {
		t.Fatalf("expected structured JournalPersistError on UNKNOWN failure, got %v", err)
	}
	if strings.Contains(strings.ToLower(err.Error()), strings.TrimPrefix(strings.ToLower(anvilAdminKeyHex), "0x")) {
		t.Fatal("JournalPersistError must NEVER leak private keys")
	}
	if proxy.Count("eth_sendRawTransaction") != 0 {
		t.Fatalf("failed UNKNOWN persist MUST forbid broadcast; sends=%d", proxy.Count("eth_sendRawTransaction"))
	}
	if bal, _ := be1.AccountBalanceChecked(ctx, anvilAliceAddr); bal != 0 {
		t.Fatalf("Alice balance must remain 0 after forbidden broadcast, got %d", bal)
	}

	// 2. BROADCAST update fails -> original UNKNOWN record stays intact on disk & recovers on restart!
	be1.Journal().persistHook = func(rec *TxJournalRecord) error {
		if rec.Status == TxStatusBroadcast {
			return errors.New("simulated I/O error on BROADCAST persist")
		}
		return nil
	}
	_, err = be1.DepositWithRequestID(ctx, "p3-broadcast-fail", anvilAliceAddr, 20_000)
	if !errors.As(err, &jpErr) || jpErr.Stage != "persist_broadcast" || jpErr.OnChainState != TxStatusBroadcast || jpErr.TxHash == "" {
		t.Fatalf("expected JournalPersistError on BROADCAST update failure, got %v", err)
	}
	broadcastTxHash := jpErr.TxHash
	// Verify disk STILL holds UNKNOWN record with full RawSignedTransaction!
	diskJ, err := OpenTxJournal(filepath.Join(dataDir, "evm-tx-journal.json"))
	if err != nil {
		t.Fatal(err)
	}
	diskRec, ok := diskJ.Get("p3-broadcast-fail")
	if !ok || diskRec.Status != TxStatusUnknown || diskRec.TransactionHash != broadcastTxHash || diskRec.RawSignedTransaction == "" {
		t.Fatalf("expected intact UNKNOWN record on disk after BROADCAST persist failure, got %+v", diskRec)
	}
	if strings.Contains(strings.ToLower(errStringOrEmpty(err)), strings.ToLower(diskRec.RawSignedTransaction)) {
		t.Fatal("JournalPersistError must NEVER include RawSignedTransaction")
	}
	_ = be1.Close()

	// Restart fresh backend -> startup reconcile verifies on-chain receipt -> CONFIRMED, zero double-credit!
	be2 := openBE(proxy.server.URL)
	bal2, err := be2.DepositWithRequestID(ctx, "p3-broadcast-fail", anvilAliceAddr, 20_000)
	if err != nil || bal2 != 20_000 {
		t.Fatalf("recovery after BROADCAST persist failure failed: bal=%d err=%v", bal2, err)
	}
	if n, _ := rawCli.LatestNonce(ctx, adminKey.Address()); n != startNonce+1 {
		t.Fatalf("expected nonce %d after single deposit, got %d", startNonce+1, n)
	}

	// 3. On-chain CONFIRMED, but CONFIRMED journal persist fails -> returns JournalPersistError
	//    carrying original TxHash & OnChainState=CONFIRMED, leaves BROADCAST on disk, restarts cleanly!
	be2.Journal().persistHook = func(rec *TxJournalRecord) error {
		if rec.Status == TxStatusConfirmed {
			return errors.New("simulated fsync failure on CONFIRMED persist")
		}
		return nil
	}
	_, err = be2.DepositWithRequestID(ctx, "p3-confirmed-fail", anvilAliceAddr, 30_000)
	if !errors.As(err, &jpErr) || jpErr.Stage != "persist_confirmed" || jpErr.OnChainState != TxStatusConfirmed || jpErr.TxHash == "" {
		t.Fatalf("expected JournalPersistError(CONFIRMED) with TxHash, got %v", err)
	}
	confFailHash := jpErr.TxHash
	diskJ2, _ := OpenTxJournal(filepath.Join(dataDir, "evm-tx-journal.json"))
	diskRec2, ok := diskJ2.Get("p3-confirmed-fail")
	if !ok || diskRec2.Status != TxStatusBroadcast || diskRec2.TransactionHash != confFailHash {
		t.Fatalf("expected intact BROADCAST record on disk after CONFIRMED persist failure, got %+v", diskRec2)
	}
	if strings.Contains(strings.ToLower(err.Error()), strings.ToLower(diskRec2.RawSignedTransaction)) {
		t.Fatal("CONFIRMED JournalPersistError must NEVER leak RawSignedTransaction")
	}
	_ = be2.Close()

	// Before restarting cleanly, also verify startup ReconcileSignerJournal does NOT swallow RPC error!
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_getTransactionReceipt" {
			return http.StatusServiceUnavailable, []byte("startup reconcile rpc down")
		}
		return forward()
	})
	if _, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:           proxy.server.URL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  LocalAnvilChainID,
		ExpectedCodeHash: codeHash,
		VVAKeyHex:        anvilVVAKeyHex,
		AdminKeyHex:      anvilAdminKeyHex,
		DeployBlock:      deployBlk,
		DataDir:          dataDir,
		KeyStore:         ksStore,
	}); err == nil || !strings.Contains(err.Error(), "startup admin tx journal reconcile") {
		t.Fatalf("expected startup reconcile RPC failure to fail startup (never swallow error), got %v", err)
	}

	// Restore RPC and restart -> startup reconciles "p3-confirmed-fail" to CONFIRMED cleanly!
	proxy.SetHandler(nil)
	be3 := openBE(proxy.server.URL)
	rec3, ok := be3.Journal().Get("p3-confirmed-fail")
	if !ok || rec3.Status != TxStatusConfirmed || rec3.TransactionHash != confFailHash {
		t.Fatalf("expected startup reconciliation to mark p3-confirmed-fail CONFIRMED, got %+v", rec3)
	}
	bal3, err := be3.DepositWithRequestID(ctx, "p3-confirmed-fail", anvilAliceAddr, 30_000)
	if err != nil || bal3 != 50_000 {
		t.Fatalf("retry after CONFIRMED persist recovery failed: bal=%d err=%v", bal3, err)
	}
	if bal, _ := be3.AccountBalanceChecked(ctx, anvilAliceAddr); bal != 50_000 {
		t.Fatalf("double-credit detected! Alice balance=%d want 50000", bal)
	}
	if n, _ := rawCli.LatestNonce(ctx, adminKey.Address()); n != startNonce+2 {
		t.Fatalf("expected nonce %d after 2 deposits total, got %d", startNonce+2, n)
	}
	_ = be3.Close()

	// 4. REVERTED journal persist fails -> MUST NEVER report success; surfaces BOTH TxRevertedError and JournalPersistError!
	revJournal, err := OpenTxJournal(filepath.Join(t.TempDir(), "rev-fail.json"))
	if err != nil {
		t.Fatal(err)
	}
	revJournal.persistHook = func(rec *TxJournalRecord) error {
		if rec.Status == TxStatusReverted {
			return errors.New("simulated disk error on REVERTED persist")
		}
		return nil
	}
	revCli := NewEVMClient(proxy.server.URL, 1)
	revCli.SetExpectedChainID(LocalAnvilChainID)
	revCli.SetJournal(revJournal)
	revCli.SetPollBackoff(15*time.Millisecond, 50*time.Millisecond)

	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_getTransactionReceipt" {
			code, raw := forward()
			var resp map[string]any
			if json.Unmarshal(raw, &resp) == nil {
				if res, ok := resp["result"].(map[string]any); ok && res != nil {
					res["status"] = "0x0"
					out, _ := json.Marshal(resp)
					return code, out
				}
			}
			return code, raw
		}
		return forward()
	})
	revData := abiEncodeCall("depositCredit(address,uint256)", abiWordAddress(aliceAddr), abiWordUint64(1000))
	revHash := ComputeTxPayloadHash("Deposit", LocalAnvilChainID, contractAddr, adminKey.Address(), aliceAddr.Hex(), "1000")
	_, _, err = revCli.SendManagedTx(ctx, ManagedTxRequest{
		RequestID:     "p3-reverted-fail",
		OperationType: "Deposit",
		PayloadHash:   revHash,
		Signer:        adminKey,
		To:            &contractAddr,
		Data:          revData,
	})
	var revErr *TxRevertedError
	if !errors.As(err, &revErr) || !errors.As(err, &jpErr) || jpErr.Stage != "persist_reverted" || jpErr.OnChainState != TxStatusReverted {
		t.Fatalf("expected joined TxRevertedError + JournalPersistError(REVERTED), got %v", err)
	}
}

func errStringOrEmpty(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// TestEVM3B_P3_RenameSuccessDirSyncFailureAndRecovery closes the exact P3 window:
//   - Pre-Rename failure -> PersistFailurePreCommit, old file untouched, memory rolled back, journal stays healthy
//   - Rename succeeded + parent DirSync failed -> PersistFailureDurabilityUnknown (NOT PreCommit!),
//     memory stays aligned with the visible new disk file, journal latches durabilityDegraded and blocks
//     all subsequent writes until SyncAndReload() succeeds or process restarts and reconciles on-chain
//   - Verified on BOTH pre-broadcast UNKNOWN write (forbids broadcast) and post-mine CONFIRMED write
//     (zero duplicate tx / zero double-credit / zero new nonce across reopen + reconciliation)
func TestEVM3B_P3_RenameSuccessDirSyncFailureAndRecovery(t *testing.T) {
	anvilURL := startLocalAnvil(t)
	contractAddr, codeHash, deployBlk := deployTestTreasury(t, anvilURL, 60)
	proxy := newProgrammableRPCProxy(t, anvilURL)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	adminKey, _ := ParseEVMPrivateKeyHex(anvilAdminKeyHex)
	rawCli := NewEVMClient(anvilURL, 1)

	keyDir := filepath.Join(t.TempDir(), "keys")
	dataDir := filepath.Join(t.TempDir(), "data")
	ksStore, _ := NewExternalDirKeyStore(keyDir)

	openBE := func() *EVMTreasuryBackend {
		be, err := NewEVMTreasuryBackend(EVMBackendConfig{
			RPCURL:           proxy.server.URL,
			ContractAddr:     contractAddr.Hex(),
			ExpectedChainID:  LocalAnvilChainID,
			ExpectedCodeHash: codeHash,
			VVAKeyHex:        anvilVVAKeyHex,
			AdminKeyHex:      anvilAdminKeyHex,
			DeployBlock:      deployBlk,
			DataDir:          dataDir,
			TxTimeout:        5 * time.Second,
			InitialPollDelay: 15 * time.Millisecond,
			MaxPollDelay:     50 * time.Millisecond,
			KeyStore:         ksStore,
		})
		if err != nil {
			t.Fatalf("NewEVMTreasuryBackend: %v", err)
		}
		return be
	}

	be1 := openBE()
	startNonce, _ := rawCli.LatestNonce(ctx, adminKey.Address())
	jPath := be1.Journal().Path()

	// Seed one clean CONFIRMED deposit so disk already holds an older valid journal file.
	if bal, err := be1.DepositWithRequestID(ctx, "p3-dirsync-seed", anvilAliceAddr, 10_000); err != nil || bal != 10_000 {
		t.Fatalf("seed deposit failed: bal=%d err=%v", bal, err)
	}
	diskBeforePreCommit, err := os.ReadFile(jPath)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Pre-Rename failure (os.Rename itself fails):
	//    - FailureKind MUST be PersistFailurePreCommit (DurabilityUnknown() == false)
	//    - Target file on disk remains byte-identical to old version
	//    - Memory rolled back (record absent), journal NOT degraded, broadcast forbidden!
	proxy.ResetCounts()
	be1.Journal().writeOps = atomicWriteOps{
		renameFn: func(oldpath, newpath string) error {
			return errors.New("simulated EXDEV/EACCES rename failure")
		},
		syncDirFn: syncDir,
	}
	_, err = be1.DepositWithRequestID(ctx, "p3-rename-fail", anvilAliceAddr, 5_000)
	var jpErr *JournalPersistError
	if !errors.As(err, &jpErr) || jpErr.FailureKind != PersistFailurePreCommit || jpErr.DurabilityUnknown() {
		t.Fatalf("expected PersistFailurePreCommit on rename failure, got %v", err)
	}
	if proxy.Count("eth_sendRawTransaction") != 0 {
		t.Fatalf("pre-rename UNKNOWN failure must forbid broadcast; sends=%d", proxy.Count("eth_sendRawTransaction"))
	}
	diskAfterPreCommit, _ := os.ReadFile(jPath)
	if !bytes.Equal(diskBeforePreCommit, diskAfterPreCommit) {
		t.Fatal("pre-rename failure modified existing target file on disk!")
	}
	if _, exists := be1.Journal().Get("p3-rename-fail"); exists {
		t.Fatal("pre-rename failure must roll back in-memory record")
	}
	if deg, _ := be1.Journal().DurabilityDegraded(); deg {
		t.Fatal("pre-rename failure must NOT latch durabilityDegraded")
	}

	// 2. Rename SUCCEEDS, then parent DirSync FAILS on pre-broadcast UNKNOWN write:
	//    - FailureKind MUST be PersistFailureDurabilityUnknown (DurabilityUnknown() == true)
	//    - Broadcast MUST NOT occur
	//    - Visible disk file IS the new UNKNOWN version AND memory aligns with visible disk file
	//    - Journal latches durabilityDegraded and blocks ALL subsequent writes until controlled recovery
	proxy.ResetCounts()
	var failDirSync atomic.Bool
	failDirSync.Store(true)
	be1.Journal().writeOps = atomicWriteOps{
		renameFn: os.Rename, // REAL atomic rename succeeds!
		syncDirFn: func(dir string) error {
			if failDirSync.Load() {
				return errors.New("simulated EIO on parent dir sync after rename")
			}
			return syncDir(dir)
		},
	}
	_, err = be1.DepositWithRequestID(ctx, "p3-dirsync-unknown", anvilAliceAddr, 20_000)
	if !errors.As(err, &jpErr) || jpErr.FailureKind != PersistFailureDurabilityUnknown || !jpErr.DurabilityUnknown() || jpErr.Stage != "persist_unknown" {
		t.Fatalf("expected PersistFailureDurabilityUnknown on post-rename DirSync failure, got %v", err)
	}
	unknownHash := jpErr.TxHash
	if proxy.Count("eth_sendRawTransaction") != 0 {
		t.Fatalf("DirSync failure on UNKNOWN write must forbid broadcast; sends=%d", proxy.Count("eth_sendRawTransaction"))
	}
	// Check visible disk file vs in-memory state: both must show the newly renamed UNKNOWN record!
	reopenedDisk, err := OpenTxJournal(jPath)
	if err != nil {
		t.Fatalf("reopen journal after DirSync failure failed: %v", err)
	}
	diskRec, ok := reopenedDisk.Get("p3-dirsync-unknown")
	if !ok || diskRec.Status != TxStatusUnknown || diskRec.TransactionHash != unknownHash {
		t.Fatalf("expected renamed UNKNOWN record visible on disk, got %+v", diskRec)
	}
	memRec, ok := be1.Journal().Get("p3-dirsync-unknown")
	if !ok || memRec.Status != TxStatusUnknown || memRec.TransactionHash != unknownHash {
		t.Fatalf("in-memory journal must align with visible disk file (no false rollback), got %+v", memRec)
	}
	if deg, dErr := be1.Journal().DurabilityDegraded(); !deg || dErr == nil {
		t.Fatalf("expected journal durabilityDegraded=true after DirSync failure, got deg=%v err=%v", deg, dErr)
	}

	// Subsequent writes (new RequestID AND retry) MUST be blocked while durabilityDegraded!
	proxy.ResetCounts()
	_, err = be1.DepositWithRequestID(ctx, "p3-blocked-while-degraded", anvilAliceAddr, 1_000)
	if !errors.As(err, &jpErr) || !jpErr.DurabilityUnknown() || jpErr.Stage != "journal_durability_degraded" {
		t.Fatalf("expected subsequent tx blocked by journal_durability_degraded, got %v", err)
	}
	if proxy.Count("eth_sendRawTransaction") != 0 || proxy.Count("eth_estimateGas") != 0 {
		t.Fatalf("degraded journal must fail fast without hitting RPC: sends=%d est=%d", proxy.Count("eth_sendRawTransaction"), proxy.Count("eth_estimateGas"))
	}

	// SyncAndReload fails while DirSync is still broken, and clears latch once DirSync recovers!
	if err := be1.Journal().SyncAndReload(); err == nil {
		t.Fatal("expected SyncAndReload to fail while DirSync is still failing")
	}
	failDirSync.Store(false)
	if err := be1.Journal().SyncAndReload(); err != nil {
		t.Fatalf("SyncAndReload after DirSync recovery failed: %v", err)
	}
	if deg, _ := be1.Journal().DurabilityDegraded(); deg {
		t.Fatal("expected SyncAndReload to clear durabilityDegraded latch")
	}
	_ = be1.Close()

	// Reopen brand-new backend -> reconciles visible UNKNOWN file cleanly, retries exact same RawTx!
	be2 := openBE()
	bal2, err := be2.DepositWithRequestID(ctx, "p3-dirsync-unknown", anvilAliceAddr, 20_000)
	if err != nil || bal2 != 30_000 {
		t.Fatalf("recovery of post-rename DirSync UNKNOWN record failed: bal=%d err=%v", bal2, err)
	}
	rec2, _ := be2.Journal().Get("p3-dirsync-unknown")
	if rec2.Status != TxStatusConfirmed || rec2.TransactionHash != unknownHash || rec2.Nonce != diskRec.Nonce {
		t.Fatalf("recovery mutated tx hash/nonce: before=%+v after=%+v", diskRec, rec2)
	}

	// 3. Rename SUCCEEDS, then parent DirSync FAILS specifically on CONFIRMED write:
	//    - Tx IS confirmed on Anvil (balance becomes 60,000)
	//    - Error is PersistFailureDurabilityUnknown with OnChainState=CONFIRMED & TxHash
	//    - Visible disk file IS CONFIRMED, memory aligns, subsequent writes blocked
	//    - Reopening fresh backend + retrying same RequestID re-verifies on-chain receipt cleanly with ZERO duplicate tx!
	var syncCalls atomic.Int32
	be2.Journal().writeOps = atomicWriteOps{
		renameFn: os.Rename, // REAL atomic rename!
		syncDirFn: func(dir string) error {
			// Call 1 = UNKNOWN, Call 2 = BROADCAST, Call 3 = CONFIRMED -> fail specifically on Call 3!
			if syncCalls.Add(1) == 3 {
				return errors.New("simulated EIO on parent dir sync during CONFIRMED commit")
			}
			return syncDir(dir)
		},
	}
	_, err = be2.DepositWithRequestID(ctx, "p3-dirsync-confirmed", anvilAliceAddr, 30_000)
	if !errors.As(err, &jpErr) || !jpErr.DurabilityUnknown() || jpErr.Stage != "persist_confirmed" || jpErr.OnChainState != TxStatusConfirmed || jpErr.TxHash == "" {
		t.Fatalf("expected PersistFailureDurabilityUnknown(CONFIRMED) with TxHash, got %v", err)
	}
	confTxHash := jpErr.TxHash
	if deg, _ := be2.Journal().DurabilityDegraded(); !deg {
		t.Fatal("expected journal durabilityDegraded=true after CONFIRMED DirSync failure")
	}
	// Verify visible disk file holds CONFIRMED and memory matches disk!
	reopenedConf, err := OpenTxJournal(jPath)
	if err != nil {
		t.Fatalf("reopen journal after CONFIRMED DirSync failure: %v", err)
	}
	diskConfRec, ok := reopenedConf.Get("p3-dirsync-confirmed")
	if !ok || diskConfRec.Status != TxStatusConfirmed || diskConfRec.TransactionHash != confTxHash {
		t.Fatalf("expected renamed CONFIRMED record visible on disk, got %+v", diskConfRec)
	}
	memConfRec, ok := be2.Journal().Get("p3-dirsync-confirmed")
	if !ok || memConfRec.Status != TxStatusConfirmed || memConfRec.TransactionHash != confTxHash {
		t.Fatalf("memory must match visible CONFIRMED disk file, got %+v", memConfRec)
	}
	if strings.Contains(strings.ToLower(jpErr.Error()), strings.ToLower(diskConfRec.RawSignedTransaction)) {
		t.Fatal("JournalPersistError must NEVER expose RawSignedTransaction")
	}
	// Subsequent write in same process MUST be blocked!
	if _, bErr := be2.DepositWithRequestID(ctx, "p3-blocked-after-conf-dirsync", anvilAliceAddr, 1_000); !errors.As(bErr, &jpErr) || !jpErr.DurabilityUnknown() {
		t.Fatalf("expected blocked write after CONFIRMED DirSync failure, got %v", bErr)
	}
	_ = be2.Close()

	// Reopen brand-new backend -> retries "p3-dirsync-confirmed" -> P2 canonical verification passes, ZERO second tx!
	be3 := openBE()
	defer be3.Close()
	proxy.ResetCounts()
	bal3, err := be3.DepositWithRequestID(ctx, "p3-dirsync-confirmed", anvilAliceAddr, 30_000)
	if err != nil || bal3 != 60_000 {
		t.Fatalf("reopen + re-verify after CONFIRMED DirSync failure failed: bal=%d err=%v", bal3, err)
	}
	if proxy.Count("eth_sendRawTransaction") != 0 {
		t.Fatalf("reopen recovery must not send a second tx; sends=%d", proxy.Count("eth_sendRawTransaction"))
	}
	if gotBal, err := be3.AccountBalanceChecked(ctx, anvilAliceAddr); err != nil || gotBal != 60_000 {
		t.Fatalf("double-credit check failed: gotBal=%d err=%v", gotBal, err)
	}
	if finalNonce, _ := rawCli.LatestNonce(ctx, adminKey.Address()); finalNonce != startNonce+3 {
		t.Fatalf("expected exact 3 total admin deposits (nonce %d), got %d", startNonce+3, finalNonce)
	}
}

// TestEVM3B_P2_UnifiedRPCVerificationErrorsDuringUnknownRecovery verifies that
// RPC read failures during UNKNOWN recovery (GetReceipt, TxByHash, LatestNonce)
// are uniformly classified as TxRPCVerificationError (never inconsistent timeouts)
// and never generate a second nonce or business transaction.
func TestEVM3B_P2_UnifiedRPCVerificationErrorsDuringUnknownRecovery(t *testing.T) {
	anvilURL := startLocalAnvil(t)
	contractAddr, codeHash, deployBlk := deployTestTreasury(t, anvilURL, 60)
	proxy := newProgrammableRPCProxy(t, anvilURL)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	keyDir := filepath.Join(t.TempDir(), "keys")
	dataDir := filepath.Join(t.TempDir(), "data")
	ksStore, _ := NewExternalDirKeyStore(keyDir)

	be, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:           proxy.server.URL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  LocalAnvilChainID,
		ExpectedCodeHash: codeHash,
		VVAKeyHex:        anvilVVAKeyHex,
		AdminKeyHex:      anvilAdminKeyHex,
		DeployBlock:      deployBlk,
		DataDir:          dataDir,
		TxTimeout:        5 * time.Second,
		InitialPollDelay: 15 * time.Millisecond,
		MaxPollDelay:     50 * time.Millisecond,
		KeyStore:         ksStore,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	// Seed an UNKNOWN record that was never broadcast.
	be.Client().beforeBroadcastHook = func(rec *TxJournalRecord) error {
		return errors.New("abort before broadcast to seed UNKNOWN record")
	}
	if _, err := be.DepositWithRequestID(ctx, "p2-unknown-rpc-err", anvilAliceAddr, 15_000); err == nil {
		t.Fatal("expected seeded beforeBroadcastHook error")
	}
	be.Client().beforeBroadcastHook = nil
	rec, ok := be.Journal().Get("p2-unknown-rpc-err")
	if !ok || rec.Status != TxStatusUnknown {
		t.Fatalf("expected UNKNOWN record, got %+v", rec)
	}

	// Each read RPC failure during recovery MUST consistently return TxRPCVerificationError!
	for _, failMethod := range []string{"eth_getTransactionReceipt", "eth_getTransactionByHash", "eth_getTransactionCount"} {
		proxy.ResetCounts()
		target := failMethod
		proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
			if method == target {
				return http.StatusServiceUnavailable, []byte("simulated rpc read failure")
			}
			return forward()
		})
		_, err := be.DepositWithRequestID(ctx, "p2-unknown-rpc-err", anvilAliceAddr, 15_000)
		var rpcVerErr *TxRPCVerificationError
		if !errors.As(err, &rpcVerErr) || rpcVerErr.TxHash != rec.TransactionHash || rpcVerErr.RequestID != "p2-unknown-rpc-err" {
			t.Fatalf("method %s: expected TxRPCVerificationError preserving TxHash/RequestID, got %v", target, err)
		}
		if proxy.Count("eth_sendRawTransaction") != 0 {
			t.Fatalf("method %s: RPC read failure must not broadcast; sends=%d", target, proxy.Count("eth_sendRawTransaction"))
		}
	}

	// Restore RPC -> recovery completes cleanly using exact same original TxHash & Nonce!
	proxy.SetHandler(nil)
	bal, err := be.DepositWithRequestID(ctx, "p2-unknown-rpc-err", anvilAliceAddr, 15_000)
	if err != nil || bal != 15_000 {
		t.Fatalf("final recovery failed: bal=%d err=%v", bal, err)
	}
	after, _ := be.Journal().Get("p2-unknown-rpc-err")
	if after.Status != TxStatusConfirmed || after.TransactionHash != rec.TransactionHash || after.Nonce != rec.Nonce {
		t.Fatalf("recovery changed tx identity: before=%+v after=%+v", rec, after)
	}
}

// TestEVM3B_P3_FileSyncReloadSyncAndReloadGuardsAndWriteLockScope verifies:
//   - Temp File.Sync failure -> PreCommitFailure, disk untouched, memory rolled back, zero broadcast
//   - Rename success + DirSync failure + post-rename Reload failure -> BOTH errors preserved,
//     durabilityDegraded=true, memoryAligned=false, zero broadcast
//   - SyncAndReload refuses to unlock on DirSync failure, missing file (ENOENT), corrupt JSON, or Read error;
//     unlocks ONLY after DirSync + file existence + clean JSON reload succeed
//   - Shared durability-degraded lock blocks ALL 10 EVMTreasuryBackend write paths (including BuyVoucherBatchOnChain)
//     BEFORE any RPC call (0 eth_call / eth_estimateGas / eth_getTransactionCount / eth_sendRawTransaction),
//     while keeping read-only diagnostics available and standalone clients unaffected
func TestEVM3B_P3_FileSyncReloadSyncAndReloadGuardsAndWriteLockScope(t *testing.T) {
	anvilURL := startLocalAnvil(t)
	contractAddr, codeHash, deployBlk := deployTestTreasury(t, anvilURL, 60)
	proxy := newProgrammableRPCProxy(t, anvilURL)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	adminKey, _ := ParseEVMPrivateKeyHex(anvilAdminKeyHex)
	aliceKey, _ := ParseEVMPrivateKeyHex(anvilAliceKeyHex)
	rawCli := NewEVMClient(anvilURL, 1)
	chainTS, _ := rawCli.BlockTimestamp(ctx)
	now := time.Unix(int64(chainTS), 0).UTC()

	keyDir := filepath.Join(t.TempDir(), "keys")
	dataDir := filepath.Join(t.TempDir(), "data")
	ksStore, _ := NewExternalDirKeyStore(keyDir)

	be, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:           proxy.server.URL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  LocalAnvilChainID,
		ExpectedCodeHash: codeHash,
		VVAKeyHex:        anvilVVAKeyHex,
		AdminKeyHex:      anvilAdminKeyHex,
		DeployBlock:      deployBlk,
		DataDir:          dataDir,
		TxTimeout:        5 * time.Second,
		InitialPollDelay: 15 * time.Millisecond,
		MaxPollDelay:     50 * time.Millisecond,
		KeyStore:         ksStore,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	// Seed 1 active KeySet + 1 confirmed Deposit + 1 bought batch + 1 voucher + 1 Grant + 1 Receipt
	// so every single Treasury write method has realistic valid inputs for lock-scope testing.
	ks1, _ := blindvoucher.GenerateIssuerKeySet(30_000, now.Add(-time.Minute), now.Add(time.Hour))
	ks2, _ := blindvoucher.GenerateIssuerKeySet(30_000, now.Add(-time.Minute), now.Add(time.Hour))
	if err := be.RegisterKeySet(ks1); err != nil {
		t.Fatal(err)
	}
	if bal, err := be.DepositWithRequestID(ctx, "scope-seed-dep", anvilAliceAddr, 60_000); err != nil || bal != 60_000 {
		t.Fatalf("seed deposit failed: bal=%d err=%v", bal, err)
	}
	bj, _ := blindvoucher.PrepareVoucherBatch(&ks1.Public, anvilAliceAddr, 2)
	if _, err := be.BuyVoucherBatchOnChain(ctx, aliceKey, bj.KeyID, bj.Count, bj.BatchID, bj.Commitment); err != nil {
		t.Fatalf("seed BuyVoucherBatchOnChain: %v", err)
	}
	leaves, _ := bj.LeafHashesBytes()
	sig0, err := be.MintBatchItem(ctx, anvilAliceAddr, bj.BatchID, leaves, 0, bj.Items[0].BlindedMsg)
	if err != nil {
		t.Fatal(err)
	}
	sig1, err := be.MintBatchItem(ctx, anvilAliceAddr, bj.BatchID, leaves, 1, bj.Items[1].BlindedMsg)
	if err != nil {
		t.Fatal(err)
	}
	we0, err := bj.FinalizeItem(&ks1.Public, 0, sig0, now)
	if err != nil {
		t.Fatal(err)
	}
	we1, err := bj.FinalizeItem(&ks1.Public, 1, sig1, now)
	if err != nil {
		t.Fatal(err)
	}
	relayPub, relayPriv, _ := ed25519.GenerateKey(rand.Reader)
	peerPub, peerPriv, _ := ed25519.GenerateKey(rand.Reader)
	cid0 := hex.EncodeToString(bytes.Repeat([]byte{0x55}, 16))
	cid1 := hex.EncodeToString(bytes.Repeat([]byte{0x66}, 16))
	rPriv0, _ := we0.PrivateKey()
	rPriv1, _ := we1.PrivateKey()
	auth0, _ := blindvoucher.SignRedeemAuthorization(we0.Voucher, rPriv0, 1, onionmeter.DirectionForward, relayPub, peerPub, 10_000, 3, now.Add(2*time.Minute))
	auth1, _ := blindvoucher.SignRedeemAuthorization(we1.Voucher, rPriv1, 1, onionmeter.DirectionForward, relayPub, peerPub, 10_000, 3, now.Add(2*time.Minute))
	grant0, err := be.RedeemVoucherForGrant(we0.Voucher, auth0, cid0, now)
	if err != nil {
		t.Fatal(err)
	}
	sm, _ := onionmeter.NewSenderMeterForGrant(grant0, onionmeter.CreditWindowConfig{MinWindowBytes: 64 << 10, MaxWindowBytes: 64 << 10}, relayPriv)
	rm, _ := onionmeter.NewReceiverMeterForGrant(grant0, 2000, peerPriv)
	resv, _ := sm.TryReserve(2000)
	_ = sm.MarkSent(resv)
	ack, _ := rm.RecordReceived(2000)
	rcpt0, _ := sm.AcceptReceiverAck(ack)
	rfGrantAuth, _ := blindvoucher.SignRefundAuthorization(grant0.GrantHash, anvilRefundAddr, rPriv0)
	rfVoucherAuth, _ := blindvoucher.SignRefundAuthorization(we1.Voucher.Nullifier, anvilRefundAddr, rPriv1)

	jPath := be.Journal().Path()
	diskBeforeFileSync, err := os.ReadFile(jPath)
	if err != nil {
		t.Fatal(err)
	}
	adminNonceBefore, _ := rawCli.LatestNonce(ctx, adminKey.Address())

	// 1. Temp File.Sync failure -> PreCommitFailure, disk untouched, memory rolled back, zero broadcast!
	proxy.ResetCounts()
	be.Journal().writeOps = atomicWriteOps{
		syncFileFn: func(f *os.File) error { return errors.New("simulated EIO on temp file Sync") },
		renameFn:   os.Rename,
		syncDirFn:  syncDir,
	}
	_, err = be.DepositWithRequestID(ctx, "p3-filesync-fail", anvilAliceAddr, 5_000)
	var jpErr *JournalPersistError
	if !errors.As(err, &jpErr) || jpErr.FailureKind != PersistFailurePreCommit || jpErr.DurabilityUnknown() {
		t.Fatalf("expected PersistFailurePreCommit on File.Sync failure, got %v", err)
	}
	if proxy.Count("eth_sendRawTransaction") != 0 {
		t.Fatalf("File.Sync failure must forbid broadcast; sends=%d", proxy.Count("eth_sendRawTransaction"))
	}
	diskAfterFileSync, _ := os.ReadFile(jPath)
	if !bytes.Equal(diskBeforeFileSync, diskAfterFileSync) {
		t.Fatal("temp File.Sync failure modified target journal file on disk!")
	}
	if _, ok := be.Journal().Get("p3-filesync-fail"); ok {
		t.Fatal("File.Sync failure must roll back in-memory record")
	}
	if deg, aligned, _ := be.Journal().DurabilityStatus(); deg || !aligned {
		t.Fatalf("PreCommit File.Sync failure must keep journal healthy: deg=%v aligned=%v", deg, aligned)
	}

	// 2. Rename SUCCEEDS + DirSync FAILS + post-rename Reload ALSO FAILS:
	//    - BOTH DirSync and Reload errors MUST be preserved (never swallowed!)
	//    - durabilityDegraded == true, memoryAligned == false
	//    - Broadcast strictly forbidden (0 eth_sendRawTransaction)
	proxy.ResetCounts()
	var failDirSync atomic.Bool
	var failRead atomic.Bool
	failDirSync.Store(true)
	failRead.Store(true)
	be.Journal().writeOps = atomicWriteOps{
		syncFileFn: func(f *os.File) error { return f.Sync() },
		renameFn:   os.Rename,
		syncDirFn: func(dir string) error {
			if failDirSync.Load() {
				return errors.New("simulated EIO on parent dir sync")
			}
			return syncDir(dir)
		},
	}
	be.Journal().readFileFn = func(path string) ([]byte, error) {
		if failRead.Load() {
			return nil, errors.New("simulated EACCES on post-rename journal reload")
		}
		return os.ReadFile(path)
	}

	_, err = be.DepositWithRequestID(ctx, "p3-dirsync-and-reload-fail", anvilAliceAddr, 7_000)
	if !errors.As(err, &jpErr) || !jpErr.DurabilityUnknown() {
		t.Fatalf("expected PersistFailureDurabilityUnknown, got %v", err)
	}
	if !strings.Contains(err.Error(), "simulated EIO on parent dir sync") || !strings.Contains(err.Error(), "simulated EACCES on post-rename journal reload") {
		t.Fatalf("both DirSync and Reload errors must be exposed, got: %v", err)
	}
	if proxy.Count("eth_sendRawTransaction") != 0 {
		t.Fatalf("DirSync+Reload failure must forbid broadcast; sends=%d", proxy.Count("eth_sendRawTransaction"))
	}
	deg, aligned, dErr := be.Journal().DurabilityStatus()
	if !deg || aligned || dErr == nil || !strings.Contains(dErr.Error(), "post-rename journal reload failed") {
		t.Fatalf("expected degraded=true memoryAligned=false with reload error, got deg=%v aligned=%v err=%v", deg, aligned, dErr)
	}
	// Independently verify real disk file DOES hold the renamed UNKNOWN record!
	rawDiskAfterRename, err := os.ReadFile(jPath)
	if err != nil || !strings.Contains(string(rawDiskAfterRename), "p3-dirsync-and-reload-fail") {
		t.Fatalf("expected renamed record visible on disk, err=%v", err)
	}

	// 3. Shared durability-degraded lock MUST block ALL 10 Treasury write methods BEFORE any RPC!
	proxy.ResetCounts()
	bj2, _ := blindvoucher.PrepareVoucherBatch(&ks1.Public, anvilAliceAddr, 1)
	writeChecks := []struct {
		name string
		call func() error
	}{
		{"SetPaused", func() error { return be.SetPaused(true) }},
		{"RegisterKeySet", func() error { return be.RegisterKeySet(ks2) }},
		{"RotateKeySet", func() error { return be.RotateKeySet(ks1.Public.KeyID, ks2) }},
		{"RevokeKeySet", func() error { return be.RevokeKeySet(ks1.Public.KeyID) }},
		{"Deposit", func() error { _, e := be.Deposit(anvilAliceAddr, 1_000); return e }},
		{"DepositWithRequestID", func() error { _, e := be.DepositWithRequestID(ctx, "blocked-dep", anvilAliceAddr, 1_000); return e }},
		{"BuyVoucherBatchOnChain", func() error {
			_, e := be.BuyVoucherBatchOnChain(ctx, aliceKey, bj2.KeyID, bj2.Count, bj2.BatchID, bj2.Commitment)
			return e
		}},
		{"RedeemVoucherForGrant", func() error { _, e := be.RedeemVoucherForGrant(we1.Voucher, auth1, cid1, now); return e }},
		{"SettleReceipt", func() error { _, e := be.SettleReceipt(rcpt0, now); return e }},
		{"ClaimGrantRefund", func() error { _, e := be.ClaimGrantRefund(grant0.GrantHash, rfGrantAuth, now); return e }},
		{"RefundUnusedVoucher", func() error { _, e := be.RefundUnusedVoucher(we1.Voucher, rfVoucherAuth, now); return e }},
	}
	for _, wc := range writeChecks {
		wErr := wc.call()
		if !errors.As(wErr, &jpErr) || !jpErr.DurabilityUnknown() || jpErr.Stage != "journal_durability_degraded" {
			t.Fatalf("%s: expected blocked by journal_durability_degraded, got %v", wc.name, wErr)
		}
	}
	if proxy.Count("eth_call") != 0 || proxy.Count("eth_estimateGas") != 0 || proxy.Count("eth_getTransactionCount") != 0 || proxy.Count("eth_sendRawTransaction") != 0 {
		t.Fatalf("degraded lock MUST reject all writes before RPC! call=%d est=%d nonce=%d send=%d",
			proxy.Count("eth_call"), proxy.Count("eth_estimateGas"), proxy.Count("eth_getTransactionCount"), proxy.Count("eth_sendRawTransaction"))
	}
	// Verify read-only diagnostics STILL work while degraded!
	if gotBal, rErr := be.AccountBalanceChecked(ctx, anvilAliceAddr); rErr != nil || gotBal != 0 {
		t.Fatalf("read-only AccountBalanceChecked must stay available while degraded: bal=%d err=%v", gotBal, rErr)
	}
	if cons := be.AuditConservation(); !cons.Conserved || cons.AuditError != "" {
		t.Fatalf("read-only AuditConservation must stay available while degraded: %+v", cons)
	}
	// Verify standalone client (without degraded journal) is NOT falsely blocked!
	standaloneCli := NewEVMClient(proxy.server.URL, 1)
	standaloneCli.SetExpectedChainID(LocalAnvilChainID)
	standaloneData := abiEncodeCall("depositCredit(address,uint256)", abiWordAddress(aliceKey.Address()), abiWordUint64(1))
	if _, sErr := standaloneCli.SendTx(ctx, adminKey, &contractAddr, standaloneData); sErr != nil {
		t.Fatalf("standalone client without degraded journal must not be blocked: %v", sErr)
	}

	// 4. SyncAndReload boundary tests (MUST NOT unlock on DirSync fail, missing file ENOENT, corrupt JSON, or Read fail!):
	// 4a. DirSync still fails -> stays degraded.
	if err := be.Journal().SyncAndReload(); err == nil {
		t.Fatal("SyncAndReload must fail when DirSync fails")
	}
	if deg, _ := be.Journal().DurabilityDegraded(); !deg {
		t.Fatal("SyncAndReload DirSync failure must keep durabilityDegraded=true")
	}

	// 4b. DirSync succeeds, Read fails -> stays degraded.
	failDirSync.Store(false)
	if err := be.Journal().SyncAndReload(); err == nil {
		t.Fatal("SyncAndReload must fail when ReadFile fails")
	}
	if deg, aligned, _ := be.Journal().DurabilityStatus(); !deg || aligned {
		t.Fatalf("SyncAndReload Read failure must keep degraded=true aligned=false, got deg=%v aligned=%v", deg, aligned)
	}

	// 4c. Journal file MISSING (os.ErrNotExist) -> MUST refuse to unlock!
	failRead.Store(false)
	backupPath := jPath + ".bak"
	if err := os.Rename(jPath, backupPath); err != nil {
		t.Fatal(err)
	}
	if err := be.Journal().SyncAndReload(); err == nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("SyncAndReload MUST fail with os.ErrNotExist when journal file is missing, got %v", err)
	}
	if deg, aligned, dErr := be.Journal().DurabilityStatus(); !deg || aligned || !strings.Contains(dErr.Error(), "simulated EIO on parent dir sync") {
		t.Fatalf("ENOENT must keep degraded=true and preserve original error context: deg=%v aligned=%v err=%v", deg, aligned, dErr)
	}

	// 4d. Journal file CORRUPT JSON -> MUST refuse to unlock!
	if err := os.WriteFile(jPath, []byte("{corrupt-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := be.Journal().SyncAndReload(); err == nil || !strings.Contains(err.Error(), "corrupt tx journal") {
		t.Fatalf("SyncAndReload MUST fail on corrupt JSON, got %v", err)
	}
	if deg, _ := be.Journal().DurabilityDegraded(); !deg {
		t.Fatal("corrupt JSON must keep durabilityDegraded=true")
	}

	// 4e. Restore valid renamed file -> SyncAndReload succeeds, reloads disk records, and clears latch!
	if err := os.Rename(backupPath, jPath); err != nil {
		t.Fatal(err)
	}
	if err := be.Journal().SyncAndReload(); err != nil {
		t.Fatalf("SyncAndReload with valid file and healthy DirSync failed: %v", err)
	}
	if deg, aligned, dErr := be.Journal().DurabilityStatus(); deg || !aligned || dErr != nil {
		t.Fatalf("expected clean state after SyncAndReload, got deg=%v aligned=%v err=%v", deg, aligned, dErr)
	}
	reloadedRec, ok := be.Journal().Get("p3-dirsync-and-reload-fail")
	if !ok || reloadedRec.Status != TxStatusUnknown {
		t.Fatalf("expected reloaded UNKNOWN record from disk, got %+v", reloadedRec)
	}
	// Verify admin nonce only moved by the standalone 1-credit deposit (+1), never by any blocked write!
	if n, _ := rawCli.LatestNonce(ctx, adminKey.Address()); n != adminNonceBefore+1 {
		t.Fatalf("unexpected admin nonce %d (want %d)", n, adminNonceBefore+1)
	}
}

// TestEVM3B_P2_NonceTooLowAndAmbiguousBroadcastRPCVerificationPaths verifies both
// P2 edge paths plus HTTP 502 UNVERIFIED mapping:
//   - Path A: recoverManagedTxLocked nonce-too-low -> secondary GetReceipt RPC 503 returns TxRPCVerificationError;
//     secondary GetReceipt null returns explicit superseded error (no new nonce);
//     secondary GetReceipt found canonically confirms cleanly
//   - Path B: SendManagedTx ambiguous broadcast error -> GetReceipt 503 returns TxRPCVerificationError;
//     TxByHash 503 returns TxRPCVerificationError; both null returns TxTimeoutError (UNKNOWN preserved);
//     TxByHash in-mempool promotes UNKNOWN -> BROADCAST and waits cleanly
//   - HTTP layer maps TxRPCVerificationError to 502 UNVERIFIED with request_id and tx_hash
func TestEVM3B_P2_NonceTooLowAndAmbiguousBroadcastRPCVerificationPaths(t *testing.T) {
	anvilURL := startLocalAnvil(t)
	contractAddr, codeHash, deployBlk := deployTestTreasury(t, anvilURL, 60)
	proxy := newProgrammableRPCProxy(t, anvilURL)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	adminKey, _ := ParseEVMPrivateKeyHex(anvilAdminKeyHex)
	rawCli := NewEVMClient(anvilURL, 1)

	keyDir := filepath.Join(t.TempDir(), "keys")
	dataDir := filepath.Join(t.TempDir(), "data")
	ksStore, _ := NewExternalDirKeyStore(keyDir)

	be, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:           proxy.server.URL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  LocalAnvilChainID,
		ExpectedCodeHash: codeHash,
		VVAKeyHex:        anvilVVAKeyHex,
		AdminKeyHex:      anvilAdminKeyHex,
		DeployBlock:      deployBlk,
		DataDir:          dataDir,
		TxTimeout:        5 * time.Second,
		InitialPollDelay: 15 * time.Millisecond,
		MaxPollDelay:     50 * time.Millisecond,
		KeyStore:         ksStore,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	// Seed an unbroadcast UNKNOWN record to test Path A (recoverManagedTxLocked nonce-too-low).
	be.Client().beforeBroadcastHook = func(rec *TxJournalRecord) error {
		return errors.New("seed unbroadcast UNKNOWN for nonce-too-low tests")
	}
	if _, err := be.DepositWithRequestID(ctx, "p2-ntl-req", anvilAliceAddr, 12_000); err == nil {
		t.Fatal("expected seeded error")
	}
	be.Client().beforeBroadcastHook = nil
	ntlRec, ok := be.Journal().Get("p2-ntl-req")
	if !ok || ntlRec.Status != TxStatusUnknown {
		t.Fatalf("expected seeded UNKNOWN record, got %+v", ntlRec)
	}

	// Path A1: nonce too low + secondary GetReceipt returns HTTP 503 -> MUST return TxRPCVerificationError!
	proxy.ResetCounts()
	var rcptCallsA1 atomic.Int32
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_getTransactionReceipt" {
			if rcptCallsA1.Add(1) == 1 {
				return http.StatusOK, []byte(`{"jsonrpc":"2.0","id":1,"result":null}`)
			}
			return http.StatusServiceUnavailable, []byte("secondary receipt lookup 503")
		}
		if method == "eth_getTransactionByHash" {
			return http.StatusOK, []byte(`{"jsonrpc":"2.0","id":1,"result":null}`)
		}
		if method == "eth_sendRawTransaction" {
			return http.StatusOK, []byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"nonce too low"}}`)
		}
		return forward()
	})
	_, err = be.DepositWithRequestID(ctx, "p2-ntl-req", anvilAliceAddr, 12_000)
	var rpcVerErr *TxRPCVerificationError
	if !errors.As(err, &rpcVerErr) || rpcVerErr.RequestID != "p2-ntl-req" || rpcVerErr.TxHash != ntlRec.TransactionHash || rpcVerErr.JournalStatus != TxStatusUnknown {
		t.Fatalf("Path A1: expected TxRPCVerificationError on secondary receipt RPC failure, got %v", err)
	}
	if proxy.Count("eth_sendRawTransaction") != 1 {
		t.Fatalf("Path A1: expected exactly 1 rebroadcast attempt, got %d", proxy.Count("eth_sendRawTransaction"))
	}

	// Path A2: nonce too low + secondary GetReceipt returns null -> explicit superseded error (NOT TxTimeoutError, no new nonce)!
	proxy.ResetCounts()
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_getTransactionReceipt" || method == "eth_getTransactionByHash" {
			return http.StatusOK, []byte(`{"jsonrpc":"2.0","id":1,"result":null}`)
		}
		if method == "eth_sendRawTransaction" {
			return http.StatusOK, []byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"nonce too low"}}`)
		}
		return forward()
	})
	_, err = be.DepositWithRequestID(ctx, "p2-ntl-req", anvilAliceAddr, 12_000)
	var toErr *TxTimeoutError
	if err == nil || errors.As(err, &toErr) || !strings.Contains(err.Error(), "nonce too low") || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("Path A2: expected explicit nonce-consumed/receipt-not-found error (not timeout), got %v", err)
	}
	stillNtl, _ := be.Journal().Get("p2-ntl-req")
	if stillNtl.TransactionHash != ntlRec.TransactionHash || stillNtl.Nonce != ntlRec.Nonce {
		t.Fatalf("Path A2: must preserve original tx hash & nonce, got %+v", stillNtl)
	}

	// Path A3: real tx actually mines on Anvil; recovery hits simulated "nonce too low" -> secondary GetReceipt finds real receipt -> CONFIRMED!
	proxy.SetHandler(nil)
	// Broadcast the exact saved RawSignedTransaction directly to Anvil and wait until mined!
	if _, bErr := rawCli.rpcCall(ctx, "eth_sendRawTransaction", ntlRec.RawSignedTransaction); bErr != nil {
		t.Fatalf("direct mine of seeded raw tx: %v", bErr)
	}
	if _, wErr := rawCli.waitReceipt(ctx, ntlRec.TransactionHash); wErr != nil {
		t.Fatalf("wait direct mine of seeded raw tx: %v", wErr)
	}
	var rcptCallsA3 atomic.Int32
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_getTransactionReceipt" && rcptCallsA3.Add(1) == 1 {
			return http.StatusOK, []byte(`{"jsonrpc":"2.0","id":1,"result":null}`)
		}
		if method == "eth_getTransactionByHash" {
			return http.StatusOK, []byte(`{"jsonrpc":"2.0","id":1,"result":null}`)
		}
		if method == "eth_getTransactionCount" {
			return http.StatusOK, []byte(`{"jsonrpc":"2.0","id":1,"result":"0x` + hex.EncodeToString([]byte{byte(ntlRec.Nonce)}) + `"}`)
		}
		if method == "eth_sendRawTransaction" {
			return http.StatusOK, []byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"nonce too low"}}`)
		}
		return forward()
	})
	balA3, err := be.DepositWithRequestID(ctx, "p2-ntl-req", anvilAliceAddr, 12_000)
	if err != nil || balA3 != 12_000 {
		t.Fatalf("Path A3: expected canonical confirmation from secondary receipt after nonce too low, got bal=%d err=%v", balA3, err)
	}
	confA3, _ := be.Journal().Get("p2-ntl-req")
	if confA3.Status != TxStatusConfirmed || confA3.TransactionHash != ntlRec.TransactionHash {
		t.Fatalf("Path A3: expected CONFIRMED with original TxHash, got %+v", confA3)
	}
	nonceAfterA3, _ := rawCli.LatestNonce(ctx, adminKey.Address())

	// Path B1: SendManagedTx broadcast error + follow-up GetReceipt RPC 503 -> TxRPCVerificationError!
	proxy.ResetCounts()
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_sendRawTransaction" {
			return http.StatusServiceUnavailable, []byte("ambiguous broadcast 503")
		}
		if method == "eth_getTransactionReceipt" {
			return http.StatusServiceUnavailable, []byte("receipt check 503")
		}
		return forward()
	})
	_, err = be.DepositWithRequestID(ctx, "p2-b1-rcpt-503", anvilAliceAddr, 5_000)
	if !errors.As(err, &rpcVerErr) || rpcVerErr.RequestID != "p2-b1-rcpt-503" || rpcVerErr.TxHash == "" {
		t.Fatalf("Path B1: expected TxRPCVerificationError, got %v", err)
	}
	if proxy.Count("eth_sendRawTransaction") != 1 {
		t.Fatalf("Path B1: expected 1 broadcast attempt, got %d", proxy.Count("eth_sendRawTransaction"))
	}
	if recB1, ok := be.Journal().Get("p2-b1-rcpt-503"); !ok || recB1.Status != TxStatusUnknown {
		t.Fatalf("Path B1: expected UNKNOWN preserved, got %+v", recB1)
	}

	// Path B1 over HTTP: verify 502 UNVERIFIED with request_id and tx_hash!
	ts := httptest.NewServer(HTTPHandlerWithBackend(be, HTTPConfig{
		AdminAuthToken: "adm-tok",
		UserAuthToken:  "usr-tok",
	}))
	defer ts.Close()
	httpReqBody := bytes.NewBufferString(`{"account":"` + anvilAliceAddr + `","amount":5000}`)
	httpReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/v1/admin/credits/issue", httpReqBody)
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer adm-tok")
	httpReq.Header.Set("Idempotency-Key", "p2-b1-rcpt-503")
	httpResp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatal(err)
	}
	rawHTTP, _ := io.ReadAll(httpResp.Body)
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("HTTP TxRPCVerificationError expected 502, got %d body=%s", httpResp.StatusCode, string(rawHTTP))
	}
	var parsedHTTP map[string]any
	_ = json.Unmarshal(rawHTTP, &parsedHTTP)
	if parsedHTTP["status"] != "UNVERIFIED" || parsedHTTP["request_id"] != "p2-b1-rcpt-503" || parsedHTTP["tx_hash"] == "" {
		t.Fatalf("HTTP 502 UNVERIFIED payload missing fields: %s", string(rawHTTP))
	}

	// Cleanly recover p2-b1-rcpt-503 first so nonce ordering stays clean for Path B2/B3.
	proxy.SetHandler(nil)
	if bal, err := be.DepositWithRequestID(ctx, "p2-b1-rcpt-503", anvilAliceAddr, 5_000); err != nil || bal != 17_000 {
		t.Fatalf("recover p2-b1-rcpt-503: bal=%d err=%v", bal, err)
	}

	// Path B2: SendManagedTx broadcast error + GetReceipt null + TxByHash RPC 503 -> TxRPCVerificationError!
	proxy.ResetCounts()
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_sendRawTransaction" {
			return http.StatusServiceUnavailable, []byte("ambiguous broadcast 503")
		}
		if method == "eth_getTransactionReceipt" {
			return http.StatusOK, []byte(`{"jsonrpc":"2.0","id":1,"result":null}`)
		}
		if method == "eth_getTransactionByHash" {
			return http.StatusServiceUnavailable, []byte("mempool check 503")
		}
		return forward()
	})
	_, err = be.DepositWithRequestID(ctx, "p2-b2-pool-503", anvilAliceAddr, 5_000)
	if !errors.As(err, &rpcVerErr) || rpcVerErr.RequestID != "p2-b2-pool-503" || rpcVerErr.TxHash == "" {
		t.Fatalf("Path B2: expected TxRPCVerificationError on TxByHash 503, got %v", err)
	}
	if proxy.Count("eth_sendRawTransaction") != 1 {
		t.Fatalf("Path B2: expected 1 broadcast attempt, got %d", proxy.Count("eth_sendRawTransaction"))
	}
	if recB2, ok := be.Journal().Get("p2-b2-pool-503"); !ok || recB2.Status != TxStatusUnknown {
		t.Fatalf("Path B2: expected UNKNOWN preserved, got %+v", recB2)
	}
	proxy.SetHandler(nil)
	if bal, err := be.DepositWithRequestID(ctx, "p2-b2-pool-503", anvilAliceAddr, 5_000); err != nil || bal != 22_000 {
		t.Fatalf("recover p2-b2-pool-503: bal=%d err=%v", bal, err)
	}

	// Path B3: SendManagedTx broadcast error + BOTH GetReceipt and TxByHash succeed returning null -> TxTimeoutError + UNKNOWN preserved!
	proxy.ResetCounts()
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_sendRawTransaction" {
			return http.StatusServiceUnavailable, []byte("dropped before node")
		}
		return forward()
	})
	_, err = be.DepositWithRequestID(ctx, "p2-b3-both-null", anvilAliceAddr, 5_000)
	if !errors.As(err, &toErr) || toErr.TxHash == "" {
		t.Fatalf("Path B3: expected TxTimeoutError when both GetReceipt and TxByHash succeed returning null, got %v", err)
	}
	if proxy.Count("eth_sendRawTransaction") != 1 {
		t.Fatalf("Path B3: expected 1 broadcast attempt, got %d", proxy.Count("eth_sendRawTransaction"))
	}
	recB3, ok := be.Journal().Get("p2-b3-both-null")
	if !ok || recB3.Status != TxStatusUnknown || recB3.TransactionHash != toErr.TxHash {
		t.Fatalf("Path B3: expected UNKNOWN preserved, got %+v", recB3)
	}
	proxy.SetHandler(nil)
	if bal, err := be.DepositWithRequestID(ctx, "p2-b3-both-null", anvilAliceAddr, 5_000); err != nil || bal != 27_000 {
		t.Fatalf("recover p2-b3-both-null: bal=%d err=%v", bal, err)
	}

	// Path B4: SendManagedTx ambiguous broadcast error + GetReceipt returns null once + TxByHash sees tx in mempool ->
	//          promotes UNKNOWN -> BROADCAST and confirms cleanly!
	proxy.ResetCounts()
	var b4Sent atomic.Bool
	var b4RcptNullOnce atomic.Bool
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_sendRawTransaction" && !b4Sent.Swap(true) {
			// Forward to Anvil so tx actually lands, then return connection reset!
			_, _ = forward()
			return 0, nil
		}
		if b4Sent.Load() && method == "eth_getTransactionReceipt" && !b4RcptNullOnce.Swap(true) {
			return http.StatusOK, []byte(`{"jsonrpc":"2.0","id":1,"result":null}`)
		}
		return forward()
	})
	balB4, err := be.DepositWithRequestID(ctx, "p2-b4-in-pool", anvilAliceAddr, 3_000)
	if err != nil || balB4 != 30_000 {
		t.Fatalf("Path B4: expected in-mempool promotion and confirmation, got bal=%d err=%v", balB4, err)
	}
	if proxy.Count("eth_sendRawTransaction") != 1 {
		t.Fatalf("Path B4: expected 1 broadcast attempt, got %d", proxy.Count("eth_sendRawTransaction"))
	}

	// Verify exact total nonce advance (A3 + B1 + B2 + B3 + B4 = +4 after A3) and exact Alice balance 30,000!
	if gotBal, err := be.AccountBalanceChecked(ctx, anvilAliceAddr); err != nil || gotBal != 30_000 {
		t.Fatalf("final Alice balance mismatch: got %d err=%v", gotBal, err)
	}
	if finalNonce, _ := rawCli.LatestNonce(ctx, adminKey.Address()); finalNonce != nonceAfterA3+4 {
		t.Fatalf("final admin nonce mismatch: got %d want %d", finalNonce, nonceAfterA3+4)
	}
}

// TestEVM3B_P2FinalClosure_ReceiptAndReconcileRPCVerification verifies all 8
// EVM-3B-P2 Final Closure fault cases (P2-A through P2-H):
//   - P2-A: Receipt exists, eth_getBlockByNumber (BlockHash) returns 503 (both waitReceipt and finalizeFromReceiptLocked)
//   - P2-B: Receipt exists, eth_blockNumber returns 503
//   - P2-C: reconcileSignerLocked GetReceipt returns 503 -> blocks new tx with TxRPCVerificationError
//   - P2-D: reconcileSignerLocked TxByHash returns 503 -> blocks new tx with TxRPCVerificationError
//   - P2-E: reconcileSignerLocked LatestNonce returns 503 -> blocks new tx with TxRPCVerificationError
//   - P2-F: reconcileSignerLocked secondary GetReceipt returns 503 (both latestNonce>nonce and post-rebroadcast)
//   - P2-H: reconcileSignerLocked ambiguous rebroadcast (receipt & mempool null) -> blocks new tx, preserves UNKNOWN
//   - P2-G: RPC recovers -> exact original tx confirms cleanly and subsequent new tx succeeds on nonce+1
func TestEVM3B_P2FinalClosure_ReceiptAndReconcileRPCVerification(t *testing.T) {
	anvilURL := startLocalAnvil(t)
	contractAddr, codeHash, deployBlk := deployTestTreasury(t, anvilURL, 60)
	proxy := newProgrammableRPCProxy(t, anvilURL)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	adminKey, _ := ParseEVMPrivateKeyHex(anvilAdminKeyHex)
	rawCli := NewEVMClient(anvilURL, 1)

	keyDir := filepath.Join(t.TempDir(), "keys")
	dataDir := filepath.Join(t.TempDir(), "data")
	ksStore, _ := NewExternalDirKeyStore(keyDir)

	be, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:           proxy.server.URL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  LocalAnvilChainID,
		ExpectedCodeHash: codeHash,
		VVAKeyHex:        anvilVVAKeyHex,
		AdminKeyHex:      anvilAdminKeyHex,
		DeployBlock:      deployBlk,
		DataDir:          dataDir,
		TxTimeout:        5 * time.Second,
		InitialPollDelay: 15 * time.Millisecond,
		MaxPollDelay:     50 * time.Millisecond,
		KeyStore:         ksStore,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()
	// Speed up deterministic transient retry exhaustion inside rpcCall.
	be.Client().rpcBaseBackoff = 10 * time.Millisecond

	startNonce, err := rawCli.LatestNonce(ctx, adminKey.Address())
	if err != nil {
		t.Fatal(err)
	}

	// -------------------------------------------------------------------------
	// P2-A (Part 1 - waitReceipt / waitAndRecordLocked path):
	// Broadcast succeeds and mines on Anvil; Receipt is returned cleanly,
	// then eth_getBlockByNumber returns 503 -> MUST return TxRPCVerificationError
	// (op=eth_getBlockByNumber), NOT TxTimeoutError, keeping Journal BROADCAST.
	// -------------------------------------------------------------------------
	proxy.ResetCounts()
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_getBlockByNumber" {
			return http.StatusServiceUnavailable, []byte("blockhash lookup 503")
		}
		return forward()
	})
	_, err = be.DepositWithRequestID(ctx, "p2a-wait-req", anvilAliceAddr, 10_000)
	var rpcVerErr *TxRPCVerificationError
	var toErr *TxTimeoutError
	if !errors.As(err, &rpcVerErr) || errors.As(err, &toErr) {
		t.Fatalf("P2-A(wait): expected TxRPCVerificationError (not timeout), got %v", err)
	}
	recWait, ok := be.Journal().Get("p2a-wait-req")
	if !ok || recWait.Status != TxStatusBroadcast {
		t.Fatalf("P2-A(wait): expected Journal preserved as BROADCAST, got %+v", recWait)
	}
	if rpcVerErr.RequestID != "p2a-wait-req" || rpcVerErr.TxHash != recWait.TransactionHash ||
		rpcVerErr.JournalStatus != TxStatusBroadcast || rpcVerErr.Operation != "eth_getBlockByNumber" {
		t.Fatalf("P2-A(wait): unexpected TxRPCVerificationError fields: %+v", rpcVerErr)
	}
	if proxy.Count("eth_sendRawTransaction") != 1 {
		t.Fatalf("P2-A(wait): expected exact 1 broadcast, got %d", proxy.Count("eth_sendRawTransaction"))
	}
	// Recover p2a-wait-req cleanly once RPC is healthy (zero extra broadcasts).
	proxy.SetHandler(nil)
	proxy.ResetCounts()
	if bal, err := be.DepositWithRequestID(ctx, "p2a-wait-req", anvilAliceAddr, 10_000); err != nil || bal != 10_000 {
		t.Fatalf("P2-A(wait) recovery failed: bal=%d err=%v", bal, err)
	}
	if proxy.Count("eth_sendRawTransaction") != 0 {
		t.Fatalf("P2-A(wait) recovery must not rebroadcast already-mined tx, sends=%d", proxy.Count("eth_sendRawTransaction"))
	}

	// -------------------------------------------------------------------------
	// P2-A (Part 2 - finalizeFromReceiptLocked path) & P2-B (eth_blockNumber 503):
	// Seed an UNKNOWN tx, mine its exact RawSignedTransaction directly on Anvil,
	// then recover while eth_getBlockByNumber / eth_blockNumber returns 503.
	// Journal status MUST remain UNKNOWN (not mutated to BROADCAST), zero extra sends.
	// -------------------------------------------------------------------------
	be.Client().beforeBroadcastHook = func(rec *TxJournalRecord) error {
		return errors.New("seed unbroadcast UNKNOWN for finalizeFromReceiptLocked test")
	}
	if _, err := be.DepositWithRequestID(ctx, "p2a-finalize-req", anvilAliceAddr, 11_000); err == nil {
		t.Fatal("expected seeded beforeBroadcast error")
	}
	be.Client().beforeBroadcastHook = nil
	recFin, ok := be.Journal().Get("p2a-finalize-req")
	if !ok || recFin.Status != TxStatusUnknown {
		t.Fatalf("expected seeded UNKNOWN record, got %+v", recFin)
	}
	if _, bErr := rawCli.rpcCall(ctx, "eth_sendRawTransaction", recFin.RawSignedTransaction); bErr != nil {
		t.Fatalf("direct mine of p2a-finalize-req raw tx: %v", bErr)
	}
	if _, wErr := rawCli.waitReceipt(ctx, recFin.TransactionHash); wErr != nil {
		t.Fatalf("wait direct mine of p2a-finalize-req raw tx: %v", wErr)
	}

	// P2-A(finalize): eth_getBlockByNumber returns 503.
	proxy.ResetCounts()
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_getBlockByNumber" {
			return http.StatusServiceUnavailable, []byte("blockhash 503 in finalize")
		}
		return forward()
	})
	_, err = be.DepositWithRequestID(ctx, "p2a-finalize-req", anvilAliceAddr, 11_000)
	if !errors.As(err, &rpcVerErr) || errors.As(err, &toErr) {
		t.Fatalf("P2-A(finalize): expected TxRPCVerificationError, got %v", err)
	}
	if rpcVerErr.RequestID != "p2a-finalize-req" || rpcVerErr.TxHash != recFin.TransactionHash ||
		rpcVerErr.JournalStatus != TxStatusUnknown || rpcVerErr.Operation != "eth_getBlockByNumber" {
		t.Fatalf("P2-A(finalize): unexpected TxRPCVerificationError fields: %+v", rpcVerErr)
	}
	if still, _ := be.Journal().Get("p2a-finalize-req"); still.Status != TxStatusUnknown || still.TransactionHash != recFin.TransactionHash || still.Nonce != recFin.Nonce {
		t.Fatalf("P2-A(finalize): Journal must stay unchanged UNKNOWN, got %+v", still)
	}
	if proxy.Count("eth_sendRawTransaction") != 0 {
		t.Fatalf("P2-A(finalize): expected 0 broadcasts, got %d", proxy.Count("eth_sendRawTransaction"))
	}

	// Verify HTTP 502 UNVERIFIED response structure and zero secret leakage.
	ts := httptest.NewServer(HTTPHandlerWithBackend(be, HTTPConfig{
		AdminAuthToken: "adm-tok",
		UserAuthToken:  "usr-tok",
	}))
	defer ts.Close()
	httpReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/v1/admin/credits/issue",
		bytes.NewBufferString(`{"account":"`+anvilAliceAddr+`","amount":11000}`))
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer adm-tok")
	httpReq.Header.Set("Idempotency-Key", "p2a-finalize-req")
	httpResp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatal(err)
	}
	rawBody, _ := io.ReadAll(httpResp.Body)
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("P2-A HTTP: expected 502, got %d body=%s", httpResp.StatusCode, string(rawBody))
	}
	var parsed map[string]any
	if err := json.Unmarshal(rawBody, &parsed); err != nil {
		t.Fatalf("P2-A HTTP invalid JSON: %v", err)
	}
	if parsed["ok"] != false || parsed["status"] != "UNVERIFIED" ||
		parsed["request_id"] != "p2a-finalize-req" || parsed["tx_hash"] != recFin.TransactionHash ||
		parsed["operation"] != "eth_getBlockByNumber" {
		t.Fatalf("P2-A HTTP unexpected payload: %s", string(rawBody))
	}
	if strings.Contains(string(rawBody), recFin.RawSignedTransaction) || strings.Contains(string(rawBody), anvilAdminKeyHex) {
		t.Fatalf("P2-A HTTP leaked sensitive raw tx or private key: %s", string(rawBody))
	}

	// P2-B: Receipt exists, eth_blockNumber returns 503.
	proxy.ResetCounts()
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_blockNumber" {
			return http.StatusServiceUnavailable, []byte("blockNumber 503")
		}
		return forward()
	})
	_, err = be.DepositWithRequestID(ctx, "p2a-finalize-req", anvilAliceAddr, 11_000)
	if !errors.As(err, &rpcVerErr) || errors.As(err, &toErr) {
		t.Fatalf("P2-B: expected TxRPCVerificationError, got %v", err)
	}
	if rpcVerErr.RequestID != "p2a-finalize-req" || rpcVerErr.TxHash != recFin.TransactionHash ||
		rpcVerErr.JournalStatus != TxStatusUnknown || rpcVerErr.Operation != "eth_blockNumber" {
		t.Fatalf("P2-B: unexpected TxRPCVerificationError fields: %+v", rpcVerErr)
	}
	if still, _ := be.Journal().Get("p2a-finalize-req"); still.Status != TxStatusUnknown || still.TransactionHash != recFin.TransactionHash {
		t.Fatalf("P2-B: Journal must stay unchanged UNKNOWN, got %+v", still)
	}
	if proxy.Count("eth_sendRawTransaction") != 0 {
		t.Fatalf("P2-B: expected 0 broadcasts, got %d", proxy.Count("eth_sendRawTransaction"))
	}

	// Recover p2a-finalize-req cleanly once RPC is healthy.
	proxy.SetHandler(nil)
	proxy.ResetCounts()
	if bal, err := be.DepositWithRequestID(ctx, "p2a-finalize-req", anvilAliceAddr, 11_000); err != nil || bal != 21_000 {
		t.Fatalf("P2-B recovery failed: bal=%d err=%v", bal, err)
	}
	if proxy.Count("eth_sendRawTransaction") != 0 {
		t.Fatalf("P2-B recovery must not rebroadcast mined tx, sends=%d", proxy.Count("eth_sendRawTransaction"))
	}

	// -------------------------------------------------------------------------
	// P2-C, P2-D, P2-E, P2-F, P2-H, P2-G:
	// Seed an unbroadcast UNKNOWN record "p2-rec-old", then send a DIFFERENT
	// RequestID "p2-rec-new" to trigger reconcileSignerLocked(ctx, signer, true).
	// Every RPC verification failure or ambiguous rebroadcast MUST block creating
	// "p2-rec-new" and preserve "p2-rec-old" intact!
	// -------------------------------------------------------------------------
	be.Client().beforeBroadcastHook = func(rec *TxJournalRecord) error {
		return errors.New("seed unbroadcast UNKNOWN for reconcile tests")
	}
	if _, err := be.DepositWithRequestID(ctx, "p2-rec-old", anvilAliceAddr, 13_000); err == nil {
		t.Fatal("expected seeded beforeBroadcast error")
	}
	be.Client().beforeBroadcastHook = nil
	oldRec, ok := be.Journal().Get("p2-rec-old")
	if !ok || oldRec.Status != TxStatusUnknown {
		t.Fatalf("expected seeded UNKNOWN old record, got %+v", oldRec)
	}
	nonceBeforeReconcile, _ := rawCli.LatestNonce(ctx, adminKey.Address())

	assertOldPreservedAndNewBlocked := func(label string, wantSends int) {
		t.Helper()
		if _, exists := be.Journal().Get("p2-rec-new"); exists {
			t.Fatalf("%s: new request MUST NOT be created in Journal when reconcile fails", label)
		}
		cur, exists := be.Journal().Get("p2-rec-old")
		if !exists || cur.Status != TxStatusUnknown || cur.TransactionHash != oldRec.TransactionHash || cur.Nonce != oldRec.Nonce {
			t.Fatalf("%s: old record corrupted: got %+v want hash=%s nonce=%d UNKNOWN", label, cur, oldRec.TransactionHash, oldRec.Nonce)
		}
		if proxy.Count("eth_sendRawTransaction") != wantSends {
			t.Fatalf("%s: unexpected eth_sendRawTransaction count=%d want=%d", label, proxy.Count("eth_sendRawTransaction"), wantSends)
		}
		if curNonce, _ := rawCli.LatestNonce(ctx, adminKey.Address()); curNonce != nonceBeforeReconcile {
			t.Fatalf("%s: signer nonce moved unexpectedly %d -> %d", label, nonceBeforeReconcile, curNonce)
		}
	}

	// P2-C: reconcile GetReceipt returns 503.
	proxy.ResetCounts()
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_getTransactionReceipt" {
			return http.StatusServiceUnavailable, []byte("reconcile receipt 503")
		}
		return forward()
	})
	_, err = be.DepositWithRequestID(ctx, "p2-rec-new", anvilAliceAddr, 14_000)
	if !errors.As(err, &rpcVerErr) || rpcVerErr.RequestID != "p2-rec-old" ||
		rpcVerErr.TxHash != oldRec.TransactionHash || rpcVerErr.JournalStatus != TxStatusUnknown ||
		rpcVerErr.Operation != "eth_getTransactionReceipt" {
		t.Fatalf("P2-C: expected TxRPCVerificationError on reconcile GetReceipt, got %v", err)
	}
	assertOldPreservedAndNewBlocked("P2-C", 0)

	// P2-D: reconcile TxByHash returns 503.
	proxy.ResetCounts()
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_getTransactionByHash" {
			return http.StatusServiceUnavailable, []byte("reconcile txByHash 503")
		}
		return forward()
	})
	_, err = be.DepositWithRequestID(ctx, "p2-rec-new", anvilAliceAddr, 14_000)
	if !errors.As(err, &rpcVerErr) || rpcVerErr.RequestID != "p2-rec-old" ||
		rpcVerErr.TxHash != oldRec.TransactionHash || rpcVerErr.JournalStatus != TxStatusUnknown ||
		rpcVerErr.Operation != "eth_getTransactionByHash" {
		t.Fatalf("P2-D: expected TxRPCVerificationError on reconcile TxByHash, got %v", err)
	}
	assertOldPreservedAndNewBlocked("P2-D", 0)

	// P2-E: reconcile LatestNonce (eth_getTransactionCount) returns 503.
	proxy.ResetCounts()
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_getTransactionCount" {
			return http.StatusServiceUnavailable, []byte("reconcile latestNonce 503")
		}
		return forward()
	})
	_, err = be.DepositWithRequestID(ctx, "p2-rec-new", anvilAliceAddr, 14_000)
	if !errors.As(err, &rpcVerErr) || rpcVerErr.RequestID != "p2-rec-old" ||
		rpcVerErr.TxHash != oldRec.TransactionHash || rpcVerErr.JournalStatus != TxStatusUnknown ||
		rpcVerErr.Operation != "eth_getTransactionCount" {
		t.Fatalf("P2-E: expected TxRPCVerificationError on reconcile LatestNonce, got %v", err)
	}
	assertOldPreservedAndNewBlocked("P2-E", 0)

	// P2-F (Part 1): reconcile secondary GetReceipt under latestNonce > rec.Nonce returns 503.
	proxy.ResetCounts()
	var rcptCallsF1 atomic.Int32
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_getTransactionReceipt" {
			if rcptCallsF1.Add(1) == 1 {
				return http.StatusOK, []byte(`{"jsonrpc":"2.0","id":1,"result":null}`)
			}
			return http.StatusServiceUnavailable, []byte("reconcile secondary receipt 503")
		}
		if method == "eth_getTransactionCount" {
			return http.StatusOK, []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"result":"0x%x"}`, oldRec.Nonce+1))
		}
		return forward()
	})
	_, err = be.DepositWithRequestID(ctx, "p2-rec-new", anvilAliceAddr, 14_000)
	if !errors.As(err, &rpcVerErr) || rpcVerErr.RequestID != "p2-rec-old" ||
		rpcVerErr.TxHash != oldRec.TransactionHash || rpcVerErr.JournalStatus != TxStatusUnknown ||
		rpcVerErr.Operation != "eth_getTransactionReceipt_recheck" {
		t.Fatalf("P2-F(recheck): expected TxRPCVerificationError on secondary GetReceipt, got %v", err)
	}
	assertOldPreservedAndNewBlocked("P2-F(recheck)", 0)

	// P2-F (Part 2): reconcile rebroadcast ambiguous 503 + post-rebroadcast GetReceipt 503.
	proxy.ResetCounts()
	var rcptCallsF2 atomic.Int32
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_getTransactionReceipt" {
			if rcptCallsF2.Add(1) == 1 {
				return http.StatusOK, []byte(`{"jsonrpc":"2.0","id":1,"result":null}`)
			}
			return http.StatusServiceUnavailable, []byte("post-rebroadcast receipt 503")
		}
		if method == "eth_sendRawTransaction" {
			return http.StatusServiceUnavailable, []byte("ambiguous rebroadcast 503")
		}
		return forward()
	})
	_, err = be.DepositWithRequestID(ctx, "p2-rec-new", anvilAliceAddr, 14_000)
	if !errors.As(err, &rpcVerErr) || rpcVerErr.RequestID != "p2-rec-old" ||
		rpcVerErr.TxHash != oldRec.TransactionHash || rpcVerErr.JournalStatus != TxStatusUnknown ||
		rpcVerErr.Operation != "eth_getTransactionReceipt_post_rebroadcast" {
		t.Fatalf("P2-F(post-rebroadcast): expected TxRPCVerificationError, got %v", err)
	}
	assertOldPreservedAndNewBlocked("P2-F(post-rebroadcast)", 1)

	// P2-H: reconcile rebroadcast fails ambiguously and both Receipt & mempool cleanly return null ->
	// MUST still block creating "p2-rec-new" (no second business tx!) and preserve "p2-rec-old" UNKNOWN.
	proxy.ResetCounts()
	proxy.SetHandler(func(method string, params []json.RawMessage, forward func() (int, []byte)) (int, []byte) {
		if method == "eth_sendRawTransaction" {
			return http.StatusServiceUnavailable, []byte("dropped before node")
		}
		return forward()
	})
	_, err = be.DepositWithRequestID(ctx, "p2-rec-new", anvilAliceAddr, 14_000)
	if !errors.As(err, &toErr) || toErr.TxHash != oldRec.TransactionHash {
		t.Fatalf("P2-H: expected TxTimeoutError referencing old tx hash (blocking new tx), got %v", err)
	}
	assertOldPreservedAndNewBlocked("P2-H", 1)

	// P2-G: RPC recovers -> retry recovers exact original "p2-rec-old" cleanly,
	// and then "p2-rec-new" succeeds cleanly on oldNonce+1 with exact total balance!
	proxy.SetHandler(nil)
	proxy.ResetCounts()
	balOld, err := be.DepositWithRequestID(ctx, "p2-rec-old", anvilAliceAddr, 13_000)
	if err != nil || balOld != 34_000 {
		t.Fatalf("P2-G(old): expected original tx recovery to balance 34,000, got bal=%d err=%v", balOld, err)
	}
	confOld, _ := be.Journal().Get("p2-rec-old")
	if confOld.Status != TxStatusConfirmed || confOld.TransactionHash != oldRec.TransactionHash || confOld.Nonce != oldRec.Nonce {
		t.Fatalf("P2-G(old): expected CONFIRMED with exact original TxHash/Nonce, got %+v", confOld)
	}
	if proxy.Count("eth_sendRawTransaction") != 1 {
		t.Fatalf("P2-G(old): expected exact 1 rebroadcast of original raw tx, got %d", proxy.Count("eth_sendRawTransaction"))
	}

	balNew, err := be.DepositWithRequestID(ctx, "p2-rec-new", anvilAliceAddr, 14_000)
	if err != nil || balNew != 48_000 {
		t.Fatalf("P2-G(new): expected new tx balance 48,000, got bal=%d err=%v", balNew, err)
	}
	confNew, _ := be.Journal().Get("p2-rec-new")
	if confNew.Status != TxStatusConfirmed || confNew.Nonce != oldRec.Nonce+1 {
		t.Fatalf("P2-G(new): expected CONFIRMED at nonce %d, got %+v", oldRec.Nonce+1, confNew)
	}
	if finalNonce, _ := rawCli.LatestNonce(ctx, adminKey.Address()); finalNonce != startNonce+4 {
		t.Fatalf("P2-G final admin nonce mismatch: got %d want %d", finalNonce, startNonce+4)
	}
}
