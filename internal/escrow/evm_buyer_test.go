package escrow

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/onionmeter"
)

const (
	// Anvil Account #3 (test-only local dev account, NEVER mainnet/testnet).
	anvilBobKeyHex = "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6"
	anvilBobAddr   = "0x90f79bf6eb2c4f870365e785982e1f101e93b906"
)

func setupEVMBuyerTestEnv(t *testing.T) (rpcURL string, manifestPath string, srv *httptest.Server, be *EVMTreasuryBackend, adminTok, userTok string) {
	t.Helper()
	bytecodeHex := loadCompiledTreasuryBytecode(t)
	rpcURL = startLocalAnvil(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	adminKey, _ := ParseEVMPrivateKeyHex(anvilAdminKeyHex)
	vvaKey, _ := ParseEVMPrivateKeyHex(anvilVVAKeyHex)
	cli := NewEVMClient(rpcURL, 1)

	contractAddr, deployRcpt, err := DeployTreasuryOnChain(ctx, cli, adminKey, bytecodeHex, adminKey.Address(), vvaKey.Address(), 60)
	if err != nil {
		t.Fatalf("DeployTreasuryOnChain: %v", err)
	}
	code, err := cli.GetCode(ctx, contractAddr)
	if err != nil || len(code) == 0 {
		t.Fatalf("GetCode: %v", err)
	}
	scopeRaw, err := cli.Call(ctx, nil, contractAddr, abiEncodeCall("SCOPE()"))
	if err != nil {
		t.Fatalf("SCOPE(): %v", err)
	}
	scopeStr, err := decodeABIString(scopeRaw)
	if err != nil {
		t.Fatalf("decode SCOPE: %v", err)
	}
	deployBlock, _ := parseHexUint64(deployRcpt.BlockNumber)

	tmp := t.TempDir()
	manifestPath = filepath.Join(tmp, "deployment-manifest.json")
	m := &EVMDeploymentManifest{
		ChainID:         LocalAnvilChainID,
		ContractAddress: contractAddr.Hex(),
		RuntimeCodeHash: ComputeRuntimeCodeHash(code),
		Scope:           scopeStr,
		Admin:           adminKey.AddressHex(),
		VVA:             vvaKey.AddressHex(),
		DeployTxHash:    deployRcpt.TransactionHash,
		DeployBlock:     deployBlock,
		DeployBlockHash: deployRcpt.BlockHash,
		Confirmations:   1,
	}
	if err := SaveEVMDeploymentManifest(manifestPath, m); err != nil {
		t.Fatalf("SaveEVMDeploymentManifest: %v", err)
	}

	ksStore, err := NewExternalDirKeyStore(filepath.Join(tmp, "vva-keys"))
	if err != nil {
		t.Fatalf("NewExternalDirKeyStore: %v", err)
	}
	be, err = NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:           rpcURL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  LocalAnvilChainID,
		ExpectedCodeHash: m.RuntimeCodeHash,
		VVAKeyHex:        anvilVVAKeyHex,
		AdminKeyHex:      anvilAdminKeyHex,
		Confirmations:    1,
		DeployBlock:      deployBlock,
		DataDir:          filepath.Join(tmp, "vva-data"),
		KeyStore:         ksStore,
	})
	if err != nil {
		t.Fatalf("NewEVMTreasuryBackend: %v", err)
	}
	t.Cleanup(func() { _ = be.Close() })

	now := time.Now().UTC().Truncate(time.Second)
	ks, err := blindvoucher.GenerateIssuerKeySet(60_000, now.Add(-time.Minute), now.Add(24*time.Hour))
	if err != nil {
		t.Fatalf("GenerateIssuerKeySet: %v", err)
	}
	if err := be.RegisterKeySet(ks); err != nil {
		t.Fatalf("RegisterKeySet: %v", err)
	}

	adminTok = "test-admin-token-123456"
	userTok = "test-user-token-123456"
	srv = httptest.NewServer(HTTPHandlerWithBackend(be, HTTPConfig{
		AdminAuthToken:  adminTok,
		UserAuthToken:   userTok,
		RequireUserAuth: true,
	}))
	t.Cleanup(srv.Close)
	return rpcURL, manifestPath, srv, be, adminTok, userTok
}

func TestEVMBuyer_BatchPurchaseIdempotencyRecoveryAndRelayBalance(t *testing.T) {
	rpcURL, manifestPath, srv, be, adminTok, userTok := setupEVMBuyerTestEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	httpCLI := NewHTTPClient(srv.URL)
	httpCLI.AdminToken = adminTok
	httpCLI.AuthToken = userTok

	// 1. Seed Alice and Bob test credits via Admin API.
	if bal, err := httpCLI.AdminIssueCreditWithKey(ctx, "seed-alice-1", anvilAliceAddr, 300_000); err != nil || bal != 300_000 {
		t.Fatalf("seed alice: bal=%d err=%v", bal, err)
	}
	if bal, err := httpCLI.AdminIssueCreditWithKey(ctx, "seed-bob-1", anvilBobAddr, 180_000); err != nil || bal != 180_000 {
		t.Fatalf("seed bob: bal=%d err=%v", bal, err)
	}

	buyerDir := filepath.Join(t.TempDir(), "buyer-alice")
	walletPath := filepath.Join(buyerDir, "wallet.json")

	// 2. Fresh Buyer batch purchase (3 vouchers x 60,000 = 180,000).
	res1, err := BuyVoucherBatchEVM(ctx, BuyerBatchConfig{
		RPCURL:       rpcURL,
		ManifestPath: manifestPath,
		EscrowURL:    srv.URL,
		UserToken:    userTok,
		BuyerKeyHex:  anvilAliceKeyHex,
		Count:        3,
		RequestID:    "alice-purchase-req-1",
		BuyerDir:     buyerDir,
		WalletPath:   walletPath,
	})
	if err != nil {
		t.Fatalf("BuyVoucherBatchEVM #1: %v", err)
	}
	if res1.Count != 3 || res1.TotalCost != 180_000 || res1.MintedNow != 3 || res1.WalletAvailable != 3 || res1.Resumed {
		t.Fatalf("unexpected res1: %+v", res1)
	}
	if res1.TxHash == "" || res1.TxStatus != TxStatusConfirmed {
		t.Fatalf("expected confirmed tx hash, got: %+v", res1)
	}
	// Check 0600 file permissions on wallet and batch journal.
	if st, err := os.Stat(walletPath); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("wallet perms want 0600, got %v err=%v", st.Mode().Perm(), err)
	}
	if st, err := os.Stat(res1.BatchJournalPath); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("batch journal perms want 0600, got %v err=%v", st.Mode().Perm(), err)
	}
	balAfter1, err := httpCLI.AccountBalance(ctx, anvilAliceAddr)
	if err != nil || balAfter1 != 120_000 {
		t.Fatalf("alice balance after batch #1 want 120000, got %d err=%v", balAfter1, err)
	}

	// 3. Exact retry with same RequestID MUST be idempotent (zero double charge!).
	res2, err := BuyVoucherBatchEVM(ctx, BuyerBatchConfig{
		RPCURL:       rpcURL,
		ManifestPath: manifestPath,
		EscrowURL:    srv.URL,
		UserToken:    userTok,
		BuyerKeyHex:  anvilAliceKeyHex,
		Count:        3,
		RequestID:    "alice-purchase-req-1",
		BuyerDir:     buyerDir,
		WalletPath:   walletPath,
	})
	if err != nil {
		t.Fatalf("BuyVoucherBatchEVM retry: %v", err)
	}
	if !res2.Resumed || !res2.AlreadyOnChain || res2.MintedNow != 0 || res2.WalletAvailable != 3 || res2.BatchID != res1.BatchID {
		t.Fatalf("unexpected idempotent retry res2: %+v", res2)
	}
	balAfter2, _ := httpCLI.AccountBalance(ctx, anvilAliceAddr)
	if balAfter2 != 120_000 {
		t.Fatalf("double charge detected on retry! bal=%d", balAfter2)
	}

	// 4. Reusing same RequestID with conflicting Count MUST fail with ErrIdempotencyConflict.
	_, err = BuyVoucherBatchEVM(ctx, BuyerBatchConfig{
		RPCURL:       rpcURL,
		ManifestPath: manifestPath,
		EscrowURL:    srv.URL,
		UserToken:    userTok,
		BuyerKeyHex:  anvilAliceKeyHex,
		Count:        2,
		RequestID:    "alice-purchase-req-1",
		BuyerDir:     buyerDir,
		WalletPath:   walletPath,
	})
	if !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict on conflicting count, got: %v", err)
	}

	// 5. Simulate partial blind-sign crash recovery: mark items 1 & 2 incomplete in journal,
	// delete wallet, and resume — MUST NOT send a second on-chain buyVoucherBatch tx!
	j, err := blindvoucher.LoadMintBatchJournal(res1.BatchJournalPath)
	if err != nil {
		t.Fatalf("LoadMintBatchJournal: %v", err)
	}
	j.Items[1].Completed = false
	j.Items[1].Voucher = nil
	j.Items[2].Completed = false
	j.Items[2].Voucher = nil
	if err := blindvoucher.SaveMintBatchJournal(res1.BatchJournalPath, j); err != nil {
		t.Fatalf("SaveMintBatchJournal: %v", err)
	}
	_ = os.Remove(walletPath)

	res3, err := BuyVoucherBatchEVM(ctx, BuyerBatchConfig{
		RPCURL:       rpcURL,
		ManifestPath: manifestPath,
		EscrowURL:    srv.URL,
		UserToken:    userTok,
		BuyerKeyHex:  anvilAliceKeyHex,
		Count:        3,
		RequestID:    "alice-purchase-req-1",
		BuyerDir:     buyerDir,
		WalletPath:   walletPath,
	})
	if err != nil {
		t.Fatalf("BuyVoucherBatchEVM crash resume: %v", err)
	}
	if !res3.Resumed || !res3.AlreadyOnChain || res3.MintedNow != 2 || res3.WalletAvailable != 3 {
		t.Fatalf("unexpected crash resume res3: %+v", res3)
	}
	balAfter3, _ := httpCLI.AccountBalance(ctx, anvilAliceAddr)
	if balAfter3 != 120_000 {
		t.Fatalf("crash resume charged buyer again! bal=%d", balAfter3)
	}

	// 6. Concurrent purchases from distinct buyers (Alice & Bob) succeed independently without lock conflict.
	bobDir := filepath.Join(t.TempDir(), "buyer-bob")
	bobWallet := filepath.Join(bobDir, "wallet.json")
	var wg sync.WaitGroup
	var aliceErr, bobErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, aliceErr = BuyVoucherBatchEVM(ctx, BuyerBatchConfig{
			RPCURL:       rpcURL,
			ManifestPath: manifestPath,
			EscrowURL:    srv.URL,
			UserToken:    userTok,
			BuyerKeyHex:  anvilAliceKeyHex,
			Count:        1,
			RequestID:    "alice-purchase-req-2",
			BuyerDir:     buyerDir,
			WalletPath:   walletPath,
		})
	}()
	go func() {
		defer wg.Done()
		_, bobErr = BuyVoucherBatchEVM(ctx, BuyerBatchConfig{
			RPCURL:       rpcURL,
			ManifestPath: manifestPath,
			EscrowURL:    srv.URL,
			UserToken:    userTok,
			BuyerKeyHex:  anvilBobKeyHex,
			Count:        2,
			RequestID:    "bob-purchase-req-1",
			BuyerDir:     bobDir,
			WalletPath:   bobWallet,
		})
	}()
	wg.Wait()
	if aliceErr != nil || bobErr != nil {
		t.Fatalf("concurrent distinct buyers failed: alice=%v bob=%v", aliceErr, bobErr)
	}

	// 7. Redeem one purchased voucher -> settle dual-signed receipt -> verify GET /v1/relay/balance (no Admin token!).
	w, err := blindvoucher.LoadWalletJSON(walletPath)
	if err != nil || len(w.Entries) != 4 {
		t.Fatalf("expected 4 wallet vouchers for Alice, got len=%d err=%v", len(w.Entries), err)
	}
	relayPub, relayPriv, _ := ed25519.GenerateKey(rand.Reader)
	peerPub, peerPriv, _ := ed25519.GenerateKey(rand.Reader)
	var cidBytes [16]byte
	_, _ = rand.Read(cidBytes[:])
	cid := hex.EncodeToString(cidBytes[:])
	now := time.Now().UTC().Truncate(time.Second)
	entry := w.Entries[0]
	auth, err := blindvoucher.SignRedeemAuthorization(entry.Voucher, ed25519.PrivateKey(entry.RedeemPriv), 1, onionmeter.DirectionForward, relayPub, peerPub, 20_000, 3, now.Add(10*time.Minute))
	if err != nil {
		t.Fatalf("SignRedeemAuthorization: %v", err)
	}
	grant, err := httpCLI.RedeemVoucherForGrant(ctx, &blindvoucher.FundedVoucherOrder{Voucher: entry.Voucher, Auth: auth}, cid)
	if err != nil {
		t.Fatalf("RedeemVoucherForGrant: %v", err)
	}
	rcpt := &onionmeter.LinkReceipt{
		Format:      onionmeter.LinkReceiptFormat,
		GrantHash:   grant.GrantHash,
		Epoch:       grant.Epoch,
		CircID:      grant.CircID,
		LinkID:      grant.LinkID,
		Direction:   grant.Direction,
		ByteUnit:    grant.ByteUnit,
		Seq:         1,
		CumBytes:    2400,
		CumPackets:  2,
		MaxBytes:    grant.MaxBytes,
		SenderPub:   append([]byte(nil), relayPub...),
		ReceiverPub: append([]byte(nil), peerPub...),
	}
	if err := rcpt.SignReceiver(peerPriv); err != nil {
		t.Fatalf("SignReceiver: %v", err)
	}
	if err := rcpt.CountersignSender(relayPriv); err != nil {
		t.Fatalf("CountersignSender: %v", err)
	}
	sres, err := httpCLI.SettleReceipt(ctx, rcpt)
	if err != nil || sres.DeltaAmount != 7200 {
		t.Fatalf("SettleReceipt: res=%+v err=%v", sres, err)
	}

	// Query /v1/relay/balance using an unauthenticated HTTPClient (no Admin/User token!).
	anonCLI := NewHTTPClient(srv.URL)
	rbal, err := anonCLI.RelayBalance(ctx, hex.EncodeToString(relayPub))
	if err != nil || rbal != 7200 {
		t.Fatalf("GET /v1/relay/balance want 7200, got %d err=%v", rbal, err)
	}

	assertEVMConserved(t, be)
}

func TestEVMBuyer_InsufficientBalanceLeavesNoOrphanJournal(t *testing.T) {
	rpcURL, manifestPath, srv, _, adminTok, userTok := setupEVMBuyerTestEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	httpCLI := NewHTTPClient(srv.URL)
	httpCLI.AdminToken = adminTok
	httpCLI.AuthToken = userTok
	if _, err := httpCLI.AdminIssueCreditWithKey(ctx, "seed-short-1", anvilAliceAddr, 60_000); err != nil {
		t.Fatal(err)
	}

	buyerDir := filepath.Join(t.TempDir(), "buyer-short")
	walletPath := filepath.Join(buyerDir, "wallet.json")
	_, err := BuyVoucherBatchEVM(ctx, BuyerBatchConfig{
		RPCURL:       rpcURL,
		ManifestPath: manifestPath,
		EscrowURL:    srv.URL,
		UserToken:    userTok,
		BuyerKeyHex:  anvilAliceKeyHex,
		Count:        5, // needs 300,000, Alice only has 60,000
		RequestID:    "short-balance-req-1",
		BuyerDir:     buyerDir,
		WalletPath:   walletPath,
	})
	if !errors.Is(err, ErrInsufficientBalance) {
		t.Fatalf("expected ErrInsufficientBalance, got: %v", err)
	}
	entries, rerr := os.ReadDir(filepath.Join(buyerDir, "batches"))
	if rerr == nil && len(entries) != 0 {
		t.Fatalf("Bug #3 regression: insufficient balance left %d orphan batch journal(s) on disk", len(entries))
	}
}
