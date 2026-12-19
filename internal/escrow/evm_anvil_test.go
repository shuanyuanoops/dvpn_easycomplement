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
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/onionmeter"
)

const (
	// Standard Anvil deterministic test keys (test-only, NEVER mainnet).
	anvilAdminKeyHex = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
	anvilAdminAddr   = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
	anvilVVAKeyHex   = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
	anvilVVAAddr     = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8"
	anvilAliceKeyHex = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"
	anvilAliceAddr   = "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc"
	anvilRefundAddr  = "0x90f79bf6eb2c4f870365e785982e1f101e93b906"
	anvilAttackAddr  = "0x15d34aaf54267db7d7c367839aaf71a00a2c6a65"
)

func TestEVMKeyDerivationAndAddressValidation(t *testing.T) {
	cases := []struct {
		key  string
		want string
	}{
		{anvilAdminKeyHex, anvilAdminAddr},
		{anvilVVAKeyHex, anvilVVAAddr},
		{anvilAliceKeyHex, anvilAliceAddr},
	}
	for _, tc := range cases {
		k, err := ParseEVMPrivateKeyHex(tc.key)
		if err != nil {
			t.Fatalf("ParseEVMPrivateKeyHex: %v", err)
		}
		if got := k.AddressHex(); got != tc.want {
			t.Fatalf("derived address %s != want %s", got, tc.want)
		}
	}

	if got := "0x" + hex.EncodeToString(topicGrantFunded[:]); got != "0x8272096dffc9df3d4e71045aff059a5bb5c4ee73589125872a22d708dd9a0a79" {
		t.Fatalf("GrantFunded topic mismatch: %s", got)
	}

	if _, norm, err := ParseCanonicalEVMAddress("0x90F79bf6EB2c4f870365E785982E1f101E93b906"); err != nil || norm != anvilRefundAddr {
		t.Fatalf("expected valid checksummed address, got norm=%q err=%v", norm, err)
	}
	for _, bad := range []string{"", "alice", "0x1234", "0x0000000000000000000000000000000000000000", "90f79bf6eb2c4f870365e785982e1f101e93b906"} {
		if _, _, err := ParseCanonicalEVMAddress(bad); err == nil {
			t.Fatalf("expected ParseCanonicalEVMAddress(%q) to fail", bad)
		}
	}
}

func TestLocalDisputeSecurityFixes(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	svc, err := OpenService("", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := blindvoucher.GenerateIssuerKeySet(30_000, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterKeySet(ks); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Deposit("alice", 30_000); err != nil {
		t.Fatal(err)
	}
	blinded, bst, err := blindvoucher.PrepareAndBlind(&ks.Public)
	if err != nil {
		t.Fatal(err)
	}
	bsig, err := svc.MintBlindVoucher("alice", ks.Public.KeyID, blinded, now)
	if err != nil {
		t.Fatal(err)
	}
	v, err := blindvoucher.Finalize(&ks.Public, bst, bsig, now)
	if err != nil {
		t.Fatal(err)
	}
	relayPub, relayPriv, _ := ed25519.GenerateKey(rand.Reader)
	peerPub, peerPriv, _ := ed25519.GenerateKey(rand.Reader)
	cid := hex.EncodeToString(make([]byte, 16))
	auth, err := blindvoucher.SignRedeemAuthorization(v, bst.RedeemPriv, 1, onionmeter.DirectionForward, relayPub, peerPub, 10_000, 3, now.Add(5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	grant, err := svc.RedeemVoucherForGrant(v, auth, cid, now)
	if err != nil {
		t.Fatal(err)
	}

	// 1. HTTP /dispute without half_receipt and without admin auth MUST return 403.
	h := HTTPHandlerWithConfig(svc, HTTPConfig{AdminAuthToken: "adm-secret"})
	ts := httptest.NewServer(h)
	defer ts.Close()
	body, _ := json.Marshal(map[string]any{
		"grant_hash":        grant.GrantHash,
		"unconfirmed_bytes": 5000,
	})
	resp, err := http.Post(ts.URL+"/v1/disputes", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unauthenticated half_receipt-less dispute expected 403, got %d", resp.StatusCode)
	}

	// 2. Opening a dispute strictly AFTER expiresAt + grace MUST fail.
	sm, err := onionmeter.NewSenderMeterForGrant(grant, onionmeter.CreditWindowConfig{MinWindowBytes: 64 << 10, MaxWindowBytes: 64 << 10}, relayPriv)
	if err != nil {
		t.Fatal(err)
	}
	rm, err := onionmeter.NewReceiverMeterForGrant(grant, 1000, peerPriv)
	if err != nil {
		t.Fatal(err)
	}
	res1, _ := sm.TryReserve(1000)
	_ = sm.MarkSent(res1)
	ack1, _ := rm.RecordReceived(1000)
	if _, err := svc.RecordDispute(grant.GrantHash, onionmeter.DisputeHalfReceipt, "too late", ack1, 0, now.Add(7*time.Minute)); err == nil {
		t.Fatal("expected post-grace RecordDispute to be rejected")
	}

	// 3. Double-payout prevention after ResolveDispute:
	//    Settle 1000B (=3000), dispute next 1000B (=3000), ResolveDispute pays 3000 (total PaidAmount=6000).
	//    Then submit dual-signed receipt for CumBytes=2000 (=6000) -> MUST NOT pay another 3000!
	//    Submit CumBytes=3000 (=9000) -> MUST only pay delta 3000 (total PaidAmount=9000, not 12000)!
	rcpt1, err := sm.AcceptReceiverAck(ack1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SettleReceipt(rcpt1, now); err != nil {
		t.Fatal(err)
	}
	res2, _ := sm.TryReserve(1000)
	_ = sm.MarkSent(res2)
	ack2, _ := rm.RecordReceived(1000)
	if _, err := svc.RecordDispute(grant.GrantHash, onionmeter.DisputeHalfReceipt, "offline", ack2, 0, now); err != nil {
		t.Fatal(err)
	}
	if err := svc.ResolveDispute(grant.GrantHash, 3000); err != nil {
		t.Fatal(err)
	}
	rcpt2, err := sm.AcceptReceiverAck(ack2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SettleReceipt(rcpt2, now); err == nil {
		t.Fatal("expected receipt already covered by ResolveDispute to be rejected (no double payout)")
	}
	res3, _ := sm.TryReserve(1000)
	_ = sm.MarkSent(res3)
	ack3, _ := rm.RecordReceived(1000)
	rcpt3, err := sm.AcceptReceiverAck(ack3)
	if err != nil {
		t.Fatal(err)
	}
	sres3, err := svc.SettleReceipt(rcpt3, now)
	if err != nil {
		t.Fatalf("SettleReceipt beyond resolved amount failed: %v", err)
	}
	if sres3.DeltaAmount != 3000 || sres3.TotalAmount != 9000 || svc.RelayBalance(relayPub) != 9000 {
		t.Fatalf("double-payout bug! sres3=%+v relayBal=%d (want delta=3000 total=9000)", sres3, svc.RelayBalance(relayPub))
	}
	assertConserved(t, svc)
}

func findAnvilBinary() string {
	if p, err := exec.LookPath("anvil"); err == nil {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil {
		cand := filepath.Join(home, ".foundry", "bin", "anvil")
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	return ""
}

func loadCompiledTreasuryBytecode(t *testing.T) string {
	t.Helper()
	out := os.Getenv("FOUNDRY_OUT")
	if out == "" {
		out = filepath.Join("..", "..", "contracts", "out")
	}
	artifactPath := filepath.Join(out, "DVPNVoucherTreasury.sol", "DVPNVoucherTreasury.json")
	raw, err := os.ReadFile(artifactPath)
	if err != nil {
		t.Skipf("compiled contract artifact %s not found (run `forge build --root contracts` first): %v", artifactPath, err)
	}
	var art struct {
		Bytecode struct {
			Object string `json:"object"`
		} `json:"bytecode"`
	}
	if err := json.Unmarshal(raw, &art); err != nil || strings.TrimSpace(art.Bytecode.Object) == "" {
		t.Fatalf("failed to decode bytecode from %s: %v", artifactPath, err)
	}
	return art.Bytecode.Object
}

func startLocalAnvil(t *testing.T) string {
	t.Helper()
	anvilBin := findAnvilBinary()
	if anvilBin == "" {
		t.Skip("anvil binary not found; skipping live Anvil EVM-2 integration test")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port for anvil: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	cmd := exec.Command(anvilBin, "--host", "127.0.0.1", "--port", fmt.Sprintf("%d", port), "--chain-id", "31337", "--silent")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start anvil: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	rpcURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	cli := NewEVMClient(rpcURL, 1)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		_, err := cli.ChainID(ctx)
		cancel()
		if err == nil {
			return rpcURL
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("anvil did not become ready on %s: %s", rpcURL, stderr.String())
	return ""
}

func anvilWarpAndMine(t *testing.T, cli *EVMClient, seconds uint64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := cli.rpcCall(ctx, "evm_increaseTime", seconds); err != nil {
		t.Fatalf("evm_increaseTime: %v", err)
	}
	if _, err := cli.rpcCall(ctx, "evm_mine"); err != nil {
		t.Fatalf("evm_mine: %v", err)
	}
}

func assertEVMConserved(t *testing.T, be *EVMTreasuryBackend) ConservationReport {
	t.Helper()
	rep := be.AuditConservation()
	if !rep.Conserved {
		t.Fatalf("EVM conservation violated: %+v", rep)
	}
	return rep
}

func assertGrantsIdentical(t *testing.T, a, b *onionmeter.LinkGrant) {
	t.Helper()
	if a == nil || b == nil {
		t.Fatalf("nil grant comparison: a=%v b=%v", a, b)
	}
	if a.Format != b.Format ||
		a.GrantID != b.GrantID ||
		a.Epoch != b.Epoch ||
		a.CircID != b.CircID ||
		a.LinkID != b.LinkID ||
		a.Direction != b.Direction ||
		!bytes.Equal(a.NodePub, b.NodePub) ||
		!bytes.Equal(a.PeerPub, b.PeerPub) ||
		a.ByteUnit != b.ByteUnit ||
		a.MaxBytes != b.MaxBytes ||
		a.PricePerByte != b.PricePerByte ||
		a.IssuedAt != b.IssuedAt ||
		a.ExpiresAt != b.ExpiresAt ||
		a.GrantHash != b.GrantHash ||
		!bytes.Equal(a.IssuerPub, b.IssuerPub) ||
		!bytes.Equal(a.IssuerSig, b.IssuerSig) ||
		a.VoucherNullifier != b.VoucherNullifier ||
		a.FundedAmount != b.FundedAmount ||
		!bytes.Equal(a.EscrowPub, b.EscrowPub) ||
		!bytes.Equal(a.EscrowSig, b.EscrowSig) {
		t.Fatalf("recovered LinkGrant diverged from original!\norig=%+v\nrecv=%+v", a, b)
	}
}

// TestEVM2_FullRealGoSchemeA_AnvilIntegration runs the complete real Go Scheme A
// stack (RFC 9474 blind vouchers, MintBatchJournal, Ed25519 Redeem/Refund auths,
// LinkGrant, SenderMeter/ReceiverMeter dual-signed LinkReceipts) directly against
// a live Anvil node running DVPNVoucherTreasury.sol, verifying all EVM-1.1-C and
// EVM-2 acceptance criteria including stateless VVA crash recovery and key rotation.
func TestEVM2_FullRealGoSchemeA_AnvilIntegration(t *testing.T) {
	bytecodeHex := loadCompiledTreasuryBytecode(t)
	rpcURL := startLocalAnvil(t)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	adminKey, _ := ParseEVMPrivateKeyHex(anvilAdminKeyHex)
	vvaKey, _ := ParseEVMPrivateKeyHex(anvilVVAKeyHex)
	aliceKey, _ := ParseEVMPrivateKeyHex(anvilAliceKeyHex)
	cli := NewEVMClient(rpcURL, 1)

	// 1. Deploy DVPNVoucherTreasury(ADMIN, VVA, grace=60s) on live Anvil.
	contractAddr, _, err := DeployTreasuryOnChain(ctx, cli, adminKey, bytecodeHex, adminKey.Address(), vvaKey.Address(), 60)
	if err != nil {
		t.Fatalf("DeployTreasuryOnChain: %v", err)
	}

	_, escrowPriv1, _ := ed25519.GenerateKey(rand.Reader)
	escrowPub1 := escrowPriv1.Public().(ed25519.PublicKey)

	be, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:       rpcURL,
		ContractAddr: contractAddr.Hex(),
		VVAKeyHex:    anvilVVAKeyHex,
		AdminKeyHex:  anvilAdminKeyHex,
		EscrowPriv:   escrowPriv1,
	})
	if err != nil {
		t.Fatalf("NewEVMTreasuryBackend: %v", err)
	}

	// Sync Go timestamps with live Anvil chain timestamp.
	chainTS, err := cli.BlockTimestamp(ctx)
	if err != nil {
		t.Fatalf("BlockTimestamp: %v", err)
	}
	now := time.Unix(int64(chainTS), 0).UTC()

	// 2. Register REAL 2048-bit RFC 9474 IssuerKeySet (denom=60,000, TTL=1h) on-chain.
	ks, err := blindvoucher.GenerateIssuerKeySet(60_000, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatalf("GenerateIssuerKeySet: %v", err)
	}
	if err := be.RegisterKeySet(ks); err != nil {
		t.Fatalf("RegisterKeySet on Anvil: %v", err)
	}

	// 3. Deposit 180,000 test credits for ALICE (3 vouchers).
	bal, err := be.Deposit(anvilAliceAddr, 180_000)
	if err != nil || bal != 180_000 {
		t.Fatalf("Deposit: bal=%d err=%v", bal, err)
	}
	assertEVMConserved(t, be)

	// 4. P0 Batch Purchase + MintBatchJournal crash-safe issuance & tampering checks.
	journalPath := filepath.Join(t.TempDir(), "mint-batch-alice.json")
	batchJournal, err := blindvoucher.PrepareVoucherBatch(&ks.Public, anvilAliceAddr, 3)
	if err != nil {
		t.Fatalf("PrepareVoucherBatch: %v", err)
	}
	if err := blindvoucher.SaveMintBatchJournal(journalPath, batchJournal); err != nil {
		t.Fatalf("SaveMintBatchJournal: %v", err)
	}

	// Buyer directly calls buyVoucherBatch on-chain (VVA never debits user account).
	if _, err := be.BuyVoucherBatchOnChain(ctx, aliceKey, batchJournal.KeyID, batchJournal.Count, batchJournal.BatchID, batchJournal.Commitment); err != nil {
		t.Fatalf("BuyVoucherBatchOnChain: %v", err)
	}
	if be.AccountBalance(anvilAliceAddr) != 0 {
		t.Fatalf("alice balance after batch buy=%d, want 0", be.AccountBalance(anvilAliceAddr))
	}

	leafHashes, err := batchJournal.LeafHashesBytes()
	if err != nil {
		t.Fatal(err)
	}

	// 4a. Same index with a DIFFERENT blinded message MUST be rejected!
	tamperedBlinded, _, err := blindvoucher.PrepareAndBlind(&ks.Public)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := be.MintBatchItem(ctx, anvilAliceAddr, batchJournal.BatchID, leafHashes, 0, tamperedBlinded); err == nil {
		t.Fatal("accepted tampered blinded_msg for batch index 0")
	}
	// 4b. Wrong buyer account MUST be rejected!
	if _, err := be.MintBatchItem(ctx, anvilAttackAddr, batchJournal.BatchID, leafHashes, 0, batchJournal.Items[0].BlindedMsg); err == nil {
		t.Fatal("accepted non-owner buyer claiming batch index 0")
	}
	// 4c. Out-of-bounds index (>= count) MUST be rejected!
	if _, err := be.MintBatchItem(ctx, anvilAliceAddr, batchJournal.BatchID, leafHashes, 3, batchJournal.Items[0].BlindedMsg); err == nil {
		t.Fatal("accepted out-of-bounds batch index 3")
	}

	// 4d. Mint item 0, then simulate BOTH client & VVA crash + stateless restart!
	sig0, err := be.MintBatchItem(ctx, anvilAliceAddr, batchJournal.BatchID, leafHashes, 0, batchJournal.Items[0].BlindedMsg)
	if err != nil {
		t.Fatalf("MintBatchItem[0]: %v", err)
	}

	// Stateless VVA restart + reload client MintBatchJournal from disk.
	restartedVVA, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:       rpcURL,
		ContractAddr: contractAddr.Hex(),
		VVAKeyHex:    anvilVVAKeyHex,
		AdminKeyHex:  anvilAdminKeyHex,
		EscrowPriv:   escrowPriv1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := restartedVVA.LoadIssuerKeySet(ks); err != nil {
		t.Fatal(err)
	}
	reloadedJournal, err := blindvoucher.LoadMintBatchJournal(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	reloadedLeaves, err := reloadedJournal.LeafHashesBytes()
	if err != nil {
		t.Fatal(err)
	}

	// Retry index 0 after restart -> exact identical deterministic blind signature!
	sig0Retry, err := restartedVVA.MintBatchItem(ctx, anvilAliceAddr, reloadedJournal.BatchID, reloadedLeaves, 0, reloadedJournal.Items[0].BlindedMsg)
	if err != nil {
		t.Fatalf("MintBatchItem[0] retry after restart: %v", err)
	}
	if !bytes.Equal(sig0, sig0Retry) {
		t.Fatal("deterministic RSA blind signature changed across restart retry")
	}
	sig1, err := restartedVVA.MintBatchItem(ctx, anvilAliceAddr, reloadedJournal.BatchID, reloadedLeaves, 1, reloadedJournal.Items[1].BlindedMsg)
	if err != nil {
		t.Fatalf("MintBatchItem[1]: %v", err)
	}
	sig2, err := restartedVVA.MintBatchItem(ctx, anvilAliceAddr, reloadedJournal.BatchID, reloadedLeaves, 2, reloadedJournal.Items[2].BlindedMsg)
	if err != nil {
		t.Fatalf("MintBatchItem[2]: %v", err)
	}

	// Unblind all 3 real RFC 9474 vouchers from reloaded journal!
	we0, err := reloadedJournal.FinalizeItem(&ks.Public, 0, sig0Retry, now)
	if err != nil {
		t.Fatalf("FinalizeItem[0]: %v", err)
	}
	we1, err := reloadedJournal.FinalizeItem(&ks.Public, 1, sig1, now)
	if err != nil {
		t.Fatalf("FinalizeItem[1]: %v", err)
	}
	we2, err := reloadedJournal.FinalizeItem(&ks.Public, 2, sig2, now)
	if err != nil {
		t.Fatalf("FinalizeItem[2]: %v", err)
	}
	_ = we2 // kept unspent in reserve to verify final reserve conservation (60,000)

	// 5. P1 Grant Redeem + Post-Commit Crash + Full 17-Field Stateless Recovery (even after Ed25519 key rotation!)
	relayPub, relayPriv, _ := ed25519.GenerateKey(rand.Reader)
	peerPub, peerPriv, _ := ed25519.GenerateKey(rand.Reader)
	var cidRaw [16]byte
	_, _ = rand.Read(cidRaw[:])
	cidHex := hex.EncodeToString(cidRaw[:])

	grantExpiry := now.Add(5 * time.Minute)
	rPriv0, _ := we0.PrivateKey()
	auth0, err := blindvoucher.SignRedeemAuthorization(
		we0.Voucher, rPriv0, 1, onionmeter.DirectionForward,
		relayPub, peerPub, 15_000, 3, grantExpiry,
	)
	if err != nil {
		t.Fatalf("SignRedeemAuthorization: %v", err)
	}

	// Simulate VVA crashing strictly AFTER on-chain redeemGrant succeeds and BEFORE returning Grant!
	simulatedCrashErr := errors.New("simulated VVA crash immediately after EVM redeemGrant confirmation")
	restartedVVA.afterOnChainRedeemHook = func() error { return simulatedCrashErr }
	if _, err := restartedVVA.RedeemVoucherForGrant(we0.Voucher, auth0, cidHex, now); !errors.Is(err, simulatedCrashErr) {
		t.Fatalf("expected simulated post-tx crash error, got %v", err)
	}
	restartedVVA.afterOnChainRedeemHook = nil

	// Spin up a BRAND-NEW stateless VVA that ALSO rotated its active Ed25519 key to escrowPriv2,
	// retaining escrowPriv1 only in historicalEscrowKeys!
	_, escrowPriv2, _ := ed25519.GenerateKey(rand.Reader)
	statelessVVA, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:       rpcURL,
		ContractAddr: contractAddr.Hex(),
		VVAKeyHex:    anvilVVAKeyHex,
		AdminKeyHex:  anvilAdminKeyHex,
		EscrowPriv:   escrowPriv2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := statelessVVA.LoadIssuerKeySet(ks); err != nil {
		t.Fatal(err)
	}
	if err := statelessVVA.AddHistoricalEscrowKey(escrowPriv1); err != nil {
		t.Fatal(err)
	}

	// Recover via /recover-grant (client does NOT know circID!)
	recGrant, found, err := statelessVVA.RecoverGrantByVoucher(we0.Voucher, auth0)
	if err != nil || !found || recGrant == nil {
		t.Fatalf("stateless RecoverGrantByVoucher failed: found=%v err=%v", found, err)
	}
	if err := recGrant.VerifySignature(); err != nil {
		t.Fatalf("recovered grant VerifySignature failed: %v", err)
	}
	if err := recGrant.VerifyEscrowBacking(escrowPub1); err != nil {
		t.Fatalf("recovered grant VerifyEscrowBacking(oldPub) failed: %v", err)
	}
	if recGrant.CircID != cidHex {
		t.Fatalf("recovered circ_id=%s != original %s", recGrant.CircID, cidHex)
	}

	// Retry RedeemVoucherForGrant with exact same (voucher, auth, circID) -> idempotent exact 17-field match, ZERO double lock!
	retriedGrant, err := statelessVVA.RedeemVoucherForGrant(we0.Voucher, auth0, cidHex, now)
	if err != nil {
		t.Fatalf("idempotent RedeemVoucherForGrant retry failed: %v", err)
	}
	assertGrantsIdentical(t, recGrant, retriedGrant)

	// Conflicting replay with different circID MUST fail with ErrNullifierAlreadyUsed!
	otherCID := hex.EncodeToString(bytes.Repeat([]byte{0xee}, 16))
	if _, err := statelessVVA.RedeemVoucherForGrant(we0.Voucher, auth0, otherCID, now); !errors.Is(err, ErrNullifierAlreadyUsed) {
		t.Fatalf("expected ErrNullifierAlreadyUsed on circID conflict, got %v", err)
	}

	// Verify reserve was locked ONLY ONCE (180,000 - 60,000 = 120,000 remaining reserve).
	cons := assertEVMConserved(t, statelessVVA)
	if cons.IssuerReserve != 120_000 || cons.GrantLockedTotal != 60_000 {
		t.Fatalf("unexpected post-redeem buckets: %+v", cons)
	}

	// Relay read-only authoritative on-chain backing verification!
	validOnChain, lockedBal, lockedGrace, err := statelessVVA.VerifyGrantOnChain(ctx, recGrant)
	if err != nil || !validOnChain || lockedBal != 60_000 || lockedGrace != 60 {
		t.Fatalf("VerifyGrantOnChain failed: valid=%v locked=%d grace=%d err=%v", validOnChain, lockedBal, lockedGrace, err)
	}
	tamperedGrant := recGrant.Clone()
	tamperedGrant.PricePerByte = 99
	if ok, _, _, err := statelessVVA.VerifyGrantOnChain(ctx, tamperedGrant); err != nil || ok {
		t.Fatalf("VerifyGrantOnChain accepted tampered price: ok=%v err=%v", ok, err)
	}

	// 6. P3 Real Go Dual-Signed Receipt Settlement + Exact Replay + Conflict + Stale + Overcap
	sm, err := onionmeter.NewSenderMeterForGrant(recGrant, onionmeter.CreditWindowConfig{MinWindowBytes: 64 << 10, MaxWindowBytes: 64 << 10}, relayPriv)
	if err != nil {
		t.Fatal(err)
	}
	rm, err := onionmeter.NewReceiverMeterForGrant(recGrant, 4800, peerPriv)
	if err != nil {
		t.Fatal(err)
	}

	// Forward 4,800 bytes (2 cells) -> real dual-signed LinkReceipt #1 (seq=1)
	for i := 0; i < 2; i++ {
		r, err := sm.TryReserve(2400)
		if err != nil {
			t.Fatal(err)
		}
		_ = sm.MarkSent(r)
		ack, err := rm.RecordReceived(2400)
		if err != nil {
			t.Fatal(err)
		}
		if ack != nil {
			if _, err := sm.AcceptReceiverAck(ack); err != nil {
				t.Fatal(err)
			}
		}
	}
	_, _, _, rcpt1 := sm.Snapshot()
	if rcpt1 == nil || rcpt1.CumBytes != 4800 {
		t.Fatalf("unexpected rcpt1: %+v", rcpt1)
	}

	sres1, err := statelessVVA.SettleReceipt(rcpt1, now)
	if err != nil || sres1.DeltaBytes != 4800 || sres1.DeltaAmount != 14_400 || sres1.Idempotent {
		t.Fatalf("SettleReceipt #1 failed: res=%+v err=%v", sres1, err)
	}
	if statelessVVA.RelayBalance(relayPub) != 14_400 {
		t.Fatalf("relay balance=%d, want 14400", statelessVVA.RelayBalance(relayPub))
	}

	// Exact replay of rcpt1 -> idempotent (0 delta, no double payout!)
	sres1Rep, err := statelessVVA.SettleReceipt(rcpt1, now)
	if err != nil || !sres1Rep.Idempotent || sres1Rep.DeltaAmount != 0 || statelessVVA.RelayBalance(relayPub) != 14_400 {
		t.Fatalf("exact replay failed: res=%+v bal=%d err=%v", sres1Rep, statelessVVA.RelayBalance(relayPub), err)
	}

	// Conflicting receipt at same seq (real dual-signed with different CumBytes!) -> MUST fail!
	conflictRcpt := rcpt1.Clone()
	conflictRcpt.CumBytes = 5000
	if err := conflictRcpt.SignReceiver(peerPriv); err != nil {
		t.Fatal(err)
	}
	if err := conflictRcpt.CountersignSender(relayPriv); err != nil {
		t.Fatal(err)
	}
	if _, err := statelessVVA.SettleReceipt(conflictRcpt, now); err == nil {
		t.Fatal("expected conflicting receipt at same seq to revert")
	}

	// Forward 7,200 more bytes (total 12,000B -> delta 7,200 * 3 = 21,600, total 36,000)
	for i := 0; i < 3; i++ {
		r, err := sm.TryReserve(2400)
		if err != nil {
			t.Fatal(err)
		}
		_ = sm.MarkSent(r)
		ack, err := rm.RecordReceived(2400)
		if err != nil {
			t.Fatal(err)
		}
		if ack != nil {
			if _, err := sm.AcceptReceiverAck(ack); err != nil {
				t.Fatal(err)
			}
		}
	}
	if flushAck, err := rm.FlushAck(); err != nil {
		t.Fatal(err)
	} else if flushAck != nil {
		if _, err := sm.AcceptReceiverAck(flushAck); err != nil {
			t.Fatal(err)
		}
	}
	_, _, _, rcpt2 := sm.Snapshot()
	sres2, err := statelessVVA.SettleReceipt(rcpt2, now)
	if err != nil || sres2.DeltaBytes != 7200 || sres2.DeltaAmount != 21_600 || sres2.Idempotent {
		t.Fatalf("SettleReceipt #2 failed: res=%+v err=%v", sres2, err)
	}
	if statelessVVA.RelayBalance(relayPub) != 36_000 {
		t.Fatalf("relay balance=%d, want 36000", statelessVVA.RelayBalance(relayPub))
	}

	// Stale seq replay (rcpt1 after rcpt2) -> MUST fail!
	if _, err := statelessVVA.SettleReceipt(rcpt1, now); err == nil {
		t.Fatal("expected stale receipt seq to be rejected")
	}

	// Overcap receipt (CumBytes > MaxBytes) -> MUST fail!
	overRcpt := rcpt2.Clone()
	overRcpt.Seq = rcpt2.Seq + 1
	overRcpt.CumBytes = 15_001
	if _, err := statelessVVA.SettleReceipt(overRcpt, now); err == nil {
		t.Fatal("expected overcap receipt to be rejected")
	}
	assertEVMConserved(t, statelessVVA)

	// 7. P4 EVM Dispute explicitly unsupported (both Go API and HTTP 501)
	if _, err := statelessVVA.RecordDispute(recGrant.GrantHash, onionmeter.DisputeHalfReceipt, "test", rcpt2, 0, now); !errors.Is(err, ErrDisputeUnsupportedOnEVM) {
		t.Fatalf("expected ErrDisputeUnsupportedOnEVM, got %v", err)
	}
	if err := statelessVVA.ResolveDispute(recGrant.GrantHash, 100); !errors.Is(err, ErrDisputeUnsupportedOnEVM) {
		t.Fatalf("expected ErrDisputeUnsupportedOnEVM, got %v", err)
	}
	evmHTTP := httptest.NewServer(HTTPHandlerWithBackend(statelessVVA, HTTPConfig{AdminAuthToken: "adm"}))
	defer evmHTTP.Close()
	dispReqBody, _ := json.Marshal(map[string]any{"grant_hash": recGrant.GrantHash, "half_receipt": rcpt2})
	dispResp, err := http.Post(evmHTTP.URL+"/v1/disputes", "application/json", bytes.NewReader(dispReqBody))
	if err != nil {
		t.Fatal(err)
	}
	dispResp.Body.Close()
	if dispResp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("EVM HTTP /v1/disputes expected 501, got %d", dispResp.StatusCode)
	}

	// 8. P2 RefundAuthorization address binding, tampering rejection, grace enforcement & refund
	rfAuth0, err := blindvoucher.SignRefundAuthorization(recGrant.GrantHash, anvilRefundAddr, rPriv0)
	if err != nil {
		t.Fatal(err)
	}
	// 8a. Tampering recipient without re-signing MUST fail!
	tamperedRF := *rfAuth0
	tamperedRF.DestAccount = anvilAttackAddr
	if _, err := statelessVVA.ClaimGrantRefund(recGrant.GrantHash, &tamperedRF, now); !errors.Is(err, blindvoucher.ErrInvalidRefundAuth) {
		t.Fatalf("expected ErrInvalidRefundAuth on tampered recipient, got %v", err)
	}
	// 8b. Non-EVM DestAccount string MUST fail even with valid Ed25519 signature!
	badAddrRF, _ := blindvoucher.SignRefundAuthorization(recGrant.GrantHash, "alice-refund", rPriv0)
	if _, err := statelessVVA.ClaimGrantRefund(recGrant.GrantHash, badAddrRF, now); !errors.Is(err, blindvoucher.ErrInvalidRefundAuth) {
		t.Fatalf("expected ErrInvalidRefundAuth for non-EVM DestAccount, got %v", err)
	}
	// 8c. Refund BEFORE expiresAt + grace MUST fail with ErrRefundTooEarly!
	if _, err := statelessVVA.ClaimGrantRefund(recGrant.GrantHash, rfAuth0, now); !errors.Is(err, ErrRefundTooEarly) {
		t.Fatalf("expected ErrRefundTooEarly before grace, got %v", err)
	}

	// 8d. Advance Anvil past Grant expiry (300s) + grace (60s) -> refund exact 24,000!
	anvilWarpAndMine(t, cli, 370)
	refRes, err := statelessVVA.ClaimGrantRefund(recGrant.GrantHash, rfAuth0, now)
	if err != nil || refRes.Amount != 24_000 || refRes.DestAccount != anvilRefundAddr {
		t.Fatalf("ClaimGrantRefund failed: res=%+v err=%v", refRes, err)
	}
	if statelessVVA.AccountBalance(anvilRefundAddr) != 24_000 {
		t.Fatalf("refund account balance=%d, want 24000", statelessVVA.AccountBalance(anvilRefundAddr))
	}

	// 8e. Duplicate refund MUST fail without double crediting!
	if _, err := statelessVVA.ClaimGrantRefund(recGrant.GrantHash, rfAuth0, now); !errors.Is(err, ErrAlreadyRefunded) {
		t.Fatalf("expected ErrAlreadyRefunded on duplicate refund, got %v", err)
	}
	if statelessVVA.AccountBalance(anvilRefundAddr) != 24_000 {
		t.Fatalf("duplicate refund mutated balance: %d", statelessVVA.AccountBalance(anvilRefundAddr))
	}

	// 8f. Post-refund settlement MUST fail!
	if _, err := statelessVVA.SettleReceipt(rcpt2, now); err == nil {
		t.Fatal("expected post-refund SettleReceipt to be rejected")
	}

	// 9. Unused voucher refund AFTER KeySet expiry (v1) -> succeeds and burns Nullifier!
	anvilWarpAndMine(t, cli, 3600) // now strictly past KeySet 1h expiry
	rPriv1, _ := we1.PrivateKey()
	rfV1, err := blindvoucher.SignRefundAuthorization(we1.Voucher.Nullifier, anvilRefundAddr, rPriv1)
	if err != nil {
		t.Fatal(err)
	}
	v1Ref, err := statelessVVA.RefundUnusedVoucher(we1.Voucher, rfV1, now)
	if err != nil || v1Ref.Amount != 60_000 || v1Ref.DestAccount != anvilRefundAddr {
		t.Fatalf("RefundUnusedVoucher(expired keyset) failed: res=%+v err=%v", v1Ref, err)
	}
	if statelessVVA.AccountBalance(anvilRefundAddr) != 84_000 {
		t.Fatalf("refund account balance after unused voucher=%d, want 84000", statelessVVA.AccountBalance(anvilRefundAddr))
	}
	// Duplicate unused voucher refund MUST fail!
	if _, err := statelessVVA.RefundUnusedVoucher(we1.Voucher, rfV1, now); !errors.Is(err, ErrNullifierAlreadyUsed) {
		t.Fatalf("expected ErrNullifierAlreadyUsed on duplicate voucher refund, got %v", err)
	}

	// 10. Final global conservation verification on Anvil!
	finalCons := assertEVMConserved(t, statelessVVA)
	if finalCons.TotalDeposited != 180_000 ||
		finalCons.AccountsTotal != 84_000 ||
		finalCons.IssuerReserve != 60_000 ||
		finalCons.GrantLockedTotal != 0 ||
		finalCons.RelayBalanceTotal != 36_000 {
		t.Fatalf("unexpected final conservation ledger: %+v", finalCons)
	}
}

// TestEVM2_HTTPRoundTripOverAnvil exercises HTTPClient -> HTTPHandlerWithBackend(EVMTreasuryBackend)
// against live Anvil covering offerings, deposit, batch mint over HTTP, anonymous redeem/recover/settle/refund,
// and explicit 501 responses for unsupported legacy single-mint & dispute endpoints.
func TestEVM2_HTTPRoundTripOverAnvil(t *testing.T) {
	bytecodeHex := loadCompiledTreasuryBytecode(t)
	rpcURL := startLocalAnvil(t)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	adminKey, _ := ParseEVMPrivateKeyHex(anvilAdminKeyHex)
	vvaKey, _ := ParseEVMPrivateKeyHex(anvilVVAKeyHex)
	aliceKey, _ := ParseEVMPrivateKeyHex(anvilAliceKeyHex)
	evmCli := NewEVMClient(rpcURL, 1)

	contractAddr, _, err := DeployTreasuryOnChain(ctx, evmCli, adminKey, bytecodeHex, adminKey.Address(), vvaKey.Address(), 30)
	if err != nil {
		t.Fatalf("DeployTreasuryOnChain: %v", err)
	}
	be, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:       rpcURL,
		ContractAddr: contractAddr.Hex(),
		VVAKeyHex:    anvilVVAKeyHex,
		AdminKeyHex:  anvilAdminKeyHex,
	})
	if err != nil {
		t.Fatal(err)
	}
	chainTS, _ := evmCli.BlockTimestamp(ctx)
	now := time.Unix(int64(chainTS), 0).UTC()
	ks, err := blindvoucher.GenerateIssuerKeySet(30_000, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := be.RegisterKeySet(ks); err != nil {
		t.Fatal(err)
	}

	ts := httptest.NewServer(HTTPHandlerWithBackend(be, HTTPConfig{
		UserAuthToken:   "usr-tok",
		AdminAuthToken:  "adm-tok",
		RequireUserAuth: true,
	}))
	defer ts.Close()

	httpCli := NewHTTPClient(ts.URL)
	httpCli.AuthToken = "usr-tok"
	httpCli.AdminToken = "adm-tok"

	off, err := httpCli.Offerings(ctx)
	if err != nil || len(off.KeySets) != 1 || off.SettlementGrace != 30 {
		t.Fatalf("Offerings over HTTP: off=%+v err=%v", off, err)
	}

	// Legacy single-voucher MintBlindVoucher over HTTP MUST return 501 Not Implemented on EVM backend.
	if _, err := httpCli.MintBlindVoucher(ctx, anvilAliceAddr, ks.Public.KeyID, make([]byte, 256)); err == nil || !strings.Contains(err.Error(), "501") {
		t.Fatalf("expected HTTP 501 for single-voucher mint on EVM backend, got %v", err)
	}

	// Security fix (F8): regular UserAuthToken MUST NOT be allowed to issue EVM credits via /v1/credits/deposit!
	if _, err := httpCli.Deposit(ctx, anvilAliceAddr, 30_000); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected HTTP 403 for user token calling EVM /v1/credits/deposit, got %v", err)
	}
	// Admin endpoint /v1/admin/credits/issue with AdminToken MUST succeed!
	if bal, err := httpCli.AdminIssueCredit(ctx, anvilAliceAddr, 30_000); err != nil || bal != 30_000 {
		t.Fatalf("HTTP AdminIssueCredit: bal=%d err=%v", bal, err)
	}

	bj, err := blindvoucher.PrepareVoucherBatch(&ks.Public, anvilAliceAddr, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := be.BuyVoucherBatchOnChain(ctx, aliceKey, bj.KeyID, bj.Count, bj.BatchID, bj.Commitment); err != nil {
		t.Fatal(err)
	}
	leaves, _ := bj.LeafHashesBytes()
	bsig, err := httpCli.MintBatchItem(ctx, anvilAliceAddr, bj.BatchID, leaves, 0, bj.Items[0].BlindedMsg)
	if err != nil {
		t.Fatalf("HTTP MintBatchItem: %v", err)
	}
	we, err := bj.FinalizeItem(&ks.Public, 0, bsig, now)
	if err != nil {
		t.Fatal(err)
	}

	relayPub, relayPriv, _ := ed25519.GenerateKey(rand.Reader)
	peerPub, peerPriv, _ := ed25519.GenerateKey(rand.Reader)
	cid := hex.EncodeToString(bytes.Repeat([]byte{0x42}, 16))
	rPriv, _ := we.PrivateKey()
	auth, _ := blindvoucher.SignRedeemAuthorization(we.Voucher, rPriv, 1, onionmeter.DirectionForward, relayPub, peerPub, 10_000, 3, now.Add(2*time.Minute))

	grant, err := httpCli.RedeemVoucherForGrant(ctx, &blindvoucher.FundedVoucherOrder{Voucher: we.Voucher, Auth: auth}, cid)
	if err != nil {
		t.Fatalf("HTTP RedeemVoucherForGrant: %v", err)
	}
	recG, found, err := httpCli.RecoverGrantByVoucher(ctx, we.Voucher, auth)
	if err != nil || !found {
		t.Fatalf("HTTP RecoverGrantByVoucher: found=%v err=%v", found, err)
	}
	assertGrantsIdentical(t, grant, recG)

	sm, _ := onionmeter.NewSenderMeterForGrant(grant, onionmeter.CreditWindowConfig{MinWindowBytes: 64 << 10, MaxWindowBytes: 64 << 10}, relayPriv)
	rm, _ := onionmeter.NewReceiverMeterForGrant(grant, 2000, peerPriv)
	r, _ := sm.TryReserve(2000)
	_ = sm.MarkSent(r)
	ack, _ := rm.RecordReceived(2000)
	rcpt, _ := sm.AcceptReceiverAck(ack)

	sres, err := httpCli.SettleReceipt(ctx, rcpt)
	if err != nil || sres.DeltaAmount != 6000 {
		t.Fatalf("HTTP SettleReceipt: res=%+v err=%v", sres, err)
	}

	anvilWarpAndMine(t, evmCli, 160)
	rfAuth, _ := blindvoucher.SignRefundAuthorization(grant.GrantHash, anvilRefundAddr, rPriv)
	rfRes, err := httpCli.ClaimGrantRefund(ctx, grant.GrantHash, rfAuth)
	if err != nil || rfRes.Amount != 24_000 || rfRes.DestAccount != anvilRefundAddr {
		t.Fatalf("HTTP ClaimGrantRefund: res=%+v err=%v", rfRes, err)
	}
	assertEVMConserved(t, be)
}

func TestEVM2_StartupGuardsAutoKeySetRecoveryAndCheckedBalances(t *testing.T) {
	bytecodeHex := loadCompiledTreasuryBytecode(t)
	rpcURL := startLocalAnvil(t)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	adminKey, _ := ParseEVMPrivateKeyHex(anvilAdminKeyHex)
	vvaKey, _ := ParseEVMPrivateKeyHex(anvilVVAKeyHex)
	aliceKey, _ := ParseEVMPrivateKeyHex(anvilAliceKeyHex)
	evmCli := NewEVMClient(rpcURL, 1)

	contractAddr, _, err := DeployTreasuryOnChain(ctx, evmCli, adminKey, bytecodeHex, adminKey.Address(), vvaKey.Address(), 60)
	if err != nil {
		t.Fatalf("DeployTreasuryOnChain: %v", err)
	}

	// 1. Wrong ExpectedChainID MUST be rejected at startup!
	if _, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:          rpcURL,
		ContractAddr:    contractAddr.Hex(),
		ExpectedChainID: 84532, // Base Sepolia != Anvil 31337
		VVAKeyHex:       anvilVVAKeyHex,
	}); err == nil {
		t.Fatal("expected startup failure on wrong ExpectedChainID")
	}

	// 2. Non-contract EOA address MUST be rejected at startup!
	if _, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:          rpcURL,
		ContractAddr:    anvilAliceAddr,
		ExpectedChainID: 31337,
		VVAKeyHex:       anvilVVAKeyHex,
	}); err == nil {
		t.Fatal("expected startup failure on EOA address with no bytecode")
	}

	// 3. Wrong ExpectedCodeHash MUST be rejected at startup!
	if _, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:           rpcURL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  31337,
		ExpectedCodeHash: "0x" + strings.Repeat("aa", 32),
		VVAKeyHex:        anvilVVAKeyHex,
	}); err == nil {
		t.Fatal("expected startup failure on mismatched runtime code hash")
	}

	// 4. Wrong VVA key MUST be rejected at startup!
	if _, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:          rpcURL,
		ContractAddr:    contractAddr.Hex(),
		ExpectedChainID: 31337,
		VVAKeyHex:       anvilAliceKeyHex,
	}); err == nil {
		t.Fatal("expected startup failure on wrong VVA key")
	}

	// 5. Compute actual deployed runtime code hash & test ExternalDirKeyStore auto-recovery!
	code, err := evmCli.GetCode(ctx, contractAddr)
	if err != nil || len(code) == 0 {
		t.Fatalf("GetCode: len=%d err=%v", len(code), err)
	}
	codeHash := Keccak256(code)

	keyDir := filepath.Join(t.TempDir(), "vva-keys")
	ksStore1, err := NewExternalDirKeyStore(keyDir)
	if err != nil {
		t.Fatal(err)
	}
	be1, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:           rpcURL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  31337,
		ExpectedCodeHash: "0x" + hex.EncodeToString(codeHash[:]),
		VVAKeyHex:        anvilVVAKeyHex,
		AdminKeyHex:      anvilAdminKeyHex,
		KeyStore:         ksStore1,
	})
	if err != nil {
		t.Fatalf("NewEVMTreasuryBackend(1): %v", err)
	}
	chainTS, _ := evmCli.BlockTimestamp(ctx)
	now := time.Unix(int64(chainTS), 0).UTC()
	ks, err := blindvoucher.GenerateIssuerKeySet(40_000, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := be1.RegisterKeySet(ks); err != nil {
		t.Fatalf("RegisterKeySet: %v", err)
	}
	if _, err := be1.Deposit(anvilAliceAddr, 40_000); err != nil {
		t.Fatalf("Deposit: %v", err)
	}

	// Restart into a BRAND-NEW EVMTreasuryBackend sharing ONLY keyDir (ZERO manual LoadIssuerKeySet!)
	ksStore2, err := NewExternalDirKeyStore(keyDir)
	if err != nil {
		t.Fatal(err)
	}
	be2, err := NewEVMTreasuryBackend(EVMBackendConfig{
		RPCURL:           rpcURL,
		ContractAddr:     contractAddr.Hex(),
		ExpectedChainID:  31337,
		ExpectedCodeHash: "0x" + hex.EncodeToString(codeHash[:]),
		VVAKeyHex:        anvilVVAKeyHex,
		KeyStore:         ksStore2,
	})
	if err != nil {
		t.Fatalf("NewEVMTreasuryBackend(2 auto-recover): %v", err)
	}
	recoveredKeys := be2.PublicKeySets()
	if len(recoveredKeys) != 1 || recoveredKeys[0].KeyID != ks.Public.KeyID || recoveredKeys[0].Status != blindvoucher.KeyStatusActive {
		t.Fatalf("expected automatic RSA KeySet recovery, got %+v", recoveredKeys)
	}
	// Prove recovered RSA private key actually blind-signs a purchased batch!
	bj, err := blindvoucher.PrepareVoucherBatch(recoveredKeys[0], anvilAliceAddr, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := be2.BuyVoucherBatchOnChain(ctx, aliceKey, bj.KeyID, bj.Count, bj.BatchID, bj.Commitment); err != nil {
		t.Fatal(err)
	}
	leaves, _ := bj.LeafHashesBytes()
	sig, err := be2.MintBatchItem(ctx, anvilAliceAddr, bj.BatchID, leaves, 0, bj.Items[0].BlindedMsg)
	if err != nil {
		t.Fatalf("MintBatchItem after automatic KeyStore recovery failed: %v", err)
	}
	if _, err := bj.FinalizeItem(recoveredKeys[0], 0, sig, now); err != nil {
		t.Fatalf("FinalizeItem after auto-recovery failed: %v", err)
	}

	// 6. AccountBalanceChecked MUST return an explicit error on unreachable RPC (never silent 0, nil).
	broken := &EVMTreasuryBackend{
		client:       NewEVMClient("http://127.0.0.1:1", 1),
		contractAddr: contractAddr,
	}
	if _, err := broken.AccountBalanceChecked(ctx, anvilAliceAddr); err == nil {
		t.Fatal("expected AccountBalanceChecked to return explicit error on unreachable RPC")
	}
}
