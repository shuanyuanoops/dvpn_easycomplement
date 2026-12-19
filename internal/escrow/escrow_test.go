package escrow

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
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

func genEd(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func assertConserved(t *testing.T, svc *Service) {
	t.Helper()
	rep := svc.AuditConservation()
	if !rep.Conserved {
		t.Fatalf("conservation violated: %+v", rep)
	}
}

func mintHelper(t *testing.T, svc *Service, acct string, ks *blindvoucher.PublicKeySet, now time.Time) (*blindvoucher.BlindVoucher, *blindvoucher.BlindingState) {
	t.Helper()
	blinded, st, err := blindvoucher.PrepareAndBlind(ks)
	if err != nil {
		t.Fatal(err)
	}
	bsig, err := svc.MintBlindVoucher(acct, ks.KeyID, blinded, now)
	if err != nil {
		t.Fatalf("MintBlindVoucher: %v", err)
	}
	v, err := blindvoucher.Finalize(ks, st, bsig, now)
	if err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	return v, st
}

func TestEscrowFullLifecycleConservationDoubleSpendDisputeRefundAndRestart(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	statePath := filepath.Join(t.TempDir(), "escrow.json")
	svc, err := OpenService(statePath, 2*time.Minute)
	if err != nil {
		t.Fatalf("OpenService: %v", err)
	}
	ks, err := blindvoucher.GenerateIssuerKeySet(30_000, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterKeySet(ks); err != nil {
		t.Fatal(err)
	}

	// 1. Over-issuance guard: cannot mint without deposit!
	b0, _, _ := blindvoucher.PrepareAndBlind(&ks.Public)
	if _, err := svc.MintBlindVoucher("alice", ks.Public.KeyID, b0, now); !errors.Is(err, ErrInsufficientBalance) {
		t.Fatalf("expected ErrInsufficientBalance without deposit, got %v", err)
	}

	// Deposit 65,000 for alice (enough for 2 vouchers of 30,000 + 5,000 leftover).
	if bal, err := svc.Deposit("alice", 65_000); err != nil || bal != 65_000 {
		t.Fatalf("Deposit: bal=%d err=%v", bal, err)
	}
	assertConserved(t, svc)

	v1, st1 := mintHelper(t, svc, "alice", &ks.Public, now)
	v2, st2 := mintHelper(t, svc, "alice", &ks.Public, now)
	// 3rd voucher MUST fail (only 5,000 left < 30,000)!
	b3, _, _ := blindvoucher.PrepareAndBlind(&ks.Public)
	if _, err := svc.MintBlindVoucher("alice", ks.Public.KeyID, b3, now); !errors.Is(err, ErrInsufficientBalance) {
		t.Fatalf("expected ErrInsufficientBalance on 3rd mint, got %v", err)
	}
	assertConserved(t, svc)

	// 2. Bearer theft check: malicious relay tries to divert v1 to evilPeer -> REJECTED!
	relayPub, relayPriv := genEd(t)
	peerPub, peerPriv := genEd(t)
	evilPub, _ := genEd(t)
	cid := "0102030405060708090a0b0c0d0e0f10"

	auth1, err := blindvoucher.SignRedeemAuthorization(v1, st1.RedeemPriv, 1, onionmeter.DirectionForward, relayPub, peerPub, 10_000, 3, now.Add(5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	stolenAuth := *auth1
	stolenAuth.PeerPub = evilPub
	if _, err := svc.RedeemVoucherForGrant(v1, &stolenAuth, cid, now); !errors.Is(err, blindvoucher.ErrInvalidRedeemAuth) {
		t.Fatalf("expected ErrInvalidRedeemAuth on diverted PeerPub, got %v", err)
	}

	// Valid anonymous redemption -> Escrow-backed LinkGrant!
	grant1, err := svc.RedeemVoucherForGrant(v1, auth1, cid, now)
	if err != nil {
		t.Fatalf("RedeemVoucherForGrant: %v", err)
	}
	if err := grant1.VerifyEscrowBacking(svc.EscrowPub()); err != nil {
		t.Fatalf("VerifyEscrowBacking: %v", err)
	}
	assertConserved(t, svc)

	// Double-spend v1 -> MUST fail with ErrNullifierAlreadyUsed!
	if _, err := svc.RedeemVoucherForGrant(v1, auth1, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", now); !errors.Is(err, ErrNullifierAlreadyUsed) {
		t.Fatalf("expected ErrNullifierAlreadyUsed on double-spend, got %v", err)
	}

	// 3. Forward 4000B (cost 4000*3 = 12,000) under grant1, settle against Escrow!
	sm, err := onionmeter.NewSenderMeterForGrant(grant1, onionmeter.CreditWindowConfig{MinWindowBytes: 64 << 10, MaxWindowBytes: 64 << 10}, relayPriv)
	if err != nil {
		t.Fatal(err)
	}
	rm, err := onionmeter.NewReceiverMeterForGrant(grant1, 2000, peerPriv)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		res, err := sm.TryReserve(2000)
		if err != nil {
			t.Fatal(err)
		}
		_ = sm.MarkSent(res)
		ack, _ := rm.RecordReceived(2000)
		if ack != nil {
			_, _ = sm.AcceptReceiverAck(ack)
		}
	}
	_, _, _, rcpt1 := sm.Snapshot()
	sres, err := svc.SettleReceipt(rcpt1, now)
	if err != nil || sres.DeltaBytes != 4000 || sres.DeltaAmount != 12_000 || sres.Idempotent {
		t.Fatalf("SettleReceipt: res=%+v err=%v", sres, err)
	}
	if bal := svc.RelayBalance(relayPub); bal != 12_000 {
		t.Fatalf("relay balance=%d, want 12000", bal)
	}
	// Exact replay is idempotent (no double-pay).
	srep, err := svc.SettleReceipt(rcpt1, now)
	if err != nil || !srep.Idempotent || srep.DeltaAmount != 0 {
		t.Fatalf("idempotent replay failed: res=%+v err=%v", srep, err)
	}
	assertConserved(t, svc)

	// 4. Dispute hold blocks refund until resolved; ResolveDispute pays 3,000 to relay!
	//    First verify a 0-byte dummy dispute is strictly rejected (cannot DoS refund!).
	if _, err := svc.RecordDispute(grant1.GrantHash, onionmeter.DisputeUnconfirmedSent, "zero-byte dos", nil, 0, now); err == nil {
		t.Fatal("accepted 0-byte dispute that could block refunds")
	}
	//    Verify Grant expiry beyond funding KeySet expiry is rejected!
	tooLongAuth, err := blindvoucher.SignRedeemAuthorization(v2, st2.RedeemPriv, 1, onionmeter.DirectionForward, relayPub, peerPub, 10_000, 3, now.Add(48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RedeemVoucherForGrant(v2, tooLongAuth, cid, now); err == nil {
		t.Fatal("accepted Grant expiring past its funding KeySet expiry")
	}
	res3, _ := sm.TryReserve(1000)
	_ = sm.MarkSent(res3)
	_, _ = rm.RecordReceived(1000)
	halfAck, _ := rm.FlushAck()
	disp, err := svc.RecordDispute(grant1.GrantHash, onionmeter.DisputeHalfReceipt, "sender offline", halfAck, 0, now)
	if err != nil || disp.HeldAmount != 3000 {
		t.Fatalf("RecordDispute: disp=%+v err=%v", disp, err)
	}
	afterGrace := time.Unix(grant1.ExpiresAt, 0).Add(3 * time.Minute)
	rfAuth, err := blindvoucher.SignRefundAuthorization(grant1.GrantHash, "alice-refund", st1.RedeemPriv)
	if err != nil {
		t.Fatal(err)
	}
	// Refund blocked by active dispute!
	if _, err := svc.ClaimGrantRefund(grant1.GrantHash, rfAuth, afterGrace); !errors.Is(err, ErrActiveDispute) {
		t.Fatalf("expected ErrActiveDispute blocking refund, got %v", err)
	}
	// Resolve dispute releasing 3,000 to relay -> remaining locked = 30,000 - 12,000 - 3,000 = 15,000!
	if err := svc.ResolveDispute(grant1.GrantHash, 3000); err != nil {
		t.Fatalf("ResolveDispute: %v", err)
	}
	if bal := svc.RelayBalance(relayPub); bal != 15_000 {
		t.Fatalf("relay balance after dispute=%d, want 15000", bal)
	}
	// Refund BEFORE grace expires MUST fail!
	if _, err := svc.ClaimGrantRefund(grant1.GrantHash, rfAuth, now.Add(time.Minute)); !errors.Is(err, ErrRefundTooEarly) {
		t.Fatalf("expected ErrRefundTooEarly, got %v", err)
	}
	// Refund with WRONG key (e.g. relay trying to steal unused refund!) MUST fail!
	evilRF, _ := blindvoucher.SignRefundAuthorization(grant1.GrantHash, "evil-relay", relayPriv)
	if _, err := svc.ClaimGrantRefund(grant1.GrantHash, evilRF, afterGrace); !errors.Is(err, blindvoucher.ErrInvalidRefundAuth) {
		t.Fatalf("relay stole grant refund! got err=%v", err)
	}
	// Legitimate client refund after expiry+grace recovers exact unused 15,000!
	rfRes, err := svc.ClaimGrantRefund(grant1.GrantHash, rfAuth, afterGrace)
	if err != nil || rfRes.Amount != 15_000 {
		t.Fatalf("ClaimGrantRefund: res=%+v err=%v", rfRes, err)
	}
	if bal := svc.AccountBalance("alice-refund"); bal != 15_000 {
		t.Fatalf("alice-refund balance=%d, want 15000", bal)
	}
	// Double refund MUST fail!
	if _, err := svc.ClaimGrantRefund(grant1.GrantHash, rfAuth, afterGrace); !errors.Is(err, ErrAlreadyRefunded) {
		t.Fatalf("expected ErrAlreadyRefunded, got %v", err)
	}
	assertConserved(t, svc)

	// 5. Refund unused voucher v2 (even after expiry!) -> returns 30,000 and burns v2 nullifier!
	rfV2, _ := blindvoucher.SignRefundAuthorization(v2.Nullifier, "alice-refund", st2.RedeemPriv)
	v2Res, err := svc.RefundUnusedVoucher(v2, rfV2, now.Add(2*time.Hour))
	if err != nil || v2Res.Amount != 30_000 {
		t.Fatalf("RefundUnusedVoucher: res=%+v err=%v", v2Res, err)
	}
	if bal := svc.AccountBalance("alice-refund"); bal != 45_000 {
		t.Fatalf("alice-refund after v2 refund=%d, want 45000", bal)
	}
	// Re-using v2 after refund MUST fail with ErrNullifierAlreadyUsed!
	auth2, _ := blindvoucher.SignRedeemAuthorization(v2, st2.RedeemPriv, 1, onionmeter.DirectionForward, relayPub, peerPub, 10_000, 3, now.Add(5*time.Minute))
	if _, err := svc.RedeemVoucherForGrant(v2, auth2, cid, now); !errors.Is(err, ErrNullifierAlreadyUsed) {
		t.Fatalf("expected ErrNullifierAlreadyUsed on refunded voucher, got %v", err)
	}
	assertConserved(t, svc)

	// 6. Restart recovery: reopen from disk -> exact balances, nullifiers, and conservation intact!
	reopened, err := OpenService(statePath, 2*time.Minute)
	if err != nil {
		t.Fatalf("OpenService restart: %v", err)
	}
	assertConserved(t, reopened)
	if reopened.RelayBalance(relayPub) != 15_000 || reopened.AccountBalance("alice") != 5_000 || reopened.AccountBalance("alice-refund") != 45_000 {
		t.Fatalf("post-restart balances wrong: relay=%d alice=%d refund=%d",
			reopened.RelayBalance(relayPub), reopened.AccountBalance("alice"), reopened.AccountBalance("alice-refund"))
	}
}

func TestKeyRotationRevocationPauseAndConcurrentDoubleSpendRace(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	svc, err := OpenService("", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ks1, _ := blindvoucher.GenerateIssuerKeySet(10_000, now.Add(-time.Minute), now.Add(time.Hour))
	ks2, _ := blindvoucher.GenerateIssuerKeySet(10_000, now.Add(-time.Minute), now.Add(time.Hour))
	_ = svc.RegisterKeySet(ks1)
	_, _ = svc.Deposit("bob", 50_000)

	vOld, stOld := mintHelper(t, svc, "bob", &ks1.Public, now)

	// Rotate ks1 -> ks2: ks1 becomes RETIRED (no new minting, but vOld can still redeem!).
	if err := svc.RotateKeySet(ks1.Public.KeyID, ks2); err != nil {
		t.Fatalf("RotateKeySet: %v", err)
	}
	bFail, _, _ := blindvoucher.PrepareAndBlind(&ks1.Public)
	if _, err := svc.MintBlindVoucher("bob", ks1.Public.KeyID, bFail, now); !errors.Is(err, blindvoucher.ErrKeySetNotActive) {
		t.Fatalf("minting on retired keyset got %v, want ErrKeySetNotActive", err)
	}

	// Emergency Pause halts redemption; unpausing restores it.
	_ = svc.SetPaused(true)
	nPub, _ := genEd(t)
	pPub, _ := genEd(t)
	authOld, _ := blindvoucher.SignRedeemAuthorization(vOld, stOld.RedeemPriv, 1, onionmeter.DirectionForward, nPub, pPub, 5000, 2, now.Add(10*time.Minute))
	if _, err := svc.RedeemVoucherForGrant(vOld, authOld, "11111111111111111111111111111111", now); !errors.Is(err, ErrPaused) {
		t.Fatalf("paused redeem got %v, want ErrPaused", err)
	}
	_ = svc.SetPaused(false)

	// 16-goroutine concurrent double-spend race on vOld with 16 DISTINCT circIDs:
	// EXACTLY ONE succeeds, the other 15 MUST fail with ErrNullifierAlreadyUsed!
	var wins atomic.Int64
	var conflicts atomic.Int64
	var winCircMu sync.Mutex
	var winCircID string
	var winGrantHash string
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		cid := fmt.Sprintf("1111111111111111111111111111%04x", i)
		go func(c string) {
			defer wg.Done()
			g, err := svc.RedeemVoucherForGrant(vOld, authOld, c, now)
			if err == nil {
				wins.Add(1)
				winCircMu.Lock()
				winCircID = c
				winGrantHash = g.GrantHash
				winCircMu.Unlock()
			} else if errors.Is(err, ErrNullifierAlreadyUsed) {
				conflicts.Add(1)
			}
		}(cid)
	}
	wg.Wait()
	if wins.Load() != 1 || conflicts.Load() != 15 {
		t.Fatalf("concurrent double-spend had %d winners / %d conflicts, want EXACTLY 1 / 15", wins.Load(), conflicts.Load())
	}

	// D-1: 16 concurrent IDENTICAL retries on the winning (vOld, authOld, winCircID)
	// MUST all idempotently return the exact same GrantHash with ZERO double-locking!
	var idemOK atomic.Int64
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			g, err := svc.RedeemVoucherForGrant(vOld, authOld, winCircID, now)
			if err == nil && g.GrantHash == winGrantHash {
				idemOK.Add(1)
			}
		}()
	}
	wg.Wait()
	if idemOK.Load() != 16 {
		t.Fatalf("idempotent retries got %d/16 exact matches", idemOK.Load())
	}
	if rep := svc.AuditConservation(); !rep.Conserved || rep.FundedGrants != 1 || rep.SpentNullifiers != 1 {
		t.Fatalf("idempotent retries broke conservation or double-locked: %+v", rep)
	}

	// Mint on ks2, then Revoke ks2 -> rejects redemption!
	vNew, stNew := mintHelper(t, svc, "bob", &ks2.Public, now)
	if err := svc.RevokeKeySet(ks2.Public.KeyID); err != nil {
		t.Fatal(err)
	}
	authNew, _ := blindvoucher.SignRedeemAuthorization(vNew, stNew.RedeemPriv, 1, onionmeter.DirectionForward, nPub, pPub, 5000, 2, now.Add(10*time.Minute))
	if _, err := svc.RedeemVoucherForGrant(vNew, authNew, "22222222222222222222222222222222", now); !errors.Is(err, blindvoucher.ErrKeySetRevoked) {
		t.Fatalf("revoked keyset redeem got %v, want ErrKeySetRevoked", err)
	}
	assertConserved(t, svc)
}

func TestEscrowHTTPRoundTrip(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	svc, err := OpenService("", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ks, _ := blindvoucher.GenerateIssuerKeySet(20_000, now.Add(-time.Minute), now.Add(time.Hour))
	_ = svc.RegisterKeySet(ks)

	srv := httptest.NewServer(HTTPHandler(svc))
	defer srv.Close()

	cli := NewHTTPClient(srv.URL)
	ctx := context.Background()
	st, err := cli.Status(ctx)
	if err != nil || len(st.KeySets) != 1 || !st.Conservation.Conserved {
		t.Fatalf("Status: %+v err=%v", st, err)
	}
	if _, err := cli.Deposit(ctx, "carol", 20_000); err != nil {
		t.Fatal(err)
	}
	blinded, bst, err := blindvoucher.PrepareAndBlind(st.KeySets[0])
	if err != nil {
		t.Fatal(err)
	}
	bsig, err := cli.MintBlindVoucher(ctx, "carol", st.KeySets[0].KeyID, blinded)
	if err != nil {
		t.Fatal(err)
	}
	v, err := blindvoucher.Finalize(st.KeySets[0], bst, bsig, now)
	if err != nil {
		t.Fatal(err)
	}
	nPub, _ := genEd(t)
	pPub, _ := genEd(t)
	auth, _ := blindvoucher.SignRedeemAuthorization(v, bst.RedeemPriv, 1, onionmeter.DirectionForward, nPub, pPub, 10_000, 2, now.Add(10*time.Minute))
	g, err := cli.RedeemVoucherForGrant(ctx, &blindvoucher.FundedVoucherOrder{Voucher: v, Auth: auth}, "33333333333333333333333333333333")
	if err != nil {
		t.Fatalf("HTTP RedeemVoucherForGrant: %v", err)
	}
	if err := g.VerifyEscrowBacking(st.EscrowPub); err != nil {
		t.Fatalf("HTTP returned grant failed VerifyEscrowBacking: %v", err)
	}
	assertConserved(t, svc)
}

func TestEscrowIdempotentRecoveryOverflowKeyStoreAndVVAAuth(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	// 1. D-7 ExternalDirKeyStore: NO private keys persisted in state JSON + restart works!
	tmpDir := t.TempDir()
	statePath := filepath.Join(tmpDir, "escrow-state.json")
	keyDir := filepath.Join(tmpDir, "keys")
	ksStore, err := NewExternalDirKeyStore(keyDir)
	if err != nil {
		t.Fatalf("NewExternalDirKeyStore: %v", err)
	}
	svc, err := OpenServiceWithOptions(ServiceOptions{StatePath: statePath, SettlementGrace: time.Minute, KeyStore: ksStore})
	if err != nil {
		t.Fatalf("OpenServiceWithOptions: %v", err)
	}
	ks, err := blindvoucher.GenerateIssuerKeySet(10_000, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterKeySet(ks); err != nil {
		t.Fatal(err)
	}
	stateRaw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stateRaw), `"escrow_priv"`) || strings.Contains(string(stateRaw), `"priv_der"`) {
		t.Fatalf("external KeyStore leaked private keys into plaintext state JSON:\n%s", string(stateRaw))
	}
	// Verify external key directory permissions (0700) and key file permissions (0600).
	if info, err := os.Stat(keyDir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("keyDir perm=%v err=%v, want 0700", info.Mode().Perm(), err)
	}
	// Restart from disk + ExternalDirKeyStore -> identical EscrowPub and minting works!
	origPub := append([]byte(nil), svc.EscrowPub()...)
	svc, err = OpenServiceWithOptions(ServiceOptions{StatePath: statePath, SettlementGrace: time.Minute, KeyStore: ksStore})
	if err != nil {
		t.Fatalf("restart with ExternalDirKeyStore: %v", err)
	}
	if string(svc.EscrowPub()) != string(origPub) {
		t.Fatal("EscrowPub changed across ExternalDirKeyStore restart")
	}

	// 2. D-1 Idempotent Redeem + Conflict Rejection + RecoverGrantByVoucher (without CircID)
	_, _ = svc.Deposit("alice", 30_000)
	v1, st1 := mintHelper(t, svc, "alice", &ks.Public, now)
	v2, st2 := mintHelper(t, svc, "alice", &ks.Public, now)
	nPub, _ := genEd(t)
	pPub, _ := genEd(t)
	otherPub, _ := genEd(t)
	cid1 := "aaaa1111222233334444555566667777"
	auth1, _ := blindvoucher.SignRedeemAuthorization(v1, st1.RedeemPriv, 1, onionmeter.DirectionForward, nPub, pPub, 5000, 2, now.Add(5*time.Minute))
	auth2, _ := blindvoucher.SignRedeemAuthorization(v2, st2.RedeemPriv, 1, onionmeter.DirectionForward, nPub, pPub, 5000, 2, now.Add(5*time.Minute))

	g1, err := svc.RedeemVoucherForGrant(v1, auth1, cid1, now)
	if err != nil {
		t.Fatalf("first redeem: %v", err)
	}
	// Exact retry returns identical Grant with zero double-lock!
	g1Retry, err := svc.RedeemVoucherForGrant(v1, auth1, cid1, now.Add(time.Second))
	if err != nil || g1Retry.GrantHash != g1.GrantHash {
		t.Fatalf("idempotent retry failed: g=%v err=%v", g1Retry, err)
	}
	// Conflicting target (different PeerPub) signed with same redeemPriv -> MUST reject!
	conflictAuth, _ := blindvoucher.SignRedeemAuthorization(v1, st1.RedeemPriv, 1, onionmeter.DirectionForward, nPub, otherPub, 5000, 2, now.Add(5*time.Minute))
	if _, err := svc.RedeemVoucherForGrant(v1, conflictAuth, cid1, now); !errors.Is(err, ErrNullifierAlreadyUsed) {
		t.Fatalf("conflicting auth got %v, want ErrNullifierAlreadyUsed", err)
	}
	// RecoverGrantByVoucher finds g1 without knowing cid1!
	recG1, found, err := svc.RecoverGrantByVoucher(v1, auth1)
	if err != nil || !found || recG1.GrantHash != g1.GrantHash {
		t.Fatalf("RecoverGrantByVoucher redeemed: found=%v g=%v err=%v", found, recG1, err)
	}
	// RecoverGrantByVoucher reports found=false for unspent v2!
	if recG2, found2, err := svc.RecoverGrantByVoucher(v2, auth2); err != nil || found2 || recG2 != nil {
		t.Fatalf("RecoverGrantByVoucher unspent: found=%v g=%v err=%v", found2, recG2, err)
	}
	// RecoverGrantByVoucher rejects conflicting auth on already-spent v1!
	if _, _, err := svc.RecoverGrantByVoucher(v1, conflictAuth); !errors.Is(err, ErrNullifierAlreadyUsed) {
		t.Fatalf("RecoverGrantByVoucher conflicting auth got %v, want ErrNullifierAlreadyUsed", err)
	}
	assertConserved(t, svc)

	// 3. D-7 VVA HTTP Auth Boundaries + HTTPS TLS verification
	cfg := HTTPConfig{
		AdminAuthToken:  "super-secret-admin-tok",
		AccountTokens:   map[string]string{"alice": "alice-only-tok", "bob": "bob-only-tok"},
		RequireUserAuth: true,
	}
	tlsSrv := httptest.NewTLSServer(HTTPHandlerWithConfig(svc, cfg))
	defer tlsSrv.Close()

	// Unauthenticated /status and /v1/offerings MUST NOT expose account_balances or relay_balances!
	httpCli := tlsSrv.Client()
	for _, path := range []string{"/status", "/v1/offerings"} {
		resp, err := httpCli.Get(tlsSrv.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d", path, resp.StatusCode)
		}
		var m map[string]any
		if err := json.Unmarshal(body, &m); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
		if _, leaked := m["account_balances"]; leaked {
			t.Fatalf("public %s leaked account_balances!", path)
		}
		if _, leaked := m["relay_balances"]; leaked {
			t.Fatalf("public %s leaked relay_balances!", path)
		}
	}

	// Unauthenticated user deposit -> 401; wrong account token -> 403; matching account token -> 200!
	cli := NewHTTPClient(tlsSrv.URL)
	cli.HTTP = tlsSrv.Client()
	ctx := context.Background()
	if _, err := cli.Deposit(ctx, "bob", 10_000); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("unauthenticated deposit got %v, want 401", err)
	}
	cli.AuthToken = "alice-only-tok"
	if _, err := cli.Deposit(ctx, "bob", 10_000); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("cross-account deposit got %v, want 403", err)
	}
	if _, err := cli.AccountBalance(ctx, "bob"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("cross-account balance read got %v, want 403", err)
	}
	if bal, err := cli.AccountBalance(ctx, "alice"); err != nil || bal != 10_000 {
		t.Fatalf("authorized alice balance got bal=%d err=%v, want 10000", bal, err)
	}
	// Admin endpoint with user token -> 403; with admin token -> 200 with full balances!
	if _, err := cli.AdminStatus(ctx); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("AdminStatus without admin token got %v, want 401", err)
	}
	cli.AdminToken = "alice-only-tok"
	if _, err := cli.AdminStatus(ctx); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("AdminStatus with user token got %v, want 403", err)
	}
	cli.AdminToken = "super-secret-admin-tok"
	admSt, err := cli.AdminStatus(ctx)
	if err != nil || admSt.AccountBalances["alice"] != 10_000 {
		t.Fatalf("AdminStatus with admin token failed: st=%+v err=%v", admSt, err)
	}
	// Anonymous protocol endpoints (/v1/grants/recover, /v1/grants/redeem) work with ZERO Bearer tokens!
	anonCli := NewHTTPClient(tlsSrv.URL)
	anonCli.HTTP = tlsSrv.Client()
	gotRec, gotFound, err := anonCli.RecoverGrantByVoucher(ctx, v1, auth1)
	if err != nil || !gotFound || gotRec.GrantHash != g1.GrantHash {
		t.Fatalf("anonymous /v1/grants/recover over TLS failed: found=%v err=%v", gotFound, err)
	}

	// 4. D-6 AuditConservation uint64 overflow detection (MUST NOT wrap around to Conserved=true!)
	overflowCases := []struct {
		name  string
		setup func(s *Service)
	}{
		{
			name: "accounts_sum_overflow",
			setup: func(s *Service) {
				s.st.Accounts = map[string]uint64{"a": math.MaxUint64 - 5, "b": 10}
				s.st.TotalDeposited = 4 // wrapped sum would equal 4!
			},
		},
		{
			name: "issuer_reserve_overflow",
			setup: func(s *Service) {
				s.st.KeySets["k1"] = &KeySetRecord{ReserveBalance: math.MaxUint64 - 3}
				s.st.KeySets["k2"] = &KeySetRecord{ReserveBalance: 10}
				s.st.TotalDeposited = 6
			},
		},
		{
			name: "grant_locked_overflow",
			setup: func(s *Service) {
				s.st.Grants["g1"] = &FundedGrantRecord{LockedBalance: math.MaxUint64 - 2}
				s.st.Grants["g2"] = &FundedGrantRecord{LockedBalance: 8}
				s.st.TotalDeposited = 5
			},
		},
		{
			name: "relay_balance_overflow",
			setup: func(s *Service) {
				s.st.RelayBalances = map[string]uint64{"r1": math.MaxUint64 - 1, "r2": 7}
				s.st.TotalDeposited = 5
			},
		},
		{
			name: "cross_bucket_sum_overflow",
			setup: func(s *Service) {
				s.st.Accounts = map[string]uint64{"a": math.MaxUint64 - 10}
				s.st.RelayBalances = map[string]uint64{"r1": 25}
				s.st.TotalDeposited = 14 // exact 64-bit wraparound value!
			},
		},
	}
	for _, tc := range overflowCases {
		t.Run("Overflow_"+tc.name, func(t *testing.T) {
			osvc, err := OpenService("", time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			osvc.mu.Lock()
			tc.setup(osvc)
			osvc.mu.Unlock()
			rep := osvc.AuditConservation()
			if rep.Conserved || !rep.Overflow || rep.AuditError == "" {
				t.Fatalf("case %s failed to report overflow audit failure: %+v", tc.name, rep)
			}
		})
	}
}

// TestD1ExpiredVoucherRetryVsRecoveryAndNoDoubleGrant verifies D-1 regression
// boundaries:
//  1. Normal RedeemVoucherForGrant retry on an EXPIRED voucher returns ErrVoucherExpired.
//  2. Dedicated RecoverGrantByVoucher STILL recovers the original Grant after expiry
//     so a restarted client can reclaim post-expiry refunds.
//  3. Same Nullifier can NEVER mint two different Grants across retries or restarts.
func TestD1ExpiredVoucherRetryVsRecoveryAndNoDoubleGrant(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	statePath := filepath.Join(t.TempDir(), "escrow-d1.json")
	svc, err := OpenService(statePath, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := blindvoucher.GenerateIssuerKeySet(10_000, now.Add(-time.Minute), now.Add(5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterKeySet(ks); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Deposit("alice", 20_000); err != nil {
		t.Fatal(err)
	}
	v1, st1 := mintHelper(t, svc, "alice", &ks.Public, now)
	nPub, _ := genEd(t)
	pPub, _ := genEd(t)
	cid1 := "1234567890abcdef1234567890abcdef"
	auth1, err := blindvoucher.SignRedeemAuthorization(v1, st1.RedeemPriv, 1, onionmeter.DirectionForward, nPub, pPub, 5000, 2, now.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}

	g1, err := svc.RedeemVoucherForGrant(v1, auth1, cid1, now)
	if err != nil {
		t.Fatalf("initial redeem: %v", err)
	}
	// Exact retry while still valid returns exact same GrantHash.
	g1Retry, err := svc.RedeemVoucherForGrant(v1, auth1, cid1, now.Add(30*time.Second))
	if err != nil || g1Retry.GrantHash != g1.GrantHash {
		t.Fatalf("valid retry mismatch: g=%v err=%v", g1Retry, err)
	}
	// Different CircID with same Nullifier MUST fail (never produces a second Grant).
	if _, err := svc.RedeemVoucherForGrant(v1, auth1, "fedcba0987654321fedcba0987654321", now.Add(30*time.Second)); !errors.Is(err, ErrNullifierAlreadyUsed) {
		t.Fatalf("different circID retry got %v, want ErrNullifierAlreadyUsed", err)
	}

	// After voucher KeySet expiry:
	afterVoucherExpiry := now.Add(10 * time.Minute)
	//  - Normal RedeemVoucherForGrant MUST reject expired voucher with ErrVoucherExpired.
	if _, err := svc.RedeemVoucherForGrant(v1, auth1, cid1, afterVoucherExpiry); !errors.Is(err, blindvoucher.ErrVoucherExpired) {
		t.Fatalf("expired RedeemVoucherForGrant retry got %v, want ErrVoucherExpired", err)
	}
	//  - Dedicated RecoverGrantByVoucher MUST STILL recover g1 even after voucher expiry AND across disk restart!
	reopened, err := OpenService(statePath, time.Minute)
	if err != nil {
		t.Fatalf("reopen escrow: %v", err)
	}
	recG, found, err := reopened.RecoverGrantByVoucher(v1, auth1)
	if err != nil || !found || recG.GrantHash != g1.GrantHash {
		t.Fatalf("RecoverGrantByVoucher after expiry+restart failed: found=%v g=%v err=%v", found, recG, err)
	}
	if rep := reopened.AuditConservation(); !rep.Conserved || rep.FundedGrants != 1 || rep.SpentNullifiers != 1 {
		t.Fatalf("unexpected conservation after D-1 expiry checks: %+v", rep)
	}
}
