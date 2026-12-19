package onionmeter

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"math"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func genEd(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func makeTestGrant(t *testing.T, epoch uint64, cid, dir string, nodePub, peerPub ed25519.PublicKey, maxBytes, price uint64, ttl time.Duration, issuerPriv ed25519.PrivateKey) *LinkGrant {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	g, err := NewLinkGrant(epoch, cid, dir, nodePub, peerPub, maxBytes, price, now, now.Add(ttl), issuerPriv)
	if err != nil {
		t.Fatalf("NewLinkGrant: %v", err)
	}
	return g
}

func TestBDPWindowCalculationAndDynamicAdjustment(t *testing.T) {
	// 100 Mbps @ 100ms RTT -> BDP = (100e6 / 8) * 0.1 = 1,250,000 bytes (1.25 MB).
	cfg := CreditWindowConfig{
		TargetRateBps:  100_000_000,
		InitialRTT:     100 * time.Millisecond,
		TrustFactor:    1.0,
		MinWindowBytes: 64 << 10,
		MaxWindowBytes: 4 << 20,
	}
	got := ComputeBDPWindow(cfg, 100*time.Millisecond)
	if got != 1_250_000 {
		t.Fatalf("BDP(100Mbps, 100ms) = %d, want 1250000", got)
	}
	// WATCH relay gets 0.5x window -> 625,000 bytes.
	cfg.TrustFactor = TrustFactorForStatus("WATCH")
	if got := ComputeBDPWindow(cfg, 100*time.Millisecond); got != 625_000 {
		t.Fatalf("WATCH BDP = %d, want 625000", got)
	}
	// Extreme RTT clamps at MaxWindowBytes stop-loss ceiling.
	cfg.TrustFactor = 1.0
	if got := ComputeBDPWindow(cfg, 2*time.Second); got != cfg.MaxWindowBytes {
		t.Fatalf("clamped high BDP = %d, want %d", got, cfg.MaxWindowBytes)
	}
}

func TestGrantCanonicalHashBinaryRoundTripAndTamperRejection(t *testing.T) {
	sPub, sPriv := genEd(t)
	rPub, _ := genEd(t)
	cid := "0102030405060708090a0b0c0d0e0f10"

	g := makeTestGrant(t, 1, cid, DirectionForward, sPub, rPub, 10<<20, 7, 10*time.Minute, sPriv)
	if err := g.Verify(time.Now().UTC()); err != nil {
		t.Fatalf("Verify valid grant: %v", err)
	}

	raw, err := g.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	if len(raw) != 234 {
		t.Fatalf("binary grant size=%d, want 234", len(raw))
	}
	dec, err := UnmarshalLinkGrantBinary(raw)
	if err != nil {
		t.Fatalf("UnmarshalLinkGrantBinary: %v", err)
	}
	if !g.EqualImmutable(dec) || dec.LinkID != g.LinkID || dec.PricePerByte != 7 || dec.MaxBytes != 10<<20 {
		t.Fatalf("binary round-trip mismatch: got %+v want %+v", dec, g)
	}

	// Tamper price -> signature verification MUST fail.
	tampered := g.Clone()
	tampered.PricePerByte = 999
	if err := tampered.VerifySignature(); err == nil {
		t.Fatal("accepted grant with tampered price_per_byte")
	}

	// Expiry and settlement grace checks.
	afterExp := time.Unix(g.ExpiresAt, 0).Add(2 * time.Minute)
	if err := g.Verify(afterExp); err == nil {
		t.Fatal("expected expired grant to fail Verify")
	}
	if err := g.VerifyWithGrace(afterExp, 5*time.Minute); err != nil {
		t.Fatalf("expected grant within grace to pass VerifyWithGrace: %v", err)
	}
}

func TestApplyBackpressureShrinkAndAdditiveRecovery(t *testing.T) {
	sPub, sPriv := genEd(t)
	rPub, rPriv := genEd(t)
	cid := "1112131415161718191a1b1c1d1e1f20"
	g := makeTestGrant(t, 1, cid, DirectionForward, sPub, rPub, 10<<20, 1, 10*time.Minute, sPriv)

	wcfg := CreditWindowConfig{
		TargetRateBps:       100_000_000, // 1.25 MB @ 100ms
		InitialRTT:          100 * time.Millisecond,
		TrustFactor:         1.0,
		MinWindowBytes:      64 << 10,
		MaxWindowBytes:      2 << 20,
		BackpressureTimeout: 200 * time.Millisecond,
	}
	sm, err := NewSenderMeterForGrant(g, wcfg, sPriv)
	if err != nil {
		t.Fatal(err)
	}
	rm, err := NewReceiverMeterForGrant(g, 1200, rPriv)
	if err != nil {
		t.Fatal(err)
	}

	if got := sm.CurrentWindow(); got != 1_250_000 {
		t.Fatalf("initial window = %d, want 1250000", got)
	}
	if w1 := sm.ApplyBackpressure(60); w1 != 937_500 {
		t.Fatalf("after 60%% backpressure: window=%d, want 937500", w1)
	}
	if w2 := sm.ApplyBackpressure(90); w2 != 468_750 {
		t.Fatalf("after 90%% backpressure: window=%d, want 468750", w2)
	}
	for i := 0; i < 10; i++ {
		sm.ApplyBackpressure(95)
	}
	floored := sm.CurrentWindow()
	if floored != wcfg.MinWindowBytes {
		t.Fatalf("floored window = %d, want MinWindowBytes=%d", floored, wcfg.MinWindowBytes)
	}

	res, err := sm.TryReserve(1200)
	if err != nil {
		t.Fatal(err)
	}
	if err := sm.MarkSent(res); err != nil {
		t.Fatal(err)
	}
	ack, err := rm.RecordReceived(1200)
	if err != nil || ack == nil {
		t.Fatalf("RecordReceived: ack=%v err=%v", ack, err)
	}
	if _, err := sm.AcceptReceiverAck(ack); err != nil {
		t.Fatalf("AcceptReceiverAck: %v", err)
	}
	wantRecovered := floored + (1_250_000-floored)/4
	if recovered := sm.CurrentWindow(); recovered != wantRecovered {
		t.Fatalf("after healthy ACK: window=%d, want %d", recovered, wantRecovered)
	}

	if watchWin := sm.SetTrustFactor(TrustFactorForStatus("WATCH")); watchWin != 625_000 {
		t.Fatalf("after SetTrustFactor(WATCH): window=%d, want 625000", watchWin)
	}
}

func TestReservationLifecycleGrantExhaustionAndStrictTransportBound(t *testing.T) {
	sPub, sPriv := genEd(t)
	rPub, rPriv := genEd(t)
	cid := "0102030405060708090a0b0c0d0e0f10"

	// Grant MaxBytes=4800 (4 frames), Price=5, CreditWindow=2400 (2 frames), AckInterval=1200.
	g := makeTestGrant(t, 1, cid, DirectionForward, sPub, rPub, 4800, 5, 10*time.Minute, sPriv)
	wcfg := CreditWindowConfig{
		MinWindowBytes:      2400,
		MaxWindowBytes:      2400,
		BackpressureTimeout: 250 * time.Millisecond,
	}
	sm, err := NewSenderMeterForGrant(g, wcfg, sPriv)
	if err != nil {
		t.Fatal(err)
	}
	rm, err := NewReceiverMeterForGrant(g, 1200, rPriv)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Reserve frame 1 (ResReserved ONLY - NOT YET MarkSent!).
	res1, err := sm.TryReserve(1200)
	if err != nil {
		t.Fatalf("frame 1 TryReserve: %v", err)
	}
	// Receiver attempting to confirm 1200B BEFORE MarkSent MUST fail (GPT.md §7.2)!
	prematureAck, err := rm.RecordReceived(1200)
	if err != nil || prematureAck == nil {
		t.Fatalf("RecordReceived premature: %v", err)
	}
	if _, err := sm.AcceptReceiverAck(prematureAck); err == nil {
		t.Fatal("sender accepted receiver ACK for bytes only Reserved and NOT MarkSent")
	}

	// Now MarkSent frame 1 -> Release on a ResSent handle MUST fail (GPT.md §6.2)!
	if err := sm.MarkSent(res1); err != nil {
		t.Fatalf("MarkSent res1: %v", err)
	}
	if err := sm.Release(res1); !errors.Is(err, ErrCannotReleaseSentReservation) {
		t.Fatalf("Release on ResSent got %v, want ErrCannotReleaseSentReservation", err)
	}

	// 2. Reserve frame 2 -> simulate UDP Write error -> Release succeeds and restores AvailableBytes!
	res2Fail, err := sm.TryReserve(1200)
	if err != nil {
		t.Fatalf("frame 2 TryReserve: %v", err)
	}
	if err := sm.Release(res2Fail); err != nil {
		t.Fatalf("Release ResReserved failed: %v", err)
	}
	// Double release must fail cleanly.
	if err := sm.Release(res2Fail); !errors.Is(err, ErrInvalidReservation) {
		t.Fatalf("double Release got %v, want ErrInvalidReservation", err)
	}
	qs := sm.QuotaSnapshot()
	if qs.SentToTransportBytes != 1200 || qs.ReservedPendingBytes != 0 || qs.AvailableBytes != 3600 {
		t.Fatalf("unexpected quota snapshot after Release: %+v", qs)
	}

	// Re-reserve & MarkSent frame 2 -> window (2400B) is now full.
	res2, err := sm.TryReserve(1200)
	if err != nil {
		t.Fatal(err)
	}
	if err := sm.MarkSent(res2); err != nil {
		t.Fatal(err)
	}

	// 3. Backpressure test: frame 3 waits while window is full; cumulative ack2 arrives 50ms later -> unblocks!
	ack2, err := rm.RecordReceived(1200)
	if err != nil || ack2 == nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(50 * time.Millisecond)
		_, _ = sm.AcceptReceiverAck(ack2)
	}()
	res3, err := sm.WaitReserve(context.Background(), 1200)
	if err != nil {
		t.Fatalf("WaitReserve frame 3 failed despite async ACK: %v", err)
	}
	if err := sm.MarkSent(res3); err != nil {
		t.Fatal(err)
	}

	// Exact duplicate of ack2 MUST be handled idempotently (returns cached receipt, nil error)!
	dupDual, err := sm.AcceptReceiverAck(ack2)
	if err != nil || dupDual == nil || dupDual.Seq != ack2.Seq {
		t.Fatalf("duplicate ack2 should be idempotent, got receipt=%v err=%v", dupDual, err)
	}
	// Stale lower seq (prematureAck seq=1) MUST be rejected.
	if _, err := sm.AcceptReceiverAck(prematureAck); err == nil {
		t.Fatal("accepted stale ack seq 1 after seq 2")
	}

	// 4. Send frame 4 (reaches Grant MaxBytes=4800). Frame 5 MUST fail IMMEDIATELY with ErrGrantExhausted!
	res4, err := sm.TryReserve(1200)
	if err != nil {
		t.Fatal(err)
	}
	if err := sm.MarkSent(res4); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := sm.WaitReserve(context.Background(), 1200); !errors.Is(err, ErrGrantExhausted) {
		t.Fatalf("frame 5 past Grant MaxBytes got %v, want ErrGrantExhausted", err)
	}
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("ErrGrantExhausted should return immediately, took %v", elapsed)
	}

	// Even after Grant is exhausted, in-flight frames 3 & 4 MUST still confirm cleanly!
	_, _ = rm.RecordReceived(1200)
	ack4, err := rm.RecordReceived(1200)
	if err != nil || ack4 == nil {
		t.Fatal(err)
	}
	rcpt4, err := sm.AcceptReceiverAck(ack4)
	if err != nil || rcpt4.CumBytes != 4800 {
		t.Fatalf("in-flight confirmation after Grant exhaustion failed: rcpt=%+v err=%v", rcpt4, err)
	}
	qsEnd := sm.QuotaSnapshot()
	if qsEnd.CommittedBytes != 4800 || qsEnd.AvailableBytes != 0 || qsEnd.UnresolvedSentCount != 0 {
		t.Fatalf("unexpected final quota snapshot: %+v", qsEnd)
	}

	// 5. Expired Grant test: advance clock past ExpiresAt -> new WaitReserve fails immediately with ErrGrantExpired.
	gExp := makeTestGrant(t, 1, cid, DirectionForward, sPub, rPub, 9600, 5, 1*time.Minute, sPriv)
	smExp, err := NewSenderMeterForGrant(gExp, wcfg, sPriv)
	if err != nil {
		t.Fatal(err)
	}
	smExp.nowFn = func() time.Time { return time.Unix(gExp.ExpiresAt+10, 0).UTC() }
	if _, err := smExp.WaitReserve(context.Background(), 1200); !errors.Is(err, ErrGrantExpired) {
		t.Fatalf("expired grant got %v, want ErrGrantExpired", err)
	}
}

func TestConcurrentReservationsNeverOverspendGrant(t *testing.T) {
	sPub, sPriv := genEd(t)
	rPub, _ := genEd(t)
	cid := "2122232425262728292a2b2c2d2e2f30"

	// Cap = 12,000 B (exact room for 10 packets of 1200 B); window large enough not to interfere.
	g := makeTestGrant(t, 1, cid, DirectionForward, sPub, rPub, 12000, 2, 10*time.Minute, sPriv)
	wcfg := CreditWindowConfig{MinWindowBytes: 64 << 10, MaxWindowBytes: 64 << 10}
	sm, err := NewSenderMeterForGrant(g, wcfg, sPriv)
	if err != nil {
		t.Fatal(err)
	}

	var succeeded atomic.Int64
	var wg sync.WaitGroup
	for gIdx := 0; gIdx < 16; gIdx++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 5; i++ {
				res, err := sm.TryReserve(1200)
				if err != nil {
					continue
				}
				if err := sm.MarkSent(res); err != nil {
					t.Errorf("MarkSent: %v", err)
					return
				}
				succeeded.Add(1)
			}
		}()
	}
	wg.Wait()

	if got := succeeded.Load(); got != 10 {
		t.Fatalf("concurrent senders reserved %d packets, want exact cap 10", got)
	}
	qs := sm.QuotaSnapshot()
	if qs.SentToTransportBytes != 12000 || qs.AvailableBytes != 0 || qs.ReservedPendingBytes != 0 {
		t.Fatalf("quota invariant violated under concurrency: %+v", qs)
	}
}

func TestSettlementLedgerGrantPricedPersistenceOverflowAndDisputes(t *testing.T) {
	sPub, sPriv := genEd(t)
	rPub, rPriv := genEd(t)
	issuerPub, issuerPriv := genEd(t)
	cid := "3132333435363738393a3b3c3d3e3f40"

	g := makeTestGrant(t, 1, cid, DirectionForward, sPub, rPub, 5000, 7, 10*time.Minute, issuerPriv)
	wcfg := CreditWindowConfig{MinWindowBytes: 10000, MaxWindowBytes: 10000}
	sm, err := NewSenderMeterForGrant(g, wcfg, sPriv)
	if err != nil {
		t.Fatal(err)
	}
	rm, err := NewReceiverMeterForGrant(g, 1200, rPriv)
	if err != nil {
		t.Fatal(err)
	}

	// Send & confirm 2400B -> rcpt1 (seq 1).
	for i := 0; i < 2; i++ {
		res, err := sm.TryReserve(1200)
		if err != nil {
			t.Fatal(err)
		}
		_ = sm.MarkSent(res)
	}
	_, _ = rm.RecordReceived(1200)
	ack1, _ := rm.RecordReceived(1200)
	// Half-signed receipt (missing SenderSig) MUST be rejected by Settle!
	statePath := filepath.Join(t.TempDir(), "ledger.json")
	ledger, err := OpenSettlementLedger(statePath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := ledger.RegisterGrant(g, issuerPub, now); err != nil {
		t.Fatalf("RegisterGrant: %v", err)
	}
	if _, err := ledger.Settle(ack1, now, DefaultSettlementGrace); err == nil {
		t.Fatal("ledger settled a half-signed receipt")
	}

	rcpt1, err := sm.AcceptReceiverAck(ack1)
	if err != nil {
		t.Fatal(err)
	}

	// Unregistered grant rejection check on a fresh ledger.
	emptyLedger := NewSettlementLedger()
	if _, err := emptyLedger.Settle(rcpt1, now, DefaultSettlementGrace); !errors.Is(err, ErrGrantNotRegistered) {
		t.Fatalf("expected ErrGrantNotRegistered, got %v", err)
	}

	// Settle rcpt1 -> strictly priced at grant.PricePerByte = 7!
	res1, err := ledger.Settle(rcpt1, now, DefaultSettlementGrace)
	if err != nil || res1.DeltaBytes != 2400 || res1.DeltaAmount != 2400*7 || res1.Idempotent {
		t.Fatalf("settle rcpt1: res=%+v err=%v", res1, err)
	}

	// Exact replay is idempotent (Delta=0, Idempotent=true, NO double pay).
	replay1, err := ledger.Settle(rcpt1, now, DefaultSettlementGrace)
	if err != nil || !replay1.Idempotent || replay1.DeltaBytes != 0 || replay1.DeltaAmount != 0 {
		t.Fatalf("idempotent replay rcpt1 failed: res=%+v err=%v", replay1, err)
	}

	// Reopen persisted ledger from disk (simulating process restart!) and verify state & replay safety.
	reopened, err := OpenSettlementLedger(statePath)
	if err != nil {
		t.Fatalf("OpenSettlementLedger reload: %v", err)
	}
	replayAfterRestart, err := reopened.Settle(rcpt1, now, DefaultSettlementGrace)
	if err != nil || !replayAfterRestart.Idempotent || replayAfterRestart.DeltaBytes != 0 || replayAfterRestart.TotalAmount != 2400*7 {
		t.Fatalf("replay after restart failed: res=%+v err=%v", replayAfterRestart, err)
	}

	// Send 1200B more, capture half-signed ack2, record explicit DISPUTED_HALF_RECEIPT (zero payout!).
	res3, _ := sm.TryReserve(1200)
	_ = sm.MarkSent(res3)
	halfAck2, err := rm.RecordReceived(1200)
	if err != nil || halfAck2 == nil {
		t.Fatal(err)
	}
	disp, err := reopened.RecordDispute(g.GrantHash, DisputeHalfReceipt, "sender refused countersign", halfAck2, 0, now)
	if err != nil {
		t.Fatalf("RecordDispute: %v", err)
	}
	if disp.UnconfirmedBytes != 1200 || disp.HeldAmount != 1200*7 {
		t.Fatalf("unexpected dispute record: %+v", disp)
	}
	// Verify dispute did NOT increase TotalAmount and persisted across restart!
	reopened2, err := OpenSettlementLedger(statePath)
	if err != nil {
		t.Fatal(err)
	}
	sum := reopened2.Summary()
	if sum.TotalBytes != 2400 || sum.TotalAmount != 2400*7 {
		t.Fatalf("dispute mutated settled totals: %+v", sum)
	}
	if sum.Disputes[g.GrantHash] == nil || sum.Disputes[g.GrantHash].Status != DisputeHalfReceipt {
		t.Fatalf("dispute did not persist across restart: %+v", sum.Disputes)
	}

	// Now countersign halfAck2 -> incremental delta settlement settles ONLY the 1200B delta!
	rcpt2, err := sm.AcceptReceiverAck(halfAck2)
	if err != nil {
		t.Fatal(err)
	}
	res2, err := reopened2.Settle(rcpt2, now, DefaultSettlementGrace)
	if err != nil || res2.DeltaBytes != 1200 || res2.DeltaAmount != 1200*7 || res2.TotalBytes != 3600 || res2.TotalAmount != 3600*7 {
		t.Fatalf("incremental settle rcpt2: res=%+v err=%v", res2, err)
	}

	// uint64 overflow protection test: PricePerByte = MaxUint64/2, CumBytes = 4 -> MUST return ErrOverflow.
	gBig := makeTestGrant(t, 1, "4142434445464748494a4b4c4d4e4f50", DirectionForward, sPub, rPub, 1000, math.MaxUint64/2, 10*time.Minute, issuerPriv)
	smBig, _ := NewSenderMeterForGrant(gBig, wcfg, sPriv)
	rmBig, _ := NewReceiverMeterForGrant(gBig, 4, rPriv)
	rb, _ := smBig.TryReserve(4)
	_ = smBig.MarkSent(rb)
	ab, _ := rmBig.RecordReceived(4)
	db, _ := smBig.AcceptReceiverAck(ab)
	if err := reopened2.RegisterGrant(gBig, issuerPub, now); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened2.Settle(db, now, DefaultSettlementGrace); !errors.Is(err, ErrOverflow) {
		t.Fatalf("expected ErrOverflow on huge price*bytes, got %v", err)
	}
}

func TestEscrowBackedGrantV3BinaryAndSeamlessInFlightRenewal(t *testing.T) {
	sPub, sPriv := genEd(t)
	rPub, rPriv := genEd(t)
	escrowPub, escrowPriv := genEd(t)
	cid := "5152535455565758595a5b5c5d5e5f60"

	// Create Grant #1 (cap 2400B, price 3 -> max_cost=7200) backed by Escrow funded=10000.
	g1 := makeTestGrant(t, 1, cid, DirectionForward, sPub, rPub, 2400, 3, 10*time.Minute, escrowPriv)
	null1 := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if err := g1.AttachEscrowBacking(null1, 10000, escrowPriv); err != nil {
		t.Fatalf("AttachEscrowBacking: %v", err)
	}
	if err := g1.VerifyEscrowBacking(escrowPub); err != nil {
		t.Fatalf("VerifyEscrowBacking: %v", err)
	}

	// Binary v3 round-trip (370 bytes).
	bin, err := g1.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary v3: %v", err)
	}
	if len(bin) != GrantBinarySizeV3 {
		t.Fatalf("v3 binary size = %d, want %d", len(bin), GrantBinarySizeV3)
	}
	dec, err := UnmarshalLinkGrantBinary(bin)
	if err != nil {
		t.Fatalf("UnmarshalLinkGrantBinary v3: %v", err)
	}
	if !g1.EqualImmutable(dec) || !dec.IsEscrowBacked() || dec.FundedAmount != 10000 || dec.VoucherNullifier != null1 {
		t.Fatalf("v3 binary round-trip mismatch: %+v", dec)
	}

	// Under-funded Escrow backing MUST be rejected.
	gUnder := makeTestGrant(t, 1, cid, DirectionForward, sPub, rPub, 2400, 3, 10*time.Minute, escrowPriv)
	if err := gUnder.AttachEscrowBacking(null1, 7199, escrowPriv); err == nil {
		t.Fatal("accepted under-funded Escrow backing (< MaxBytes*PricePerByte)")
	}

	// Seamless in-flight renewal:
	// Send 2 frames (2400B -> exhausts g1), hold the final ACK in flight,
	// renew BOTH SenderMeter & ReceiverMeter to Escrow-backed g2,
	// send 1 frame on g2, THEN deliver the late closing ACK for g1!
	wcfg := CreditWindowConfig{MinWindowBytes: 64 << 10, MaxWindowBytes: 64 << 10}
	sm, err := NewSenderMeterForGrant(g1, wcfg, sPriv)
	if err != nil {
		t.Fatal(err)
	}
	rm, err := NewReceiverMeterForGrant(g1, 2400, rPriv)
	if err != nil {
		t.Fatal(err)
	}

	r1, _ := sm.TryReserve(1200)
	_ = sm.MarkSent(r1)
	r2, _ := sm.TryReserve(1200)
	_ = sm.MarkSent(r2)
	_, _ = rm.RecordReceived(1200)
	// Frame 3 past g1 cap fails immediately with ErrGrantExhausted.
	if _, err := sm.TryReserve(1200); !errors.Is(err, ErrGrantExhausted) {
		t.Fatalf("want ErrGrantExhausted before renewal, got %v", err)
	}

	// Create Grant #2 (Escrow-backed) for the same link.
	g2 := makeTestGrant(t, 1, cid, DirectionForward, sPub, rPub, 3600, 3, 10*time.Minute, escrowPriv)
	null2 := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if err := g2.AttachEscrowBacking(null2, 12000, escrowPriv); err != nil {
		t.Fatal(err)
	}

	// Receive 2nd packet on g1 (don't deliver ACK yet), renew rm -> returns closing ACK for g1!
	_, _ = rm.RecordReceived(1200) // triggers ack for 2400B on g1; let's test partial flush via a fresh 1200B:
	// Actually let's use FlushAck / RenewGrant cleanly: ack1200 was nil on 1st pkt, 2nd pkt hit 2400 -> returned ack!
	// Let's re-run with ackInterval=4800 so RenewGrant itself flushes the 2400B closing ACK!
	rm2, _ := NewReceiverMeterForGrant(g1, 4800, rPriv)
	_, _ = rm2.RecordReceived(1200)
	_, _ = rm2.RecordReceived(1200)
	closingAckG1, err := rm2.RenewGrant(g2, escrowPub)
	if err != nil || closingAckG1 == nil || closingAckG1.GrantHash != g1.GrantHash || closingAckG1.CumBytes != 2400 {
		t.Fatalf("ReceiverMeter.RenewGrant closingAck=%+v err=%v", closingAckG1, err)
	}

	// Renew SenderMeter to g2 BEFORE closingAckG1 arrives!
	if _, err := sm.RenewGrant(g2, escrowPub); err != nil {
		t.Fatalf("SenderMeter.RenewGrant: %v", err)
	}

	// Immediately send packet 3 under g2 with ZERO stall!
	r3, err := sm.TryReserve(1200)
	if err != nil || r3.GrantHash != g2.GrantHash {
		t.Fatalf("Reserve on renewed g2 failed: res=%+v err=%v", r3, err)
	}
	_ = sm.MarkSent(r3)

	// NOW deliver the late closing ACK for retired g1 -> MUST verify & countersign cleanly!
	dualG1, err := sm.AcceptReceiverAck(closingAckG1)
	if err != nil || dualG1.GrantHash != g1.GrantHash || dualG1.CumBytes != 2400 {
		t.Fatalf("late closing ACK on retiring g1 failed: dual=%+v err=%v", dualG1, err)
	}

	// Confirm packet 3 under g2!
	_, _ = rm2.RecordReceived(1200)
	ackG2, err := rm2.FlushAck()
	if err != nil || ackG2 == nil || ackG2.GrantHash != g2.GrantHash {
		t.Fatalf("FlushAck on g2: ack=%+v err=%v", ackG2, err)
	}
	dualG2, err := sm.AcceptReceiverAck(ackG2)
	if err != nil || dualG2.GrantHash != g2.GrantHash || dualG2.CumBytes != 1200 {
		t.Fatalf("AcceptReceiverAck on g2: dual=%+v err=%v", dualG2, err)
	}
}

func TestReceiverHardQuotaExpiryOverflowAndCachedAckRecovery(t *testing.T) {
	sPub, sPriv := genEd(t)
	rPub, rPriv := genEd(t)
	escrowPub, escrowPriv := genEd(t)
	cid := "6162636465666768696a6b6c6d6e6f70"

	// D-3: Hard quota check before forwarding/billing (cap = 2400B = 2 frames).
	g1 := makeTestGrant(t, 1, cid, DirectionForward, sPub, rPub, 2400, 3, 10*time.Minute, escrowPriv)
	rm, err := NewReceiverMeterForGrant(g1, 2400, rPriv)
	if err != nil {
		t.Fatal(err)
	}
	if ack, err := rm.RecordReceived(1200); err != nil || ack != nil {
		t.Fatalf("pkt 1: ack=%v err=%v", ack, err)
	}
	ack2, err := rm.RecordReceived(1200)
	if err != nil || ack2 == nil || ack2.CumBytes != 2400 {
		t.Fatalf("pkt 2: ack=%+v err=%v", ack2, err)
	}
	// Packet 3 past MaxBytes MUST return ErrQuotaExceeded and MUST NOT mutate recvBytes/recvFrames!
	if ack3, err := rm.RecordReceived(1200); !errors.Is(err, ErrQuotaExceeded) || ack3 != nil {
		t.Fatalf("over-quota pkt 3 got ack=%v err=%v, want ErrQuotaExceeded", ack3, err)
	}
	if rm.recvBytes != 2400 || rm.recvPackets != 2 {
		t.Fatalf("over-quota packet mutated counters: bytes=%d frames=%d", rm.recvBytes, rm.recvPackets)
	}
	// Overflow check: math.MaxUint64 bytes MUST return ErrOverflow without mutating counters!
	if _, err := rm.RecordReceived(math.MaxUint64); !errors.Is(err, ErrOverflow) {
		t.Fatalf("overflow pkt got %v, want ErrOverflow", err)
	}

	// D-4: Repeated FlushAck() resends cached latest ACK idempotently even with zero new bytes!
	resent, err := rm.FlushAck()
	if err != nil || resent == nil || resent.Seq != ack2.Seq || resent.CumBytes != 2400 || resent.GrantHash != g1.GrantHash {
		t.Fatalf("cached FlushAck resend failed: got=%+v err=%v", resent, err)
	}
	resent2, err := rm.FlushAck()
	if err != nil || resent2 == nil || resent2.Seq != ack2.Seq {
		t.Fatalf("second cached FlushAck resend failed: got=%+v err=%v", resent2, err)
	}

	// D-3: Expired Grant check on ReceiverMeter (does not mutate counters, FlushAck still works!).
	gExp := makeTestGrant(t, 1, cid, DirectionForward, sPub, rPub, 4800, 3, 1*time.Minute, escrowPriv)
	rmExp, err := NewReceiverMeterForGrant(gExp, 1200, rPriv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rmExp.RecordReceived(1200); err != nil {
		t.Fatal(err)
	}
	rmExp.nowFn = func() time.Time { return time.Unix(gExp.ExpiresAt+5, 0).UTC() }
	if _, err := rmExp.RecordReceived(1200); !errors.Is(err, ErrGrantExpired) {
		t.Fatalf("expired ReceiverMeter got %v, want ErrGrantExpired", err)
	}
	if rmExp.recvBytes != 1200 {
		t.Fatalf("expired packet mutated recvBytes=%d, want 1200", rmExp.recvBytes)
	}
	// Control path: FlushAck MUST still work after expiry so already-received bytes settle!
	if expFlush, err := rmExp.FlushAck(); err != nil || expFlush == nil || expFlush.CumBytes != 1200 {
		t.Fatalf("FlushAck after expiry failed: ack=%+v err=%v", expFlush, err)
	}

	// D-2 & D-4: RenewGrant preserves retired Grant's final ACK in FlushAllAcks / AckForGrant,
	// and duplicate RenewGrant on both SenderMeter and ReceiverMeter is idempotent!
	g2 := makeTestGrant(t, 1, cid, DirectionForward, sPub, rPub, 3600, 3, 10*time.Minute, escrowPriv)
	if err := g2.AttachEscrowBacking("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", 12000, escrowPriv); err != nil {
		t.Fatal(err)
	}
	closingG1, err := rm.RenewGrant(g2, escrowPub)
	if err != nil || closingG1 == nil || closingG1.GrantHash != g1.GrantHash || closingG1.CumBytes != 2400 {
		t.Fatalf("first RenewGrant: ack=%+v err=%v", closingG1, err)
	}
	// Duplicate RenewGrant with same g2 is idempotent and returns cached closing ACK for g1!
	dupClosingG1, err := rm.RenewGrant(g2, escrowPub)
	if err != nil || dupClosingG1 == nil || dupClosingG1.GrantHash != g1.GrantHash || dupClosingG1.CumBytes != 2400 {
		t.Fatalf("duplicate ReceiverMeter.RenewGrant failed: ack=%+v err=%v", dupClosingG1, err)
	}
	// Record 1200B on g2 -> FlushAllAcks MUST return BOTH retired g1 ACK (2400B) AND active g2 ACK (1200B)!
	if _, err := rm.RecordReceived(1200); err != nil {
		t.Fatal(err)
	}
	allAcks, err := rm.FlushAllAcks()
	if err != nil || len(allAcks) != 2 {
		t.Fatalf("FlushAllAcks got %d acks (err=%v), want 2 (retired g1 + active g2)", len(allAcks), err)
	}
	if gotG1, err := rm.AckForGrant(g1.GrantHash); err != nil || gotG1 == nil || gotG1.CumBytes != 2400 {
		t.Fatalf("AckForGrant(g1) = %+v err=%v, want 2400B", gotG1, err)
	}

	// SenderMeter duplicate RenewGrant is also idempotent!
	sm, err := NewSenderMeterForGrant(g1, CreditWindowConfig{MinWindowBytes: 64 << 10, MaxWindowBytes: 64 << 10}, sPriv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sm.RenewGrant(g2, escrowPub); err != nil {
		t.Fatal(err)
	}
	if _, err := sm.RenewGrant(g2, escrowPub); err != nil {
		t.Fatalf("duplicate SenderMeter.RenewGrant should be idempotent, got %v", err)
	}
}

// TestD4BMultiRenewalAckConfirmLifecycleFailClosedAndZeroTraffic verifies the
// complete D-4B two-tier ACK retention & archive confirmation lifecycle:
//  1. Continuous >4 renewals (8 rounds with cap=4) succeed cleanly once archived
//     and confirmed via MarkReceiptArchived + ConfirmRetiredAck.
//  2. Dropping the earliest Grant's final ACK across >4 renewals preserves it on
//     both Receiver (FlushAllAcks) and Sender (retiring), handles out-of-order &
//     duplicate ACKs (even after slot compression when CmdMeterAckConfirm is lost),
//     and refuses to delete a retired ACK on mismatched seq/digest.
//  3. Zero-traffic Grant renewals occupy zero retiring slots on both sides.
//  4. Hitting MaxRetiringGrants fails closed with ErrRetiringSlotsFull without
//     silently evicting any unconfirmed historical ACK, and recovers cleanly as
//     soon as one historical ACK is confirmed & archived.
func TestD4BMultiRenewalAckConfirmLifecycleFailClosedAndZeroTraffic(t *testing.T) {
	sPub, sPriv := genEd(t)
	rPub, rPriv := genEd(t)
	escrowPub, escrowPriv := genEd(t)
	cid := "7172737475767778797a7b7c7d7e7f80"

	mkGrant := func(idx int, maxBytes uint64) *LinkGrant {
		g := makeTestGrant(t, 1, cid, DirectionForward, sPub, rPub, maxBytes, 3, 10*time.Minute, escrowPriv)
		nullHex := make([]byte, 64)
		for i := range nullHex {
			nullHex[i] = "0123456789abcdef"[(idx+i)%16]
		}
		if err := g.AttachEscrowBacking(string(nullHex), maxBytes*3, escrowPriv); err != nil {
			t.Fatal(err)
		}
		return g
	}

	// --- Subtest 1: 8 consecutive renewals with cap=4 succeed when confirmed & archived ---
	t.Run("ContinuousEightRenewalsWithArchiveConfirmReclaim", func(t *testing.T) {
		g0 := mkGrant(0, 2400)
		sm, err := NewSenderMeterForGrant(g0, CreditWindowConfig{
			MinWindowBytes:    64 << 10,
			MaxWindowBytes:    64 << 10,
			MaxRetiringGrants: 4,
		}, sPriv)
		if err != nil {
			t.Fatal(err)
		}
		rm, err := NewReceiverMeterForGrant(g0, 4800, rPriv)
		if err != nil {
			t.Fatal(err)
		}
		rm.SetMaxRetiringGrants(4)

		for round := 1; round <= 8; round++ {
			res, err := sm.TryReserve(1200)
			if err != nil {
				t.Fatalf("round %d TryReserve: %v", round, err)
			}
			_ = sm.MarkSent(res)
			if _, err := rm.RecordReceived(1200); err != nil {
				t.Fatalf("round %d RecordReceived: %v", round, err)
			}
			nextG := mkGrant(round, 2400)
			closingAck, err := rm.RenewGrant(nextG, escrowPub)
			if err != nil || closingAck == nil {
				t.Fatalf("round %d rm.RenewGrant: ack=%v err=%v", round, closingAck, err)
			}
			if _, err := sm.RenewGrant(nextG, escrowPub); err != nil {
				t.Fatalf("round %d sm.RenewGrant: %v", round, err)
			}
			dual, err := sm.AcceptReceiverAck(closingAck)
			if err != nil {
				t.Fatalf("round %d AcceptReceiverAck: %v", round, err)
			}
			// Mark archived -> compresses retired sender slot; confirm -> deletes receiver retired ACK!
			sm.MarkReceiptArchived(dual)
			dig, _ := dual.Digest()
			deleted, err := rm.ConfirmRetiredAck(dual.GrantHash, dual.Seq, dig)
			if err != nil || !deleted {
				t.Fatalf("round %d ConfirmRetiredAck: deleted=%v err=%v", round, deleted, err)
			}
			// Duplicate ConfirmRetiredAck MUST be idempotent no-op!
			if dupDel, derr := rm.ConfirmRetiredAck(dual.GrantHash, dual.Seq, dig); derr != nil || dupDel {
				t.Fatalf("round %d duplicate ConfirmRetiredAck: deleted=%v err=%v", round, dupDel, derr)
			}
			if sm.UnconfirmedRetiringCount() != 0 || rm.RetiredAckCount() != 0 {
				t.Fatalf("round %d slots not reclaimed: sender=%d receiver=%d",
					round, sm.UnconfirmedRetiringCount(), rm.RetiredAckCount())
			}
		}
	})

	// --- Subtest 2: Lost earliest ACK across >4 renewals + out-of-order + lost Confirm recovery + mismatched seq guard ---
	t.Run("LostEarliestAckAcrossSixRenewalsOutOfOrderAndLostConfirmRecovery", func(t *testing.T) {
		g0 := mkGrant(10, 4800)
		sm, err := NewSenderMeterForGrant(g0, CreditWindowConfig{
			MinWindowBytes:    64 << 10,
			MaxWindowBytes:    64 << 10,
			MaxRetiringGrants: 6,
		}, sPriv)
		if err != nil {
			t.Fatal(err)
		}
		rm, err := NewReceiverMeterForGrant(g0, 1200, rPriv) // emits seq=1 on 1st pkt, seq=2 on 2nd pkt
		if err != nil {
			t.Fatal(err)
		}
		rm.SetMaxRetiringGrants(6)

		// On G0: send 2 packets (2400B). Capture seq=1 ACK, then drop final seq=2 closing ACK!
		r1, _ := sm.TryReserve(1200)
		_ = sm.MarkSent(r1)
		ack0Seq1, err := rm.RecordReceived(1200)
		if err != nil || ack0Seq1 == nil || ack0Seq1.Seq != 1 {
			t.Fatalf("G0 pkt1 ack=%+v err=%v", ack0Seq1, err)
		}
		r2, _ := sm.TryReserve(1200)
		_ = sm.MarkSent(r2)
		_, err = rm.RecordReceived(1200) // seq=2 (2400B) dropped in flight!
		if err != nil {
			t.Fatal(err)
		}

		// Renew 6 times (G0 -> G1 -> ... -> G6), holding G0, G1, G2 ACKs out-of-order while confirming G3..G5!
		heldAcks := make(map[int]*LinkReceipt)
		for round := 1; round <= 6; round++ {
			nextG := mkGrant(10+round, 4800)
			closingAck, err := rm.RenewGrant(nextG, escrowPub)
			if err != nil || closingAck == nil {
				t.Fatalf("round %d rm.RenewGrant: %v", round, err)
			}
			if _, err := sm.RenewGrant(nextG, escrowPub); err != nil {
				t.Fatalf("round %d sm.RenewGrant: %v", round, err)
			}
			if round <= 3 {
				// Drop/hold closing ACKs for G0, G1, G2!
				heldAcks[round-1] = closingAck
			} else {
				// Confirm & archive G3, G4, G5 normally.
				dual, err := sm.AcceptReceiverAck(closingAck)
				if err != nil {
					t.Fatalf("round %d AcceptReceiverAck: %v", round, err)
				}
				sm.MarkReceiptArchived(dual)
				dig, _ := dual.Digest()
				if _, err := rm.ConfirmRetiredAck(dual.GrantHash, dual.Seq, dig); err != nil {
					t.Fatal(err)
				}
			}
			// Send 1200B on nextG so every Grant has traffic before the next renewal.
			if round < 6 {
				res, err := sm.TryReserve(1200)
				if err != nil {
					t.Fatal(err)
				}
				_ = sm.MarkSent(res)
				if _, err := rm.RecordReceived(1200); err != nil {
					t.Fatal(err)
				}
			}
		}

		// After 6 renewals (>4!), G0's final seq=2 ACK MUST STILL be retained!
		// Mismatched earlier seq=1 confirmation for G0 MUST NOT delete G0's final seq=2 ACK!
		digSeq1, _ := ack0Seq1.Digest()
		if del, err := rm.ConfirmRetiredAck(g0.GrantHash, ack0Seq1.Seq, digSeq1); err != nil || del {
			t.Fatalf("mismatched seq=1 confirm MUST NOT delete seq=2 retired ACK: deleted=%v err=%v", del, err)
		}
		allFlushed, err := rm.FlushAllAcks()
		if err != nil || len(allFlushed) != 3 {
			t.Fatalf("FlushAllAcks after 6 renewals got %d acks (err=%v), want 3 (G0, G1, G2)", len(allFlushed), err)
		}

		// Deliver G2, G0, G1 ACKs OUT OF ORDER -> all 3 MUST verify, countersign, archive!
		for _, idx := range []int{2, 0, 1} {
			ack := heldAcks[idx]
			dual, err := sm.AcceptReceiverAck(ack)
			if err != nil {
				t.Fatalf("out-of-order late ACK G%d failed: %v", idx, err)
			}
			// Simulate lost CmdMeterAckConfirm on G0: Sender marks archived (compressing slot
			// into archivedDedup!), Receiver does NOT receive confirm yet and resends G0 ACK!
			sm.MarkReceiptArchived(dual)
			if idx == 0 {
				dupDual, dupErr := sm.AcceptReceiverAck(ack)
				if dupErr != nil || dupDual == nil || dupDual.CumBytes != 2400 || dupDual.GrantHash != g0.GrantHash {
					t.Fatalf("duplicate ACK after slot compression (lost CmdMeterAckConfirm) failed: dual=%+v err=%v", dupDual, dupErr)
				}
			}
			dig, _ := dual.Digest()
			del, err := rm.ConfirmRetiredAck(dual.GrantHash, dual.Seq, dig)
			if err != nil || !del {
				t.Fatalf("ConfirmRetiredAck G%d: del=%v err=%v", idx, del, err)
			}
		}
		if sm.UnconfirmedRetiringCount() != 0 || rm.RetiredAckCount() != 0 {
			t.Fatalf("expected 0 unconfirmed slots after full recovery, got sender=%d receiver=%d",
				sm.UnconfirmedRetiringCount(), rm.RetiredAckCount())
		}
	})

	// --- Subtest 3: Zero-traffic renewals consume ZERO slots; hitting cap fails closed ---
	t.Run("ZeroTrafficConsumesZeroSlotsAndCapFailsClosed", func(t *testing.T) {
		g0 := mkGrant(30, 2400)
		sm, err := NewSenderMeterForGrant(g0, CreditWindowConfig{
			MinWindowBytes:    64 << 10,
			MaxWindowBytes:    64 << 10,
			MaxRetiringGrants: 4,
		}, sPriv)
		if err != nil {
			t.Fatal(err)
		}
		rm, err := NewReceiverMeterForGrant(g0, 4800, rPriv)
		if err != nil {
			t.Fatal(err)
		}
		rm.SetMaxRetiringGrants(4)

		// 6 consecutive ZERO-traffic renewals with cap=4 -> MUST all succeed and occupy 0 slots!
		for i := 1; i <= 6; i++ {
			g := mkGrant(30+i, 2400)
			if ack, err := rm.RenewGrant(g, escrowPub); err != nil || ack != nil {
				t.Fatalf("zero-traffic rm.RenewGrant %d: ack=%v err=%v", i, ack, err)
			}
			if _, err := sm.RenewGrant(g, escrowPub); err != nil {
				t.Fatalf("zero-traffic sm.RenewGrant %d: %v", i, err)
			}
		}
		if sm.UnconfirmedRetiringCount() != 0 || rm.RetiredAckCount() != 0 {
			t.Fatalf("zero-traffic renewals occupied slots: sender=%d receiver=%d",
				sm.UnconfirmedRetiringCount(), rm.RetiredAckCount())
		}

		// Now fill all 4 retiring slots with UNCONFIRMED traffic (never confirm!).
		var firstAck *LinkReceipt
		for i := 1; i <= 4; i++ {
			res, err := sm.TryReserve(1200)
			if err != nil {
				t.Fatal(err)
			}
			_ = sm.MarkSent(res)
			if _, err := rm.RecordReceived(1200); err != nil {
				t.Fatal(err)
			}
			g := mkGrant(50+i, 2400)
			ack, err := rm.RenewGrant(g, escrowPub)
			if err != nil || ack == nil {
				t.Fatalf("fill slot %d rm.RenewGrant: %v", i, err)
			}
			if i == 1 {
				firstAck = ack
			}
			if _, err := sm.RenewGrant(g, escrowPub); err != nil {
				t.Fatalf("fill slot %d sm.RenewGrant: %v", i, err)
			}
		}
		// Put traffic on the active 5th Grant as well so it ALSO needs a retiring slot on renewal.
		resActive, err := sm.TryReserve(1200)
		if err != nil {
			t.Fatal(err)
		}
		_ = sm.MarkSent(resActive)
		if _, err := rm.RecordReceived(1200); err != nil {
			t.Fatal(err)
		}

		// 5th unconfirmed renewal MUST FAIL CLOSED with ErrRetiringSlotsFull on BOTH sides!
		gOverflow := mkGrant(99, 2400)
		if err := sm.CanAcceptRenewal(gOverflow.GrantHash); !errors.Is(err, ErrRetiringSlotsFull) {
			t.Fatalf("sm.CanAcceptRenewal at cap got %v, want ErrRetiringSlotsFull", err)
		}
		if err := rm.CanAcceptRenewal(gOverflow.GrantHash); !errors.Is(err, ErrRetiringSlotsFull) {
			t.Fatalf("rm.CanAcceptRenewal at cap got %v, want ErrRetiringSlotsFull", err)
		}
		if _, err := sm.RenewGrant(gOverflow, escrowPub); !errors.Is(err, ErrRetiringSlotsFull) {
			t.Fatalf("sm.RenewGrant at cap got %v, want ErrRetiringSlotsFull", err)
		}
		if _, err := rm.RenewGrant(gOverflow, escrowPub); !errors.Is(err, ErrRetiringSlotsFull) {
			t.Fatalf("rm.RenewGrant at cap got %v, want ErrRetiringSlotsFull", err)
		}

		// ZERO historical ACKs evicted! FlushAllAcks returns ALL 4 retired + 1 active = 5 ACKs!
		flushed, err := rm.FlushAllAcks()
		if err != nil || len(flushed) != 5 {
			t.Fatalf("FlushAllAcks at cap got %d acks (err=%v), want 5 (4 retired + 1 active)", len(flushed), err)
		}

		// Confirm & archive ONLY the first retired ACK -> frees 1 slot -> gOverflow renewal succeeds!
		dualFirst, err := sm.AcceptReceiverAck(firstAck)
		if err != nil {
			t.Fatalf("AcceptReceiverAck firstAck after cap hit: %v", err)
		}
		// Before MarkReceiptArchived, sender still holds slot (must NOT free before archive succeeds!).
		if sm.UnconfirmedRetiringCount() != 4 {
			t.Fatalf("sender freed slot BEFORE MarkReceiptArchived: count=%d, want 4", sm.UnconfirmedRetiringCount())
		}
		sm.MarkReceiptArchived(dualFirst)
		digFirst, _ := dualFirst.Digest()
		if del, err := rm.ConfirmRetiredAck(dualFirst.GrantHash, dualFirst.Seq, digFirst); err != nil || !del {
			t.Fatalf("ConfirmRetiredAck firstAck: del=%v err=%v", del, err)
		}
		if _, err := rm.RenewGrant(gOverflow, escrowPub); err != nil {
			t.Fatalf("rm.RenewGrant after freeing 1 slot failed: %v", err)
		}
		if _, err := sm.RenewGrant(gOverflow, escrowPub); err != nil {
			t.Fatalf("sm.RenewGrant after freeing 1 slot failed: %v", err)
		}
	})
}

func TestAckDuringWriteRequiresSuccessfulHandoff(t *testing.T) {
	for _, writeErr := range []error{nil, errors.New("write failed")} {
		sp, sk := genEd(t)
		rp, rk := genEd(t)
		g := makeTestGrant(t, 1, "0102030405060708090a0b0c0d0e0f10", DirectionForward, sp, rp, 4800, 3, time.Minute, sk)
		sm, err := NewSenderMeterForGrant(g, CreditWindowConfig{}, sk)
		if err != nil {
			t.Fatal(err)
		}
		rm, err := NewReceiverMeterForGrant(g, 1200, rk)
		if err != nil {
			t.Fatal(err)
		}
		res, err := sm.TryReserve(1200)
		if err != nil {
			t.Fatal(err)
		}
		ack, err := rm.RecordReceived(1200)
		if err != nil || ack == nil {
			t.Fatal("missing receiver ACK")
		}
		done := make(chan error, 1)
		err = sm.WriteReserved(res, func() error {
			go func() {
				_, err := sm.AcceptReceiverAck(ack)
				done <- err
			}()
			select {
			case <-done:
				t.Fatal("ACK was processed before the write result")
			case <-time.After(20 * time.Millisecond):
			}
			return writeErr
		})
		if !errors.Is(err, writeErr) {
			t.Fatal("write result not propagated")
		}
		select {
		case err := <-done:
			if (err == nil) != (writeErr == nil) {
				t.Fatalf("ack=%v write=%v", err, writeErr)
			}
		case <-time.After(time.Second):
			t.Fatal("ACK blocked")
		}
		if err := sm.WriteReserved(res, func() error { t.Fatal("reused reservation"); return nil }); !errors.Is(err, ErrInvalidReservation) {
			t.Fatal(err)
		}
	}
}
