package runtimeview

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/onionmeter"
)

func TestSanitizeAndAuditNoSecrets(t *testing.T) {
	dirty := map[string]any{
		"run_id":      "run-1",
		"redeem_priv": "deadbeef",
		"r_inv_hex":   "abcd1234",
		"admin_token": "secret-admin-tok",
		"raw_signed":  "0xf86c...",
		"nested": map[string]any{
			"ok":          true,
			"private_key": "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
			"msg":         "Authorization: Bearer supersecretvalue12345 failed",
		},
	}
	if err := AuditNoSecrets(dirty); err == nil {
		t.Fatal("expected AuditNoSecrets to reject dirty map with secret keys")
	}
	clean := SanitizeMap(dirty)
	if err := AuditNoSecrets(clean, "secret-admin-tok", "supersecretvalue12345"); err != nil {
		t.Fatalf("expected SanitizeMap output to pass AuditNoSecrets, got: %v", err)
	}
	nested := clean["nested"].(map[string]any)
	if strings.Contains(nested["msg"].(string), "supersecretvalue12345") {
		t.Fatalf("Bearer token was not redacted: %q", nested["msg"])
	}
	if !strings.Contains(nested["msg"].(string), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker, got: %q", nested["msg"])
	}
}

func TestWalletSummaryNeverContainsSecrets(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	w := &blindvoucher.Wallet{
		Entries: []*blindvoucher.WalletEntry{
			{
				Voucher: &blindvoucher.BlindVoucher{
					KeyID:        "00112233445566778899aabbccddeeff",
					Denomination: 60000,
					RedeemPub:    pub,
					Nullifier:    strings.Repeat("ab", 32),
				},
				RedeemPriv: priv,
			},
			{
				Voucher: &blindvoucher.BlindVoucher{
					KeyID:        "00112233445566778899aabbccddeeff",
					Denomination: 60000,
					RedeemPub:    pub,
					Nullifier:    strings.Repeat("cd", 32),
				},
				RedeemPriv: priv,
				Spent:      true,
			},
		},
	}
	sum := WalletSummary{Account: "alice", LedgerMode: "evm"}
	PopulateWalletCounts(&sum, w, nil, nil, time.Second, time.Now().UTC())
	if sum.AvailableVouchers != 1 || sum.SpentVouchers != 1 || sum.TotalVouchers != 2 || sum.Denomination != 60000 {
		t.Fatalf("unexpected wallet counts: %+v", sum)
	}
	if err := AuditNoSecrets(sum); err != nil {
		t.Fatalf("WalletSummary failed secret audit: %v", err)
	}
}

func TestTelemetryServerUDSAndSenderIsolation(t *testing.T) {
	dir := t.TempDir()
	sock := "unix://" + filepath.Join(dir, "telemetry.sock")

	var mu sync.Mutex
	var received []TelemetryEnvelope
	srv, err := NewTelemetryServer(sock, func(env TelemetryEnvelope) {
		mu.Lock()
		received = append(received, env)
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("NewTelemetryServer: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Close(ctx)
	}()

	srv.RegisterSender("client-alice", "client", "tok-client-12345678")
	srv.RegisterSender("relay-1", "relay", "tok-relay1-12345678")

	cliPub, err := NewTelemetryPublisher(srv.Endpoint(), "tok-client-12345678", "run-abc", "client-alice", "client")
	if err != nil {
		t.Fatalf("NewTelemetryPublisher client: %v", err)
	}
	if err := cliPub.SendClient(EventClientMeterSnapshot, &ClientSnapshot{
		RunID:            "run-abc",
		ClientID:         "client-alice",
		Source:           "onion-client",
		UpdatedAt:        time.Now().UTC(),
		ProcessState:     ProcessRunning,
		CircuitState:     CircuitEstablished,
		ByteUnit:         onionmeter.ByteUnitOnionCellWire,
		ForwardFrames:    10,
		ForwardWireBytes: 12000,
	}); err != nil {
		t.Fatalf("SendClient failed: %v", err)
	}

	relayPub, err := NewTelemetryPublisher(srv.Endpoint(), "tok-relay1-12345678", "run-abc", "relay-1", "relay")
	if err != nil {
		t.Fatalf("NewTelemetryPublisher relay: %v", err)
	}
	if err := relayPub.SendRelay(EventRelayMetricsSnapshot, &RelaySnapshot{
		RunID:            "run-abc",
		RelayID:          "relay-1",
		Source:           "onion-relay",
		UpdatedAt:        time.Now().UTC(),
		ProcessState:     ProcessRunning,
		ByteUnit:         onionmeter.ByteUnitOnionCellWire,
		ForwardFrames:    10,
		ForwardWireBytes: 12000,
		ObservedRoles:    []string{"ENTRY"},
	}); err != nil {
		t.Fatalf("SendRelay failed: %v", err)
	}

	// Cross-role spoofing MUST fail: relay-1 token cannot publish as client-alice or send ClientSnapshot.
	spoof1, _ := NewTelemetryPublisher(srv.Endpoint(), "tok-relay1-12345678", "run-abc", "client-alice", "client")
	if err := spoof1.SendClient(EventClientMeterSnapshot, &ClientSnapshot{ProcessState: ProcessRunning}); err == nil {
		t.Fatal("expected relay-1 token spoofing client-alice to be rejected")
	}
	spoof2, _ := NewTelemetryPublisher(srv.Endpoint(), "tok-relay1-12345678", "run-abc", "relay-1", "relay")
	if err := spoof2.SendClient(EventClientMeterSnapshot, &ClientSnapshot{ProcessState: ProcessRunning}); err == nil {
		t.Fatal("expected relay sender publishing ClientSnapshot to be rejected")
	}
	badTok, _ := NewTelemetryPublisher(srv.Endpoint(), "wrong-token-00000000", "run-abc", "relay-1", "relay")
	if err := badTok.SendRelay(EventRelayMetricsSnapshot, &RelaySnapshot{ProcessState: ProcessRunning}); err == nil {
		t.Fatal("expected invalid token to be rejected")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 {
		t.Fatalf("expected 2 accepted telemetry envelopes, got %d", len(received))
	}
	if received[0].Client == nil || received[0].Client.ForwardWireBytes != 12000 {
		t.Fatalf("unexpected client envelope: %+v", received[0])
	}
	if received[1].Relay == nil || len(received[1].Relay.ObservedRoles) != 1 || received[1].Relay.ObservedRoles[0] != "ENTRY" {
		t.Fatalf("unexpected relay envelope: %+v", received[1])
	}
}

func TestBoundedSummaryTruncationAndDetailsFingerprint(t *testing.T) {
	now := time.Now().UTC()
	grants := make([]*onionmeter.LinkGrant, 0, 120)
	receipts := make([]*onionmeter.LinkReceipt, 0, 120)
	for i := 0; i < 120; i++ {
		gh := strings.Repeat("a", 56) + string([]byte{byte('a' + (i/26)%26), byte('a' + i%26)})
		grants = append(grants, &onionmeter.LinkGrant{
			GrantHash:    gh,
			GrantID:      gh,
			Epoch:        1,
			Direction:    "forward",
			MaxBytes:     12000,
			PricePerByte: 2,
			IssuedAt:     now.Unix() - int64(200-i),
			ExpiresAt:    now.Unix() + 600,
		})
		receipts = append(receipts, &onionmeter.LinkReceipt{
			GrantHash:   gh,
			Epoch:       1,
			Direction:   "forward",
			Seq:         uint64(i + 1),
			CumBytes:    uint64((i + 1) * 1200),
			CumPackets:  uint64(i + 1),
			MaxBytes:    12000,
			SenderSig:   []byte{1},
			ReceiverSig: []byte{2},
		})
	}

	fp1 := DetailsFingerprint(grants, receipts)
	fp2 := DetailsFingerprint(grants, receipts)
	if fp1 != fp2 {
		t.Fatalf("expected deterministic DetailsFingerprint, got %q vs %q", fp1, fp2)
	}
	receipts[0].CumBytes += 1200
	fp3 := DetailsFingerprint(grants, receipts)
	if fp3 == fp1 {
		t.Fatalf("expected DetailsFingerprint to change when CumBytes advances")
	}

	gSum, gTrunc := SummarizeGrantsLimited(grants, now, DefaultMaxSummaryItems)
	if !gTrunc || len(gSum) != DefaultMaxSummaryItems {
		t.Fatalf("expected truncated grants len=%d, got len=%d truncated=%v", DefaultMaxSummaryItems, len(gSum), gTrunc)
	}
	if gSum[0].IssuedAt < gSum[len(gSum)-1].IssuedAt {
		t.Fatalf("expected grants sorted newest first: %d < %d", gSum[0].IssuedAt, gSum[len(gSum)-1].IssuedAt)
	}

	rSum, rTrunc := SummarizeReceiptsLimited(receipts, grants, DefaultMaxSummaryItems)
	if !rTrunc || len(rSum) != DefaultMaxSummaryItems {
		t.Fatalf("expected truncated receipts len=%d, got len=%d truncated=%v", DefaultMaxSummaryItems, len(rSum), rTrunc)
	}
	if rSum[0].Seq != 120 {
		t.Fatalf("expected newest receipt seq=120 first, got %d", rSum[0].Seq)
	}
}

func TestComputeReceiptTotalsUntruncatedAndDeduplicatesCumulativeSeq(t *testing.T) {
	now := time.Now().UTC()
	grants := make([]*onionmeter.LinkGrant, 0, 75)
	receipts := make([]*onionmeter.LinkReceipt, 0, 80)

	var wantBytes, wantAmt uint64
	for i := 0; i < 75; i++ {
		gh := strings.Repeat("b", 58) + string([]byte{byte('a' + (i/26)%26), byte('a' + i%26)}) + "0000"
		price := uint64((i % 3) + 1)
		grants = append(grants, &onionmeter.LinkGrant{
			GrantHash:    gh,
			GrantID:      gh,
			Epoch:        1,
			CircID:       strings.Repeat("1", 32),
			LinkID:       strings.Repeat("2", 64),
			Direction:    onionmeter.DirectionForward,
			MaxBytes:     24000,
			PricePerByte: price,
			IssuedAt:     now.Unix() - int64(100-i),
			ExpiresAt:    now.Unix() + 600,
		})
		latestBytes := uint64(3600)
		// For stream 0 and 1, intentionally inject earlier cumulative snapshots (Seq=1, Seq=2)
		// alongside Seq=3 to prove cumulative receipts for the same Grant/Link are NOT summed twice.
		if i < 2 {
			receipts = append(receipts,
				&onionmeter.LinkReceipt{
					GrantHash:   gh,
					Epoch:       1,
					CircID:      strings.Repeat("1", 32),
					LinkID:      strings.Repeat("2", 64),
					Direction:   onionmeter.DirectionForward,
					Seq:         1,
					CumBytes:    1200,
					CumPackets:  1,
					MaxBytes:    24000,
					SenderSig:   []byte{1},
					ReceiverSig: []byte{2},
				},
				&onionmeter.LinkReceipt{
					GrantHash:   gh,
					Epoch:       1,
					CircID:      strings.Repeat("1", 32),
					LinkID:      strings.Repeat("2", 64),
					Direction:   onionmeter.DirectionForward,
					Seq:         2,
					CumBytes:    2400,
					CumPackets:  2,
					MaxBytes:    24000,
					SenderSig:   []byte{1},
					ReceiverSig: []byte{2},
				},
			)
		}
		receipts = append(receipts, &onionmeter.LinkReceipt{
			GrantHash:   gh,
			Epoch:       1,
			CircID:      strings.Repeat("1", 32),
			LinkID:      strings.Repeat("2", 64),
			Direction:   onionmeter.DirectionForward,
			Seq:         3,
			CumBytes:    latestBytes,
			CumPackets:  3,
			MaxBytes:    24000,
			SenderSig:   []byte{1},
			ReceiverSig: []byte{2},
		})
		wantBytes += latestBytes
		wantAmt += latestBytes * price
	}

	uiSummary, truncated := SummarizeReceiptsLimited(receipts, grants, DefaultMaxSummaryItems)
	if !truncated || len(uiSummary) != DefaultMaxSummaryItems {
		t.Fatalf("expected UI summary capped at %d, got len=%d truncated=%v", DefaultMaxSummaryItems, len(uiSummary), truncated)
	}

	totals := ComputeReceiptTotals(receipts, grants)
	if totals.UniqueStreams != 75 {
		t.Fatalf("expected 75 unique streams, got %d", totals.UniqueStreams)
	}
	if totals.ConfirmedWireBytes != wantBytes {
		t.Fatalf("confirmed wire bytes want %d (all 75 streams, no duplicate Seq summing), got %d", wantBytes, totals.ConfirmedWireBytes)
	}
	if totals.PendingEstimateAmount != wantAmt {
		t.Fatalf("pending estimate amount want %d, got %d", wantAmt, totals.PendingEstimateAmount)
	}
}

func TestDetailsFingerprintCollisionResistanceAndExpiryBoundary(t *testing.T) {
	baseTime := time.Unix(1_750_000_000, 0).UTC()
	expTime := baseTime.Add(60 * time.Second)

	mkPair := func(ghA, ghB string, priceA, priceB uint64, linkA string) ([]*onionmeter.LinkGrant, []*onionmeter.LinkReceipt) {
		gs := []*onionmeter.LinkGrant{
			{
				GrantHash:    ghA,
				GrantID:      "g-a",
				Epoch:        1,
				CircID:       "cccc",
				LinkID:       linkA,
				Direction:    onionmeter.DirectionForward,
				NodePub:      []byte{1, 2, 3},
				PeerPub:      []byte{4, 5, 6},
				ByteUnit:     onionmeter.ByteUnitOnionCellWire,
				MaxBytes:     12000,
				PricePerByte: priceA,
				IssuedAt:     baseTime.Unix(),
				ExpiresAt:    expTime.Unix(),
			},
			{
				GrantHash:    ghB,
				GrantID:      "g-b",
				Epoch:        1,
				CircID:       "cccc",
				LinkID:       "link-b",
				Direction:    onionmeter.DirectionReverse,
				NodePub:      []byte{1, 2, 3},
				PeerPub:      []byte{7, 8, 9},
				ByteUnit:     onionmeter.ByteUnitOnionCellWire,
				MaxBytes:     12000,
				PricePerByte: priceB,
				IssuedAt:     baseTime.Unix(),
				ExpiresAt:    expTime.Add(600 * time.Second).Unix(),
			},
		}
		rs := []*onionmeter.LinkReceipt{
			{
				GrantHash:   ghA,
				Epoch:       1,
				CircID:      "cccc",
				LinkID:      linkA,
				Direction:   onionmeter.DirectionForward,
				ByteUnit:    onionmeter.ByteUnitOnionCellWire,
				Seq:         2,
				CumBytes:    2400,
				CumPackets:  2,
				MaxBytes:    12000,
				SenderPub:   []byte{1, 2, 3},
				ReceiverPub: []byte{4, 5, 6},
				SenderSig:   []byte{9},
				ReceiverSig: []byte{8},
			},
		}
		return gs, rs
	}

	g1, r1 := mkPair("aaaa", "bbbb", 2, 4, "link-1")
	// Identical counts and sums (MaxBytes sum=24000, Seq=2, CumBytes=2400, CumPackets=2),
	// but different GrantHash / PricePerByte / LinkID -> MUST NOT collide.
	g2, r2 := mkPair("xxxx", "yyyy", 2, 4, "link-1")
	g3, r3 := mkPair("aaaa", "bbbb", 3, 3, "link-1")
	g4, r4 := mkPair("aaaa", "bbbb", 2, 4, "link-999")

	fp1 := DetailsFingerprintAt(g1, r1, baseTime)
	if fp1 == DetailsFingerprintAt(g2, r2, baseTime) {
		t.Fatal("collision: different GrantHash yielded identical fingerprint")
	}
	if fp1 == DetailsFingerprintAt(g3, r3, baseTime) {
		t.Fatal("collision: different PricePerByte with same sum yielded identical fingerprint")
	}
	if fp1 == DetailsFingerprintAt(g4, r4, baseTime) {
		t.Fatal("collision: different LinkID yielded identical fingerprint")
	}

	// Receipt field mutations (Direction, Peer, DualSigned) MUST change fingerprint.
	gMut, rMut := mkPair("aaaa", "bbbb", 2, 4, "link-1")
	rMut[0].Direction = onionmeter.DirectionReverse
	if fp1 == DetailsFingerprintAt(gMut, rMut, baseTime) {
		t.Fatal("expected Direction mutation on Receipt to change fingerprint")
	}
	gMut, rMut = mkPair("aaaa", "bbbb", 2, 4, "link-1")
	rMut[0].ReceiverPub = []byte{9, 9, 9}
	if fp1 == DetailsFingerprintAt(gMut, rMut, baseTime) {
		t.Fatal("expected ReceiverPub mutation on Receipt to change fingerprint")
	}
	gMut, rMut = mkPair("aaaa", "bbbb", 2, 4, "link-1")
	rMut[0].SenderSig = nil
	if fp1 == DetailsFingerprintAt(gMut, rMut, baseTime) {
		t.Fatal("expected DualSigned change on Receipt to change fingerprint")
	}

	// Expiry boundary behavior:
	// - Before ExpiresAt: identical across ordinary 1s ticks.
	// - Crossing ExpiresAt: changes ONCE.
	// - After ExpiresAt: identical across ordinary 1s ticks.
	fpBefore1 := DetailsFingerprintAt(g1, r1, expTime.Add(-10*time.Second))
	fpBefore2 := DetailsFingerprintAt(g1, r1, expTime.Add(-1*time.Second))
	if fpBefore1 != fpBefore2 {
		t.Fatal("ordinary ticks before expiry must not change fingerprint")
	}
	fpAtExpiry := DetailsFingerprintAt(g1, r1, expTime)
	if fpAtExpiry == fpBefore2 {
		t.Fatal("crossing Grant ExpiresAt MUST change fingerprint")
	}
	fpAfter := DetailsFingerprintAt(g1, r1, expTime.Add(5*time.Second))
	if fpAfter != fpAtExpiry {
		t.Fatal("ordinary ticks after expiry must not change fingerprint again")
	}
}
