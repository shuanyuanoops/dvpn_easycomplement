package onioncircuit

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/onionmeter"
	"dvpn-sim/internal/privroute"
	"dvpn-sim/internal/threshold"
	"dvpn-sim/internal/torpath"
)

func TestPayExitForwardResponseCoupledAndBlackholeProtection(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	svc, err := escrow.OpenService("", 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	const denom = 7200
	const price = 3
	ks, err := blindvoucher.GenerateIssuerKeySet(denom, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterKeySet(ks); err != nil {
		t.Fatal(err)
	}
	// 12 vouchers total: 6 for honest Exit circuit + 6 for blackhole Exit circuit.
	if _, err := svc.Deposit("alice", denom*12); err != nil {
		t.Fatal(err)
	}
	vouchers := mintWalletEntries(t, svc, "alice", &ks.Public, 12, now)
	redeemer := &escrow.LocalRedeemer{Svc: svc}

	d, dir, signer, relays := setupMeteredThreeHopNet(t, 12000, 1200, 2400)
	now = time.Now().UTC().Truncate(time.Second)
	for _, r := range relays {
		r.node.Meter.RequireEscrowBacked = true
		r.node.Meter.EscrowPub = svc.EscrowPub()
		r.node.Meter.EscrowRedeemer = redeemer
		r.node.Meter.PricePerByte = price
		r.node.Meter.GrantTTL = 5 * time.Minute
	}

	suite := threshold.NewSuite()
	cPub, cPriv := genX25519Key(t)

	// === Case 1: Honest Exit delivers requests & returns reply -> all 3 hops earn EQUAL pay! ===
	envs, _, err := privroute.AssignPrivateRoutes(
		context.Background(), suite, d.PublicView(), dir,
		[][]byte{cPub}, [32]byte{11, 22, 33},
		torpath.SelectionConstraints{MinStake: 1000, ReuseCap: 4},
		now, 10*time.Minute, signer,
	)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := privroute.OpenRoute(cPriv, envs[0], suite, d.PublicView(), dir, now)
	if err != nil {
		t.Fatal(err)
	}
	var entryEnv, midEnv, exitEnv *meteredRelayEnv
	for _, r := range relays {
		switch {
		case bytes.Equal(r.xPub, bundle.Hops[0].Pub):
			entryEnv = r
		case bytes.Equal(r.xPub, bundle.Hops[1].Pub):
			midEnv = r
		case bytes.Equal(r.xPub, bundle.Hops[2].Pub):
			exitEnv = r
		}
	}

	cc, err := DialOnionCircuitWithMeter(
		dialUDPFrame(t, bundle.Hops[0].Addr), bundle, DefaultCellSize, nil,
		&MeterConfig{
			RequireEscrowBacked: true,
			EscrowPub:           svc.EscrowPub(),
			Vouchers:            vouchers[:6],
			PayExitForward:      true,
			MaxBytes:            2400,
			PricePerByte:        price,
			GrantTTL:            5 * time.Minute,
			WindowBytes:         12000,
			AckIntervalBytes:    1200,
		},
	)
	if err != nil {
		t.Fatalf("DialOnionCircuitWithMeter PayExitForward: %v", err)
	}
	funded := cc.FundedGrants()
	if len(funded) != 6 {
		t.Fatalf("funded grants = %d, want 6", len(funded))
	}
	// Privacy check: hop 3 PeerPub & CircID MUST be unlinkable to hop 0 and hop 2!
	var gHop0Rev, gHop2Fwd, gHop3Fwd *onionmeter.LinkGrant
	for _, fg := range funded {
		if fg.Hop == 0 && fg.Grant.Direction == onionmeter.DirectionReverse {
			gHop0Rev = fg.Grant
		}
		if fg.Hop == 2 && fg.Grant.Direction == onionmeter.DirectionForward {
			gHop2Fwd = fg.Grant
		}
		if fg.Hop == 3 && fg.Grant.Direction == onionmeter.DirectionForward {
			gHop3Fwd = fg.Grant
		}
	}
	if gHop0Rev == nil || gHop2Fwd == nil || gHop3Fwd == nil {
		t.Fatalf("missing expected hop grants: hop0=%v hop2=%v hop3=%v", gHop0Rev != nil, gHop2Fwd != nil, gHop3Fwd != nil)
	}
	if bytes.Equal(gHop3Fwd.PeerPub, gHop0Rev.PeerPub) {
		t.Fatal("privacy violation: Exit FORWARD PeerPub equals Entry Link-0 PeerPub")
	}
	if gHop3Fwd.CircID == gHop2Fwd.CircID {
		t.Fatal("privacy violation: Exit FORWARD CircID equals Hop-2 CircID")
	}

	revGot := make(chan []byte, 8)
	go func() {
		for {
			pkt, rerr := cc.RecvPacket()
			if rerr != nil {
				return
			}
			revGot <- pkt
		}
	}()
	time.Sleep(30 * time.Millisecond)

	var exitCirc CircID
	for i := 0; i < 2; i++ {
		if err := cc.SendPacket([]byte("honest-exit-fwd")); err != nil {
			t.Fatalf("SendPacket %d: %v", i, err)
		}
		select {
		case got := <-exitEnv.exitQ:
			exitCirc = got.cid
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout waiting for frame %d at exit", i)
		}
	}
	// Honest Exit sends reverse reply -> triggers response-coupled Exit Forward ACK!
	if err := exitEnv.node.SendReverse(exitCirc, []byte("honest-exit-rev"), DefaultCellSize); err != nil {
		t.Fatalf("SendReverse: %v", err)
	}
	select {
	case <-revGot:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for reverse reply")
	}
	_ = cc.Close()

	// Settle all 3 relays on Escrow and verify EQUAL fair payout across Entry, Middle, AND Exit!
	for _, r := range relays {
		for _, rcpt := range r.node.Receipts() {
			if _, err := svc.SettleReceipt(rcpt, now.Add(time.Second)); err != nil {
				t.Fatalf("SettleReceipt %s (%s): %v", r.label, rcpt.Direction, err)
			}
		}
	}
	wantPerRelay := uint64((2*DefaultCellSize + 1*DefaultCellSize) * price) // 2400B fwd + 1200B rev = 3600B * 3 = 10800
	entryBal := svc.RelayBalance(entryEnv.rcptPub)
	midBal := svc.RelayBalance(midEnv.rcptPub)
	exitBal := svc.RelayBalance(exitEnv.rcptPub)
	if entryBal != wantPerRelay || midBal != wantPerRelay || exitBal != wantPerRelay {
		t.Fatalf("unfair payout: entry=%d mid=%d exit=%d (want all == %d)", entryBal, midBal, exitBal, wantPerRelay)
	}

	// Claim post-expiry refunds for all 6 grants and check exact conservation!
	afterGrace := now.Add(5*time.Minute + 3*time.Minute)
	for _, fg := range funded {
		auth, err := blindvoucher.SignRefundAuthorization(fg.Grant.GrantHash, "alice-refund", fg.RedeemPriv)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.ClaimGrantRefund(fg.Grant.GrantHash, auth, afterGrace); err != nil {
			t.Fatalf("ClaimGrantRefund hop=%d: %v", fg.Hop, err)
		}
	}
	if cons := svc.AuditConservation(); !cons.Conserved || cons.GrantLockedTotal != 0 {
		t.Fatalf("conservation mismatch after 6-grant refund: %+v", cons)
	}

	// === Case 2: Blackhole Exit (receives 2 forward frames, returns 0 reverse frames!) ===
	envs2, _, err := privroute.AssignPrivateRoutes(
		context.Background(), suite, d.PublicView(), dir,
		[][]byte{cPub}, [32]byte{44, 55, 66},
		torpath.SelectionConstraints{MinStake: 1000, ReuseCap: 4},
		now, 10*time.Minute, signer,
	)
	if err != nil {
		t.Fatal(err)
	}
	bundle2, err := privroute.OpenRoute(cPriv, envs2[0], suite, d.PublicView(), dir, now)
	if err != nil {
		t.Fatal(err)
	}
	var blackholeExit *meteredRelayEnv
	for _, r := range relays {
		if bytes.Equal(r.xPub, bundle2.Hops[2].Pub) {
			blackholeExit = r
		}
	}
	cc2, err := DialOnionCircuitWithMeter(
		dialUDPFrame(t, bundle2.Hops[0].Addr), bundle2, DefaultCellSize, nil,
		&MeterConfig{
			RequireEscrowBacked: true,
			EscrowPub:           svc.EscrowPub(),
			Vouchers:            vouchers[6:12],
			PayExitForward:      true,
			MaxBytes:            2400,
			PricePerByte:        price,
			GrantTTL:            5 * time.Minute,
			WindowBytes:         12000,
			AckIntervalBytes:    1200,
		},
	)
	if err != nil {
		t.Fatalf("DialOnionCircuitWithMeter blackhole test: %v", err)
	}
	var bhExitGrantHash string
	for _, fg := range cc2.FundedGrants() {
		if fg.Hop == 3 {
			bhExitGrantHash = fg.Grant.GrantHash
		}
	}
	go func() {
		for {
			if _, rerr := cc2.RecvPacket(); rerr != nil {
				return
			}
		}
	}()
	time.Sleep(25 * time.Millisecond)

	// Send 2 forward packets; Exit receives them but NEVER sends any reverse reply!
	for i := 0; i < 2; i++ {
		if err := cc2.SendPacket([]byte("blackholed-request")); err != nil {
			t.Fatalf("blackhole SendPacket %d: %v", i, err)
		}
		select {
		case <-blackholeExit.exitQ:
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout waiting for blackhole frame %d", i)
		}
	}
	_ = cc2.Close()

	// Verify blackhole Exit received ZERO receipts for its hop-3 Forward Grant!
	for _, rcpt := range blackholeExit.node.Receipts() {
		if strings.EqualFold(rcpt.GrantHash, bhExitGrantHash) {
			t.Fatalf("SECURITY FAILURE: blackhole Exit earned receipt on Forward grant despite 0 reverse traffic: %+v", rcpt)
		}
	}
}

func makeSyntheticIPv4TCPPacket(srcPort, dstPort uint16, payload []byte) []byte {
	pkt := make([]byte, 20+20+len(payload))
	pkt[0] = 0x45 // IPv4, IHL=5 (20 bytes)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[9] = 6 // TCP
	copy(pkt[12:16], []byte{10, 97, 0, 2})
	copy(pkt[16:20], []byte{10, 97, 0, 1})
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	pkt[32] = 0x50 // TCP data offset = 5 (20 bytes)
	copy(pkt[40:], payload)
	return pkt
}

func TestExitWireObservationDetectsTLS13VsPlainHTTP(t *testing.T) {
	// 1. Plain HTTP -> NOT encrypted, preview exposes plaintext HTTP request.
	plainPkt := makeSyntheticIPv4TCPPacket(43210, 18981, []byte("GET /site/inbox/send?to=bob&msg=secret-text HTTP/1.1\r\nHost: 10.97.0.1\r\n\r\n"))
	prev, isApp, isTLS := summarizeExitPayload(plainPkt)
	if !isApp || isTLS || !strings.Contains(prev, "明文 HTTP") || !strings.Contains(prev, "secret-text") {
		t.Fatalf("plain HTTP summary unexpected: prev=%q isApp=%v isTLS=%v", prev, isApp, isTLS)
	}

	// 2. TLS 1.3 ClientHello -> encrypted handshake detected.
	ch := []byte{0x16, 0x03, 0x01, 0x00, 0x20, 0x01, 0x00, 0x00, 0x1c}
	ch = append(ch, make([]byte, 28)...)
	prevCH, isAppCH, isTLSCH := summarizeExitPayload(makeSyntheticIPv4TCPPacket(43211, 18982, ch))
	if !isAppCH || !isTLSCH || !strings.Contains(prevCH, "TLS 1.3") || !strings.Contains(prevCH, "ClientHello") {
		t.Fatalf("TLS 1.3 ClientHello summary unexpected: prev=%q isApp=%v isTLS=%v", prevCH, isAppCH, isTLSCH)
	}

	// 3. TLS 1.3 Application Data -> encrypted ciphertext detected, ZERO plaintext.
	tlsApp := make([]byte, 5+64)
	tlsApp[0], tlsApp[1], tlsApp[2] = 0x17, 0x03, 0x03
	binary.BigEndian.PutUint16(tlsApp[3:5], 64)
	_, _ = rand.Read(tlsApp[5:])
	prevApp, isAppData, isTLSApp := summarizeExitPayload(makeSyntheticIPv4TCPPacket(43211, 18982, tlsApp))
	if !isAppData || !isTLSApp || !strings.Contains(prevApp, "TLS 1.3 端到端密文") {
		t.Fatalf("TLS 1.3 AppData summary unexpected: prev=%q isApp=%v isTLS=%v", prevApp, isAppData, isTLSApp)
	}
}
