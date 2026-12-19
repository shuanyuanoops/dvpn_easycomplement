package onioncircuit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/onionmeter"
	"dvpn-sim/internal/privroute"
	"dvpn-sim/internal/threshold"
	"dvpn-sim/internal/torpath"
)

func mintWalletEntries(t *testing.T, svc *escrow.Service, acct string, ks *blindvoucher.PublicKeySet, count int, now time.Time) []*blindvoucher.WalletEntry {
	t.Helper()
	out := make([]*blindvoucher.WalletEntry, 0, count)
	for i := 0; i < count; i++ {
		blinded, st, err := blindvoucher.PrepareAndBlind(ks)
		if err != nil {
			t.Fatal(err)
		}
		bsig, err := svc.MintBlindVoucher(acct, ks.KeyID, blinded, now)
		if err != nil {
			t.Fatalf("MintBlindVoucher %d: %v", i, err)
		}
		v, err := blindvoucher.Finalize(ks, st, bsig, now)
		if err != nil {
			t.Fatalf("Finalize %d: %v", i, err)
		}
		out = append(out, &blindvoucher.WalletEntry{
			Voucher:    v,
			RedeemPriv: append([]byte(nil), st.RedeemPriv...),
		})
	}
	return out
}

func TestSchemeAFullThreeHopEscrowFundingLiveRenewalSettlementAndRefund(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	// 1. Start Scheme A Escrow + fixed-denomination blind voucher keyset (denom=7200 = 2400B @ price 3).
	svc, err := escrow.OpenService("", 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	const denom = 7200 // exact room for 2400B (2 x 1200B frames) at price=3!
	const price = 3
	ks, err := blindvoucher.GenerateIssuerKeySet(denom, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterKeySet(ks); err != nil {
		t.Fatal(err)
	}
	// Deposit for 7 blind vouchers: 5 initial (all 5 paid relay links) + 2 live renewals (Links 1 & 2 FWD)!
	if _, err := svc.Deposit("alice", denom*7); err != nil {
		t.Fatal(err)
	}
	vouchers := mintWalletEntries(t, svc, "alice", &ks.Public, 7, now)
	redeemer := &escrow.LocalRedeemer{Svc: svc}

	// 2. Setup 3-hop network with RequireEscrowBacked = true on ALL 3 relays!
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
	envs, _, err := privroute.AssignPrivateRoutes(
		context.Background(), suite, d.PublicView(), dir,
		[][]byte{cPub}, [32]byte{42, 43, 44},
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

	var exitEnv *meteredRelayEnv
	for _, r := range relays {
		if bytes.Equal(r.xPub, bundle.Hops[2].Pub) {
			exitEnv = r
		}
	}

	// 3. Client dials 3-hop onion circuit using ONLY its pre-minted offline blind
	//    vouchers (zero Escrow network calls from Client!).
	cc, err := DialOnionCircuitWithMeter(
		dialUDPFrame(t, bundle.Hops[0].Addr), bundle, DefaultCellSize, nil,
		&MeterConfig{
			RequireEscrowBacked: true,
			EscrowPub:           svc.EscrowPub(),
			Vouchers:            vouchers[:5],
			MaxBytes:            2400, // 2 x 1200B frames per Grant
			PricePerByte:        price,
			GrantTTL:            5 * time.Minute,
			WindowBytes:         12000,
			AckIntervalBytes:    1200,
		},
	)
	if err != nil {
		t.Fatalf("DialOnionCircuitWithMeter Scheme A: %v", err)
	}

	revGot := make(chan []byte, 16)
	go func() {
		for {
			pkt, rerr := cc.RecvPacket()
			if rerr != nil {
				return
			}
			revGot <- pkt
		}
	}()
	// Wait briefly for RecvPacket goroutine to start.
	time.Sleep(30 * time.Millisecond)

	if len(cc.FundedGrants()) != 5 {
		t.Fatalf("client funded %d Escrow grants, want exact 5 paid relay links", len(cc.FundedGrants()))
	}

	// 4. Send 2 forward frames (2400B -> exact cap of Grant #1 on all 3 hops!) + 1 reverse frame (1200B).
	var exitCirc CircID
	for i := 0; i < 2; i++ {
		if err := cc.SendPacket([]byte("scheme-a-grant1")); err != nil {
			t.Fatalf("SendPacket %d under grant 1: %v", i, err)
		}
		select {
		case got := <-exitEnv.exitQ:
			exitCirc = got.cid
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout waiting for frame %d at exit", i)
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err := exitEnv.node.SendReverse(exitCirc, []byte("scheme-a-rev1"), DefaultCellSize); err != nil {
		t.Fatalf("SendReverse 1: %v", err)
	}
	select {
	case <-revGot:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for reverse frame 1")
	}

	// 5. Frame 3 MUST hit ErrGrantExhausted on Link 0 (2400B Grant #1 exhausted)!
	if err := cc.SendPacket([]byte("should-halt-before-renew")); err == nil {
		t.Fatal("expected frame 3 to fail with ErrGrantExhausted before renewal")
	}

	// 6. SEAMLESS LIVE GRANT RENEWAL on Links 1 & 2 (FORWARD) WITHOUT tearing down circuit!
	//    (Renewing Link 1 FORWARD automatically refreshes Link 0's local flow-control cap without burning a 3rd voucher!)
	for hop := 1; hop <= 2; hop++ {
		newG, err := cc.RenewLinkGrant(hop, onionmeter.DirectionForward, vouchers[4+hop])
		if err != nil {
			t.Fatalf("RenewLinkGrant hop %d: %v", hop, err)
		}
		if err := newG.VerifyEscrowBacking(svc.EscrowPub()); err != nil {
			t.Fatalf("renewed grant hop %d missing escrow backing: %v", hop, err)
		}
	}
	time.Sleep(40 * time.Millisecond)

	// 7. Send 2 MORE forward frames (2400B) under Grant #2 over the SAME active circuit!
	for i := 0; i < 2; i++ {
		if err := cc.SendPacket([]byte("scheme-a-grant2-renewed")); err != nil {
			t.Fatalf("SendPacket %d under renewed grant 2: %v", i, err)
		}
		select {
		case <-exitEnv.exitQ:
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout waiting for renewed frame %d at exit", i)
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Flush final receipts and close circuit cleanly.
	_ = cc.Close()
	time.Sleep(120 * time.Millisecond)

	// 8. Settle ALL relay dual-signed receipts directly against Escrow!
	//    Expected relay-earned receipts:
	//      Link 1 FWD (Grant 1: 2400B + Grant 2: 2400B)
	//      Link 2 FWD (Grant 1: 2400B + Grant 2: 2400B)
	//      Link 2 REV (Grant 1: 1200B), Link 1 REV (Grant 1: 1200B), Link 0 REV (Grant 1: 1200B)
	//    Total relay receipts = 7; total relay-paid bytes = 4*2400 + 3*1200 = 13,200B -> amount = 39,600!
	cPubHex := hex.EncodeToString(cPub)
	settledCount := 0
	var settledBytes, settledAmt uint64
	for _, r := range relays {
		for _, rcpt := range r.node.Receipts() {
			raw, _ := json.Marshal(rcpt)
			if bytes.Contains(raw, []byte(cPubHex)) {
				t.Fatal("Scheme A receipt leaked client X25519 pub")
			}
			res, err := svc.SettleReceipt(rcpt, now)
			if err != nil {
				t.Fatalf("Escrow SettleReceipt relay %s (%s): %v", r.label, rcpt.LinkKey(), err)
			}
			settledCount++
			settledBytes += res.DeltaBytes
			settledAmt += res.DeltaAmount
			// Replay MUST be idempotent!
			rep, err := svc.SettleReceipt(rcpt, now)
			if err != nil || !rep.Idempotent || rep.DeltaAmount != 0 {
				t.Fatalf("Escrow replay not idempotent: %+v err=%v", rep, err)
			}
		}
	}
	if settledCount != 7 {
		t.Fatalf("settled %d relay receipts, want 7 (4 FWD across initial+renewed + 3 REV)", settledCount)
	}
	if settledBytes != 13_200 || settledAmt != 13_200*price {
		t.Fatalf("Escrow settled bytes=%d amt=%d, want 13200 / %d", settledBytes, settledAmt, 13_200*price)
	}

	// Verify Conservation Invariant BEFORE refund.
	rep := svc.AuditConservation()
	if !rep.Conserved || rep.FundedGrants != 7 || rep.SpentNullifiers != 7 {
		t.Fatalf("unexpected Escrow conservation before refund: %+v", rep)
	}

	// 9. Post-Expiry Refund: after Grant ExpiresAt + SettlementGrace, Client reclaims
	//    100% of unused locked balance across all 7 Escrow Grants using its local redeemPrivs!
	afterGrace := now.Add(10 * time.Minute)
	var totalRefunded uint64
	for _, fg := range cc.FundedGrants() {
		rfAuth, err := blindvoucher.SignRefundAuthorization(fg.Grant.GrantHash, "alice-refund", ed25519.PrivateKey(fg.RedeemPriv))
		if err != nil {
			t.Fatal(err)
		}
		rfRes, err := svc.ClaimGrantRefund(fg.Grant.GrantHash, rfAuth, afterGrace)
		if err != nil {
			t.Fatalf("ClaimGrantRefund hop %d (%s): %v", fg.Hop, fg.Grant.GrantHash[:12], err)
		}
		totalRefunded += rfRes.Amount
	}
	// Total deposited = 7 * 7200 = 50,400.
	// Paid to relays = 39,600 (4 FWD Grants fully used: 28,800 + 3 REV Grants half used: 10,800).
	// Unused reverse balance = 3 * 3600 = 10,800 -> 100% refunded to Client!
	if totalRefunded != denom*7-settledAmt || totalRefunded != 10_800 {
		t.Fatalf("totalRefunded=%d, want 10800 (deposited %d - relayPaid %d)", totalRefunded, denom*7, settledAmt)
	}
	repFinal := svc.AuditConservation()
	if !repFinal.Conserved || repFinal.GrantLockedTotal != 0 || repFinal.IssuerReserve != 0 ||
		repFinal.RelayBalanceTotal != settledAmt || repFinal.AccountsTotal != totalRefunded {
		t.Fatalf("final conservation audit mismatch: %+v", repFinal)
	}
}

func TestSchemeARequireEscrowRejectsUnbackedLocalGrants(t *testing.T) {
	svc, err := escrow.OpenService("", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	d, dir, signer, relays := setupMeteredThreeHopNet(t, 4800, 1200, 100000)
	now := time.Now().UTC().Truncate(time.Second)
	for _, r := range relays {
		r.node.Meter.RequireEscrowBacked = true
		r.node.Meter.EscrowPub = svc.EscrowPub()
		r.node.Meter.EscrowRedeemer = &escrow.LocalRedeemer{Svc: svc}
	}

	suite := threshold.NewSuite()
	cPub, cPriv := genX25519Key(t)
	envs, _, err := privroute.AssignPrivateRoutes(
		context.Background(), suite, d.PublicView(), dir,
		[][]byte{cPub}, [32]byte{99, 98, 97},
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

	var entryEnv, exitEnv *meteredRelayEnv
	for _, r := range relays {
		if bytes.Equal(r.xPub, bundle.Hops[0].Pub) {
			entryEnv = r
		}
		if bytes.Equal(r.xPub, bundle.Hops[2].Pub) {
			exitEnv = r
		}
	}

	// 1. Malicious client tries to dial with LOCAL unbacked Grants -> Entry rejects
	//    unbacked CmdLinkHello and refuses to confirm install!
	if _, err := DialOnionCircuitWithMeter(
		dialUDPFrame(t, bundle.Hops[0].Addr), bundle, DefaultCellSize, nil,
		&MeterConfig{
			MaxBytes: 100000, PricePerByte: 1, WindowBytes: 4800, AckIntervalBytes: 1200,
			ControlRetryInterval: 20 * time.Millisecond, ControlMaxRetries: 3,
		},
	); err == nil {
		t.Fatal("expected Dial with unbacked local Grants to fail against RequireEscrowBacked Entry")
	}
	if authDrop := entryEnv.node.Stats.DroppedAuth.Load(); authDrop == 0 {
		t.Fatalf("expected Entry DroppedAuth > 0 rejecting unbacked CmdLinkHello")
	}

	// 2. Even if a raw client bypasses metering completely and sends CmdData directly
	//    on a fresh circuit, Entry MUST drop 100% of packets without Escrow backing!
	envs2, _, err := privroute.AssignPrivateRoutes(
		context.Background(), suite, d.PublicView(), dir,
		[][]byte{cPub}, [32]byte{99, 98, 96},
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
	var entryEnv2, exitEnv2 *meteredRelayEnv
	for _, r := range relays {
		if bytes.Equal(r.xPub, bundle2.Hops[0].Pub) {
			entryEnv2 = r
		}
		if bytes.Equal(r.xPub, bundle2.Hops[2].Pub) {
			exitEnv2 = r
		}
	}
	rawCC, err := DialOnionCircuit(dialUDPFrame(t, bundle2.Hops[0].Addr), bundle2, DefaultCellSize, nil)
	if err != nil {
		t.Fatalf("raw DialOnionCircuit: %v", err)
	}
	defer rawCC.Close()
	for i := 0; i < 3; i++ {
		_ = rawCC.SendPacket([]byte("unbacked-free-ride"))
	}
	time.Sleep(120 * time.Millisecond)

	if len(exitEnv2.exitQ) != 0 {
		t.Fatalf("exit delivered %d frames despite zero Escrow Grants on RequireEscrowBacked relays!", len(exitEnv2.exitQ))
	}
	if dropped := entryEnv2.node.Stats.GrantExhaustedDropped.Load(); dropped < 3 {
		t.Fatalf("Entry GrantExhaustedDropped=%d, want >= 3", dropped)
	}
	_ = exitEnv
}

func TestSchemeAAutoRenewMidStreamZeroDrop(t *testing.T) {
	// Verify proactive AutoRenew seamlessly renews FORWARD and REVERSE Escrow
	// Grants mid-stream with ZERO manual RenewLinkGrant calls and ZERO dropped frames!
	now := time.Now().UTC().Truncate(time.Second)
	svc, err := escrow.OpenService("", 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	const denom = 10_800 // 3600B (3 x 1200B frames) at price 3
	const price = 3
	ks, err := blindvoucher.GenerateIssuerKeySet(denom, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	_ = svc.RegisterKeySet(ks)
	// 5 initial + 2 forward renewal + 3 reverse renewal = 10 blind vouchers!
	_, _ = svc.Deposit("dave", denom*10)
	vouchers := mintWalletEntries(t, svc, "dave", &ks.Public, 10, now)
	redeemer := &escrow.LocalRedeemer{Svc: svc}

	d, dir, signer, relays := setupMeteredThreeHopNet(t, 24000, 1200, 3600)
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
	envs, _, err := privroute.AssignPrivateRoutes(
		context.Background(), suite, d.PublicView(), dir,
		[][]byte{cPub}, [32]byte{55, 56, 57},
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
	var exitEnv *meteredRelayEnv
	for _, r := range relays {
		if bytes.Equal(r.xPub, bundle.Hops[2].Pub) {
			exitEnv = r
		}
	}

	cc, err := DialOnionCircuitWithMeter(
		dialUDPFrame(t, bundle.Hops[0].Addr), bundle, DefaultCellSize, nil,
		&MeterConfig{
			RequireEscrowBacked: true,
			EscrowPub:           svc.EscrowPub(),
			Vouchers:            vouchers,
			AutoRenew:           true,
			MaxBytes:            3600, // only 3 frames per Grant!
			PricePerByte:        price,
			GrantTTL:            5 * time.Minute,
			WindowBytes:         24000,
			AckIntervalBytes:    1200,
		},
	)
	if err != nil {
		t.Fatalf("Dial AutoRenew: %v", err)
	}
	revGot := make(chan []byte, 16)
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

	// Send 5 forward frames (6000B > single 3600B Grant!) and 5 reverse frames (6000B > single 3600B Grant!)
	// WITHOUT calling RenewLinkGrant manually!
	var exitCirc CircID
	for i := 0; i < 5; i++ {
		if err := cc.SendPacket([]byte("auto-renew-fwd")); err != nil {
			t.Fatalf("auto-renew SendPacket %d failed: %v", i, err)
		}
		select {
		case got := <-exitEnv.exitQ:
			exitCirc = got.cid
		case <-time.After(3 * time.Second):
			t.Fatalf("timeout waiting for fwd frame %d", i)
		}
		time.Sleep(25 * time.Millisecond)
	}
	for i := 0; i < 5; i++ {
		if err := exitEnv.node.SendReverse(exitCirc, []byte("auto-renew-rev"), DefaultCellSize); err != nil {
			t.Fatalf("auto-renew SendReverse %d failed: %v", i, err)
		}
		select {
		case <-revGot:
		case <-time.After(3 * time.Second):
			t.Fatalf("timeout waiting for rev frame %d", i)
		}
		// Give async reverse auto-renewal a brief beat after crossing 60% watermark.
		time.Sleep(40 * time.Millisecond)
	}
	_ = cc.Close()
	time.Sleep(150 * time.Millisecond)

	if len(cc.FundedGrants()) != 10 {
		t.Fatalf("expected AutoRenew to fund all 10 Grants (5 initial + 2 FWD + 3 REV), got %d", len(cc.FundedGrants()))
	}
	if cc.GrantExhaustedDropped.Load() != 0 {
		t.Fatalf("expected 0 GrantExhaustedDropped under AutoRenew, got %d", cc.GrantExhaustedDropped.Load())
	}
	if len(cc.Receipts()) != 2 {
		t.Fatalf("expected 2 finalized client Link-0 FWD receipts across renewal, got %d", len(cc.Receipts()))
	}
	for _, r := range relays {
		if da := r.node.Stats.DroppedAuth.Load(); da != 0 {
			t.Fatalf("relay %s had %d DroppedAuth during AutoRenew", r.label, da)
		}
		for _, rcpt := range r.node.Receipts() {
			if _, err := svc.SettleReceipt(rcpt, now); err != nil {
				t.Fatalf("Escrow SettleReceipt after AutoRenew (%s): %v", rcpt.LinkKey(), err)
			}
		}
	}
	rep := svc.AuditConservation()
	if !rep.Conserved || rep.FundedGrants != 10 || rep.RelayBalanceTotal != (2*6000+3*6000)*price {
		t.Fatalf("post-AutoRenew Escrow audit mismatch: %+v (want relay_total=%d)", rep, (2*6000+3*6000)*price)
	}
}
