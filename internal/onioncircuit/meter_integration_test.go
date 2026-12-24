package onioncircuit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"dvpn-sim/internal/onionmeter"
	"dvpn-sim/internal/privroute"
	"dvpn-sim/internal/threshold"
	"dvpn-sim/internal/torpath"
)

type meteredRelayEnv struct {
	label    string
	xPub     []byte
	xPriv    []byte
	rcptPub  ed25519.PublicKey
	rcptPriv ed25519.PrivateKey
	node     *RelayNode
	exitQ    chan struct {
		cid CircID
		msg []byte
	}
}

func setupMeteredThreeHopNet(t *testing.T, windowBytes, ackIntervalBytes, maxBytes uint64) (*threshold.DKGResult, *privroute.RelayDirectory, *privroute.LocalCommitteeSigner, []*meteredRelayEnv) {
	t.Helper()
	suite := threshold.NewSuite()
	d, err := threshold.RunDKG(suite, threshold.NumNodes, threshold.DefaultThreshold)
	if err != nil {
		t.Fatal(err)
	}
	sh0, _ := threshold.NewASShareFromDKG(d, 0)
	sh1, _ := threshold.NewASShareFromDKG(d, 1)
	signer := &privroute.LocalCommitteeSigner{
		Suite:  suite,
		PubDKG: d.PublicView(),
		Shares: []*threshold.ASShare{sh0, sh1},
	}

	var relays []*meteredRelayEnv
	var descs []privroute.RelayDescriptor
	ases := []string{"AS1", "AS2", "AS3"}
	for i := 0; i < 3; i++ {
		xPub, xPriv := genX25519Key(t)
		rPub, rPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		eq := make(chan struct {
			cid CircID
			msg []byte
		}, 32)
		lbl := "relay-" + string(rune('a'+i))
		rn, err := NewRelayNode(lbl, "127.0.0.1:0", xPriv, d.PublicView(), func(cid CircID, payload []byte) {
			eq <- struct {
				cid CircID
				msg []byte
			}{cid: cid, msg: append([]byte(nil), payload...)}
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rn.Close() })
		relays = append(relays, &meteredRelayEnv{
			label: lbl, xPub: xPub, xPriv: xPriv, rcptPub: rPub, rcptPriv: rPriv, node: rn, exitQ: eq,
		})
		descs = append(descs, privroute.RelayDescriptor{
			Pub:        xPub,
			ReceiptPub: rPub,
			Addr:       rn.Addr(),
			AS:         ases[i],
			Stake:      2000,
			MaxPaths:   8,
			Status:     torpath.StatusNormal,
		})
	}
	now := time.Now().UTC().Truncate(time.Second)
	dir, _, err := privroute.SignRelayDirectory(context.Background(), suite, d.PublicView(), 1, descs, nil, now, 30*time.Minute, signer)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range relays {
		r.node.mu.Lock()
		r.node.Meter = &MeterConfig{
			ReceiptPriv:  r.rcptPriv,
			Directory:    dir,
			MaxBytes:     maxBytes,
			PricePerByte: 5,
			WindowBytes:  windowBytes,
			CreditWindow: onionmeter.CreditWindowConfig{
				MinWindowBytes:      windowBytes,
				MaxWindowBytes:      windowBytes,
				BackpressureTimeout: 150 * time.Millisecond,
			},
			AckIntervalBytes: ackIntervalBytes,
		}
		r.node.mu.Unlock()
	}
	return d, dir, signer, relays
}

func TestStageP4BilateralMeteringAndSettlement(t *testing.T) {
	// WindowBytes=4800 (4 frames), AckInterval=2400 (2 frames): sending 5 frames
	// (6000B) requires real-time credit replenishment via receiver-signed acks!
	d, dir, signer, relays := setupMeteredThreeHopNet(t, 4800, 2400, 100000)
	suite := threshold.NewSuite()
	now := time.Now().UTC().Truncate(time.Second)

	cPub, cPriv := genX25519Key(t)
	envs, _, err := privroute.AssignPrivateRoutes(
		context.Background(), suite, d.PublicView(), dir,
		[][]byte{cPub}, [32]byte{4, 5, 6},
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

	cc, err := DialOnionCircuitWithMeter(
		dialUDPFrame(t, bundle.Hops[0].Addr), bundle, DefaultCellSize, nil,
		&MeterConfig{MaxBytes: 100000, PricePerByte: 5, WindowBytes: 4800, AckIntervalBytes: 2400},
	)
	if err != nil {
		t.Fatalf("DialOnionCircuitWithMeter: %v", err)
	}

	// Background reverse reader so Link-0 FORWARD CmdMeterAck frames are processed in real time.
	revGot := make(chan []byte, 16)
	go func() {
		for {
			pkt, err := cc.RecvPacket()
			if err != nil {
				return
			}
			revGot <- pkt
		}
	}()
	// Give LinkHello messages a moment to settle on all hops.
	time.Sleep(50 * time.Millisecond)

	var exitEnv *meteredRelayEnv
	for _, r := range relays {
		if bytes.Equal(r.xPub, bundle.Hops[2].Pub) {
			exitEnv = r
		}
	}
	if exitEnv == nil {
		t.Fatal("exit relay not found")
	}

	// Send 5 forward frames (5 * 1200 = 6000B > WindowBytes 4800B) and 4 reverse frames (4800B).
	var exitCirc CircID
	for i := 0; i < 5; i++ {
		if err := cc.SendPacket([]byte("fwd-payload")); err != nil {
			t.Fatalf("SendPacket %d: %v", i, err)
		}
		select {
		case got := <-exitEnv.exitQ:
			exitCirc = got.cid
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout waiting for exit fwd frame %d", i)
		}
		time.Sleep(25 * time.Millisecond)
	}
	for i := 0; i < 4; i++ {
		if err := exitEnv.node.SendReverse(exitCirc, []byte("rev-payload"), DefaultCellSize); err != nil {
			t.Fatalf("SendReverse %d: %v", i, err)
		}
		select {
		case <-revGot:
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout waiting for client rev frame %d", i)
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Flush final receipts across all 3 hops and close cleanly.
	_ = cc.Close()
	time.Sleep(100 * time.Millisecond)

	// Verify Client collected dual-signed Link-0 FORWARD receipt for exact 6000B / 5 pkts.
	cliReceipts := cc.Receipts()
	if len(cliReceipts) != 1 || cliReceipts[0].CumBytes != 6000 || cliReceipts[0].CumPackets != 5 {
		t.Fatalf("unexpected client receipts: %+v", cliReceipts)
	}

	// Collect all relay-earned dual-signed receipts (Entry FWD+REV, Middle FWD+REV, Exit REV = 5 receipts),
	// register verified LinkGrants, verify privacy invariants, and settle using Grant-locked price=5.
	ledger := onionmeter.NewSettlementLedger()
	settleNow := time.Now().UTC()
	for _, g := range cc.Grants() {
		if err := ledger.RegisterGrant(g, nil, settleNow); err != nil {
			t.Fatalf("register client grant: %v", err)
		}
	}
	for _, r := range relays {
		for _, g := range r.node.Grants() {
			if err := ledger.RegisterGrant(g, nil, settleNow); err != nil {
				t.Fatalf("register relay %s grant: %v", r.label, err)
			}
		}
	}
	var allRelayReceipts []*onionmeter.LinkReceipt
	circIDsByDir := map[string]map[string]bool{
		onionmeter.DirectionForward: {},
		onionmeter.DirectionReverse: {},
	}
	cPubHex := hex.EncodeToString(cPub)

	for _, r := range relays {
		for _, rcpt := range r.node.Receipts() {
			if err := rcpt.VerifyDualSigned(); err != nil {
				t.Fatalf("relay %s receipt invalid: %v", r.label, err)
			}
			raw, _ := json.Marshal(rcpt)
			if bytes.Contains(raw, []byte(cPubHex)) {
				t.Fatalf("receipt leaked client X25519 pub")
			}
			circIDsByDir[rcpt.Direction][rcpt.CircID] = true
			allRelayReceipts = append(allRelayReceipts, rcpt)
			res, err := ledger.Settle(rcpt, settleNow, onionmeter.DefaultSettlementGrace)
			if err != nil {
				t.Fatalf("ledger Settle relay %s: %v", r.label, err)
			}
			if res.Idempotent || res.PricePerByte != 5 {
				t.Fatalf("unexpected settle result: %+v", res)
			}
			// Re-settling the exact same receipt must be idempotent (Delta=0, no double pay).
			replay, err := ledger.Settle(rcpt, settleNow, onionmeter.DefaultSettlementGrace)
			if err != nil || !replay.Idempotent || replay.DeltaBytes != 0 || replay.DeltaAmount != 0 {
				t.Fatalf("ledger replay for %s was not idempotent: res=%+v err=%v", rcpt.LinkKey(), replay, err)
			}
		}
	}
	if len(allRelayReceipts) != 5 {
		t.Fatalf("got %d relay receipts, want 5 (Entry FWD+REV, Middle FWD+REV, Exit REV)", len(allRelayReceipts))
	}
	// Link 1 and Link 2 FORWARD must have distinct hop-local CircIDs (and distinct from Link 0).
	if len(circIDsByDir[onionmeter.DirectionForward]) != 2 || circIDsByDir[onionmeter.DirectionForward][cliReceipts[0].CircID] {
		t.Fatalf("forward receipts reused CircID across hops: relay=%v client=%s", circIDsByDir[onionmeter.DirectionForward], cliReceipts[0].CircID)
	}
	if len(circIDsByDir[onionmeter.DirectionReverse]) != 3 {
		t.Fatalf("reverse receipts reused CircID across hops: %v", circIDsByDir[onionmeter.DirectionReverse])
	}

	// Expected total relay-forwarded bytes: 2*6000 + 3*4800 = 26400B, priced at Grant-locked price=5 -> 132000.
	sum := ledger.Summary()
	if sum.TotalBytes != 26400 || sum.TotalAmount != 26400*5 {
		t.Fatalf("ledger total bytes=%d amount=%d, want 26400 / 132000", sum.TotalBytes, sum.TotalAmount)
	}
}

func TestStageP4MaliciousReceiverTriggersStopLossCutoff(t *testing.T) {
	// WindowBytes=2400 (exactly 2 x 1200B frames). Malicious Middle disables acks!
	d, dir, signer, relays := setupMeteredThreeHopNet(t, 2400, 1200, 100000)
	suite := threshold.NewSuite()
	now := time.Now().UTC().Truncate(time.Second)

	cPub, cPriv := genX25519Key(t)
	envs, _, err := privroute.AssignPrivateRoutes(
		context.Background(), suite, d.PublicView(), dir,
		[][]byte{cPub}, [32]byte{7, 7, 7},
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

	// Locate Entry, Middle, Exit and sabotage Middle so it refuses to send acks.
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
	midEnv.node.Meter.DisableAcks = true

	// Give Client a large Link-0 window so Client can send 5 frames to Entry;
	// Entry's Link-1 window is strictly 2400B (2 frames).
	cc, err := DialOnionCircuitWithMeter(
		dialUDPFrame(t, bundle.Hops[0].Addr), bundle, DefaultCellSize, nil,
		&MeterConfig{MaxBytes: 100000, WindowBytes: 12000, AckIntervalBytes: 1200},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	go func() {
		for {
			if _, err := cc.RecvPacket(); err != nil {
				return
			}
		}
	}()
	time.Sleep(50 * time.Millisecond)

	// Send 5 frames (6000B) in a burst. Because Middle refuses to sign acks,
	// Entry's async backpressure worker forwards at most 2 frames (2400B = WindowBytes),
	// waits BackpressureTimeout (150ms), and drops the remaining 3 frames!
	for i := 0; i < 5; i++ {
		if err := cc.SendPacket([]byte("burst-frame")); err != nil {
			t.Fatalf("SendPacket %d: %v", i, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Wait for the 3 queued frames to hit Entry's 150ms backpressure stop-loss timeout.
	time.Sleep(700 * time.Millisecond)

	exitDelivered := len(exitEnv.exitQ)
	if exitDelivered != 2 {
		t.Fatalf("exit received %d frames despite Middle refusing acks (WindowBytes=2400 = 2 frames)", exitDelivered)
	}
	if dropped := entryEnv.node.Stats.MeterDropped.Load(); dropped != 3 {
		t.Fatalf("Entry MeterDropped=%d, want 3 (hard stop-loss cutoff)", dropped)
	}
}

func TestStageP4BurstBackpressureZeroDropWhenHealthy(t *testing.T) {
	// WindowBytes=2400 (2 frames), AckInterval=1200 (1 frame). Sending a 6-frame
	// burst back-to-back MUST drain smoothly via backpressure with ZERO drops!
	d, dir, signer, relays := setupMeteredThreeHopNet(t, 2400, 1200, 100000)
	for _, r := range relays {
		r.node.Meter.CreditWindow.BackpressureTimeout = 2 * time.Second
	}
	suite := threshold.NewSuite()
	now := time.Now().UTC().Truncate(time.Second)

	cPub, cPriv := genX25519Key(t)
	envs, _, err := privroute.AssignPrivateRoutes(
		context.Background(), suite, d.PublicView(), dir,
		[][]byte{cPub}, [32]byte{8, 8, 8},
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
			MaxBytes:    100000,
			WindowBytes: 2400,
			CreditWindow: onionmeter.CreditWindowConfig{
				MinWindowBytes:      2400,
				MaxWindowBytes:      2400,
				BackpressureTimeout: 2 * time.Second,
			},
			AckIntervalBytes: 1200,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	go func() {
		for {
			if _, err := cc.RecvPacket(); err != nil {
				return
			}
		}
	}()
	time.Sleep(50 * time.Millisecond)

	// Fire 6 frames immediately with ZERO sleep between them (3x the credit window!).
	for i := 0; i < 6; i++ {
		if err := cc.SendPacket([]byte("burst-zero-drop")); err != nil {
			t.Fatalf("burst frame %d failed despite healthy backpressure: %v", i, err)
		}
	}
	for i := 0; i < 6; i++ {
		select {
		case <-exitEnv.exitQ:
		case <-time.After(3 * time.Second):
			t.Fatalf("timeout waiting for burst frame %d at exit", i)
		}
	}
	for _, r := range relays {
		if d := r.node.Stats.MeterDropped.Load(); d != 0 {
			t.Fatalf("relay %s dropped %d frames during healthy backpressure burst", r.label, d)
		}
	}
}

func TestStageP4ThresholdDropAndBackpressureSignal(t *testing.T) {
	// Entry's forward send queue has small depth=8, SoftWatermark=50%, DropWatermark=75%,
	// and Middle refuses ACKs so Entry's downFwdQ backs up while its worker waits on credit.
	// A 20-frame burst from Client must trigger:
	//  1. Entry emits CmdBackpressure upstream to Client (BackpressureSent > 0)
	//  2. Client receives CmdBackpressure and shrinks its Link-0 window (BackpressureRecv > 0)
	//  3. Entry applies watermark early drop before hard overflow (EarlyDropped > 0)
	d, dir, signer, relays := setupMeteredThreeHopNet(t, 2400, 1200, 100000)
	suite := threshold.NewSuite()
	now := time.Now().UTC().Truncate(time.Second)

	cPub, cPriv := genX25519Key(t)
	envs, _, err := privroute.AssignPrivateRoutes(
		context.Background(), suite, d.PublicView(), dir,
		[][]byte{cPub}, [32]byte{9, 9, 9},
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

	var entryEnv, midEnv *meteredRelayEnv
	for _, r := range relays {
		switch {
		case bytes.Equal(r.xPub, bundle.Hops[0].Pub):
			entryEnv = r
		case bytes.Equal(r.xPub, bundle.Hops[1].Pub):
			midEnv = r
		}
	}
	midEnv.node.mu.Lock()
	midEnv.node.Meter.DisableAcks = true
	midEnv.node.mu.Unlock()
	entryEnv.node.mu.Lock()
	entryEnv.node.Meter.QueueDepth = 8
	entryEnv.node.Meter.SoftWatermarkPct = 50
	entryEnv.node.Meter.DropWatermarkPct = 75
	entryEnv.node.Meter.CreditWindow.BackpressureTimeout = 600 * time.Millisecond
	entryEnv.node.mu.Unlock()

	// Client starts with a large dynamic window (256 KiB .. 1 MiB) so Link-0 can
	// fire a fast burst into Entry and visibly shrink when Entry signals backpressure.
	cc, err := DialOnionCircuitWithMeter(
		dialUDPFrame(t, bundle.Hops[0].Addr), bundle, DefaultCellSize, nil,
		&MeterConfig{
			MaxBytes: 100000,
			CreditWindow: onionmeter.CreditWindowConfig{
				TargetRateBps:       100_000_000,
				InitialRTT:          50 * time.Millisecond, // 625,000 B initial window
				TrustFactor:         1.0,
				MinWindowBytes:      64 << 10,
				MaxWindowBytes:      2 << 20,
				BackpressureTimeout: 500 * time.Millisecond,
			},
			AckIntervalBytes: 2400,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	go func() {
		for {
			if _, err := cc.RecvPacket(); err != nil {
				return
			}
		}
	}()
	time.Sleep(50 * time.Millisecond)

	clientWinBefore := cc.fwdSend.CurrentWindow()

	for i := 0; i < 20; i++ {
		if err := cc.SendPacket([]byte("threshold-burst")); err != nil {
			t.Fatalf("SendPacket %d: %v", i, err)
		}
		time.Sleep(3 * time.Millisecond)
	}
	time.Sleep(150 * time.Millisecond)

	if sent := entryEnv.node.Stats.BackpressureSent.Load(); sent == 0 {
		t.Fatalf("expected Entry BackpressureSent > 0 when queue crossed soft watermark, got 0")
	}
	if early := entryEnv.node.Stats.EarlyDropped.Load(); early == 0 {
		t.Fatalf("expected Entry EarlyDropped > 0 when queue crossed drop watermark, got 0")
	}
	if recv := cc.BackpressureRecv.Load(); recv == 0 {
		t.Fatalf("expected Client BackpressureRecv > 0 after Entry signaled CmdBackpressure, got 0")
	}
	clientWinAfter := cc.fwdSend.CurrentWindow()
	if clientWinAfter >= clientWinBefore {
		t.Fatalf("expected Client credit window to shrink on backpressure: before=%d after=%d", clientWinBefore, clientWinAfter)
	}
}

func TestStageP4RuntimeDynamicTrustAndReverseStatus(t *testing.T) {
	// Verify two fixes for Problem 6:
	//  1. Reverse-direction handleLinkHello looks up upstream relay status in
	//     RelayDirectory (so a WATCH upstream relay starts with 0.5x reverse window).
	//  2. RelayNode.UpdatePeerTrust and ClientCircuit.UpdateTrust dynamically update
	//     active Layer-2 credit windows at runtime without tearing down the circuit.
	suite := threshold.NewSuite()
	d, err := threshold.RunDKG(suite, threshold.NumNodes, threshold.DefaultThreshold)
	if err != nil {
		t.Fatal(err)
	}
	sh0, _ := threshold.NewASShareFromDKG(d, 0)
	sh1, _ := threshold.NewASShareFromDKG(d, 1)
	signer := &privroute.LocalCommitteeSigner{
		Suite:  suite,
		PubDKG: d.PublicView(),
		Shares: []*threshold.ASShare{sh0, sh1},
	}

	var relays []*meteredRelayEnv
	var descs []privroute.RelayDescriptor
	ases := []string{"AS1", "AS2", "AS3"}
	for i := 0; i < 3; i++ {
		xPub, xPriv := genX25519Key(t)
		rPub, rPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		rn, err := NewRelayNode("relay-"+string(rune('a'+i)), "127.0.0.1:0", xPriv, d.PublicView(), func(CircID, []byte) {})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rn.Close() })
		relays = append(relays, &meteredRelayEnv{
			label: rn.Label, xPub: xPub, xPriv: xPriv, rcptPub: rPub, rcptPriv: rPriv, node: rn,
		})
		descs = append(descs, privroute.RelayDescriptor{
			Pub:        xPub,
			ReceiptPub: rPub,
			Addr:       rn.Addr(),
			AS:         ases[i],
			Stake:      2000,
			MaxPaths:   8,
			Status:     torpath.StatusNormal,
		})
	}
	// Mark relay-a as WATCH so whichever hop talks to it gets 0.5x trust factor on init.
	descs[0].Status = torpath.StatusWatch

	now := time.Now().UTC().Truncate(time.Second)
	dir, _, err := privroute.SignRelayDirectory(context.Background(), suite, d.PublicView(), 1, descs, nil, now, 30*time.Minute, signer)
	if err != nil {
		t.Fatal(err)
	}
	baseWin := onionmeter.CreditWindowConfig{
		TargetRateBps:       100_000_000,
		InitialRTT:          100 * time.Millisecond, // 1,250,000 B at TrustFactor=1.0
		MinWindowBytes:      64 << 10,
		MaxWindowBytes:      4 << 20,
		BackpressureTimeout: 200 * time.Millisecond,
	}
	for _, r := range relays {
		r.node.Meter = &MeterConfig{
			ReceiptPriv:      r.rcptPriv,
			Directory:        dir,
			MaxBytes:         10 << 20,
			CreditWindow:     baseWin,
			AckIntervalBytes: 2400,
		}
	}

	// Build a deterministic circuit where relay-a is Entry, relay-b is Middle, relay-c is Exit
	// by picking a seed or checking assigned roles.
	cPub, cPriv := genX25519Key(t)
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

	var hopEnvs [3]*meteredRelayEnv
	for h := 0; h < 3; h++ {
		for _, r := range relays {
			if bytes.Equal(r.xPub, bundle.Hops[h].Pub) {
				hopEnvs[h] = r
			}
		}
	}

	cc, err := DialOnionCircuitWithMeter(
		dialUDPFrame(t, bundle.Hops[0].Addr), bundle, DefaultCellSize, nil,
		&MeterConfig{MaxBytes: 10 << 20, CreditWindow: baseWin, AckIntervalBytes: 2400},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	time.Sleep(80 * time.Millisecond)

	// 1. Check whichever relay has relay-a (WATCH) as its upstream or downstream peer:
	//    it MUST have initialized with 0.5x window (625,000 B instead of 1,250,000 B).
	checkedWatchInit := false
	for h := 0; h < 3; h++ {
		rn := hopEnvs[h].node
		rn.mu.RLock()
		for _, st := range rn.byUp {
			st.meterMu.RLock()
			if st.upRevSend != nil && bytes.Equal(st.upReceiptPub, relays[0].rcptPub) {
				w := st.upRevSend.CurrentWindow()
				if w != 625_000 {
					st.meterMu.RUnlock()
					rn.mu.RUnlock()
					t.Fatalf("hop %d reverse window toward WATCH upstream = %d, want 625000", h, w)
				}
				checkedWatchInit = true
			}
			if st.downFwdSend != nil && bytes.Equal(st.downReceiptPub, relays[0].rcptPub) {
				w := st.downFwdSend.CurrentWindow()
				if w != 625_000 {
					st.meterMu.RUnlock()
					rn.mu.RUnlock()
					t.Fatalf("hop %d forward window toward WATCH downstream = %d, want 625000", h, w)
				}
				checkedWatchInit = true
			}
			st.meterMu.RUnlock()
		}
		rn.mu.RUnlock()
	}
	if !checkedWatchInit {
		t.Fatal("did not observe any inter-relay link initialized against WATCH relay-a")
	}

	// 2. Runtime dynamic trust update on Entry -> Middle (and Middle -> Entry):
	//    demote Middle to WATCH on Entry, and verify Entry's forward window drops to 625,000 B!
	updated := hopEnvs[0].node.UpdatePeerTrust(hopEnvs[1].rcptPub, torpath.StatusWatch)
	if updated != 1 {
		t.Fatalf("Entry UpdatePeerTrust(Middle, WATCH) updated %d meters, want 1", updated)
	}
	hopEnvs[0].node.mu.RLock()
	for _, st := range hopEnvs[0].node.byUp {
		st.meterMu.RLock()
		w := st.downFwdSend.CurrentWindow()
		st.meterMu.RUnlock()
		if w != 625_000 {
			hopEnvs[0].node.mu.RUnlock()
			t.Fatalf("Entry forward window after runtime UpdatePeerTrust(WATCH) = %d, want 625000", w)
		}
	}
	hopEnvs[0].node.mu.RUnlock()

	// 3. Runtime dynamic trust update on ClientCircuit:
	newCliWin := cc.UpdateTrust(torpath.StatusWatch)
	if newCliWin != 625_000 {
		t.Fatalf("Client UpdateTrust(WATCH) = %d, want 625000", newCliWin)
	}
	// Promote back to NORMAL -> restores 1,250,000 B.
	restoredCliWin := cc.UpdateTrust(torpath.StatusNormal)
	if restoredCliWin != 1_250_000 {
		t.Fatalf("Client UpdateTrust(NORMAL) = %d, want 1250000", restoredCliWin)
	}
}

func TestStageBGrantExhaustionHaltsNewPaidDataKeepsAckAndCloseAlive(t *testing.T) {
	// Stage B end-to-end check (GPT.md §6.3):
	// Client Link-0 Grant has MaxBytes=3600 (exact room for 3 x 1200B cells),
	// while CreditWindow=12000 (much larger so Layer-2 does not interfere).
	// Packets 1..3 MUST succeed; packets 4..5 MUST immediately fail with
	// ErrGrantExhausted; yet CmdMeterFlush + CmdMeterAck + CmdDestroy MUST still
	// flow cleanly and produce a Grant-verified 3600B receipt!
	d, dir, signer, relays := setupMeteredThreeHopNet(t, 12000, 1200, 100000)
	suite := threshold.NewSuite()
	now := time.Now().UTC().Truncate(time.Second)

	cPub, cPriv := genX25519Key(t)
	envs, _, err := privroute.AssignPrivateRoutes(
		context.Background(), suite, d.PublicView(), dir,
		[][]byte{cPub}, [32]byte{12, 34, 56},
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
		&MeterConfig{MaxBytes: 3600, PricePerByte: 4, WindowBytes: 12000, AckIntervalBytes: 2400},
	)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			if _, err := cc.RecvPacket(); err != nil {
				return
			}
		}
	}()
	time.Sleep(50 * time.Millisecond)

	// Frames 1..3 fit within 3600B Grant cap and reach Exit.
	for i := 0; i < 3; i++ {
		if err := cc.SendPacket([]byte("paid-within-grant")); err != nil {
			t.Fatalf("frame %d within Grant failed: %v", i, err)
		}
		select {
		case <-exitEnv.exitQ:
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout waiting for frame %d at exit", i)
		}
	}

	// Frames 4..5 exceed Grant cap -> MUST halt immediately with ErrGrantExhausted!
	for i := 3; i < 5; i++ {
		err := cc.SendPacket([]byte("over-grant-cap"))
		if err == nil || !bytes.Contains([]byte(err.Error()), []byte(onionmeter.ErrGrantExhausted.Error())) {
			t.Fatalf("frame %d past Grant cap got %v, want ErrGrantExhausted", i, err)
		}
	}
	if got := cc.GrantExhaustedDropped.Load(); got != 2 {
		t.Fatalf("Client GrantExhaustedDropped=%d, want 2", got)
	}

	// Close flushes final ACK and tears down even while Grant is exhausted!
	_ = cc.Close()
	time.Sleep(100 * time.Millisecond)

	rcpts := cc.Receipts()
	if len(rcpts) != 1 || rcpts[0].CumBytes != 3600 || rcpts[0].CumPackets != 3 {
		t.Fatalf("expected finalized 3600B / 3-pkt receipt despite Grant exhaustion, got %+v", rcpts)
	}
	ledger := onionmeter.NewSettlementLedger()
	settleNow := time.Now().UTC()
	for _, g := range cc.Grants() {
		if err := ledger.RegisterGrant(g, nil, settleNow); err != nil {
			t.Fatal(err)
		}
	}
	res, err := ledger.Settle(rcpts[0], settleNow, onionmeter.DefaultSettlementGrace)
	if err != nil || res.DeltaBytes != 3600 || res.DeltaAmount != 3600*4 {
		t.Fatalf("Grant-priced settle after exhaustion failed: res=%+v err=%v", res, err)
	}
}
