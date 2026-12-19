package onioncircuit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/onionmeter"
	"dvpn-sim/internal/privroute"
	"dvpn-sim/internal/threshold"
	"dvpn-sim/internal/torpath"
)

// faultyFrameConn wraps a real FrameConn (UDP socket) to inject deterministic
// UDP packet loss, duplicate delivery, and out-of-order delivery on Link 0.
type faultyFrameConn struct {
	inner FrameConn
	mu    sync.Mutex

	dropWrite map[byte]int // cmd -> remaining drops on WriteFrame
	dupWrite  map[byte]int // cmd -> remaining duplicate sends on WriteFrame
	dropRead  map[byte]int // cmd -> remaining drops on ReadFrame
	dupRead   map[byte]int // cmd -> remaining duplicate deliveries on ReadFrame
	reorder   bool         // swap next 2 CmdData frames written by client
	heldFrame []byte

	readQueue [][]byte

	DroppedWrites atomic.Int64
	DupWrites     atomic.Int64
	DroppedReads  atomic.Int64
	DupReads      atomic.Int64
	Reordered     atomic.Int64
}

func newFaultyFrameConn(inner FrameConn) *faultyFrameConn {
	return &faultyFrameConn{
		inner:     inner,
		dropWrite: make(map[byte]int),
		dupWrite:  make(map[byte]int),
		dropRead:  make(map[byte]int),
		dupRead:   make(map[byte]int),
	}
}

func (f *faultyFrameConn) WriteFrame(frame []byte) error {
	if len(frame) == 0 {
		return f.inner.WriteFrame(frame)
	}
	cmd := frame[0]
	f.mu.Lock()
	if f.dropWrite[cmd] > 0 {
		f.dropWrite[cmd]--
		f.mu.Unlock()
		f.DroppedWrites.Add(1)
		return nil // silent UDP drop
	}
	dup := false
	if f.dupWrite[cmd] > 0 {
		f.dupWrite[cmd]--
		dup = true
	}
	// Optional single pair swap (out-of-order UDP delivery) on CmdData.
	if f.reorder && cmd == CmdData {
		if f.heldFrame == nil {
			f.heldFrame = append([]byte(nil), frame...)
			f.mu.Unlock()
			return nil
		}
		first := f.heldFrame
		f.heldFrame = nil
		f.reorder = false
		f.mu.Unlock()
		f.Reordered.Add(1)
		if err := f.inner.WriteFrame(frame); err != nil {
			return err
		}
		return f.inner.WriteFrame(first)
	}
	f.mu.Unlock()

	if err := f.inner.WriteFrame(frame); err != nil {
		return err
	}
	if dup {
		f.DupWrites.Add(1)
		_ = f.inner.WriteFrame(append([]byte(nil), frame...))
	}
	return nil
}

func (f *faultyFrameConn) ReadFrame() ([]byte, error) {
	for {
		f.mu.Lock()
		if len(f.readQueue) > 0 {
			next := f.readQueue[0]
			f.readQueue = f.readQueue[1:]
			f.mu.Unlock()
			return next, nil
		}
		f.mu.Unlock()

		raw, err := f.inner.ReadFrame()
		if err != nil {
			return nil, err
		}
		if len(raw) == 0 {
			return raw, nil
		}
		cmd := raw[0]
		f.mu.Lock()
		if f.dropRead[cmd] > 0 {
			f.dropRead[cmd]--
			f.mu.Unlock()
			f.DroppedReads.Add(1)
			continue
		}
		if f.dupRead[cmd] > 0 {
			f.dupRead[cmd]--
			f.readQueue = append(f.readQueue, append([]byte(nil), raw...))
			f.DupReads.Add(1)
		}
		f.mu.Unlock()
		return raw, nil
	}
}

func (f *faultyFrameConn) SetReadDeadline(t time.Time) error {
	if dl, ok := f.inner.(readDeadliner); ok {
		return dl.SetReadDeadline(t)
	}
	return nil
}

func (f *faultyFrameConn) Close() error {
	return f.inner.Close()
}

func setupSchemeACluster(t *testing.T, denom, price, maxBytes uint64, grantTTL time.Duration, voucherCount int) (
	*escrow.Service, *blindvoucher.IssuerKeySet, []*blindvoucher.WalletEntry,
	*privroute.ClientRouteBundle, []*meteredRelayEnv, *meteredRelayEnv, *meteredRelayEnv, *meteredRelayEnv,
) {
	svc, ks, vouchers, bundle, _, relays, entryEnv, midEnv, exitEnv := setupSchemeAClusterWithExtraRoute(t, denom, price, maxBytes, grantTTL, voucherCount)
	return svc, ks, vouchers, bundle, relays, entryEnv, midEnv, exitEnv
}

func setupSchemeAClusterWithExtraRoute(t *testing.T, denom, price, maxBytes uint64, grantTTL time.Duration, voucherCount int) (
	*escrow.Service, *blindvoucher.IssuerKeySet, []*blindvoucher.WalletEntry,
	*privroute.ClientRouteBundle, *privroute.ClientRouteBundle, []*meteredRelayEnv, *meteredRelayEnv, *meteredRelayEnv, *meteredRelayEnv,
) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	svc, err := escrow.OpenService("", 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := blindvoucher.GenerateIssuerKeySet(denom, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterKeySet(ks); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Deposit("alice", denom*uint64(voucherCount)); err != nil {
		t.Fatal(err)
	}
	vouchers := mintWalletEntries(t, svc, "alice", &ks.Public, voucherCount, now)
	redeemer := &escrow.LocalRedeemer{Svc: svc}

	d, dir, signer, relays := setupMeteredThreeHopNet(t, maxBytes*4, 1200, maxBytes)
	now = time.Now().UTC().Truncate(time.Second)
	for _, r := range relays {
		r.node.Meter.RequireEscrowBacked = true
		r.node.Meter.EscrowPub = svc.EscrowPub()
		r.node.Meter.EscrowRedeemer = redeemer
		r.node.Meter.PricePerByte = price
		r.node.Meter.GrantTTL = grantTTL
		r.node.Meter.ControlRetryInterval = 35 * time.Millisecond
		r.node.Meter.ControlMaxRetries = 12
	}

	suite := threshold.NewSuite()
	cPub1, cPriv1 := genX25519Key(t)
	cPub2, cPriv2 := genX25519Key(t)
	envs, _, err := privroute.AssignPrivateRoutes(
		context.Background(), suite, d.PublicView(), dir,
		[][]byte{cPub1, cPub2}, [32]byte{77, 88, 99},
		torpath.SelectionConstraints{MinStake: 1000, ReuseCap: 4},
		now, 10*time.Minute, signer,
	)
	if err != nil {
		t.Fatal(err)
	}
	openFor := func(priv []byte) *privroute.ClientRouteBundle {
		for _, env := range envs {
			if b, err := privroute.OpenRoute(priv, env, suite, d.PublicView(), dir, now); err == nil {
				return b
			}
		}
		t.Fatal("no matching shuffled route envelope found for client")
		return nil
	}
	bundle1 := openFor(cPriv1)
	bundle2 := openFor(cPriv2)
	var entryEnv, midEnv, exitEnv *meteredRelayEnv
	for _, r := range relays {
		switch {
		case bytes.Equal(r.xPub, bundle1.Hops[0].Pub):
			entryEnv = r
		case bytes.Equal(r.xPub, bundle1.Hops[1].Pub):
			midEnv = r
		case bytes.Equal(r.xPub, bundle1.Hops[2].Pub):
			exitEnv = r
		}
	}
	if entryEnv == nil || midEnv == nil || exitEnv == nil {
		t.Fatal("failed to locate entry/mid/exit relay environments")
	}
	return svc, ks, vouchers, bundle1, bundle2, relays, entryEnv, midEnv, exitEnv
}

// TestFaultInjectionUDPControlLossDuplicateAndReorder verifies D-1, D-2, and D-4
// under real UDP packet loss, duplicate delivery, and out-of-order delivery across
// all 3 hops of a Scheme A Escrow-backed onion circuit:
//   - Drops first 2 CmdVoucherAck -> client retries CmdVoucherFund -> Escrow
//     idempotently returns exact original Grant (zero double-lock, 5 Grants total).
//   - Drops first 2 CmdLinkHello, first 2 CmdGrantInstallAck, first 2 CmdGrantRenew,
//     and duplicates CmdLinkHello & CmdGrantRenew -> reliable install ACK + idempotency.
//   - Drops first 3 CmdMeterAck (including renewal closing ACKs) + reorders CmdData
//     -> WaitReserveWithProbe + CmdMeterFlush recovers cached ACKs for BOTH retired
//     and active Grants, delivering 100% of packets and settling 100% of bytes cleanly!
func TestFaultInjectionUDPControlLossDuplicateAndReorder(t *testing.T) {
	const denom = 7200 // 2400B @ price 3 (2 x 1200B frames per Grant)
	const price = 3
	const maxBytes = 2400

	svc, _, vouchers, bundle, relays, entryEnv, midEnv, exitEnv := setupSchemeACluster(t, denom, price, maxBytes, 5*time.Minute, 10)

	// Inject UDP faults on Link 0 (Client <-> Entry):
	//   - Drop 2 CmdVoucherAck on read (forces D-1 idempotent voucher redemption retry!)
	//   - Drop 1 CmdLinkHello on write + duplicate 1 CmdLinkHello (forces D-2 retry + idempotency!)
	//   - Drop 1 CmdGrantInstallAck on read + duplicate 1 CmdGrantInstallAck
	//   - Drop 1 CmdGrantRenew on write + duplicate 1 CmdGrantRenew
	//   - Drop 2 CmdMeterAck on read (forces D-4 WaitReserveWithProbe + CmdMeterFlush!)
	//   - Reorder 1 pair of CmdData frames (tests anti-replay window + metering tolerance!)
	fconn := newFaultyFrameConn(dialUDPFrame(t, bundle.Hops[0].Addr))
	fconn.dropRead[CmdVoucherAck] = 2
	fconn.dropWrite[CmdLinkHello] = 1
	fconn.dupWrite[CmdLinkHello] = 1
	fconn.dropRead[CmdGrantInstallAck] = 1
	fconn.dupRead[CmdGrantInstallAck] = 1
	fconn.dropWrite[CmdGrantRenew] = 1
	fconn.dupWrite[CmdGrantRenew] = 1
	fconn.dropRead[CmdMeterAck] = 2
	fconn.reorder = true

	// Inject UDP faults on Links 1 & 2 (Entry <-> Middle <-> Exit):
	var droppedRelayHello, droppedRelayInstallAck, droppedRelayRenew, droppedRelayMeterAck atomic.Int64
	entryEnv.node.WireDropHook = func(_ string, cmd byte, _ []byte) bool {
		if cmd == CmdLinkHello && droppedRelayHello.Add(1) <= 2 {
			return true
		}
		if cmd == CmdGrantRenew && droppedRelayRenew.Add(1) <= 2 {
			return true
		}
		return false
	}
	midEnv.node.WireDropHook = func(_ string, cmd byte, _ []byte) bool {
		if cmd == CmdGrantInstallAck && droppedRelayInstallAck.Add(1) <= 2 {
			return true
		}
		if cmd == CmdMeterAck && droppedRelayMeterAck.Add(1) <= 2 {
			return true
		}
		return false
	}
	exitEnv.node.WireDropHook = func(_ string, cmd byte, _ []byte) bool {
		if cmd == CmdMeterAck && droppedRelayMeterAck.Add(1) <= 4 {
			return true
		}
		return false
	}

	cc, err := DialOnionCircuitWithMeter(fconn, bundle, DefaultCellSize, nil, &MeterConfig{
		RequireEscrowBacked:  true,
		EscrowPub:            svc.EscrowPub(),
		Vouchers:             vouchers,
		AutoRenew:            true,
		MaxBytes:             maxBytes,
		PricePerByte:         price,
		GrantTTL:             5 * time.Minute,
		WindowBytes:          2400, // tight 2-frame window so lost CmdMeterAck MUST trigger probe recovery!
		AckIntervalBytes:     1200,
		ControlRetryInterval: 35 * time.Millisecond,
		ControlMaxRetries:    12,
	})
	if err != nil {
		t.Fatalf("DialOnionCircuitWithMeter under UDP faults failed: %v", err)
	}

	// Verify D-1: despite dropping 2 CmdVoucherAck frames & retrying CmdVoucherFund,
	// Escrow created EXACTLY 5 Grants with 5 spent nullifiers (ZERO double-locking!).
	repAfterDial := svc.AuditConservation()
	if !repAfterDial.Conserved || repAfterDial.FundedGrants != 5 || repAfterDial.SpentNullifiers != 5 {
		t.Fatalf("after fault-injected dial: conservation/grants unexpected: %+v", repAfterDial)
	}
	if fconn.DroppedReads.Load() < 3 || fconn.DroppedWrites.Load() < 1 {
		t.Fatalf("fault injection did not fire as expected: dropRead=%d dropWrite=%d",
			fconn.DroppedReads.Load(), fconn.DroppedWrites.Load())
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

	// Send 4 forward frames (spanning initial Grant #1 [2400B] -> AutoRenew -> Grant #2 [2400B])
	// while CmdData pair is reordered AND CmdGrantRenew / CmdGrantInstallAck / CmdMeterAck drop!
	var exitCirc CircID
	receivedPayloads := make(map[string]bool)
	for i := 0; i < 4; i++ {
		msg := []byte{byte('A' + i), '-', 'f', 'a', 'u', 'l', 't', '-', 'o', 'k'}
		if err := cc.SendPacket(msg); err != nil {
			t.Fatalf("SendPacket %d under faults failed: %v", i, err)
		}
	}
	for i := 0; i < 4; i++ {
		select {
		case got := <-exitEnv.exitQ:
			exitCirc = got.cid
			receivedPayloads[string(got.msg)] = true
		case <-time.After(4 * time.Second):
			t.Fatalf("timeout waiting for forward frame %d/4 at exit (got %d)", i+1, len(receivedPayloads))
		}
	}
	if len(receivedPayloads) != 4 {
		t.Fatalf("expected 4 distinct forward payloads at exit, got %d", len(receivedPayloads))
	}
	if fconn.Reordered.Load() != 1 {
		t.Fatalf("expected 1 out-of-order CmdData swap, got %d", fconn.Reordered.Load())
	}

	// Send 1 reverse frame as well to verify reverse metered path works cleanly.
	if err := exitEnv.node.SendReverse(exitCirc, []byte("rev-under-faults"), DefaultCellSize); err != nil {
		t.Fatalf("SendReverse: %v", err)
	}
	select {
	case got := <-revGot:
		if string(got) != "rev-under-faults" {
			t.Fatalf("unexpected reverse payload %q", string(got))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for reverse packet")
	}

	// Graceful close flushes all cached retired + active ACKs!
	_ = cc.Close()
	time.Sleep(150 * time.Millisecond)

	// Settle ALL relay dual-signed receipts on Escrow -> every sent byte settles cleanly!
	now := time.Now().UTC()
	var totalSettledBytes uint64
	for _, r := range relays {
		for _, rcpt := range r.node.Receipts() {
			res, err := svc.SettleReceipt(rcpt, now)
			if err != nil {
				t.Fatalf("SettleReceipt %s (%s): %v", r.label, rcpt.LinkKey(), err)
			}
			totalSettledBytes += res.DeltaBytes
		}
	}
	// Expected settled relay bytes:
	//   - Forward: Entry->Middle (4*1200=4800B) + Middle->Exit (4*1200=4800B) = 9600B
	//   - Reverse: Exit->Middle (1200B) + Middle->Entry (1200B) + Entry->Client (1200B) = 3600B
	//   Total >= 13200B (proving BOTH retired Grant #1 AND renewed Grant #2 ACKs survived UDP drops!)
	const minExpectedRelayBytes = 4*1200*2 + 1200*3
	if totalSettledBytes < minExpectedRelayBytes {
		t.Fatalf("settled relay bytes = %d, want >= %d (lost ACK on retired or renewed Grant!)",
			totalSettledBytes, minExpectedRelayBytes)
	}
	if rep := svc.AuditConservation(); !rep.Conserved {
		t.Fatalf("conservation violated after fault-injected run: %+v", rep)
	}
}

// TestFaultInjectionSenderNeverSwitchesGrantWithoutDownstreamInstallAck verifies
// the D-2 safety invariant: if downstream NEVER confirms a CmdGrantRenew with a
// signed CmdGrantInstallAck, the Sender MUST keep its old active Grant and MUST
// NOT silently switch to an unconfirmed Grant.
func TestFaultInjectionSenderNeverSwitchesGrantWithoutDownstreamInstallAck(t *testing.T) {
	const denom = 7200
	const price = 3
	const maxBytes = 2400

	svc, _, vouchers, bundle, _, entryEnv, midEnv, exitEnv := setupSchemeACluster(t, denom, price, maxBytes, 5*time.Minute, 7)

	// Install WireDropHook & retry settings BEFORE dialing (race-free toggle via atomic.Bool).
	var blockRenew atomic.Bool
	entryEnv.node.Meter.ControlRetryInterval = 25 * time.Millisecond
	entryEnv.node.Meter.ControlMaxRetries = 3
	entryEnv.node.WireDropHook = func(_ string, cmd byte, _ []byte) bool {
		return blockRenew.Load() && cmd == CmdGrantRenew
	}

	cc, err := DialOnionCircuitWithMeter(dialUDPFrame(t, bundle.Hops[0].Addr), bundle, DefaultCellSize, nil, &MeterConfig{
		RequireEscrowBacked:  true,
		EscrowPub:            svc.EscrowPub(),
		Vouchers:             vouchers[:5],
		MaxBytes:             maxBytes,
		PricePerByte:         price,
		GrantTTL:             5 * time.Minute,
		WindowBytes:          12000,
		AckIntervalBytes:     1200,
		ControlRetryInterval: 30 * time.Millisecond,
		ControlMaxRetries:    3,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer cc.Close()

	// Record Entry's current forward GrantHash on Link 1 (Entry -> Middle).
	entryEnv.node.mu.RLock()
	stEntry := entryEnv.node.byUp[cc.CircID]
	entryEnv.node.mu.RUnlock()
	if stEntry == nil {
		t.Fatal("entry circuit state missing")
	}
	stEntry.meterMu.RLock()
	oldGrantHash := stEntry.downFwdSend.Grant().GrantHash
	stEntry.meterMu.RUnlock()

	// Blackhole ALL CmdGrantRenew frames sent from Entry -> Middle (so Middle never installs/confirms!).
	blockRenew.Store(true)

	// Client attempts to renew hop 1 (Entry -> Middle FORWARD) using voucher #5:
	// Escrow will redeem the voucher, Entry will try to push CmdGrantRenew to Middle,
	// Middle never receives/acks -> renewal MUST return an error and Entry MUST stay on oldGrantHash!
	_, renewErr := cc.RenewLinkGrant(1, onionmeter.DirectionForward, vouchers[5])
	if renewErr == nil {
		t.Fatal("expected RenewLinkWithVoucher to fail when downstream drops CmdGrantRenew / never sends CmdGrantInstallAck")
	}

	stEntry.meterMu.RLock()
	afterGrantHash := stEntry.downFwdSend.Grant().GrantHash
	stEntry.meterMu.RUnlock()
	if afterGrantHash != oldGrantHash {
		t.Fatalf("D-2 VIOLATION: sender switched Grant to %s without downstream CmdGrantInstallAck (want old %s)",
			afterGrantHash, oldGrantHash)
	}

	// Verify Middle ALSO still has oldGrantHash and forwarding under oldGrantHash still works!
	midEnv.node.mu.RLock()
	stMid := midEnv.node.byUp[stEntry.downCircID]
	midEnv.node.mu.RUnlock()
	if stMid == nil {
		t.Fatal("middle circuit state missing")
	}
	stMid.meterMu.RLock()
	midHash := stMid.upFwdRecv.Grant().GrantHash
	stMid.meterMu.RUnlock()
	if midHash != oldGrantHash {
		t.Fatalf("middle receiver grant hash=%s != old %s", midHash, oldGrantHash)
	}

	// Traffic under the intact old Grant still reaches Exit cleanly!
	if err := cc.SendPacket([]byte("old-grant-still-works")); err != nil {
		t.Fatalf("SendPacket on preserved old Grant failed: %v", err)
	}
	select {
	case got := <-exitEnv.exitQ:
		if string(got.msg) != "old-grant-still-works" {
			t.Fatalf("unexpected payload %q", string(got.msg))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for packet on preserved old Grant")
	}
}

// TestFaultInjectionReceiverHardQuotaAndExpiryDropKeepsControlAlive verifies D-3:
// Even when a malicious/buggy sender bypasses SenderMeter and transmits valid
// AEAD-authenticated CmdData cells exceeding Receiver's Grant MaxBytes or after
// Grant expiry, the Receiver MUST drop those data cells BEFORE forwarding/billing
// while keeping control frames (CmdMeterFlush / CmdMeterAck / CmdDestroy) alive!
func TestFaultInjectionReceiverHardQuotaAndExpiryDropKeepsControlAlive(t *testing.T) {
	t.Run("OverQuotaBypassDroppedControlAlive", func(t *testing.T) {
		const denom = 7200 // 2400B @ price 3 (2 frames)
		const price = 3
		const maxBytes = 2400

		svc, _, vouchers, bundle, _, entryEnv, _, exitEnv := setupSchemeACluster(t, denom, price, maxBytes, 5*time.Minute, 5)
		cc, err := DialOnionCircuitWithMeter(dialUDPFrame(t, bundle.Hops[0].Addr), bundle, DefaultCellSize, nil, &MeterConfig{
			RequireEscrowBacked: true,
			EscrowPub:           svc.EscrowPub(),
			Vouchers:            vouchers,
			AutoRenew:           false,
			MaxBytes:            maxBytes,
			PricePerByte:        price,
			GrantTTL:            5 * time.Minute,
			WindowBytes:         12000,
			AckIntervalBytes:    1200,
		})
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		go func() {
			for {
				if _, rerr := cc.RecvPacket(); rerr != nil {
					return
				}
			}
		}()
		time.Sleep(25 * time.Millisecond)

		// Send 2 legitimate frames (reaches exact 2400B Grant cap!).
		for i := 0; i < 2; i++ {
			if err := cc.SendPacket([]byte("legit-within-cap")); err != nil {
				t.Fatalf("SendPacket %d: %v", i, err)
			}
			select {
			case <-exitEnv.exitQ:
			case <-time.After(2 * time.Second):
				t.Fatalf("timeout waiting for legit frame %d", i)
			}
		}

		// Malicious sender bypasses SenderMeter and injects 2 extra VALID AEAD CmdData cells past MaxBytes!
		for i := 0; i < 2; i++ {
			seq := cc.fwdSeq.Add(1)
			wire, werr := WrapForwardOnion(cc.CircID, cc.Keys, [NumHops]uint64{seq, seq, seq}, []byte("illegal-over-quota"), DefaultCellSize)
			if werr != nil {
				t.Fatal(werr)
			}
			if err := cc.writeFrame(wire); err != nil {
				t.Fatal(err)
			}
		}

		// Exit MUST NOT receive either over-quota packet, and Entry MUST record GrantExhaustedDropped >= 2!
		select {
		case leaked := <-exitEnv.exitQ:
			t.Fatalf("D-3 VIOLATION: over-quota bypassed packet was forwarded to Exit: %q", string(leaked.msg))
		case <-time.After(250 * time.Millisecond):
		}
		if dropped := entryEnv.node.Stats.GrantExhaustedDropped.Load(); dropped < 2 {
			t.Fatalf("expected Entry GrantExhaustedDropped >= 2, got %d", dropped)
		}

		// Control plane MUST still work cleanly: CmdMeterFlush + Close (CmdDestroy)!
		if g := cc.fwdSend.Grant(); g != nil {
			cc.sendMeterFlushProbe(g.GrantHash)
		}
		time.Sleep(80 * time.Millisecond)
		if err := cc.Close(); err != nil {
			t.Fatalf("Close after over-quota drop failed: %v", err)
		}
		// Verify Entry received exact 2400B (never billed the 2 over-quota packets!)
		rcpts := cc.Receipts()
		if len(rcpts) == 0 || rcpts[0].CumBytes != 2400 {
			t.Fatalf("expected Link-0 receipt CumBytes == 2400 after flush, got %+v", rcpts)
		}
	})

	t.Run("ExpiredGrantBypassDroppedControlAlive", func(t *testing.T) {
		const denom = 14400 // 4800B @ price 3
		const price = 3
		const maxBytes = 4800

		// Short 1-second GrantTTL so we can test real wall-clock Grant expiry on Receiver!
		svc, _, vouchers, bundle, _, entryEnv, _, exitEnv := setupSchemeACluster(t, denom, price, maxBytes, 1*time.Second, 5)
		cc, err := DialOnionCircuitWithMeter(dialUDPFrame(t, bundle.Hops[0].Addr), bundle, DefaultCellSize, nil, &MeterConfig{
			RequireEscrowBacked: true,
			EscrowPub:           svc.EscrowPub(),
			Vouchers:            vouchers,
			AutoRenew:           false,
			MaxBytes:            maxBytes,
			PricePerByte:        price,
			GrantTTL:            1 * time.Second,
			WindowBytes:         12000,
			AckIntervalBytes:    4800, // don't auto-ack on 1st packet so we verify CmdMeterFlush works AFTER expiry!
		})
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		go func() {
			for {
				if _, rerr := cc.RecvPacket(); rerr != nil {
					return
				}
			}
		}()
		time.Sleep(25 * time.Millisecond)

		// Send 1 legitimate packet BEFORE Grant expires (1200B).
		if err := cc.SendPacket([]byte("before-expiry")); err != nil {
			t.Fatalf("SendPacket before expiry: %v", err)
		}
		select {
		case <-exitEnv.exitQ:
		case <-time.After(2 * time.Second):
			t.Fatal("timeout waiting for pre-expiry frame at exit")
		}

		// Wait until Grant expires (now.Unix() > ExpiresAt).
		time.Sleep(2100 * time.Millisecond)

		// Malicious sender bypasses SenderMeter and transmits valid AEAD CmdData AFTER Grant expiry!
		seq := cc.fwdSeq.Add(1)
		wire, werr := WrapForwardOnion(cc.CircID, cc.Keys, [NumHops]uint64{seq, seq, seq}, []byte("illegal-after-expiry"), DefaultCellSize)
		if werr != nil {
			t.Fatal(werr)
		}
		if err := cc.writeFrame(wire); err != nil {
			t.Fatal(err)
		}
		select {
		case leaked := <-exitEnv.exitQ:
			t.Fatalf("D-3 VIOLATION: post-expiry packet was forwarded to Exit: %q", string(leaked.msg))
		case <-time.After(250 * time.Millisecond):
		}
		if dropped := entryEnv.node.Stats.GrantExhaustedDropped.Load(); dropped < 1 {
			t.Fatalf("expected Entry GrantExhaustedDropped >= 1 after Grant expiry, got %d", dropped)
		}

		// Control frames MUST still work after expiry: flush the 1200B ACK sent before expiry!
		if g := cc.fwdSend.Grant(); g != nil {
			cc.sendMeterFlushProbe(g.GrantHash)
		}
		time.Sleep(120 * time.Millisecond)
		_ = cc.Close()
		rcpts := cc.Receipts()
		if len(rcpts) == 0 || rcpts[0].CumBytes != 1200 {
			t.Fatalf("expected control flush after expiry to deliver 1200B ACK, got %+v", rcpts)
		}
	})
}

// TestFaultInjectionClientCrashBeforeVoucherAckRecoveryAndRefund verifies D-1 + D-5:
//  1. Client persists PENDING entry to write-ahead journal (0600) + wallet BEFORE
//     sending CmdVoucherFund over UDP.
//  2. Entry redeems the voucher at Escrow (locking funds & burning Nullifier),
//     but 100% of CmdVoucherAck responses are lost (simulating client crash right
//     after sending CmdVoucherFund).
//  3. Fresh restarted client process loads ONLY journal.json & wallet.json from disk,
//     reconciles against Escrow via /recover-grant (without knowing relay CircID!),
//     recovers the EXACT Escrow-locked GrantHash + Grant JSON + RedeemPriv, unlocks
//     any unspent PENDING voucher, claims the post-expiry refund, and verifies
//     100% Escrow conservation!
func TestFaultInjectionClientCrashBeforeVoucherAckRecoveryAndRefund(t *testing.T) {
	const denom = 7200
	const price = 3
	const maxBytes = 2400

	tmpDir := t.TempDir()
	walletPath := filepath.Join(tmpDir, "wallet.json")
	journalPath := filepath.Join(tmpDir, "journal.json")

	svc, _, vouchers, bundle, _, entryEnv, _, _ := setupSchemeACluster(t, denom, price, maxBytes, 2*time.Minute, 6)
	wallet := &blindvoucher.Wallet{
		EscrowPub: append([]byte(nil), svc.EscrowPub()...),
		Entries:   vouchers,
	}
	if err := blindvoucher.SaveWalletJSON(walletPath, wallet); err != nil {
		t.Fatal(err)
	}

	// Drop 100% of CmdVoucherAck on Entry -> Entry redeems voucher #0 at Escrow
	// (locking 7200 & spending Nullifier #0!), then Client fails/crashes without
	// ever seeing CmdVoucherAck!
	entryEnv.node.WireDropHook = func(_ string, cmd byte, _ []byte) bool {
		return cmd == CmdVoucherAck
	}

	_, dialErr := DialOnionCircuitWithMeter(dialUDPFrame(t, bundle.Hops[0].Addr), bundle, DefaultCellSize, nil, &MeterConfig{
		RequireEscrowBacked:  true,
		EscrowPub:            svc.EscrowPub(),
		Vouchers:             wallet.Entries,
		WalletPath:           walletPath,
		WalletRef:            wallet,
		JournalPath:          journalPath,
		MaxBytes:             maxBytes,
		PricePerByte:         price,
		GrantTTL:             2 * time.Minute,
		WindowBytes:          12000,
		AckIntervalBytes:     1200,
		ControlRetryInterval: 25 * time.Millisecond,
		ControlMaxRetries:    2,
	})
	if dialErr == nil {
		t.Fatal("expected dial to fail when 100% of CmdVoucherAck frames are lost")
	}

	// Verify Escrow DID redeem voucher #0 and locked 7200!
	repCrashed := svc.AuditConservation()
	if !repCrashed.Conserved || repCrashed.FundedGrants != 1 || repCrashed.SpentNullifiers != 1 || repCrashed.GrantLockedTotal != denom {
		t.Fatalf("unexpected Escrow state after crash: %+v", repCrashed)
	}

	// Verify journal.json exists with 0600 permissions and holds 1 PENDING entry.
	jInfo, err := os.Stat(journalPath)
	if err != nil {
		t.Fatalf("journal file missing after crash: %v", err)
	}
	if jInfo.Mode().Perm() != 0o600 {
		t.Fatalf("journal permissions = %o, want 0600", jInfo.Mode().Perm())
	}

	// Simulate a second crash scenario simultaneously: a PENDING journal entry for
	// voucher #1 where the client crashed BEFORE UDP even reached Entry (unspent at Escrow!).
	restartedJournal, err := blindvoucher.OpenRedemptionJournal(journalPath)
	if err != nil {
		t.Fatalf("reopen journal after crash: %v", err)
	}
	if len(restartedJournal.PendingEntries()) != 1 {
		t.Fatalf("expected 1 PENDING entry from crash, got %d", len(restartedJournal.PendingEntries()))
	}
	restartedWallet, err := blindvoucher.LoadWalletJSON(walletPath)
	if err != nil {
		t.Fatalf("reload wallet after crash: %v", err)
	}
	if !restartedWallet.Entries[0].Pending {
		t.Fatal("expected voucher #0 to be marked Pending in persisted wallet after crash")
	}

	// Add simulated unspent-crash PENDING entry for voucher #1.
	v1Entry := restartedWallet.Entries[1]
	r1Priv, _ := v1Entry.PrivateKey()
	nPub := restartedJournal.PendingEntries()[0].Auth.NodePub
	pPub := restartedJournal.PendingEntries()[0].Auth.PeerPub
	v1Auth, err := blindvoucher.SignRedeemAuthorization(
		v1Entry.Voucher, r1Priv, 1, onionmeter.DirectionForward, nPub, pPub, maxBytes, price, time.Now().UTC().Add(2*time.Minute),
	)
	if err != nil {
		t.Fatal(err)
	}
	v1Entry.Pending = true
	_ = blindvoucher.SaveWalletJSON(walletPath, restartedWallet)
	if err := restartedJournal.RecordPending(1, onionmeter.DirectionForward, false, v1Entry.Voucher, v1Auth, r1Priv); err != nil {
		t.Fatal(err)
	}

	// Simulate fresh restarted process reconciling journal against Escrow!
	reloadedJournal2, err := blindvoucher.OpenRedemptionJournal(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	reloadedWallet2, err := blindvoucher.LoadWalletJSON(walletPath)
	if err != nil {
		t.Fatal(err)
	}
	redeemer := &escrow.LocalRedeemer{Svc: svc}
	sum, err := reloadedJournal2.ReconcilePending(context.Background(), redeemer, reloadedWallet2, walletPath)
	if err != nil {
		t.Fatalf("ReconcilePending: %v", err)
	}
	if sum.Checked != 2 || sum.RecoveredGrants != 1 || sum.UnlockedUnspent != 1 {
		t.Fatalf("unexpected recovery summary: %+v (want Checked=2 RecoveredGrants=1 UnlockedUnspent=1)", sum)
	}
	if len(reloadedJournal2.PendingEntries()) != 0 {
		t.Fatalf("expected 0 remaining PENDING entries, got %d", len(reloadedJournal2.PendingEntries()))
	}

	// Verify wallet state persisted cleanly: voucher #0 is Spent (not Pending), voucher #1 is unlocked (usable again!).
	finalWallet, err := blindvoucher.LoadWalletJSON(walletPath)
	if err != nil {
		t.Fatal(err)
	}
	if !finalWallet.Entries[0].Spent || finalWallet.Entries[0].Pending {
		t.Fatalf("voucher #0 wallet state wrong after recovery: spent=%v pending=%v",
			finalWallet.Entries[0].Spent, finalWallet.Entries[0].Pending)
	}
	if finalWallet.Entries[1].Spent || finalWallet.Entries[1].Pending {
		t.Fatalf("voucher #1 wallet state should be unlocked after recovery: spent=%v pending=%v",
			finalWallet.Entries[1].Spent, finalWallet.Entries[1].Pending)
	}

	// Use recovered GrantHash + RedeemPriv from journal to claim 100% post-expiry refund from Escrow!
	confirmed := reloadedJournal2.ConfirmedEntries()
	if len(confirmed) != 1 {
		t.Fatalf("expected 1 CONFIRMED entry, got %d", len(confirmed))
	}
	var recoveredGrant onionmeter.LinkGrant
	if err := json.Unmarshal(confirmed[0].GrantJSON, &recoveredGrant); err != nil {
		t.Fatalf("decode recovered grant JSON: %v", err)
	}
	if err := recoveredGrant.VerifyEscrowBacking(svc.EscrowPub()); err != nil {
		t.Fatalf("recovered Grant failed VerifyEscrowBacking: %v", err)
	}
	rfAuth, err := blindvoucher.SignRefundAuthorization(
		recoveredGrant.GrantHash, "alice-crash-refund", ed25519.PrivateKey(confirmed[0].RedeemPriv),
	)
	if err != nil {
		t.Fatalf("SignRefundAuthorization with recovered RedeemPriv: %v", err)
	}
	afterGrace := time.Unix(recoveredGrant.ExpiresAt, 0).Add(3 * time.Minute)
	rfRes, err := svc.ClaimGrantRefund(recoveredGrant.GrantHash, rfAuth, afterGrace)
	if err != nil || rfRes.Amount != denom {
		t.Fatalf("ClaimGrantRefund for crash-recovered Grant failed: res=%+v err=%v", rfRes, err)
	}
	if bal := svc.AccountBalance("alice-crash-refund"); bal != denom {
		t.Fatalf("alice-crash-refund balance = %d, want %d", bal, denom)
	}
	if repFinal := svc.AuditConservation(); !repFinal.Conserved || repFinal.GrantLockedTotal != 0 {
		t.Fatalf("final conservation check failed: %+v", repFinal)
	}
}

// TestD5WalletAndJournalPersistenceFailuresAndRecovery verifies every D-5
// persistence failure mode using deterministic SetPersistHook injection (safe
// under root, no chmod hacks):
//  1. Journal PENDING write failure -> NEVER transmits CmdVoucherFund.
//  2. Journal PENDING succeeds, Wallet Pending save fails -> NEVER transmits
//     CmdVoucherFund, keeps entry pending, and ReconcilePending unlocks it.
//  3. Remote Escrow redeemed + valid CmdVoucherAck received, but RecordConfirmed
//     fails -> MUST NOT return success; restart ReconcilePending recovers Grant.
//  4. RecordConfirmed succeeds, but final Wallet save fails -> MUST NOT return
//     success; restart ReconcilePending & Dial startup sync CONFIRMED -> Wallet
//     so redeemed voucher is NEVER treated as usable again.
//  5. Normal redemption succeeds -> Wallet & Journal states match 100%.
func TestD5WalletAndJournalPersistenceFailuresAndRecovery(t *testing.T) {
	const denom = 7200
	const price = 3
	const maxBytes = 2400

	t.Run("JournalPendingWriteFailNeverSends", func(t *testing.T) {
		tmpDir := t.TempDir()
		walletPath := filepath.Join(tmpDir, "wallet.json")
		journalPath := filepath.Join(tmpDir, "journal.json")
		svc, _, vouchers, bundle, _, _, _, _ := setupSchemeACluster(t, denom, price, maxBytes, 5*time.Minute, 6)
		wallet := &blindvoucher.Wallet{EscrowPub: append([]byte(nil), svc.EscrowPub()...), Entries: vouchers}
		if err := blindvoucher.SaveWalletJSON(walletPath, wallet); err != nil {
			t.Fatal(err)
		}

		fconn := newFaultyFrameConn(dialUDPFrame(t, bundle.Hops[0].Addr))
		var voucherFundsSent atomic.Int64
		origInner := fconn.inner
		fconn.inner = &spyFrameConn{inner: origInner, onWrite: func(raw []byte) {
			if len(raw) > 0 && raw[0] == CmdVoucherFund {
				voucherFundsSent.Add(1)
			}
		}}

		restore := blindvoucher.SetPersistHook(func(path string) error {
			if path == journalPath {
				return os.ErrPermission
			}
			return nil
		})
		_, dialErr := DialOnionCircuitWithMeter(fconn, bundle, DefaultCellSize, nil, &MeterConfig{
			RequireEscrowBacked: true,
			EscrowPub:           svc.EscrowPub(),
			Vouchers:            wallet.Entries,
			WalletPath:          walletPath,
			WalletRef:           wallet,
			JournalPath:         journalPath,
			MaxBytes:            maxBytes,
			PricePerByte:        price,
			GrantTTL:            5 * time.Minute,
		})
		restore()
		if dialErr == nil {
			t.Fatal("expected Dial to fail when Journal RecordPending fails")
		}
		if voucherFundsSent.Load() != 0 {
			t.Fatalf("CmdVoucherFund was transmitted %d times despite Journal PENDING write failure!", voucherFundsSent.Load())
		}
		if rep := svc.AuditConservation(); rep.FundedGrants != 0 || rep.SpentNullifiers != 0 {
			t.Fatalf("Escrow mutated despite Journal PENDING failure: %+v", rep)
		}
		if wallet.Entries[0].Pending || wallet.Entries[0].Spent {
			t.Fatalf("voucher #0 state corrupted after Journal PENDING failure: %+v", wallet.Entries[0])
		}
	})

	t.Run("WalletPendingWriteFailNeverSendsAndUnlocksOnReconcile", func(t *testing.T) {
		tmpDir := t.TempDir()
		walletPath := filepath.Join(tmpDir, "wallet.json")
		journalPath := filepath.Join(tmpDir, "journal.json")
		svc, _, vouchers, bundle, _, _, _, _ := setupSchemeACluster(t, denom, price, maxBytes, 5*time.Minute, 6)
		wallet := &blindvoucher.Wallet{EscrowPub: append([]byte(nil), svc.EscrowPub()...), Entries: vouchers}
		if err := blindvoucher.SaveWalletJSON(walletPath, wallet); err != nil {
			t.Fatal(err)
		}

		var voucherFundsSent atomic.Int64
		conn := &spyFrameConn{inner: dialUDPFrame(t, bundle.Hops[0].Addr), onWrite: func(raw []byte) {
			if len(raw) > 0 && raw[0] == CmdVoucherFund {
				voucherFundsSent.Add(1)
			}
		}}

		restore := blindvoucher.SetPersistHook(func(path string) error {
			if path == walletPath {
				return os.ErrPermission
			}
			return nil
		})
		_, dialErr := DialOnionCircuitWithMeter(conn, bundle, DefaultCellSize, nil, &MeterConfig{
			RequireEscrowBacked: true,
			EscrowPub:           svc.EscrowPub(),
			Vouchers:            wallet.Entries,
			WalletPath:          walletPath,
			WalletRef:           wallet,
			JournalPath:         journalPath,
			MaxBytes:            maxBytes,
			PricePerByte:        price,
			GrantTTL:            5 * time.Minute,
		})
		restore()
		if dialErr == nil {
			t.Fatal("expected Dial to fail when Wallet Pending save fails")
		}
		if voucherFundsSent.Load() != 0 {
			t.Fatalf("CmdVoucherFund was transmitted %d times despite Wallet Pending save failure!", voucherFundsSent.Load())
		}
		if rep := svc.AuditConservation(); rep.FundedGrants != 0 || rep.SpentNullifiers != 0 {
			t.Fatalf("Escrow mutated despite Wallet Pending save failure: %+v", rep)
		}
		if !wallet.Entries[0].Pending || wallet.Entries[0].Spent {
			t.Fatalf("voucher #0 should remain Pending in memory to prevent reuse: %+v", wallet.Entries[0])
		}
		// Restart recovery checks Escrow, sees voucher #0 unspent, and unlocks it cleanly!
		jReopen, err := blindvoucher.OpenRedemptionJournal(journalPath)
		if err != nil {
			t.Fatal(err)
		}
		wReopen, err := blindvoucher.LoadWalletJSON(walletPath)
		if err != nil {
			t.Fatal(err)
		}
		sum, err := jReopen.ReconcilePending(context.Background(), &escrow.LocalRedeemer{Svc: svc}, wReopen, walletPath)
		if err != nil || sum.Checked != 1 || sum.UnlockedUnspent != 1 || sum.RecoveredGrants != 0 {
			t.Fatalf("ReconcilePending after Wallet Pending fail: sum=%+v err=%v", sum, err)
		}
		if wReopen.Entries[0].Pending || wReopen.Entries[0].Spent {
			t.Fatalf("voucher #0 not unlocked after reconcile: %+v", wReopen.Entries[0])
		}
	})

	t.Run("RecordConfirmedWriteFailDoesNotReturnSuccessAndRecoversGrant", func(t *testing.T) {
		tmpDir := t.TempDir()
		walletPath := filepath.Join(tmpDir, "wallet.json")
		journalPath := filepath.Join(tmpDir, "journal.json")
		svc, _, vouchers, bundle, _, _, _, _ := setupSchemeACluster(t, denom, price, maxBytes, 5*time.Minute, 6)
		wallet := &blindvoucher.Wallet{EscrowPub: append([]byte(nil), svc.EscrowPub()...), Entries: vouchers}
		if err := blindvoucher.SaveWalletJSON(walletPath, wallet); err != nil {
			t.Fatal(err)
		}

		// Allow 1st journal write (RecordPending), FAIL 2nd journal write (RecordConfirmed)!
		var jWrites atomic.Int64
		restore := blindvoucher.SetPersistHook(func(path string) error {
			if path == journalPath && jWrites.Add(1) == 2 {
				return os.ErrPermission
			}
			return nil
		})
		_, dialErr := DialOnionCircuitWithMeter(dialUDPFrame(t, bundle.Hops[0].Addr), bundle, DefaultCellSize, nil, &MeterConfig{
			RequireEscrowBacked: true,
			EscrowPub:           svc.EscrowPub(),
			Vouchers:            wallet.Entries,
			WalletPath:          walletPath,
			WalletRef:           wallet,
			JournalPath:         journalPath,
			MaxBytes:            maxBytes,
			PricePerByte:        price,
			GrantTTL:            5 * time.Minute,
		})
		restore()
		if dialErr == nil {
			t.Fatal("expected Dial to fail when RecordConfirmed write fails")
		}
		// Remote Escrow DID mint 1 Grant, while local entry stayed Pending (NOT falsely reported committed)!
		if rep := svc.AuditConservation(); !rep.Conserved || rep.FundedGrants != 1 || rep.SpentNullifiers != 1 {
			t.Fatalf("expected 1 remotely minted Grant in Escrow, got %+v", rep)
		}
		if !wallet.Entries[0].Pending || wallet.Entries[0].Spent {
			t.Fatalf("voucher #0 should stay Pending=true Spent=false on RecordConfirmed failure: %+v", wallet.Entries[0])
		}
		// Restart & reconcile recovers exact remote Grant without spending another voucher!
		jReopen, err := blindvoucher.OpenRedemptionJournal(journalPath)
		if err != nil {
			t.Fatal(err)
		}
		wReopen, err := blindvoucher.LoadWalletJSON(walletPath)
		if err != nil {
			t.Fatal(err)
		}
		sum, err := jReopen.ReconcilePending(context.Background(), &escrow.LocalRedeemer{Svc: svc}, wReopen, walletPath)
		if err != nil || sum.Checked != 1 || sum.RecoveredGrants != 1 {
			t.Fatalf("ReconcilePending after RecordConfirmed fail: sum=%+v err=%v", sum, err)
		}
		if !wReopen.Entries[0].Spent || wReopen.Entries[0].Pending {
			t.Fatalf("wallet voucher #0 not marked Spent after recovery: %+v", wReopen.Entries[0])
		}
		if len(jReopen.ConfirmedEntries()) != 1 {
			t.Fatalf("expected 1 CONFIRMED journal entry, got %d", len(jReopen.ConfirmedEntries()))
		}
	})

	t.Run("FinalWalletSaveFailAfterJournalConfirmedPreventsReuseOnRestart", func(t *testing.T) {
		tmpDir := t.TempDir()
		walletPath := filepath.Join(tmpDir, "wallet.json")
		journalPath := filepath.Join(tmpDir, "journal.json")
		svc, _, vouchers, bundle, bundle2, _, _, _, _ := setupSchemeAClusterWithExtraRoute(t, denom, price, maxBytes, 5*time.Minute, 6)
		wallet := &blindvoucher.Wallet{EscrowPub: append([]byte(nil), svc.EscrowPub()...), Entries: vouchers}
		if err := blindvoucher.SaveWalletJSON(walletPath, wallet); err != nil {
			t.Fatal(err)
		}

		// Allow 1st wallet write (Pending=true), FAIL 2nd wallet write (Spent=true after Journal CONFIRMED)!
		var wWrites atomic.Int64
		restore := blindvoucher.SetPersistHook(func(path string) error {
			if path == walletPath && wWrites.Add(1) == 2 {
				return os.ErrPermission
			}
			return nil
		})
		_, dialErr := DialOnionCircuitWithMeter(dialUDPFrame(t, bundle.Hops[0].Addr), bundle, DefaultCellSize, nil, &MeterConfig{
			RequireEscrowBacked: true,
			EscrowPub:           svc.EscrowPub(),
			Vouchers:            wallet.Entries,
			WalletPath:          walletPath,
			WalletRef:           wallet,
			JournalPath:         journalPath,
			MaxBytes:            maxBytes,
			PricePerByte:        price,
			GrantTTL:            5 * time.Minute,
		})
		restore()
		if dialErr == nil {
			t.Fatal("expected Dial to fail when final Wallet Spent=true save fails")
		}
		// Journal on disk is CONFIRMED, while wallet.json on disk still says Pending=true, Spent=false.
		jDisk, err := blindvoucher.OpenRedemptionJournal(journalPath)
		if err != nil {
			t.Fatal(err)
		}
		if len(jDisk.ConfirmedEntries()) != 1 || len(jDisk.PendingEntries()) != 0 {
			t.Fatalf("expected 1 CONFIRMED / 0 PENDING in journal, got %d / %d",
				len(jDisk.ConfirmedEntries()), len(jDisk.PendingEntries()))
		}
		wDiskBefore, err := blindvoucher.LoadWalletJSON(walletPath)
		if err != nil {
			t.Fatal(err)
		}
		if wDiskBefore.Entries[0].Spent {
			t.Fatal("expected wallet on disk to be stale (Spent=false) before restart sync")
		}

		// Restart ReconcilePending MUST sync CONFIRMED -> Wallet even with 0 PENDING entries!
		sum, err := jDisk.ReconcilePending(context.Background(), &escrow.LocalRedeemer{Svc: svc}, wDiskBefore, walletPath)
		if err != nil || sum.SyncedConfirmed != 1 {
			t.Fatalf("ReconcilePending CONFIRMED->Wallet sync: sum=%+v err=%v", sum, err)
		}
		wDiskAfter, err := blindvoucher.LoadWalletJSON(walletPath)
		if err != nil {
			t.Fatal(err)
		}
		if !wDiskAfter.Entries[0].Spent || wDiskAfter.Entries[0].Pending {
			t.Fatalf("restarted wallet voucher #0 should be Spent=true Pending=false, got %+v", wDiskAfter.Entries[0])
		}

		// Also verify direct Dial startup (without manual ReconcilePending) refuses to reuse voucher #0!
		// Reset wallet.json entry #0 back to stale (Spent=false, Pending=false) while journal has CONFIRMED.
		wDiskAfter.Entries[0].Spent = false
		wDiskAfter.Entries[0].Pending = false
		if err := blindvoucher.SaveWalletJSON(walletPath, wDiskAfter); err != nil {
			t.Fatal(err)
		}
		wReloaded, err := blindvoucher.LoadWalletJSON(walletPath)
		if err != nil {
			t.Fatal(err)
		}
		// Remaining 5 unspent vouchers (#1..#5) fund a fresh circuit cleanly, while voucher #0 is synced & skipped!
		cc2, err := DialOnionCircuitWithMeter(dialUDPFrame(t, bundle2.Hops[0].Addr), bundle2, DefaultCellSize, nil, &MeterConfig{
			RequireEscrowBacked: true,
			EscrowPub:           svc.EscrowPub(),
			Vouchers:            wReloaded.Entries,
			WalletPath:          walletPath,
			WalletRef:           wReloaded,
			JournalPath:         journalPath,
			MaxBytes:            maxBytes,
			PricePerByte:        price,
			GrantTTL:            5 * time.Minute,
		})
		if err != nil {
			t.Fatalf("restarted Dial with journal->wallet CONFIRMED sync failed: %v", err)
		}
		defer cc2.Close()
		wFinal, err := blindvoucher.LoadWalletJSON(walletPath)
		if err != nil {
			t.Fatal(err)
		}
		for i, e := range wFinal.Entries {
			if !e.Spent || e.Pending {
				t.Fatalf("final wallet entry %d inconsistent: spent=%v pending=%v", i, e.Spent, e.Pending)
			}
		}
		jFinal, err := blindvoucher.OpenRedemptionJournal(journalPath)
		if err != nil {
			t.Fatal(err)
		}
		if len(jFinal.ConfirmedEntries()) != 6 || len(jFinal.PendingEntries()) != 0 {
			t.Fatalf("expected 6 CONFIRMED / 0 PENDING after clean recovery+dial, got %d / %d",
				len(jFinal.ConfirmedEntries()), len(jFinal.PendingEntries()))
		}
		if rep := svc.AuditConservation(); !rep.Conserved || rep.FundedGrants != 6 {
			t.Fatalf("conservation mismatch after recovery+dial: %+v", rep)
		}
	})
}

type spyFrameConn struct {
	inner   FrameConn
	onWrite func(raw []byte)
}

func (s *spyFrameConn) WriteFrame(frame []byte) error {
	if s.onWrite != nil {
		s.onWrite(frame)
	}
	return s.inner.WriteFrame(frame)
}

func (s *spyFrameConn) ReadFrame() ([]byte, error) {
	return s.inner.ReadFrame()
}

func (s *spyFrameConn) SetReadDeadline(t time.Time) error {
	if dl, ok := s.inner.(readDeadliner); ok {
		return dl.SetReadDeadline(t)
	}
	return nil
}

func (s *spyFrameConn) Close() error {
	return s.inner.Close()
}

// TestD4BThreeHopOverFourRenewalsAckConfirmArchiveFailureAndCap verifies D-4B
// end-to-end across a real 3-hop UDP Scheme A circuit:
//  1. Continuous >4 renewals (6 Grant rounds = 5 renewals with MaxRetiringGrants=4)
//     while dropping Grant #1's final closing ACK AND dropping initial CmdMeterAckConfirm
//     frames -> healthy Grants #2..#5 reclaim slots via signed CmdMeterAckConfirm,
//     Grant #1's ACK survives 5 renewals, recovers on Flush, and ALL 6 Grants settle!
//  2. Fallible ArchiveReceipt failure on Sender holds back CmdMeterAckConfirm so
//     Receiver keeps the retired ACK until archiving succeeds and Flush redelivers.
//  3. Hitting MaxRetiringGrants=2 fails closed without evicting any unconfirmed
//     historical ACK or diverging Sender/Receiver, and resumes once flushed!
func TestD4BThreeHopOverFourRenewalsAckConfirmArchiveFailureAndCap(t *testing.T) {
	const denom = 7200 // 2400B @ price 3
	const price = 3
	const maxBytes = 2400

	t.Run("OverFourRenewalsWithDroppedFirstAckAndLostConfirm", func(t *testing.T) {
		// 5 initial + 5 rounds * 2 forward links (hop 2 + hop 1) = 15 vouchers needed; mint 18.
		svc, _, vouchers, bundle, relays, entryEnv, midEnv, exitEnv := setupSchemeACluster(t, denom, price, maxBytes, 5*time.Minute, 18)
		for _, r := range relays {
			r.node.Meter.MaxRetiringGrants = 4
		}

		// Drop Grant #1's CmdMeterAck on Middle->Entry until we release it after 5 renewals!
		var firstGrantHash atomic.Value // string
		var releaseFirstAck atomic.Bool
		var droppedConfirm atomic.Int64
		var droppedFirstAck atomic.Int64

		midEnv.node.WireDropHook = func(_ string, cmd byte, raw []byte) bool {
			if cmd == CmdMeterAck && !releaseFirstAck.Load() {
				if gh, ok := firstGrantHash.Load().(string); ok && gh != "" && bytes.Contains(raw, []byte(gh)) {
					droppedFirstAck.Add(1)
					return true
				}
			}
			return false
		}
		// Drop the first 2 CmdMeterAckConfirm frames sent by Entry -> proves lost
		// confirm is recovered via Flush + idempotent Sender re-confirmation!
		entryEnv.node.WireDropHook = func(_ string, cmd byte, _ []byte) bool {
			if cmd == CmdMeterAckConfirm && droppedConfirm.Add(1) <= 2 {
				return true
			}
			return false
		}

		cc, err := DialOnionCircuitWithMeter(dialUDPFrame(t, bundle.Hops[0].Addr), bundle, DefaultCellSize, nil, &MeterConfig{
			RequireEscrowBacked:  true,
			EscrowPub:            svc.EscrowPub(),
			Vouchers:             vouchers[:5],
			AutoRenew:            false,
			MaxBytes:             maxBytes,
			PricePerByte:         price,
			GrantTTL:             5 * time.Minute,
			WindowBytes:          12000,
			AckIntervalBytes:     1200,
			MaxRetiringGrants:    4,
			ControlRetryInterval: 35 * time.Millisecond,
			ControlMaxRetries:    12,
		})
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		go func() {
			for {
				if _, rerr := cc.RecvPacket(); rerr != nil {
					return
				}
			}
		}()
		time.Sleep(25 * time.Millisecond)

		// Capture Link 1 FORWARD Grant #1 hash on Entry.
		entryEnv.node.mu.RLock()
		stEntry := entryEnv.node.byUp[cc.CircID]
		entryEnv.node.mu.RUnlock()
		stEntry.meterMu.RLock()
		g1Hash := stEntry.downFwdSend.Grant().GrantHash
		downCID := stEntry.downCircID
		stEntry.meterMu.RUnlock()
		firstGrantHash.Store(g1Hash)

		midEnv.node.mu.RLock()
		stMid := midEnv.node.byUp[downCID]
		midEnv.node.mu.RUnlock()

		// Execute 6 rounds (Grant #1 + 5 explicit renewals = 6 Grants > cap 4!).
		vIdx := 5
		for round := 0; round < 6; round++ {
			if err := cc.SendPacket([]byte{byte('0' + round), '-', 'd', '4', 'b'}); err != nil {
				t.Fatalf("round %d SendPacket: %v", round, err)
			}
			select {
			case <-exitEnv.exitQ:
			case <-time.After(3 * time.Second):
				t.Fatalf("round %d timeout at exit", round)
			}
			time.Sleep(40 * time.Millisecond)
			if round < 5 {
				// Renew hop 2 FORWARD then hop 1 FORWARD (matching AutoRenew order).
				if _, err := cc.RenewLinkGrant(2, onionmeter.DirectionForward, vouchers[vIdx]); err != nil {
					t.Fatalf("round %d renew hop 2: %v", round, err)
				}
				vIdx++
				if _, err := cc.RenewLinkGrant(1, onionmeter.DirectionForward, vouchers[vIdx]); err != nil {
					t.Fatalf("round %d renew hop 1: %v", round, err)
				}
				vIdx++
				// Trigger flush so any lost CmdMeterAckConfirm for rounds #2..#5 is re-confirmed!
				cc.FlushReceipts()
				time.Sleep(60 * time.Millisecond)
			}
		}

		if droppedFirstAck.Load() == 0 {
			t.Fatal("expected Grant #1 CmdMeterAck to be dropped at least once")
		}
		if droppedConfirm.Load() < 2 {
			t.Fatalf("expected >=2 dropped CmdMeterAckConfirm frames, got %d", droppedConfirm.Load())
		}

		// After 5 renewals (> cap 4!), Grant #1 MUST STILL be retained on Middle & Entry!
		stMid.meterMu.RLock()
		midRetiredBefore := stMid.upFwdRecv.RetiredAckCount()
		stMid.meterMu.RUnlock()
		if midRetiredBefore < 1 {
			t.Fatalf("Middle evicted Grant #1 before confirmation! retired=%d", midRetiredBefore)
		}

		// Now allow Grant #1's ACK through and flush -> Entry archives & confirms, Middle deletes!
		releaseFirstAck.Store(true)
		cc.FlushReceipts()
		time.Sleep(150 * time.Millisecond)
		cc.FlushReceipts()
		time.Sleep(100 * time.Millisecond)

		stMid.meterMu.RLock()
		midRetiredAfter := stMid.upFwdRecv.RetiredAckCount()
		stMid.meterMu.RUnlock()
		if midRetiredAfter != 0 {
			t.Fatalf("Middle still holds %d retired ACKs after flush+confirm recovery, want 0", midRetiredAfter)
		}
		stEntry.meterMu.RLock()
		entryUnconfAfter := stEntry.downFwdSend.UnconfirmedRetiringCount()
		stEntry.meterMu.RUnlock()
		if entryUnconfAfter != 0 {
			t.Fatalf("Entry still holds %d unconfirmed retiring slots after recovery, want 0", entryUnconfAfter)
		}

		_ = cc.Close()
		time.Sleep(100 * time.Millisecond)

		// Settle ALL relay receipts on Escrow -> ALL 6 Grants on Entry->Middle and Middle->Exit MUST settle!
		now := time.Now().UTC()
		var entrySettledBytes, midSettledBytes uint64
		for _, rcpt := range entryEnv.node.Receipts() {
			if rcpt.Direction == onionmeter.DirectionForward {
				res, err := svc.SettleReceipt(rcpt, now)
				if err != nil {
					t.Fatalf("SettleReceipt entry (%s): %v", rcpt.GrantHash[:8], err)
				}
				entrySettledBytes += res.DeltaBytes
			}
		}
		for _, rcpt := range midEnv.node.Receipts() {
			if rcpt.Direction == onionmeter.DirectionForward {
				res, err := svc.SettleReceipt(rcpt, now)
				if err != nil {
					t.Fatalf("SettleReceipt mid (%s): %v", rcpt.GrantHash[:8], err)
				}
				midSettledBytes += res.DeltaBytes
			}
		}
		if entrySettledBytes != 6*1200 || midSettledBytes != 6*1200 {
			t.Fatalf("settled forward bytes mismatch: entry=%d mid=%d, want 7200 each (all 6 Grants!)",
				entrySettledBytes, midSettledBytes)
		}
		if rep := svc.AuditConservation(); !rep.Conserved {
			t.Fatalf("conservation violated: %+v", rep)
		}
	})

	t.Run("ArchiveFailureHoldsConfirmAndRecoversOnFlush", func(t *testing.T) {
		svc, _, vouchers, bundle, _, entryEnv, midEnv, exitEnv := setupSchemeACluster(t, denom, price, maxBytes, 5*time.Minute, 8)
		var archiveFail atomic.Bool
		archiveFail.Store(true)
		entryEnv.node.Meter.ArchiveReceipt = func(_ *onionmeter.LinkReceipt) error {
			if archiveFail.Load() {
				return os.ErrPermission
			}
			return nil
		}

		cc, err := DialOnionCircuitWithMeter(dialUDPFrame(t, bundle.Hops[0].Addr), bundle, DefaultCellSize, nil, &MeterConfig{
			RequireEscrowBacked: true,
			EscrowPub:           svc.EscrowPub(),
			Vouchers:            vouchers[:5],
			MaxBytes:            maxBytes,
			PricePerByte:        price,
			GrantTTL:            5 * time.Minute,
			WindowBytes:         12000,
			AckIntervalBytes:    1200,
		})
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer cc.Close()
		go func() {
			for {
				if _, rerr := cc.RecvPacket(); rerr != nil {
					return
				}
			}
		}()
		time.Sleep(25 * time.Millisecond)

		entryEnv.node.mu.RLock()
		downCID := entryEnv.node.byUp[cc.CircID].downCircID
		entryEnv.node.mu.RUnlock()
		midEnv.node.mu.RLock()
		stMid := midEnv.node.byUp[downCID]
		midEnv.node.mu.RUnlock()

		// Send 1 packet on Grant #1, then renew hop 1 FORWARD to Grant #2 while Entry ArchiveReceipt FAILS!
		if err := cc.SendPacket([]byte("archive-fail-test")); err != nil {
			t.Fatal(err)
		}
		select {
		case <-exitEnv.exitQ:
		case <-time.After(2 * time.Second):
			t.Fatal("timeout at exit")
		}
		time.Sleep(40 * time.Millisecond)
		if _, err := cc.RenewLinkGrant(1, onionmeter.DirectionForward, vouchers[5]); err != nil {
			t.Fatalf("renew hop 1: %v", err)
		}
		time.Sleep(80 * time.Millisecond)

		// Because Entry's ArchiveReceipt FAILED, Entry MUST NOT have sent CmdMeterAckConfirm
		// and Middle MUST STILL retain Grant #1 in retiredAcks!
		stMid.meterMu.RLock()
		retWhileFailing := stMid.upFwdRecv.RetiredAckCount()
		stMid.meterMu.RUnlock()
		if retWhileFailing != 1 {
			t.Fatalf("Middle deleted retired ACK despite Sender ArchiveReceipt failure! retired=%d, want 1", retWhileFailing)
		}

		// Now let ArchiveReceipt succeed and Flush -> Middle resends ACK -> Entry archives & confirms -> Middle deletes!
		archiveFail.Store(false)
		cc.FlushReceipts()
		time.Sleep(150 * time.Millisecond)

		stMid.meterMu.RLock()
		retAfterRecover := stMid.upFwdRecv.RetiredAckCount()
		stMid.meterMu.RUnlock()
		if retAfterRecover != 0 {
			t.Fatalf("Middle still has %d retired ACKs after ArchiveReceipt recovered + flush, want 0", retAfterRecover)
		}
	})

	t.Run("HittingSafetyCapFailsClosedWithoutEvictionAndRecovers", func(t *testing.T) {
		const capMaxBytes = 4800 // 4 frames per Grant so Link 2 doesn't exhaust before testing Link 1 cap
		const capDenom = capMaxBytes * price
		svc, _, vouchers, bundle, relays, entryEnv, midEnv, exitEnv := setupSchemeACluster(t, capDenom, price, capMaxBytes, 5*time.Minute, 12)
		var blockMidAck atomic.Bool
		blockMidAck.Store(true)
		for _, r := range relays {
			r.node.Meter.MaxRetiringGrants = 2
			r.node.Meter.ControlRetryInterval = 25 * time.Millisecond
			r.node.Meter.ControlMaxRetries = 3
		}
		midEnv.node.WireDropHook = func(_ string, cmd byte, _ []byte) bool {
			return blockMidAck.Load() && cmd == CmdMeterAck
		}

		cc, err := DialOnionCircuitWithMeter(dialUDPFrame(t, bundle.Hops[0].Addr), bundle, DefaultCellSize, nil, &MeterConfig{
			RequireEscrowBacked:  true,
			EscrowPub:            svc.EscrowPub(),
			Vouchers:             vouchers[:5],
			MaxBytes:             capMaxBytes,
			PricePerByte:         price,
			GrantTTL:             5 * time.Minute,
			WindowBytes:          12000,
			AckIntervalBytes:     1200,
			MaxRetiringGrants:    2,
			ControlRetryInterval: 25 * time.Millisecond,
			ControlMaxRetries:    3,
		})
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer cc.Close()
		go func() {
			for {
				if _, rerr := cc.RecvPacket(); rerr != nil {
					return
				}
			}
		}()
		time.Sleep(25 * time.Millisecond)

		entryEnv.node.mu.RLock()
		stEntry := entryEnv.node.byUp[cc.CircID]
		downCID := stEntry.downCircID
		entryEnv.node.mu.RUnlock()
		midEnv.node.mu.RLock()
		stMid := midEnv.node.byUp[downCID]
		midEnv.node.mu.RUnlock()

		// Fill both unconfirmed retiring slots on Link 1 FORWARD (G1 -> G2 -> G3) while Middle's ACKs are blocked!
		for i := 0; i < 2; i++ {
			if err := cc.SendPacket([]byte("fill-cap")); err != nil {
				t.Fatalf("SendPacket %d: %v", i, err)
			}
			select {
			case <-exitEnv.exitQ:
			case <-time.After(2 * time.Second):
				t.Fatalf("timeout at exit %d", i)
			}
			time.Sleep(30 * time.Millisecond)
			if _, err := cc.RenewLinkGrant(1, onionmeter.DirectionForward, vouchers[5+i]); err != nil {
				t.Fatalf("renew %d failed before cap: %v", i, err)
			}
		}
		// Send 1 packet on active G3 so G3 also has non-zero traffic.
		if err := cc.SendPacket([]byte("active-g3")); err != nil {
			t.Fatal(err)
		}
		select {
		case <-exitEnv.exitQ:
		case <-time.After(2 * time.Second):
			t.Fatal("timeout at exit g3")
		}
		time.Sleep(30 * time.Millisecond)

		stEntry.meterMu.RLock()
		g3HashEntry := stEntry.downFwdSend.Grant().GrantHash
		stEntry.meterMu.RUnlock()
		stMid.meterMu.RLock()
		g3HashMid := stMid.upFwdRecv.Grant().GrantHash
		stMid.meterMu.RUnlock()
		if g3HashEntry != g3HashMid {
			t.Fatalf("grant mismatch before cap hit: entry=%s mid=%s", g3HashEntry, g3HashMid)
		}

		// Next renewal (G3 -> G4) MUST FAIL CLOSED (cap=2 full!) without evicting G1 or G2!
		if _, err := cc.RenewLinkGrant(1, onionmeter.DirectionForward, vouchers[7]); err == nil {
			t.Fatal("expected RenewLinkGrant to fail closed when MaxRetiringGrants=2 is full")
		}
		// Neither Entry nor Middle switched, AND Middle still holds BOTH G1 & G2 + active G3 = 3 ACKs!
		stEntry.meterMu.RLock()
		afterEntry := stEntry.downFwdSend.Grant().GrantHash
		stEntry.meterMu.RUnlock()
		stMid.meterMu.RLock()
		afterMid := stMid.upFwdRecv.Grant().GrantHash
		flushedAtCap, _ := stMid.upFwdRecv.FlushAllAcks()
		stMid.meterMu.RUnlock()
		if afterEntry != g3HashEntry || afterMid != g3HashMid {
			t.Fatalf("fail-closed cap hit mutated active grants: entry=%s mid=%s want %s", afterEntry, afterMid, g3HashEntry)
		}
		if len(flushedAtCap) != 3 {
			t.Fatalf("Middle evicted historical ACK at cap! FlushAllAcks=%d, want 3 (G1, G2, G3)", len(flushedAtCap))
		}

		// Unblock Middle ACKs & flush -> clears backlog -> renewing to G4 now SUCCEEDS!
		blockMidAck.Store(false)
		cc.FlushReceipts()
		time.Sleep(150 * time.Millisecond)
		if _, err := cc.RenewLinkGrant(1, onionmeter.DirectionForward, vouchers[8]); err != nil {
			t.Fatalf("RenewLinkGrant after clearing unconfirmed backlog failed: %v", err)
		}
	})
}

// TestD2D3RegressionAuthFailReplayOverQuotaZeroBillingAndDupInstallAck verifies
// D-2 & D-3 regression invariants:
//  1. Corrupted AEAD cell -> DroppedAuth++, ZERO billed bytes on Receiver.
//  2. Replayed CmdData cell -> DroppedAuth++, ZERO double-billed bytes on Receiver.
//  3. Over-quota CmdData cell -> GrantExhaustedDropped++, ZERO over-cap billed bytes.
//  4. Duplicate CmdGrantInstallAck frames -> idempotent with zero auth errors.
func TestD2D3RegressionAuthFailReplayOverQuotaZeroBillingAndDupInstallAck(t *testing.T) {
	const denom = 7200
	const price = 3
	const maxBytes = 2400 // 2 x 1200B frames

	svc, _, vouchers, bundle, _, entryEnv, _, exitEnv := setupSchemeACluster(t, denom, price, maxBytes, 5*time.Minute, 5)
	fconn := newFaultyFrameConn(dialUDPFrame(t, bundle.Hops[0].Addr))
	// Duplicate CmdGrantInstallAck during Dial to verify strict idempotency.
	fconn.dupRead[CmdGrantInstallAck] = 2

	cc, err := DialOnionCircuitWithMeter(fconn, bundle, DefaultCellSize, nil, &MeterConfig{
		RequireEscrowBacked: true,
		EscrowPub:           svc.EscrowPub(),
		Vouchers:            vouchers,
		MaxBytes:            maxBytes,
		PricePerByte:        price,
		GrantTTL:            5 * time.Minute,
		WindowBytes:         12000,
		AckIntervalBytes:    1200,
	})
	if err != nil {
		t.Fatalf("dial with duplicate CmdGrantInstallAck failed: %v", err)
	}
	defer cc.Close()
	if fconn.DupReads.Load() == 0 {
		t.Fatal("expected duplicate CmdGrantInstallAck delivery during Dial")
	}

	entryEnv.node.mu.RLock()
	stEntry := entryEnv.node.byUp[cc.CircID]
	entryEnv.node.mu.RUnlock()

	// 1. Send tampered AEAD CmdData cell -> DroppedAuth++, Receiver recvBytes == 0!
	seq1 := cc.fwdSeq.Add(1)
	validCell, err := WrapForwardOnion(cc.CircID, cc.Keys, [NumHops]uint64{seq1, seq1, seq1}, []byte("valid-1"), DefaultCellSize)
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), validCell...)
	tampered[len(tampered)-1] ^= 0xff
	if err := cc.writeFrame(tampered); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	stEntry.meterMu.RLock()
	recvAfterTamper, _, _ := stEntry.upFwdRecv.Progress()
	stEntry.meterMu.RUnlock()
	if recvAfterTamper != 0 || entryEnv.node.Stats.DroppedAuth.Load() < 1 {
		t.Fatalf("tampered AEAD cell billed bytes=%d droppedAuth=%d, want 0 / >=1",
			recvAfterTamper, entryEnv.node.Stats.DroppedAuth.Load())
	}

	// 2. Send validCell ONCE (1200B billed), then REPLAY exact same validCell TWICE -> still 1200B billed!
	if err := cc.writeFrame(validCell); err != nil {
		t.Fatal(err)
	}
	select {
	case <-exitEnv.exitQ:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for validCell at exit")
	}
	authBeforeReplay := entryEnv.node.Stats.DroppedAuth.Load()
	_ = cc.writeFrame(validCell)
	_ = cc.writeFrame(validCell)
	time.Sleep(80 * time.Millisecond)
	stEntry.meterMu.RLock()
	recvAfterReplay, _, _ := stEntry.upFwdRecv.Progress()
	stEntry.meterMu.RUnlock()
	if recvAfterReplay != 1200 || entryEnv.node.Stats.DroppedAuth.Load() < authBeforeReplay+2 {
		t.Fatalf("replayed cells billed bytes=%d droppedAuth=%d (before=%d), want 1200 / +2",
			recvAfterReplay, entryEnv.node.Stats.DroppedAuth.Load(), authBeforeReplay)
	}

	// 3. Send 2nd valid cell (reaches 2400B cap), then 3rd over-quota valid cell -> still 2400B billed!
	seq2 := cc.fwdSeq.Add(1)
	cell2, _ := WrapForwardOnion(cc.CircID, cc.Keys, [NumHops]uint64{seq2, seq2, seq2}, []byte("valid-2"), DefaultCellSize)
	_ = cc.writeFrame(cell2)
	select {
	case <-exitEnv.exitQ:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for cell2 at exit")
	}
	seq3 := cc.fwdSeq.Add(1)
	cell3, _ := WrapForwardOnion(cc.CircID, cc.Keys, [NumHops]uint64{seq3, seq3, seq3}, []byte("over-quota-3"), DefaultCellSize)
	_ = cc.writeFrame(cell3)
	select {
	case leaked := <-exitEnv.exitQ:
		t.Fatalf("over-quota cell3 forwarded to exit: %q", string(leaked.msg))
	case <-time.After(180 * time.Millisecond):
	}
	stEntry.meterMu.RLock()
	recvFinal, _, _ := stEntry.upFwdRecv.Progress()
	stEntry.meterMu.RUnlock()
	if recvFinal != 2400 || entryEnv.node.Stats.GrantExhaustedDropped.Load() < 1 {
		t.Fatalf("over-quota cell billed bytes=%d grantDropped=%d, want 2400 / >=1",
			recvFinal, entryEnv.node.Stats.GrantExhaustedDropped.Load())
	}
}

// TestD91BatchWALSyncFailureHoldsAllConfirmsAndHotCacheMissFallback verifies
// D-9.1 end-to-end over a real 3-hop UDP Scheme A circuit:
//  1. Batch WAL Sync failure holds back ALL CmdMeterAckConfirm messages so
//     Middle keeps its retired ACK until WAL Sync succeeds on retry/Flush.
//  2. With a small 2-entry Sender hot dedup cache + on-disk JSONL WAL, losing
//     Grant #1's CmdMeterAckConfirm across 4 further renewals (evicting Grant #1
//     from the memory hot cache) STILL recovers via WAL lookup on Flush!
func TestD91BatchWALSyncFailureHoldsAllConfirmsAndHotCacheMissFallback(t *testing.T) {
	const denom = 7200
	const price = 3
	const maxBytes = 2400

	t.Run("BatchWALSyncFailureHoldsConfirmThenRecovers", func(t *testing.T) {
		walPath := filepath.Join(t.TempDir(), "entry-receipts.wal.jsonl")
		svc, _, vouchers, bundle, _, entryEnv, midEnv, exitEnv := setupSchemeACluster(t, denom, price, maxBytes, 5*time.Minute, 8)
		entryEnv.node.Meter.ReceiptWALPath = walPath
		entryEnv.node.Meter.ReceiptBatchSize = 4
		entryEnv.node.Meter.ReceiptFlushInterval = 25 * time.Millisecond

		var failWAL atomic.Bool
		failWAL.Store(true)
		restore := onionmeter.SetWALPersistHook(func(stage, path string) error {
			if stage == "before_sync" && path == walPath && failWAL.Load() {
				return os.ErrPermission
			}
			return nil
		})
		defer restore()

		cc, err := DialOnionCircuitWithMeter(dialUDPFrame(t, bundle.Hops[0].Addr), bundle, DefaultCellSize, nil, &MeterConfig{
			RequireEscrowBacked: true,
			EscrowPub:           svc.EscrowPub(),
			Vouchers:            vouchers[:5],
			MaxBytes:            maxBytes,
			PricePerByte:        price,
			GrantTTL:            5 * time.Minute,
			WindowBytes:         12000,
			AckIntervalBytes:    1200,
		})
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer cc.Close()
		go func() {
			for {
				if _, rerr := cc.RecvPacket(); rerr != nil {
					return
				}
			}
		}()
		time.Sleep(25 * time.Millisecond)

		entryEnv.node.mu.RLock()
		downCID := entryEnv.node.byUp[cc.CircID].downCircID
		entryEnv.node.mu.RUnlock()
		midEnv.node.mu.RLock()
		stMid := midEnv.node.byUp[downCID]
		midEnv.node.mu.RUnlock()

		// Send 1 packet on Grant #1, renew Link 1 FORWARD -> Entry receives closing ACK,
		// but WAL Sync FAILS -> Entry MUST NOT send CmdMeterAckConfirm!
		if err := cc.SendPacket([]byte("wal-sync-fail")); err != nil {
			t.Fatal(err)
		}
		select {
		case <-exitEnv.exitQ:
		case <-time.After(2 * time.Second):
			t.Fatal("timeout at exit")
		}
		time.Sleep(40 * time.Millisecond)
		if _, err := cc.RenewLinkGrant(1, onionmeter.DirectionForward, vouchers[5]); err != nil {
			t.Fatalf("renew hop 1: %v", err)
		}
		time.Sleep(100 * time.Millisecond)

		stMid.meterMu.RLock()
		midRetFailing := stMid.upFwdRecv.RetiredAckCount()
		stMid.meterMu.RUnlock()
		if midRetFailing != 1 {
			t.Fatalf("Middle deleted retired ACK despite Entry WAL Sync failure! retired=%d, want 1", midRetFailing)
		}

		// Allow WAL Sync to succeed and Flush -> batch syncs to disk, Entry sends confirm, Middle deletes!
		failWAL.Store(false)
		cc.FlushReceipts()
		time.Sleep(180 * time.Millisecond)

		stMid.meterMu.RLock()
		midRetRecovered := stMid.upFwdRecv.RetiredAckCount()
		stMid.meterMu.RUnlock()
		if midRetRecovered != 0 {
			t.Fatalf("Middle still holds %d retired ACKs after WAL Sync recovered + Flush, want 0", midRetRecovered)
		}
		// Verify receipt is durably on disk in JSONL WAL!
		reopenedWAL, err := onionmeter.OpenReceiptWAL(walPath)
		if err != nil {
			t.Fatalf("OpenReceiptWAL: %v", err)
		}
		defer reopenedWAL.Close()
		if reopenedWAL.EntryCount() < 1 {
			t.Fatalf("expected >=1 durable receipt in WAL, got %d", reopenedWAL.EntryCount())
		}
	})

	t.Run("SmallHotCacheEvictionFallsBackToWALForLostConfirm", func(t *testing.T) {
		walPath := filepath.Join(t.TempDir(), "entry-hotmiss.wal.jsonl")
		svc, _, vouchers, bundle, _, entryEnv, midEnv, exitEnv := setupSchemeACluster(t, denom, price, maxBytes, 5*time.Minute, 16)
		entryEnv.node.Meter.ReceiptWALPath = walPath
		entryEnv.node.Meter.ReceiptBatchSize = 2
		entryEnv.node.Meter.ReceiptFlushInterval = 25 * time.Millisecond
		entryEnv.node.Meter.HotDedupCacheSize = 2 // tiny hot cache -> Grant #1 evicted after Grants #2..#4!

		var firstGrantHash atomic.Value
		var releaseG1Confirm atomic.Bool
		var droppedG1Confirm atomic.Int64
		entryEnv.node.WireDropHook = func(_ string, cmd byte, raw []byte) bool {
			if cmd == CmdMeterAckConfirm && !releaseG1Confirm.Load() {
				if gh, ok := firstGrantHash.Load().(string); ok && gh != "" {
					// Check raw binary grantHash bytes inside CmdMeterAckConfirm payload!
					if _, _, pl, err := DecodeControlCell(raw); err == nil && len(pl) == meterAckConfirmSize {
						if ghHex := hexEncode32(pl[2:34]); ghHex == gh {
							droppedG1Confirm.Add(1)
							return true
						}
					}
				}
			}
			return false
		}

		cc, err := DialOnionCircuitWithMeter(dialUDPFrame(t, bundle.Hops[0].Addr), bundle, DefaultCellSize, nil, &MeterConfig{
			RequireEscrowBacked: true,
			EscrowPub:           svc.EscrowPub(),
			Vouchers:            vouchers[:5],
			MaxBytes:            maxBytes,
			PricePerByte:        price,
			GrantTTL:            5 * time.Minute,
			WindowBytes:         12000,
			AckIntervalBytes:    1200,
		})
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		go func() {
			for {
				if _, rerr := cc.RecvPacket(); rerr != nil {
					return
				}
			}
		}()
		time.Sleep(25 * time.Millisecond)

		entryEnv.node.mu.RLock()
		stEntry := entryEnv.node.byUp[cc.CircID]
		entryEnv.node.mu.RUnlock()
		stEntry.meterMu.RLock()
		g1Hash := stEntry.downFwdSend.Grant().GrantHash
		downCID := stEntry.downCircID
		stEntry.meterMu.RUnlock()
		firstGrantHash.Store(g1Hash)

		midEnv.node.mu.RLock()
		stMid := midEnv.node.byUp[downCID]
		midEnv.node.mu.RUnlock()

		// Run 5 rounds (Grants #1..#5): Grant #1's CmdMeterAckConfirm is dropped, while
		// Grants #2..#4 are confirmed & archived — evicting Grant #1 out of the 2-entry hot cache!
		vIdx := 5
		for round := 0; round < 5; round++ {
			if err := cc.SendPacket([]byte{byte('A' + round), '-', 'w', 'a', 'l'}); err != nil {
				t.Fatalf("round %d SendPacket: %v", round, err)
			}
			select {
			case <-exitEnv.exitQ:
			case <-time.After(3 * time.Second):
				t.Fatalf("round %d timeout at exit", round)
			}
			time.Sleep(45 * time.Millisecond)
			if round < 4 {
				if _, err := cc.RenewLinkGrant(2, onionmeter.DirectionForward, vouchers[vIdx]); err != nil {
					t.Fatalf("round %d renew hop 2: %v", round, err)
				}
				vIdx++
				if _, err := cc.RenewLinkGrant(1, onionmeter.DirectionForward, vouchers[vIdx]); err != nil {
					t.Fatalf("round %d renew hop 1: %v", round, err)
				}
				vIdx++
				time.Sleep(60 * time.Millisecond)
			}
		}

		if droppedG1Confirm.Load() == 0 {
			t.Fatal("expected Grant #1 CmdMeterAckConfirm to be dropped")
		}
		// Middle STILL retains Grant #1 because its CmdMeterAckConfirm was dropped!
		stMid.meterMu.RLock()
		midRetBefore := stMid.upFwdRecv.RetiredAckCount()
		stMid.meterMu.RUnlock()
		if midRetBefore < 1 {
			t.Fatalf("Middle deleted Grant #1 despite dropped confirm: retired=%d", midRetBefore)
		}

		// Now release Grant #1 confirm and Flush -> Middle resends Grant #1 ACK ->
		// Entry misses 2-entry hot cache -> falls back to JSONL WAL -> re-emits confirm -> Middle deletes!
		releaseG1Confirm.Store(true)
		cc.FlushReceipts()
		time.Sleep(180 * time.Millisecond)

		stMid.meterMu.RLock()
		midRetAfter := stMid.upFwdRecv.RetiredAckCount()
		stMid.meterMu.RUnlock()
		if midRetAfter != 0 {
			t.Fatalf("Middle still holds %d retired ACKs after WAL-fallback re-confirm, want 0", midRetAfter)
		}
		_ = cc.Close()
		time.Sleep(80 * time.Millisecond)

		// Verify WAL on disk holds all 5 Grants and all settle cleanly on Escrow!
		reopenedWAL, err := onionmeter.OpenReceiptWAL(walPath)
		if err != nil {
			t.Fatal(err)
		}
		defer reopenedWAL.Close()
		walRcpts, err := reopenedWAL.AllReceipts()
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		var walFwdBytes uint64
		for _, r := range walRcpts {
			if r.Direction == onionmeter.DirectionForward {
				res, err := svc.SettleReceipt(r, now)
				if err != nil {
					t.Fatalf("SettleReceipt from WAL (%s): %v", r.GrantHash[:8], err)
				}
				walFwdBytes += res.DeltaBytes
			}
		}
		if walFwdBytes != 5*1200 {
			t.Fatalf("settled forward bytes from WAL=%d, want 6000 (all 5 Grants)", walFwdBytes)
		}
	})
}

func hexEncode32(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&0x0f]
	}
	return string(out)
}
