package onioncircuit

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"net"
	"sync"
	"testing"
	"time"

	"dvpn-sim/internal/padding"
	"dvpn-sim/internal/privroute"
	"dvpn-sim/internal/threshold"
	"dvpn-sim/internal/torpath"
)

func genX25519Key(t *testing.T) (pub, priv []byte) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().Bytes(), k.Bytes()
}

type testRelayEnv struct {
	label string
	pub   []byte
	priv  []byte
	node  *RelayNode
	exitQ chan struct {
		cid CircID
		msg []byte
	}
}

func setupThreeHopTestNet(t *testing.T, observer WireObserver) (*threshold.DKGResult, *privroute.RelayDirectory, *privroute.LocalCommitteeSigner, []*testRelayEnv) {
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

	var relays []*testRelayEnv
	var descs []privroute.RelayDescriptor
	ases := []string{"AS1", "AS2", "AS3"}
	for i := 0; i < 3; i++ {
		pub, priv := genX25519Key(t)
		eq := make(chan struct {
			cid CircID
			msg []byte
		}, 16)
		lbl := "relay-" + string(rune('a'+i))
		rn, err := NewRelayNode(lbl, "127.0.0.1:0", priv, d.PublicView(), func(cid CircID, payload []byte) {
			eq <- struct {
				cid CircID
				msg []byte
			}{cid: cid, msg: append([]byte(nil), payload...)}
		})
		if err != nil {
			t.Fatal(err)
		}
		rn.Observer = observer
		t.Cleanup(func() { _ = rn.Close() })
		relays = append(relays, &testRelayEnv{label: lbl, pub: pub, priv: priv, node: rn, exitQ: eq})
		descs = append(descs, privroute.RelayDescriptor{
			Pub:      pub,
			Addr:     rn.Addr(),
			AS:       ases[i],
			Stake:    2000,
			MaxPaths: 8,
			Status:   torpath.StatusNormal,
		})
	}
	now := time.Now().UTC().Truncate(time.Second)
	dir, _, err := privroute.SignRelayDirectory(context.Background(), suite, d.PublicView(), 1, descs, nil, now, 30*time.Minute, signer)
	if err != nil {
		t.Fatal(err)
	}
	return d, dir, signer, relays
}

func dialUDPFrame(t *testing.T, addr string) *UDPFrameConn {
	t.Helper()
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialUDP("udp", nil, ua)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	return &UDPFrameConn{Conn: c}
}

func TestThreeHopOnionPFSZeroCorrelationAndMultiClient(t *testing.T) {
	var obsMu sync.Mutex
	captured := map[string][][]byte{}
	observer := func(label string, hop uint8, dir string, wire []byte) {
		key := dir + ":" + string(rune('0'+hop))
		obsMu.Lock()
		captured[key] = append(captured[key], append([]byte(nil), wire...))
		obsMu.Unlock()
	}

	d, dir, signer, relays := setupThreeHopTestNet(t, observer)
	suite := threshold.NewSuite()
	now := time.Now().UTC().Truncate(time.Second)

	// Assign 2 concurrent clients through the same 3 relays.
	cPub1, cPriv1 := genX25519Key(t)
	cPub2, cPriv2 := genX25519Key(t)
	envs, _, err := privroute.AssignPrivateRoutes(
		context.Background(), suite, d.PublicView(), dir,
		[][]byte{cPub1, cPub2}, [32]byte{1, 2, 3},
		torpath.SelectionConstraints{MinStake: 1000, ReuseCap: 4},
		now, 10*time.Minute, signer,
	)
	if err != nil {
		t.Fatalf("AssignPrivateRoutes: %v", err)
	}

	openClient := func(pub, priv []byte) *privroute.ClientRouteBundle {
		tag, err := privroute.LookupTag(dir.DKGHash, dir.Epoch, pub)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range envs {
			if e.LookupTag == tag {
				b, err := privroute.OpenRoute(priv, e, suite, d.PublicView(), dir, now)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
		}
		t.Fatal("missing envelope")
		return nil
	}

	b1 := openClient(cPub1, cPriv1)
	b2 := openClient(cPub2, cPriv2)

	// Client 1 uses fixed 1200-byte cells; Client 2 uses probabilistic padding.
	probPolicy, err := padding.New(padding.Config{Mode: padding.Probabilistic})
	if err != nil {
		t.Fatal(err)
	}

	cc1, err := DialOnionCircuit(dialUDPFrame(t, b1.Hops[0].Addr), b1, DefaultCellSize, nil)
	if err != nil {
		t.Fatalf("DialOnionCircuit client 1: %v", err)
	}
	cc1.Observer = observer
	defer cc1.Close()

	cc2, err := DialOnionCircuit(dialUDPFrame(t, b2.Hops[0].Addr), b2, 0, probPolicy)
	if err != nil {
		t.Fatalf("DialOnionCircuit client 2: %v", err)
	}
	defer cc2.Close()

	// Verify PFS: even if two circuits share a relay, their derived HopKeys are distinct.
	if cc1.Keys[0].FwdKey == cc2.Keys[0].FwdKey || cc1.Keys[2].FwdKey == cc2.Keys[2].FwdKey {
		t.Fatal("two circuits derived identical session keys (no PFS)")
	}

	// Find exit relay env for a bundle.
	findExit := func(b *privroute.ClientRouteBundle) *testRelayEnv {
		for _, r := range relays {
			if bytes.Equal(r.pub, b.Hops[2].Pub) {
				return r
			}
		}
		t.Fatal("exit relay not found")
		return nil
	}

	// Send & echo on Client 1 (fixed 1200B).
	msg1 := []byte("GET /secret-p3-fixed HTTP/1.1\r\nHost: dvpn.local\r\n\r\n")
	if err := cc1.SendPacket(msg1); err != nil {
		t.Fatalf("client 1 SendPacket: %v", err)
	}
	exit1 := findExit(b1)
	select {
	case got := <-exit1.exitQ:
		if !bytes.Equal(got.msg, msg1) {
			t.Fatalf("exit1 got %q, want %q", got.msg, msg1)
		}
		reply1 := []byte("HTTP/1.1 200 OK\r\n\r\nP3-FIXED-OK")
		if err := exit1.node.SendReverse(got.cid, reply1, DefaultCellSize); err != nil {
			t.Fatalf("exit1 SendReverse: %v", err)
		}
		back1, err := cc1.RecvPacket()
		if err != nil {
			t.Fatalf("client 1 RecvPacket: %v", err)
		}
		if !bytes.Equal(back1, reply1) {
			t.Fatalf("client 1 got %q, want %q", back1, reply1)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for exit1 forward packet")
	}

	// Send & echo on Client 2 (probabilistic padding).
	msg2 := []byte("hello-probabilistic-onion")
	if err := cc2.SendPacket(msg2); err != nil {
		t.Fatalf("client 2 SendPacket: %v", err)
	}
	exit2 := findExit(b2)
	select {
	case got := <-exit2.exitQ:
		if !bytes.Equal(got.msg, msg2) {
			t.Fatalf("exit2 got %q, want %q", got.msg, msg2)
		}
		reply2 := []byte("prob-reply")
		if err := exit2.node.SendReverse(got.cid, reply2, 512); err != nil {
			t.Fatalf("exit2 SendReverse: %v", err)
		}
		back2, err := cc2.RecvPacket()
		if err != nil {
			t.Fatalf("client 2 RecvPacket: %v", err)
		}
		if !bytes.Equal(back2, reply2) {
			t.Fatalf("client 2 got %q, want %q", back2, reply2)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for exit2 forward packet")
	}

	// Assert ZERO wire-level correlation across Link 0, Link 1, Link 2 on Client 1's packet!
	obsMu.Lock()
	link0 := captured["forward:0"][0] // Client -> Entry (from client observer, hop=0)
	link1 := captured["forward:0"][1] // Entry -> Middle (from entry observer, hop=0)
	link2 := captured["forward:1"][0] // Middle -> Exit (from middle observer, hop=1)
	obsMu.Unlock()

	if len(link0) != DefaultCellSize || len(link1) != DefaultCellSize || len(link2) != DefaultCellSize {
		t.Fatalf("wire sizes differ across hops: L0=%d L1=%d L2=%d", len(link0), len(link1), len(link2))
	}
	if bytes.Equal(link0[1:WireHeaderSize], link1[1:WireHeaderSize]) ||
		bytes.Equal(link1[1:WireHeaderSize], link2[1:WireHeaderSize]) ||
		bytes.Equal(link0[1:WireHeaderSize], link2[1:WireHeaderSize]) {
		t.Fatal("CircID was reused across hops")
	}
	// No plaintext payload on any link.
	for i, w := range [][]byte{link0, link1, link2} {
		if bytes.Contains(w, []byte("secret-p3-fixed")) {
			t.Fatalf("plaintext payload leaked on link %d", i)
		}
	}
	// No 16-byte ciphertext overlap between Link 0, Link 1, and Link 2!
	assertNoOverlap16 := func(name string, a, b []byte) {
		bodyA, bodyB := a[WireHeaderSize:], b[WireHeaderSize:]
		for off := 0; off+16 <= len(bodyA); off += 16 {
			if bytes.Contains(bodyB, bodyA[off:off+16]) {
				t.Fatalf("16-byte ciphertext block matched across %s at offset %d", name, off)
			}
		}
	}
	assertNoOverlap16("L0 vs L1", link0, link1)
	assertNoOverlap16("L1 vs L2", link1, link2)
	assertNoOverlap16("L0 vs L2", link0, link2)

	// Ticket replay protection: re-sending Client 1's exact bundle MUST fail because
	// Entry's TicketReplayGuard already consumed Ticket_0!
	if _, err := DialOnionCircuit(dialUDPFrame(t, b1.Hops[0].Addr), b1, DefaultCellSize, nil); err == nil {
		t.Fatal("replayed HopTicket was accepted on second circuit setup")
	}
}

func TestOnionLayerTamperAndReplayRejected(t *testing.T) {
	// Direct unit test of per-hop tamper detection & anti-replay on Wrap/Peel.
	var keys [NumHops]*HopKeys
	for i := 0; i < NumHops; i++ {
		var hk HopKeys
		_, _ = rand.Read(hk.FwdKey[:])
		_, _ = rand.Read(hk.RevKey[:])
		hk.FwdMask = uint64(i+1) * 0x1122334455667788
		hk.RevMask = uint64(i+4) * 0x8877665544332211
		keys[i] = &hk
	}
	id0, _ := NewCircID()
	id1, _ := NewCircID()
	id2, _ := NewCircID()

	wire0, err := WrapForwardOnion(id0, keys, [3]uint64{1, 1, 1}, []byte("test-data"), DefaultCellSize)
	if err != nil {
		t.Fatal(err)
	}

	// Tamper 1 bit on Link 0 -> Entry rejects immediately.
	bad0 := append([]byte(nil), wire0...)
	bad0[WireHeaderSize+20] ^= 0x01
	if _, _, err := PeelForwardHop(0, keys[0], &ReplayWindow{}, id1, bad0); err == nil {
		t.Fatal("Entry accepted tampered Link 0 cell")
	}

	// Valid Entry peel -> Link 1; replay of exact Link 0 cell rejected.
	r0 := &ReplayWindow{}
	wire1, _, err := PeelForwardHop(0, keys[0], r0, id1, wire0)
	if err != nil {
		t.Fatalf("Entry peel: %v", err)
	}
	if _, _, err := PeelForwardHop(0, keys[0], r0, id1, wire0); err == nil {
		t.Fatal("Entry accepted replayed Link 0 cell")
	}

	// Tamper 1 bit on Link 1 -> Middle rejects immediately (never reaches Exit!).
	bad1 := append([]byte(nil), wire1...)
	bad1[WireHeaderSize+20] ^= 0x80
	if _, _, err := PeelForwardHop(1, keys[1], &ReplayWindow{}, id2, bad1); err == nil {
		t.Fatal("Middle accepted tampered Link 1 cell")
	}

	// Valid Middle -> Exit peel recovers exact payload.
	wire2, _, err := PeelForwardHop(1, keys[1], &ReplayWindow{}, id2, wire1)
	if err != nil {
		t.Fatalf("Middle peel: %v", err)
	}
	_, payload, err := PeelForwardHop(2, keys[2], &ReplayWindow{}, CircID{}, wire2)
	if err != nil {
		t.Fatalf("Exit peel: %v", err)
	}
	if string(payload) != "test-data" {
		t.Fatalf("Exit payload = %q, want test-data", payload)
	}
}

func TestRelayReapsExpiredAndIdleCircuitsAndEnforcesCap(t *testing.T) {
	d, dir, signer, relays := setupThreeHopTestNet(t, nil)
	suite := threshold.NewSuite()
	now := time.Now().UTC().Truncate(time.Second)

	// Configure short idle timeout and tight MaxCircuits=1 on all relays.
	var closedMu sync.Mutex
	closedCount := 0
	for _, r := range relays {
		r.node.IdleTimeout = 2 * time.Minute
		r.node.MaxCircuits = 1
		r.node.OnCircuitClosed = func(_ CircID) {
			closedMu.Lock()
			closedCount++
			closedMu.Unlock()
		}
	}

	cPub1, cPriv1 := genX25519Key(t)
	cPub2, cPriv2 := genX25519Key(t)
	envs, _, err := privroute.AssignPrivateRoutes(
		context.Background(), suite, d.PublicView(), dir,
		[][]byte{cPub1, cPub2}, [32]byte{11, 22, 33},
		torpath.SelectionConstraints{MinStake: 1000, ReuseCap: 4},
		now, 5*time.Minute, signer,
	)
	if err != nil {
		t.Fatal(err)
	}
	openFor := func(pub, priv []byte) *privroute.ClientRouteBundle {
		tag, _ := privroute.LookupTag(dir.DKGHash, dir.Epoch, pub)
		for _, e := range envs {
			if e.LookupTag == tag {
				b, err := privroute.OpenRoute(priv, e, suite, d.PublicView(), dir, now)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
		}
		t.Fatal("missing envelope")
		return nil
	}
	b1 := openFor(cPub1, cPriv1)
	b2 := openFor(cPub2, cPriv2)

	// 1. Client 1 opens circuit (consumes the 1 slot on each relay).
	cc1, err := DialOnionCircuit(dialUDPFrame(t, b1.Hops[0].Addr), b1, DefaultCellSize, nil)
	if err != nil {
		t.Fatalf("client 1 dial: %v", err)
	}
	// Simulate client crash: close socket WITHOUT sending CmdDestroy.
	_ = cc1.Conn.Close()

	for _, r := range relays {
		if got := r.node.ActiveCircuits(); got != 1 {
			t.Fatalf("%s active circuits=%d, want 1", r.label, got)
		}
	}

	// 2. Client 2 MUST be rejected while MaxCircuits=1 is full and Client 1 is not yet expired/idle.
	c2Conn := dialUDPFrame(t, b2.Hops[0].Addr)
	_ = c2Conn.Conn.SetDeadline(time.Now().Add(400 * time.Millisecond))
	if _, err := DialOnionCircuit(c2Conn, b2, DefaultCellSize, nil); err == nil {
		t.Fatal("relay accepted 2nd circuit despite MaxCircuits=1")
	}
	_ = c2Conn.Close()

	// 3. Advancing time past IdleTimeout (3 minutes) MUST reap the abandoned circuit from both byUp and byDown.
	futureIdle := time.Now().UTC().Add(3 * time.Minute)
	for _, r := range relays {
		reaped := r.node.ReapExpired(futureIdle)
		if reaped != 1 {
			t.Fatalf("%s ReapExpired(idle) = %d, want 1", r.label, reaped)
		}
		if got := r.node.ActiveCircuits(); got != 0 {
			t.Fatalf("%s active circuits after reap=%d, want 0", r.label, got)
		}
		r.node.mu.RLock()
		downLeft := len(r.node.byDown)
		r.node.mu.RUnlock()
		if downLeft != 0 {
			t.Fatalf("%s leaked %d entries in byDown after reap", r.label, downLeft)
		}
	}
	closedMu.Lock()
	gotClosed := closedCount
	closedMu.Unlock()
	if gotClosed != 3 {
		t.Fatalf("OnCircuitClosed called %d times, want 3", gotClosed)
	}

	// 4. After reaping, Client 2 can now succeed!
	cc2, err := DialOnionCircuit(dialUDPFrame(t, b2.Hops[0].Addr), b2, DefaultCellSize, nil)
	if err != nil {
		t.Fatalf("client 2 dial after reap: %v", err)
	}
	_ = cc2.Conn.Close()

	// 5. Advancing past Ticket ExpiresAt (10 minutes) with IdleTimeout disabled MUST still reap by ticket expiry.
	futureExp := now.Add(10 * time.Minute)
	for _, r := range relays {
		r.node.IdleTimeout = 0
		if reaped := r.node.ReapExpired(futureExp); reaped != 1 {
			t.Fatalf("%s ReapExpired(expiry) = %d, want 1", r.label, reaped)
		}
		if got := r.node.ActiveCircuits(); got != 0 {
			t.Fatalf("%s active circuits after expiry reap=%d, want 0", r.label, got)
		}
	}
}
