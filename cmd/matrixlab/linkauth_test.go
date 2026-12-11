package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"net"
	"testing"

	"dvpn-sim/internal/frame"
	"dvpn-sim/internal/handshake"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/matrix"
)

type testNode struct {
	key *ecdh.PrivateKey
	pub []byte
}

func newTestNode(t *testing.T) testNode {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testNode{key: k, pub: k.PublicKey().Bytes()}
}

type testRelay struct {
	rs       *relaySession
	receipt  linkmeter.Key // this relay's receipt key
	upstream linkmeter.Key // previous hop's receipt key
	downstrm linkmeter.Key // next hop's receipt key (zero at the exit)
}

func newTestRelaySession(t *testing.T, position int, own testNode, prevPub, nextPub, exitPriv []byte) *testRelay {
	t.Helper()
	receipt, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	upstream, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	downstream, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return newTestRelaySessionKeys(t, position, own, prevPub, nextPub, exitPriv, receipt, upstream, downstream)
}

func newTestRelaySessionKeys(t *testing.T, position int, own testNode, prevPub, nextPub, exitPriv []byte,
	receipt, upstream, downstream linkmeter.Key) *testRelay {
	t.Helper()
	rf := matrix.RelayFile{
		Position: position,
		LinkPriv: own.key.Bytes(),
		LinkPub:  own.pub,
		PrevPub:  prevPub,
		NextPub:  nextPub,
		ExitPriv: exitPriv,
	}
	keys, err := deriveRelayLinkKeys(rf, "matrix", 1)
	if err != nil {
		t.Fatal(err)
	}
	tr := &testRelay{receipt: receipt, upstream: upstream, downstrm: downstream}
	rs := newRelaySession()
	rs.position = position
	rs.keys = keys
	rs.exitPriv = exitPriv
	rs.prev = "127.0.0.1:1"
	rs.next = "127.0.0.1:2"
	rs.inFwdRecv, err = linkmeter.NewReceiver(linkmeter.LinkSpec{
		Session: "matrix", FlowID: "matrix", Epoch: 1, Position: position, Direction: linkmeter.Forward,
	}, receipt, upstream.Pub, nil, linkmeter.BatchConfig{})
	if err != nil {
		t.Fatal(err)
	}
	rs.inRevSend, err = linkmeter.NewSender(linkmeter.Expected{
		Link: linkmeter.LinkSpec{
			Session: "matrix", FlowID: "matrix", Epoch: 1, Position: position, Direction: linkmeter.Reverse,
		},
		SenderPub: receipt.Pub, ReceiverPub: upstream.Pub,
	}, receipt, nil, "", linkmeter.BatchConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if position < 2 {
		rs.outFwdSend, err = linkmeter.NewSender(linkmeter.Expected{
			Link: linkmeter.LinkSpec{
				Session: "matrix", FlowID: "matrix", Epoch: 1, Position: position + 1, Direction: linkmeter.Forward,
			},
			SenderPub: receipt.Pub, ReceiverPub: downstream.Pub,
		}, receipt, nil, "", linkmeter.BatchConfig{})
		if err != nil {
			t.Fatal(err)
		}
		rs.outRevRecv, err = linkmeter.NewReceiver(linkmeter.LinkSpec{
			Session: "matrix", FlowID: "matrix", Epoch: 1, Position: position + 1, Direction: linkmeter.Reverse,
		}, receipt, downstream.Pub, nil, linkmeter.BatchConfig{})
		if err != nil {
			t.Fatal(err)
		}
	}
	tr.rs = rs
	return tr
}

func clientFrame(t *testing.T, ck clientLinkKeys, inner []byte, typ byte, tag, seq uint64) []byte {
	t.Helper()
	raw, err := frame.EncodeAuth(inner, 1200, typ, tag, seq, ck.fwd, ck.fwdCtx)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func decode(t *testing.T, raw []byte) frame.AuthFrame {
	t.Helper()
	af, err := frame.DecodeAuth(raw)
	if err != nil {
		t.Fatal(err)
	}
	return af
}

func flushOne(t *testing.T, r *linkmeter.Receiver) linkmeter.BatchReceipt {
	t.Helper()
	batches := r.FlushAll()
	if len(batches) != 1 {
		t.Fatalf("%s flushed %d batches, want 1", r.LinkID(), len(batches))
	}
	return batches[0]
}

// A valid L0 frame is accepted and metered as a FORWARD batch; the client
// address is learned. A replayed seq is answered from the immutable batch
// cache without a second metered frame.
func TestRelayAcceptsValidFrameAndRejectsReplay(t *testing.T) {
	client := newTestNode(t)
	relay := newTestNode(t)
	pos1 := newTestNode(t)
	ck, err := deriveClientLinkKeys(matrix.ClientFile{ClientPriv: client.key.Bytes(), EntryPub: relay.pub}, "matrix", 1)
	if err != nil {
		t.Fatal(err)
	}
	tr := newTestRelaySession(t, 0, relay, client.pub, pos1.pub, nil)
	rs := tr.rs
	remote := &net.UDPAddr{IP: net.ParseIP("10.200.0.2"), Port: 41000}
	raw := clientFrame(t, ck, []byte("ciphertext"), frame.TypeSingle, 1, 1)

	batches, fresh, err := rs.acceptData(decode(t, raw), remote)
	if err != nil {
		t.Fatalf("valid frame rejected: %v", err)
	}
	if !fresh || len(batches) != 0 {
		t.Fatalf("fresh=%v batches=%d (batch closes on flush/timer)", fresh, len(batches))
	}
	if !rs.inFwdRecv.Has(1) {
		t.Fatal("accepted seq not recorded")
	}
	if addr := rs.ClientAddr(); addr == nil || addr.Port != remote.Port || !addr.IP.Equal(remote.IP) {
		t.Fatalf("clientAddr not learned from authenticated frame: %+v", addr)
	}
	b := flushOne(t, rs.inFwdRecv)
	if b.Direction != linkmeter.Forward || b.LinkID != "matrix/0" || b.AcceptedFrames != 1 ||
		b.AcceptedBytes != uint64(len("ciphertext")) {
		t.Fatalf("unexpected batch: %+v", b)
	}

	// Replay the exact same authenticated frame from a different source. The
	// cached batch is returned, but the replay must not redirect replies.
	spoofed := &net.UDPAddr{IP: net.ParseIP("203.0.113.77"), Port: 6666}
	batches2, fresh2, err := rs.acceptData(decode(t, raw), spoofed)
	if err != nil {
		t.Fatalf("replay should return the cached batch, got error: %v", err)
	}
	if fresh2 || len(batches2) != 1 || batches2[0].BatchID != b.BatchID {
		t.Fatalf("replay did not return the identical cached batch: fresh=%v %+v", fresh2, batches2)
	}
	if addr := rs.ClientAddr(); addr == nil || addr.Port != remote.Port || !addr.IP.Equal(remote.IP) {
		t.Fatalf("replay poisoned clientAddr: %+v", addr)
	}
}

// A tampered MAC is rejected before clientAddr or the meter move.
func TestRelayRejectsTamperedMACWithoutPoisoning(t *testing.T) {
	client := newTestNode(t)
	relay := newTestNode(t)
	pos1 := newTestNode(t)
	ck, err := deriveClientLinkKeys(matrix.ClientFile{ClientPriv: client.key.Bytes(), EntryPub: relay.pub}, "matrix", 1)
	if err != nil {
		t.Fatal(err)
	}
	tr := newTestRelaySession(t, 0, relay, client.pub, pos1.pub, nil)
	rs := tr.rs
	remote := &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 5555}
	raw := clientFrame(t, ck, []byte("ciphertext"), frame.TypeSingle, 1, 1)
	raw[frame.MACOffset] ^= 0xff

	if _, _, err := rs.acceptData(decode(t, raw), remote); err == nil {
		t.Fatal("frame with a tampered MAC was accepted")
	}
	if rs.ClientAddr() != nil {
		t.Fatalf("spoofed frame poisoned clientAddr: %+v", rs.ClientAddr())
	}
	if rs.inFwdRecv.Has(1) || len(rs.inFwdRecv.Cached()) != 0 {
		t.Fatal("spoofed frame poisoned the batch meter")
	}
}

// A frame MACed for the wrong direction, link position, session or epoch must
// not be accepted even though the ECDH peer is the same.
func TestRelayRejectsWrongDirectionLinkSession(t *testing.T) {
	client := newTestNode(t)
	relay := newTestNode(t)
	pos1 := newTestNode(t)
	tr := newTestRelaySession(t, 0, relay, client.pub, pos1.pub, nil)
	rs := tr.rs

	inner := []byte("ciphertext")
	cases := []struct {
		name string
		ctx  frame.Context
	}{
		{name: "reverse direction", ctx: frame.Context{Session: "matrix", Epoch: 1, Position: 0, Direction: frame.Reverse}},
		{name: "wrong position", ctx: frame.Context{Session: "matrix", Epoch: 1, Position: 1, Direction: frame.Forward}},
		{name: "wrong session", ctx: frame.Context{Session: "other", Epoch: 1, Position: 0, Direction: frame.Forward}},
		{name: "wrong epoch", ctx: frame.Context{Session: "matrix", Epoch: 2, Position: 0, Direction: frame.Forward}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key, err := frame.DeriveKey(client.key.Bytes(), relay.pub, tc.ctx)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := frame.EncodeAuth(inner, 1200, frame.TypeSingle, 1, 1, key, tc.ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := rs.acceptData(decode(t, raw), &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 1}); err == nil {
				t.Fatal("frame with the wrong context was accepted")
			}
		})
	}
	if rs.ClientAddr() != nil || len(rs.inFwdRecv.Cached()) != 0 || rs.inFwdRecv.Has(1) {
		t.Fatal("rejected frames changed relay state")
	}
}

// The exit must authenticate before decrypting, and lastClientPub must not move
// on a bad MAC. A valid frame updates it only after decryption succeeds and is
// metered as a FORWARD L2 batch.
func TestExitRejectsSpoofedFrameBeforeClientPubAndBatch(t *testing.T) {
	exit := newTestNode(t)
	pos1 := newTestNode(t)
	tr := newTestRelaySession(t, 2, exit, pos1.pub, nil, exit.key.Bytes())
	rs := tr.rs

	client := newTestNode(t)
	sealed, err := handshake.Seal(exit.pub, []byte("http response"))
	if err != nil {
		t.Fatal(err)
	}
	inner := append(append([]byte(nil), client.pub...), sealed...)
	ctx := frame.Context{Session: "matrix", Epoch: 1, Position: 2, Direction: frame.Forward}
	key, err := frame.DeriveKey(pos1.key.Bytes(), exit.pub, ctx)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := frame.EncodeAuth(inner, 1200, frame.TypeForward, 1, 1, key, ctx)
	if err != nil {
		t.Fatal(err)
	}

	bad := append([]byte(nil), raw...)
	bad[frame.AuthHeaderSize] ^= 0xff // mutate the ciphertext/inner
	if _, _, _, _, err := rs.acceptExitData(decode(t, bad)); err == nil {
		t.Fatal("tampered exit frame accepted")
	}
	if rs.LastClientPub() != nil {
		t.Fatal("tampered frame poisoned lastClientPub")
	}
	if rs.inFwdRecv.Has(1) || len(rs.inFwdRecv.Cached()) != 0 {
		t.Fatal("tampered frame poisoned the exit batch meter")
	}

	batches, plain, cp, fresh, err := rs.acceptExitData(decode(t, raw))
	if err != nil {
		t.Fatalf("valid exit frame rejected: %v", err)
	}
	if !fresh || len(batches) != 0 || string(plain) != "http response" || !bytes.Equal(cp, client.pub) {
		t.Fatalf("valid exit frame result: fresh=%v plain=%q cp=%x", fresh, plain, cp)
	}
	if !bytes.Equal(rs.LastClientPub(), client.pub) {
		t.Fatal("lastClientPub was not set from the authenticated frame")
	}
	b := flushOne(t, rs.inFwdRecv)
	if b.LinkID != "matrix/2" || b.Direction != linkmeter.Forward {
		t.Fatalf("exit batch: %+v", b)
	}

	// Replaying the exit frame must not decrypt/meter again.
	batches2, plain2, _, fresh2, err := rs.acceptExitData(decode(t, raw))
	if err != nil {
		t.Fatalf("exit replay: %v", err)
	}
	if fresh2 || plain2 != nil || len(batches2) != 1 || batches2[0].BatchID != b.BatchID {
		t.Fatal("exit replay was re-decrypted or re-metered")
	}
	if rs.inFwdRecv.Counters().Forward.Frames != 1 {
		t.Fatalf("exit forward meter = %+v", rs.inFwdRecv.Counters())
	}
}

// Forward and reverse data are re-sequenced and re-MACed per hop, and each hop
// meters its own direction-specific batch. The signed batch travels back to the
// previous sender, which verifies and countersigns it.
func TestPerHopReMACAndBidirectionalMetering(t *testing.T) {
	client := newTestNode(t)
	pos0 := newTestNode(t)
	pos1 := newTestNode(t)
	exit := newTestNode(t)

	ck, err := deriveClientLinkKeys(matrix.ClientFile{ClientPriv: client.key.Bytes(), EntryPub: pos0.pub}, "matrix", 1)
	if err != nil {
		t.Fatal(err)
	}
	clientK := testKey(t)
	k0 := testKey(t)
	k1 := testKey(t)
	k2 := testKey(t)
	r0 := newTestRelaySessionKeys(t, 0, pos0, client.pub, pos1.pub, nil, k0, clientK, k1)
	r1 := newTestRelaySessionKeys(t, 1, pos1, pos0.pub, exit.pub, nil, k1, k0, k2)
	r2 := newTestRelaySessionKeys(t, 2, exit, pos1.pub, nil, exit.key.Bytes(), k2, k1, linkmeter.Key{})

	// ---- forward: L0 -> L1 -> L2 ----
	inner := []byte("opaque inner cell")
	rawL0 := clientFrame(t, ck, inner, frame.TypeSingle, 1, 1)
	afL0 := decode(t, rawL0)
	if _, fresh, err := r0.rs.acceptData(afL0, &net.UDPAddr{IP: net.ParseIP("10.200.0.2"), Port: 1}); err != nil || !fresh {
		t.Fatalf("L0 accept: fresh=%v err=%v", fresh, err)
	}
	l0Batch := flushOne(t, r0.rs.inFwdRecv)
	if l0Batch.LinkID != "matrix/0" || l0Batch.Direction != linkmeter.Forward {
		t.Fatalf("L0 batch = %+v", l0Batch)
	}
	seq1, err := r0.rs.outFwdSend.NextSeq(afL0.Tag, int64(len(afL0.Inner)), afL0.Inner)
	if err != nil {
		t.Fatal(err)
	}
	out, err := frame.EncodeAuth(afL0.Inner, 1200, frame.TypeForward, afL0.Tag, seq1, r0.rs.keys.fwdOut, r0.rs.keys.outFwd)
	if err != nil {
		t.Fatal(err)
	}
	afL1 := decode(t, out)
	if _, fresh, err := r1.rs.acceptData(afL1, &net.UDPAddr{IP: net.ParseIP("10.200.0.1"), Port: 2}); err != nil || !fresh {
		t.Fatalf("L1 accept: fresh=%v err=%v", fresh, err)
	}
	// The L1 frame must not verify at pos0 under its L0 key.
	if err := afL1.Verify(r0.rs.keys.fwdIn, r0.rs.keys.inFwd); err == nil {
		t.Fatal("next hop accepted the previous link's MAC key")
	}
	l1Batch := flushOne(t, r1.rs.inFwdRecv)
	if l1Batch.LinkID != "matrix/1" || l1Batch.Direction != linkmeter.Forward {
		t.Fatalf("L1 batch = %+v", l1Batch)
	}
	// The L1 forward batch travels back to pos0 on L1 reverse and is accepted
	// (and countersigned) by pos0's outFwdSend.
	receiptFrame, err := marshalBatchReceiptFrame(l1Batch, 1200, r1.rs.keys.revOut, r1.rs.keys.outRev)
	if err != nil {
		t.Fatal(err)
	}
	if err := r0.rs.acceptForwardBatch(decode(t, receiptFrame)); err != nil {
		t.Fatalf("pos0 rejected L1 batch receipt: %v", err)
	}
	if !r0.rs.outFwdSend.Complete() {
		t.Fatalf("pos0 forward sender incomplete: %+v", r0.rs.outFwdSend.Status())
	}

	sealed, err := handshake.Seal(exit.pub, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	exitInner := append(append([]byte(nil), client.pub...), sealed...)
	seq2, err := r1.rs.outFwdSend.NextSeq(afL1.Tag, int64(len(exitInner)), exitInner)
	if err != nil {
		t.Fatal(err)
	}
	out2, err := frame.EncodeAuth(exitInner, 1200, frame.TypeForward, afL1.Tag, seq2, r1.rs.keys.fwdOut, r1.rs.keys.outFwd)
	if err != nil {
		t.Fatal(err)
	}
	if _, plain, cp, fresh, err := r2.rs.acceptExitData(decode(t, out2)); err != nil || !fresh || string(plain) != "payload" || !bytes.Equal(cp, client.pub) {
		t.Fatalf("L2 exit accept: fresh=%v plain=%q err=%v", fresh, plain, err)
	}
	l2Batch := flushOne(t, r2.rs.inFwdRecv)
	if l2Batch.LinkID != "matrix/2" || l2Batch.Direction != linkmeter.Forward {
		t.Fatalf("L2 batch = %+v", l2Batch)
	}

	// ---- reverse: L2 -> L1 -> L0 ----
	reply, err := handshake.Seal(client.pub, []byte("reply"))
	if err != nil {
		t.Fatal(err)
	}
	revTag := uint64(1)
	exitSeq, err := r2.rs.inRevSend.NextSeq(revTag, int64(len(reply)), reply)
	if err != nil {
		t.Fatal(err)
	}
	replyFrame, err := frame.EncodeAuth(reply, 1200, frame.TypeReply, revTag, exitSeq, r2.rs.keys.revOut, r2.rs.keys.outRev)
	if err != nil {
		t.Fatal(err)
	}
	afReply := decode(t, replyFrame)
	if _, fresh, err := r1.rs.acceptReverseData(afReply, &net.UDPAddr{IP: net.ParseIP("10.200.0.1"), Port: 3}); err != nil || !fresh {
		t.Fatalf("L2 reverse accept: fresh=%v err=%v", fresh, err)
	}
	l2Rev := flushOne(t, r1.rs.outRevRecv)
	if l2Rev.LinkID != "matrix/2/reverse" || l2Rev.Direction != linkmeter.Reverse {
		t.Fatalf("L2 reverse batch = %+v", l2Rev)
	}
	// Reverse batches return on the forward key and are accepted by the exit's
	// reverse sender.
	revReceiptFrame, err := marshalBatchReceiptFrame(l2Rev, 1200, r1.rs.keys.fwdOut, r1.rs.keys.outFwd)
	if err != nil {
		t.Fatal(err)
	}
	if err := r2.rs.acceptReverseBatch(decode(t, revReceiptFrame)); err != nil {
		t.Fatalf("exit rejected L2 reverse batch receipt: %v", err)
	}
	if !r2.rs.inRevSend.Complete() {
		t.Fatalf("exit reverse sender incomplete: %+v", r2.rs.inRevSend.Status())
	}

	// pos1 re-sequences the reply on L1 reverse (independent seq).
	l1Seq, err := r1.rs.inRevSend.NextSeq(afReply.Tag, int64(len(afReply.Inner)), afReply.Inner)
	if err != nil {
		t.Fatal(err)
	}
	// Each link has its own sequence space; the numbers may coincide, so the
	// independence claim is about the link identity, not a distinct value.
	if r1.rs.inRevSend.LinkID() == r2.rs.inRevSend.LinkID() {
		t.Fatal("two reverse links share one sequence space")
	}
	l1Reply, err := frame.EncodeAuth(afReply.Inner, 1200, afReply.Type, afReply.Tag, l1Seq, r1.rs.keys.revOut, r1.rs.keys.outRev)
	if err != nil {
		t.Fatal(err)
	}
	if _, fresh, err := r0.rs.acceptReverseData(decode(t, l1Reply), &net.UDPAddr{IP: net.ParseIP("10.200.0.1"), Port: 4}); err != nil || !fresh {
		t.Fatalf("L1 reverse accept: fresh=%v err=%v", fresh, err)
	}
	l1Rev := flushOne(t, r0.rs.outRevRecv)
	if l1Rev.LinkID != "matrix/1/reverse" || l1Rev.Direction != linkmeter.Reverse {
		t.Fatalf("L1 reverse batch = %+v", l1Rev)
	}

	// pos0 re-sequences on L0 reverse and sends to the client.
	l0Seq, err := r0.rs.inRevSend.NextSeq(afReply.Tag, int64(len(afReply.Inner)), afReply.Inner)
	if err != nil {
		t.Fatal(err)
	}
	l0Reply, err := frame.EncodeAuth(afReply.Inner, 1200, afReply.Type, afReply.Tag, l0Seq, r0.rs.keys.revOut, r0.rs.keys.outRev)
	if err != nil {
		t.Fatal(err)
	}
	afReply0 := decode(t, l0Reply)
	if err := afReply0.Verify(ck.rev, ck.revCtx); err != nil {
		t.Fatalf("client rejected re-MACed reply: %v", err)
	}
	if plain, err := handshake.Open(client.key.Bytes(), afReply0.Inner); err != nil || string(plain) != "reply" {
		t.Fatalf("client could not open reply: %q err=%v", plain, err)
	}
	clientRev, err := linkmeter.NewReceiver(linkmeter.LinkSpec{
		Session: "matrix", FlowID: "matrix", Epoch: 1, Position: 0, Direction: linkmeter.Reverse,
	}, clientK, r0.receipt.Pub, nil, linkmeter.BatchConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if _, fresh, err := clientRev.Accept(afReply0.Tag, afReply0.Seq, int64(len(afReply0.Inner)), afReply0.Inner); err != nil || !fresh {
		t.Fatalf("client reverse accept: fresh=%v err=%v", fresh, err)
	}
	l0Rev := flushOne(t, clientRev)
	if l0Rev.LinkID != "matrix/0/reverse" || l0Rev.AcceptedFrames != 1 {
		t.Fatalf("client reverse batch = %+v", l0Rev)
	}
}

func testKey(t *testing.T) linkmeter.Key {
	t.Helper()
	k, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}
