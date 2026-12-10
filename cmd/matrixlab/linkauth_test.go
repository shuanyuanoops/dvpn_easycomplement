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

func newTestRelaySession(t *testing.T, position int, own testNode, prevPub, nextPub, exitPriv []byte) *relaySession {
	t.Helper()
	recvKey, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	upstreamReceipt, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := linkmeter.NewReceiver("matrix", 1, position, recvKey, upstreamReceipt.Pub)
	if err != nil {
		t.Fatal(err)
	}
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
	return &relaySession{position: position, keys: keys, receiver: receiver, exitPriv: exitPriv}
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

// A valid L0 frame is accepted, the receipt is signed for matrix/0, and the
// client address is learned. A replayed seq is answered from the cache without
// a second receipt or another forward.
func TestRelayAcceptsValidFrameAndRejectsReplay(t *testing.T) {
	client := newTestNode(t)
	relay := newTestNode(t)
	pos1 := newTestNode(t)
	ck, err := deriveClientLinkKeys(matrix.ClientFile{ClientPriv: client.key.Bytes(), EntryPub: relay.pub}, "matrix", 1)
	if err != nil {
		t.Fatal(err)
	}
	rs := newTestRelaySession(t, 0, relay, client.pub, pos1.pub, nil)
	remote := &net.UDPAddr{IP: net.ParseIP("10.200.0.2"), Port: 41000}
	raw := clientFrame(t, ck, []byte("ciphertext"), frame.TypeSingle, 1, 1)

	rec, fresh, err := rs.acceptData(decode(t, raw), remote)
	if err != nil {
		t.Fatalf("valid frame rejected: %v", err)
	}
	if !fresh {
		t.Fatal("first valid frame was not fresh")
	}
	if rec.LinkID != "matrix/0" || rec.Seq != 1 || rec.Bytes != int64(len("ciphertext")) {
		t.Fatalf("unexpected receipt: %+v", rec)
	}
	if len(rs.receiver.Receipts()) != 1 {
		t.Fatalf("receipt cache has %d entries", len(rs.receiver.Receipts()))
	}
	if addr := rs.ClientAddr(); addr == nil || addr.Port != remote.Port || !addr.IP.Equal(remote.IP) {
		t.Fatalf("clientAddr not learned from authenticated frame: %+v", addr)
	}

	// Replay the exact same authenticated frame from a different source. The
	// cached receipt is returned, but the replay must not redirect replies.
	spoofed := &net.UDPAddr{IP: net.ParseIP("203.0.113.77"), Port: 6666}
	rec2, fresh2, err := rs.acceptData(decode(t, raw), spoofed)
	if err != nil {
		t.Fatalf("replay should return the cached receipt, got error: %v", err)
	}
	if fresh2 {
		t.Fatal("replayed seq was accepted as fresh")
	}
	if len(rs.receiver.Receipts()) != 1 {
		t.Fatalf("replay signed another receipt: cache=%d", len(rs.receiver.Receipts()))
	}
	if rec2.Seq != rec.Seq || rec2.Bytes != rec.Bytes || !bytes.Equal(rec2.Signature, rec.Signature) {
		t.Fatal("replay did not return the identical cached receipt")
	}
	if addr := rs.ClientAddr(); addr == nil || addr.Port != remote.Port || !addr.IP.Equal(remote.IP) {
		t.Fatalf("replay poisoned clientAddr: %+v", addr)
	}
}

// A tampered MAC is rejected before clientAddr or the receipt cache move.
func TestRelayRejectsTamperedMACWithoutPoisoning(t *testing.T) {
	client := newTestNode(t)
	relay := newTestNode(t)
	pos1 := newTestNode(t)
	ck, err := deriveClientLinkKeys(matrix.ClientFile{ClientPriv: client.key.Bytes(), EntryPub: relay.pub}, "matrix", 1)
	if err != nil {
		t.Fatal(err)
	}
	rs := newTestRelaySession(t, 0, relay, client.pub, pos1.pub, nil)
	remote := &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 5555}
	raw := clientFrame(t, ck, []byte("ciphertext"), frame.TypeSingle, 1, 1)
	raw[frame.MACOffset] ^= 0xff

	if _, _, err := rs.acceptData(decode(t, raw), remote); err == nil {
		t.Fatal("frame with a tampered MAC was accepted")
	}
	if rs.ClientAddr() != nil {
		t.Fatalf("spoofed frame poisoned clientAddr: %+v", rs.ClientAddr())
	}
	if rs.receiver.Has(1) || len(rs.receiver.Receipts()) != 0 {
		t.Fatal("spoofed frame poisoned the receipt cache")
	}
}

// A frame MACed for the wrong direction, link position, session or epoch must
// not be accepted even though the ECDH peer is the same.
func TestRelayRejectsWrongDirectionLinkSession(t *testing.T) {
	client := newTestNode(t)
	relay := newTestNode(t)
	pos1 := newTestNode(t)
	rs := newTestRelaySession(t, 0, relay, client.pub, pos1.pub, nil)

	inner := []byte("ciphertext")
	cases := []struct {
		name   string
		ctx    frame.Context
		mutate bool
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
	if rs.ClientAddr() != nil || len(rs.receiver.Receipts()) != 0 {
		t.Fatal("rejected frames changed relay state")
	}
}

// The exit must authenticate before decrypting, and lastClientPub must not move
// on a bad MAC. A valid frame updates it only after decryption succeeds.
func TestExitRejectsSpoofedFrameBeforeClientPubAndReceipt(t *testing.T) {
	exit := newTestNode(t)
	pos1 := newTestNode(t)
	rs := newTestRelaySession(t, 2, exit, pos1.pub, nil, exit.key.Bytes())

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
	if rs.receiver.Has(1) || len(rs.receiver.Receipts()) != 0 {
		t.Fatal("tampered frame poisoned the exit receipt cache")
	}

	rec, plain, cp, fresh, err := rs.acceptExitData(decode(t, raw))
	if err != nil {
		t.Fatalf("valid exit frame rejected: %v", err)
	}
	if !fresh || string(plain) != "http response" || !bytes.Equal(cp, client.pub) {
		t.Fatalf("valid exit frame result: fresh=%v plain=%q cp=%x", fresh, plain, cp)
	}
	if !bytes.Equal(rs.LastClientPub(), client.pub) {
		t.Fatal("lastClientPub was not set from the authenticated frame")
	}
	if rec.LinkID != "matrix/2" || len(rs.receiver.Receipts()) != 1 {
		t.Fatalf("exit receipt: %+v cache=%d", rec, len(rs.receiver.Receipts()))
	}

	// Replaying the exit frame must not decrypt/sign/count again.
	rec2, plain2, _, fresh2, err := rs.acceptExitData(decode(t, raw))
	if err != nil {
		t.Fatalf("exit replay: %v", err)
	}
	if fresh2 || plain2 != nil {
		t.Fatal("exit replay was re-decrypted")
	}
	if rec2.Seq != rec.Seq || len(rs.receiver.Receipts()) != 1 {
		t.Fatal("exit replay signed another receipt")
	}
}

// Each relay verifies the incoming link key and re-MACs the forwarded cell with
// the next link key. The same cell is never valid under the previous link's key
// at the next hop.
func TestPerHopReMACAcrossAdjacentViews(t *testing.T) {
	client := newTestNode(t)
	pos0 := newTestNode(t)
	pos1 := newTestNode(t)
	exit := newTestNode(t)

	ck, err := deriveClientLinkKeys(matrix.ClientFile{ClientPriv: client.key.Bytes(), EntryPub: pos0.pub}, "matrix", 1)
	if err != nil {
		t.Fatal(err)
	}
	r0 := newTestRelaySession(t, 0, pos0, client.pub, pos1.pub, nil)
	r1 := newTestRelaySession(t, 1, pos1, pos0.pub, exit.pub, nil)
	r2 := newTestRelaySession(t, 2, exit, pos1.pub, nil, exit.key.Bytes())

	inner := []byte("opaque inner cell")
	rawL0 := clientFrame(t, ck, inner, frame.TypeSingle, 1, 1)
	afL0 := decode(t, rawL0)
	rec0, fresh, err := r0.acceptData(afL0, &net.UDPAddr{IP: net.ParseIP("10.200.0.2"), Port: 1})
	if err != nil || !fresh {
		t.Fatalf("L0 accept: fresh=%v err=%v", fresh, err)
	}
	if rec0.LinkID != "matrix/0" {
		t.Fatalf("L0 receipt link=%s", rec0.LinkID)
	}

	// Deterministic next-link seq (as sender.NextSeq would allocate).
	out, err := frame.EncodeAuth(afL0.Inner, 1200, frame.TypeForward, afL0.Tag, 2, r0.keys.fwdOut, r0.keys.outFwd)
	if err != nil {
		t.Fatal(err)
	}
	afL1 := decode(t, out)
	if _, _, err := r1.acceptData(afL1, &net.UDPAddr{IP: net.ParseIP("10.200.0.1"), Port: 2}); err != nil {
		t.Fatalf("L1 rejected the re-MACed frame: %v", err)
	}
	if len(r1.receiver.Receipts()) != 1 || r1.receiver.Receipts()[0].LinkID != "matrix/1" {
		t.Fatal("L1 did not sign a receipt")
	}

	// The L1 frame must not verify at pos1 under pos0's upstream key: that is
	// the key for L0, not L1.
	if err := afL1.Verify(r0.keys.fwdIn, r0.keys.inFwd); err == nil {
		t.Fatal("next hop accepted the previous link's MAC key")
	}

	// L2: pos1 re-MACs with its downstream key and the exit accepts it. Build a
	// valid exit payload: the per-hop test needs an inner cell that the exit can
	// authenticate and decrypt.
	sealed, err := handshake.Seal(exit.pub, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	exitInner := append(append([]byte(nil), client.pub...), sealed...)
	out2, err := frame.EncodeAuth(exitInner, 1200, frame.TypeForward, afL1.Tag, 1, r1.keys.fwdOut, r1.keys.outFwd)
	if err != nil {
		t.Fatal(err)
	}
	afL2 := decode(t, out2)
	if _, plain, cp, fresh, err := r2.acceptExitData(afL2); err != nil || !fresh || string(plain) != "payload" || !bytes.Equal(cp, client.pub) {
		t.Fatalf("L2 exit accept: fresh=%v plain=%q err=%v", fresh, plain, err)
	}

	// Reverse path: the exit reply is verified by pos1, re-MACed with L1
	// reverse, verified by pos0, re-MACed with L0 reverse, and finally verified
	// by the client's reverse key.
	reply, err := handshake.Seal(client.pub, []byte("reply"))
	if err != nil {
		t.Fatal(err)
	}
	replyFrame, err := frame.EncodeAuth(reply, 1200, frame.TypeReply, 0, 0, r2.keys.revOut, r2.keys.outRev)
	if err != nil {
		t.Fatal(err)
	}
	afReply := decode(t, replyFrame)
	if err := r1.verifyFromNext(afReply); err != nil {
		t.Fatalf("pos1 rejected exit reply: %v", err)
	}
	l1Reply, err := frame.EncodeAuth(afReply.Inner, 1200, afReply.Type, afReply.Tag, afReply.Seq, r1.keys.revOut, r1.keys.outRev)
	if err != nil {
		t.Fatal(err)
	}
	afReply1 := decode(t, l1Reply)
	if err := r0.verifyFromNext(afReply1); err != nil {
		t.Fatalf("pos0 rejected pos1 reply: %v", err)
	}
	l0Reply, err := frame.EncodeAuth(afReply1.Inner, 1200, afReply1.Type, afReply1.Tag, afReply1.Seq, r0.keys.revOut, r0.keys.outRev)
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
}
