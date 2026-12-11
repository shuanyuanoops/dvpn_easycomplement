package main

import (
	"bytes"
	"crypto/rand"
	"net"
	"testing"

	"dvpn-sim/internal/frame"
	"dvpn-sim/internal/handshake"
	"dvpn-sim/internal/matrix"
)

func nonce32(t *testing.T, b byte) []byte {
	t.Helper()
	n := make([]byte, handshake.SessionNonceSize)
	for i := range n {
		n[i] = b
	}
	return n
}

// testInitPayload builds a session-init payload with the real client-side
// key-confirmation proof.
func testInitPayload(t *testing.T, client, exit testNode, clientNonce []byte) []byte {
	t.Helper()
	shared, err := handshake.SessionSecret(client.key.Bytes(), exit.pub)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := handshake.SessionInitProof(shared, "matrix", 1, client.pub, clientNonce)
	if err != nil {
		t.Fatal(err)
	}
	out, err := handshake.MarshalSessionInit(client.pub, clientNonce, proof)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func testAckProof(t *testing.T, client, exit testNode, cn, en []byte) []byte {
	t.Helper()
	shared, err := handshake.SessionSecret(client.key.Bytes(), exit.pub)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := handshake.SessionAckProof(shared, "matrix", 1, cn, en)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

// newTestSessionPair installs the same session keys at a client and an exit
// using the real Agree path and fixed nonces.
func newTestSessionPair(t *testing.T, client, exit testNode) (*sessionState, *sessionState) {
	t.Helper()
	cn, en := nonce32(t, 0x11), nonce32(t, 0x22)
	cs, err := newSessionState("matrix", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.installAsClient(client.key.Bytes(), client.pub, exit.pub, cn, en, testAckProof(t, client, exit, cn, en)); err != nil {
		t.Fatalf("client install: %v", err)
	}
	es, err := newSessionState("matrix", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := es.installAsExit(exit.key.Bytes(), client.pub, cn, en); err != nil {
		t.Fatalf("exit install: %v", err)
	}
	return cs, es
}

func sessionDataFrame(t *testing.T, rs *relaySession, inner []byte, seq uint64) []byte {
	t.Helper()
	raw, err := frame.EncodeAuth(inner, 1200, frame.TypeForward, 1, seq, rs.keys.fwdIn, rs.keys.inFwd)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Full session-init/session-ack exchange through three relays. Entry and middle
// only re-MAC the control payload; the exit derives the keys. The client only
// installs the session after verifying the ack MAC and nonce echo.
func TestSessionInitAckForwardedThroughOpaqueRelays(t *testing.T) {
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

	clientNonce := nonce32(t, 0x33)
	initInner := testInitPayload(t, client, exit, clientNonce)
	raw0, err := frame.EncodeAuth(initInner, 1200, frame.TypeSessionInit, 0, 0, ck.fwd, ck.fwdCtx)
	if err != nil {
		t.Fatal(err)
	}
	remote := &net.UDPAddr{IP: net.ParseIP("10.200.0.2"), Port: 41000}

	out0, err := r0.rs.forwardSessionInit(decode(t, raw0), remote)
	if err != nil {
		t.Fatalf("pos0 forward init: %v", err)
	}
	if addr := r0.rs.ClientAddr(); addr == nil || addr.Port != remote.Port {
		t.Fatalf("pos0 did not bind the client address from init: %+v", addr)
	}
	out1, err := r1.rs.forwardSessionInit(decode(t, out0), &net.UDPAddr{IP: net.ParseIP("10.200.0.1"), Port: 18101})
	if err != nil {
		t.Fatalf("pos1 forward init: %v", err)
	}
	ackInner, err := r2.rs.acceptSessionInit(decode(t, out1))
	if err != nil {
		t.Fatalf("exit accept init: %v", err)
	}
	if !r2.rs.session.establishedNow() {
		t.Fatal("exit did not establish the session")
	}
	ackFrame, err := frame.EncodeAuth(ackInner, 1200, frame.TypeSessionAck, 0, 0, r2.rs.keys.revOut, r2.rs.keys.outRev)
	if err != nil {
		t.Fatal(err)
	}
	ack1, err := r1.rs.forwardSessionAck(decode(t, ackFrame))
	if err != nil {
		t.Fatalf("pos1 forward ack: %v", err)
	}
	ack0, err := r0.rs.forwardSessionAck(decode(t, ack1))
	if err != nil {
		t.Fatalf("pos0 forward ack: %v", err)
	}
	afAck := decode(t, ack0)
	if err := afAck.Verify(ck.rev, ck.revCtx); err != nil {
		t.Fatalf("client rejected the forwarded ack MAC: %v", err)
	}
	cn, exitNonce, ackProof, err := handshake.ParseSessionAck(afAck.Inner)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cn, clientNonce) {
		t.Fatal("ack did not echo the client nonce")
	}

	cs, err := newSessionState("matrix", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.installAsClient(client.key.Bytes(), client.pub, exit.pub, clientNonce, exitNonce, ackProof); err != nil {
		t.Fatalf("client install: %v", err)
	}

	// The two independent contexts must open each other's data.
	sealed, err := cs.sealForward([]byte("payload"), frame.TypeForward, 1)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := r2.rs.session.openForward(sealed, frame.TypeForward)
	if err != nil || string(plain) != "payload" {
		t.Fatalf("exit could not open client data: %q %v", plain, err)
	}
	reply, err := r2.rs.session.sealReverse([]byte("reply"), frame.TypeReply, 1)
	if err != nil {
		t.Fatal(err)
	}
	plain, err = cs.openReverse(reply, frame.TypeReply)
	if err != nil || string(plain) != "reply" {
		t.Fatalf("client could not open exit data: %q %v", plain, err)
	}

	// Reverse key must differ from forward: sealing with the wrong direction
	// key cannot be opened.
	wrong, err := r2.rs.session.sealForward([]byte("wrong"), frame.TypeForward, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.openReverse(wrong, frame.TypeReply); err == nil {
		t.Fatal("client opened a forward-key frame as reverse data")
	}
}

// A retried init (same client nonce) returns the same ack and does not rebuild
// the session; a different init after establishment is rejected.
func TestSessionInitIsOneTimeAndRetryIdempotent(t *testing.T) {
	client := newTestNode(t)
	pos1 := newTestNode(t)
	exit := newTestNode(t)
	r2 := newTestRelaySession(t, 2, exit, pos1.pub, nil, exit.key.Bytes())
	clientNonce := nonce32(t, 0x44)
	initInner := testInitPayload(t, client, exit, clientNonce)
	raw, err := frame.EncodeAuth(initInner, 1200, frame.TypeSessionInit, 0, 0, r2.rs.keys.fwdIn, r2.rs.keys.inFwd)
	if err != nil {
		t.Fatal(err)
	}
	ack1, err := r2.rs.acceptSessionInit(decode(t, raw))
	if err != nil {
		t.Fatalf("first init: %v", err)
	}
	gen := r2.rs.session.generationNow()
	if gen != 1 {
		t.Fatalf("generation=%d, want 1", gen)
	}
	ack2, err := r2.rs.acceptSessionInit(decode(t, raw))
	if err != nil {
		t.Fatalf("retried init rejected: %v", err)
	}
	if !bytes.Equal(ack1, ack2) {
		t.Fatal("retried init did not return the identical ack")
	}
	if got := r2.rs.session.generationNow(); got != gen {
		t.Fatalf("retry rebuilt the session: generation %d -> %d", gen, got)
	}

	otherNonce := nonce32(t, 0x55)
	otherInit := testInitPayload(t, client, exit, otherNonce)
	rawOther, err := frame.EncodeAuth(otherInit, 1200, frame.TypeSessionInit, 0, 0, r2.rs.keys.fwdIn, r2.rs.keys.inFwd)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r2.rs.acceptSessionInit(decode(t, rawOther)); err == nil {
		t.Fatal("a second, different init rebuilt the session")
	}
	if got := r2.rs.session.generationNow(); got != gen {
		t.Fatalf("rejected init changed the session generation: %d -> %d", gen, got)
	}
}

// Data frames are rejected until session-init has installed a context. The
// client side likewise refuses to seal before establishment.
func TestDataBeforeSessionInitRejected(t *testing.T) {
	pos1 := newTestNode(t)
	exit := newTestNode(t)
	r2 := newTestRelaySession(t, 2, exit, pos1.pub, nil, exit.key.Bytes())

	clientSess, _ := newSessionState("matrix", 1)
	if _, err := clientSess.sealForward([]byte("x"), frame.TypeForward, 1); err == nil {
		t.Fatal("client sealed data before the session was established")
	}

	inner := bytes.Repeat([]byte{0x42}, 64)
	raw := sessionDataFrame(t, r2.rs, inner, 1)
	if _, _, _, err := r2.rs.acceptExitData(decode(t, raw)); err == nil {
		t.Fatal("exit accepted data before session-init")
	}
	if r2.rs.inFwdRecv.Has(1) {
		t.Fatal("rejected pre-session frame moved the exit meter")
	}
	if r2.rs.stats.direction(true, false).frames != 0 {
		t.Fatal("rejected pre-session frame moved stats")
	}
}

// The exit rejects the wrong key, wrong direction, wrong session/type AAD, and
// a replayed session nonce even if the outer per-hop MAC and sequence are new.
func TestExitRejectsWrongSessionKeyDirectionAndNonceReplay(t *testing.T) {
	client := newTestNode(t)
	pos1 := newTestNode(t)
	exit := newTestNode(t)
	r2 := newTestRelaySession(t, 2, exit, pos1.pub, nil, exit.key.Bytes())
	clientSess, exitSess := newTestSessionPair(t, client, exit)
	r2.rs.session = exitSess

	aad := frame.SessionAAD("matrix", 1, frame.Forward, frame.TypeForward)
	seal := func(key []byte, a []byte, seq uint64) []byte {
		t.Helper()
		b, err := handshake.SealSession(key, a, []byte("payload"), seq)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	good, err := clientSess.sealForward([]byte("payload"), frame.TypeForward, 1)
	if err != nil {
		t.Fatal(err)
	}

	randomKey := make([]byte, handshake.SessionKeySize)
	if _, err := rand.Read(randomKey); err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"wrong key":       seal(randomKey, aad, 1),
		"wrong session":   seal(pickForwardKey(t, client, exit), frame.SessionAAD("other", 1, frame.Forward, frame.TypeForward), 1),
		"wrong type":      seal(pickForwardKey(t, client, exit), frame.SessionAAD("matrix", 1, frame.Forward, frame.TypeReply), 1),
		"bad nonce":       badNonceSeal(t, pickForwardKey(t, client, exit), aad),
		"unauthenticated": bytes.Repeat([]byte{0x00}, 28+7),
	}
	// Wrong direction: seal with the reverse key while keeping forward AAD.
	wrongDir, err := clientSess.sealReverse([]byte("payload"), frame.TypeForward, 1)
	if err != nil {
		t.Fatal(err)
	}
	cases["wrong direction"] = wrongDir

	for name, inner := range cases {
		raw := sessionDataFrame(t, r2.rs, inner, 10)
		if _, _, _, err := r2.rs.acceptExitData(decode(t, raw)); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if r2.rs.inFwdRecv.Cached() != nil && len(r2.rs.inFwdRecv.Cached()) != 0 {
		t.Fatal("rejected frames moved the exit batch cache")
	}

	// A valid frame is accepted and metered.
	raw := sessionDataFrame(t, r2.rs, good, 1)
	_, plain, fresh, err := r2.rs.acceptExitData(decode(t, raw))
	if err != nil || !fresh || string(plain) != "payload" {
		t.Fatalf("valid frame: fresh=%v plain=%q err=%v", fresh, plain, err)
	}
	// Replaying the outer seq is answered from the batch cache, not decrypted.
	_, plain2, fresh2, err := r2.rs.acceptExitData(decode(t, raw))
	if err != nil || fresh2 || plain2 != nil {
		t.Fatalf("outer replay: fresh=%v plain=%q err=%v", fresh2, plain2, err)
	}
	// Replaying the inner cell under a new outer seq must be rejected by the
	// session replay window.
	rawReplay := sessionDataFrame(t, r2.rs, good, 2)
	if _, _, _, err := r2.rs.acceptExitData(decode(t, rawReplay)); err == nil {
		t.Fatal("inner session nonce replay under a new outer seq was accepted")
	}
}

// The client applies the same session replay/direction checks on reverse data.
func TestClientRejectsReverseReplayAndWrongDirection(t *testing.T) {
	client := newTestNode(t)
	exit := newTestNode(t)
	clientSess, exitSess := newTestSessionPair(t, client, exit)

	reply, err := exitSess.sealReverse([]byte("reply"), frame.TypeReply, 1)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := clientSess.openReverse(reply, frame.TypeReply)
	if err != nil || string(plain) != "reply" {
		t.Fatalf("valid reverse data: %q %v", plain, err)
	}
	if _, err := clientSess.openReverse(reply, frame.TypeReply); err == nil {
		t.Fatal("reverse session nonce replay was accepted")
	}
	wrong, err := exitSess.sealForward([]byte("wrong"), frame.TypeForward, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := clientSess.openReverse(wrong, frame.TypeReply); err == nil {
		t.Fatal("forward-key frame opened as reverse data")
	}
}

// Stats must report the exact 28-byte AEAD expansion and the separate
// one-time handshake bytes.
func TestSessionStatsExactOverheadAndHandshakeBytes(t *testing.T) {
	cs, _ := newSessionState("matrix", 1)
	cs.recordInit(handshake.SessionInitSize, sessionControlFrameSize)
	cs.recordAck(handshake.SessionAckSize, sessionControlFrameSize)
	initFrames, ackFrames, initInner, ackInner, initWire, ackWire := cs.handshakeSnapshot()
	if initFrames != 1 || ackFrames != 1 {
		t.Fatalf("handshake frames = %d/%d", initFrames, ackFrames)
	}
	if initInner != 97 || ackInner != 97 || initWire != 1200 || ackWire != 1200 {
		t.Fatalf("handshake bytes = %d/%d inner %d/%d wire", initInner, ackInner, initWire, ackWire)
	}

	c := newNodeStats()
	c.recordData(true, true, 100, 128, frame.MinFrameSize(128))
	c.recordData(true, true, 50, 78, frame.MinFrameSize(78))
	fwd := c.direction(true, true)
	if got := fwd.plainBytes; got != 150 {
		t.Fatalf("ip_bytes=%d", got)
	}
	if got := fwd.frames; got != 2 {
		t.Fatalf("data_frames=%d", got)
	}
	if got := fwd.cryptoOverhead; got != 56 {
		t.Fatalf("crypto_overhead=%d", got)
	}
	if got := fwd.perFrameOverhead(); got != 28 || handshake.SessionOverhead != 28 {
		t.Fatalf("per_frame_overhead=%d, want 28", got)
	}
	if fwd.paddingBytes != 0 || fwd.paddedFrames != 0 || fwd.frameBytes != int64(frame.MinFrameSize(128)+frame.MinFrameSize(78)) {
		t.Fatalf("zero-padding stats = %+v", fwd)
	}
}

func badNonceSeal(t *testing.T, key, aad []byte) []byte {
	t.Helper()
	sealed, err := handshake.SealSession(key, aad, []byte("payload"), 2)
	if err != nil {
		t.Fatal(err)
	}
	sealed[0] = 1 // non-zero high prefix; the sequence format is invalid
	return sealed
}

func pickForwardKey(t *testing.T, client, exit testNode) []byte {
	t.Helper()
	keys, err := handshake.Agree(client.key.Bytes(), exit.pub, "matrix", 1, nonce32(t, 0x11), nonce32(t, 0x22))
	if err != nil {
		t.Fatal(err)
	}
	return keys.Forward
}

// End-to-end key confirmation: a relay can re-MAC a modified init/ack for the
// next link, but cannot forge the X25519-based proof. The exit and client must
// reject substituted payloads instead of installing a wrong session.
func TestSessionInitAckKeyConfirmationRejectsTamper(t *testing.T) {
	client := newTestNode(t)
	fake := newTestNode(t)
	pos1 := newTestNode(t)
	exit := newTestNode(t)
	r2 := newTestRelaySession(t, 2, exit, pos1.pub, nil, exit.key.Bytes())
	clientNonce := nonce32(t, 0x77)
	valid := testInitPayload(t, client, exit, clientNonce)

	// Tamper the proof but keep a valid per-hop MAC.
	badProof := append([]byte(nil), valid...)
	badProof[len(badProof)-1] ^= 0xff
	raw, err := frame.EncodeAuth(badProof, 1200, frame.TypeSessionInit, 0, 0, r2.rs.keys.fwdIn, r2.rs.keys.inFwd)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r2.rs.acceptSessionInit(decode(t, raw)); err == nil {
		t.Fatal("exit accepted a session init with a tampered key-confirmation proof")
	}
	if r2.rs.session != nil && r2.rs.session.establishedNow() {
		t.Fatal("tampered init installed a session")
	}

	// Substitute the client public key while replaying the real client's proof.
	fakePub, fakeNonce := fake.pub, nonce32(t, 0x78)
	shared, err := handshake.SessionSecret(client.key.Bytes(), exit.pub)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := handshake.SessionInitProof(shared, "matrix", 1, client.pub, clientNonce)
	if err != nil {
		t.Fatal(err)
	}
	substituted, err := handshake.MarshalSessionInit(fakePub, fakeNonce, proof)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = frame.EncodeAuth(substituted, 1200, frame.TypeSessionInit, 0, 0, r2.rs.keys.fwdIn, r2.rs.keys.inFwd)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r2.rs.acceptSessionInit(decode(t, raw)); err == nil {
		t.Fatal("exit accepted a substituted client public key")
	}
	if r2.rs.session != nil && r2.rs.session.establishedNow() {
		t.Fatal("substituted init installed a session")
	}

	// Valid init establishes, then a tampered ack proof must not install keys at
	// the client.
	raw, err = frame.EncodeAuth(valid, 1200, frame.TypeSessionInit, 0, 0, r2.rs.keys.fwdIn, r2.rs.keys.inFwd)
	if err != nil {
		t.Fatal(err)
	}
	ackInner, err := r2.rs.acceptSessionInit(decode(t, raw))
	if err != nil {
		t.Fatalf("valid init rejected: %v", err)
	}
	cn, exitNonce, ackProof, err := handshake.ParseSessionAck(ackInner)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cn, clientNonce) {
		t.Fatal("ack client nonce mismatch")
	}
	cs, err := newSessionState("matrix", 1)
	if err != nil {
		t.Fatal(err)
	}
	badAck := append([]byte(nil), ackProof...)
	badAck[0] ^= 0xff
	if err := cs.installAsClient(client.key.Bytes(), client.pub, exit.pub, clientNonce, exitNonce, badAck); err == nil {
		t.Fatal("client accepted a tampered ack proof")
	}
	if cs.establishedNow() {
		t.Fatal("tampered ack installed a client session")
	}
	if err := cs.installAsClient(client.key.Bytes(), client.pub, exit.pub, clientNonce, exitNonce, ackProof); err != nil {
		t.Fatalf("valid ack proof rejected: %v", err)
	}
}

// Session control frames are MACed like data. A relay that cannot produce the
// link MAC cannot install a session or forward a forged ack.
func TestSessionControlFramesRequireLinkMAC(t *testing.T) {
	client := newTestNode(t)
	pos1 := newTestNode(t)
	exit := newTestNode(t)
	r2 := newTestRelaySession(t, 2, exit, pos1.pub, nil, exit.key.Bytes())
	clientNonce := nonce32(t, 0x81)
	initInner := testInitPayload(t, client, exit, clientNonce)

	otherKey := testKey(t)
	bad, err := frame.EncodeAuth(initInner, 1200, frame.TypeSessionInit, 0, 0, otherKey.Priv[:32], r2.rs.keys.inFwd)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r2.rs.acceptSessionInit(decode(t, bad)); err == nil {
		t.Fatal("exit accepted a session init with an unrelated link MAC key")
	}
	if r2.rs.session != nil && r2.rs.session.establishedNow() {
		t.Fatal("forged init installed a session")
	}

	// A valid init establishes; a forged ack MAC must be rejected by a relay.
	good, err := frame.EncodeAuth(initInner, 1200, frame.TypeSessionInit, 0, 0, r2.rs.keys.fwdIn, r2.rs.keys.inFwd)
	if err != nil {
		t.Fatal(err)
	}
	ackInner, err := r2.rs.acceptSessionInit(decode(t, good))
	if err != nil {
		t.Fatalf("valid init rejected: %v", err)
	}
	r1 := newTestRelaySession(t, 1, pos1, client.pub, exit.pub, nil)
	badAck, err := frame.EncodeAuth(ackInner, 1200, frame.TypeSessionAck, 0, 0, otherKey.Priv[:32], r1.rs.keys.inRev)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r1.rs.forwardSessionAck(decode(t, badAck)); err == nil {
		t.Fatal("relay forwarded an ack with a forged MAC")
	}
}
