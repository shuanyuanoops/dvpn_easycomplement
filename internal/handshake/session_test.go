package handshake

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"testing"
)

func x25519Pair(t *testing.T) (*ecdh.PrivateKey, []byte) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k, k.PublicKey().Bytes()
}

func filled(b byte) []byte { return bytes.Repeat([]byte{b}, SessionNonceSize) }

func TestAgreeIsSymmetricAndDirectionBound(t *testing.T) {
	client, clientPub := x25519Pair(t)
	exit, exitPub := x25519Pair(t)
	cn, en := filled(0x11), filled(0x22)

	ck, err := Agree(client.Bytes(), exitPub, "matrix", 1, cn, en)
	if err != nil {
		t.Fatalf("client Agree: %v", err)
	}
	ek, err := Agree(exit.Bytes(), clientPub, "matrix", 1, cn, en)
	if err != nil {
		t.Fatalf("exit Agree: %v", err)
	}
	if !bytes.Equal(ck.Forward, ek.Forward) || !bytes.Equal(ck.Reverse, ek.Reverse) {
		t.Fatal("client and exit derived different session keys")
	}
	if !ck.Valid() {
		t.Fatal("derived key pair is not valid")
	}
	if bytes.Equal(ck.Forward, ck.Reverse) {
		t.Fatal("forward and reverse keys are identical")
	}
	if bytes.Equal(ck.Forward, client.Bytes()) || bytes.Equal(ck.Forward, exit.Bytes()) {
		t.Fatal("session key equals a private key")
	}

	// Every bound input must change the derived keys.
	cases := map[string]struct {
		session string
		epoch   int64
		cn, en  []byte
	}{
		"session": {"other", 1, cn, en},
		"epoch":   {"matrix", 2, cn, en},
		"client":  {"matrix", 1, filled(0x33), en},
		"exit":    {"matrix", 1, cn, filled(0x44)},
	}
	for name, tc := range cases {
		k, err := Agree(client.Bytes(), exitPub, tc.session, tc.epoch, tc.cn, tc.en)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if bytes.Equal(k.Forward, ck.Forward) || bytes.Equal(k.Reverse, ck.Reverse) {
			t.Fatalf("%s did not change the session keys", name)
		}
	}

	// A different X25519 peer must not produce the same key.
	other, otherPub := x25519Pair(t)
	ok, err := Agree(other.Bytes(), exitPub, "matrix", 1, cn, en)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(ok.Forward, ck.Forward) {
		t.Fatal("a different client private key produced the same session key")
	}
	_ = otherPub
}

func TestAgreeRejectsMalformedInputs(t *testing.T) {
	client, clientPub := x25519Pair(t)
	cn, en := filled(1), filled(2)

	if _, err := Agree(make([]byte, 31), clientPub, "matrix", 1, cn, en); err == nil {
		t.Fatal("accepted a short private key")
	}
	if _, err := Agree(client.Bytes(), make([]byte, 31), "matrix", 1, cn, en); err == nil {
		t.Fatal("accepted a short peer key")
	}
	if _, err := Agree(client.Bytes(), make([]byte, 32), "matrix", 1, cn, en); err == nil {
		t.Fatal("accepted an all-zero low-order peer key")
	}
	if _, err := Agree(client.Bytes(), clientPub, "", 1, cn, en); err == nil {
		t.Fatal("accepted an empty session id")
	}
	if _, err := Agree(client.Bytes(), clientPub, "matrix", 0, cn, en); err == nil {
		t.Fatal("accepted epoch 0")
	}
	if _, err := Agree(client.Bytes(), clientPub, "matrix", 1, cn[:31], en); err == nil {
		t.Fatal("accepted a short client nonce")
	}
	if _, err := Agree(client.Bytes(), clientPub, "matrix", 1, cn, en[:31]); err == nil {
		t.Fatal("accepted a short exit nonce")
	}
}

func TestSealOpenSessionAndWrongInputs(t *testing.T) {
	client, clientPub := x25519Pair(t)
	exit, exitPub := x25519Pair(t)
	cn, en := filled(0x55), filled(0x66)
	keys, err := Agree(client.Bytes(), exitPub, "matrix", 1, cn, en)
	if err != nil {
		t.Fatal(err)
	}
	exitKeys, err := Agree(exit.Bytes(), clientPub, "matrix", 1, cn, en)
	if err != nil {
		t.Fatal(err)
	}
	aad := []byte("session/1/forward/TypeForward")
	plain := []byte("the quick brown fox")

	sealed, err := SealSession(keys.Forward, aad, plain, 7)
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) != len(plain)+SessionOverhead {
		t.Fatalf("sealed len=%d, want plaintext+%d", len(sealed), SessionOverhead)
	}
	if SessionOverhead != 28 {
		t.Fatalf("SessionOverhead=%d, want 28", SessionOverhead)
	}
	got, seq, err := OpenSession(exitKeys.Forward, aad, sealed)
	if err != nil {
		t.Fatalf("valid session frame rejected: %v", err)
	}
	if seq != 7 || !bytes.Equal(got, plain) {
		t.Fatalf("opened seq=%d plain=%q", seq, got)
	}

	// Wrong key (including the reverse key), wrong AAD, wrong nonce and any
	// tampered byte must fail authentication.
	if _, _, err := OpenSession(exitKeys.Reverse, aad, sealed); err == nil {
		t.Fatal("forward frame opened with the reverse key")
	}
	if _, _, err := OpenSession(append([]byte(nil), exitKeys.Forward...), []byte("other aad"), sealed); err == nil {
		t.Fatal("frame opened with different AAD")
	}
	tampered := append([]byte(nil), sealed...)
	tampered[0] ^= 1 // nonce
	if _, _, err := OpenSession(exitKeys.Forward, aad, tampered); err == nil {
		t.Fatal("tampered nonce accepted")
	}
	tampered = append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 1
	if _, _, err := OpenSession(exitKeys.Forward, aad, tampered); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
	if _, _, err := OpenSession(exitKeys.Forward, aad, sealed[:SessionOverhead-1]); err == nil {
		t.Fatal("short sealed payload accepted")
	}
	if _, err := SealSession(keys.Forward, aad, plain, 0); err == nil {
		t.Fatal("sealed with reserved sequence 0")
	}
	if _, err := SealSession(keys.Forward[:31], aad, plain, 1); err == nil {
		t.Fatal("sealed with a short key")
	}
}

func TestSessionNonceEncodingAndReplayGuard(t *testing.T) {
	n1 := SessionNonce(1)
	n2 := SessionNonce(2)
	n1again := SessionNonce(1)
	if !bytes.Equal(n1, n1again) {
		t.Fatal("SessionNonce is not deterministic")
	}
	if bytes.Equal(n1, n2) {
		t.Fatal("different sequences produced the same nonce")
	}
	if !bytes.Equal(n1[:4], []byte{0, 0, 0, 0}) {
		t.Fatalf("nonce high prefix = %x, want zeros", n1[:4])
	}
	seq, err := SessionNonceSeq(n1)
	if err != nil || seq != 1 {
		t.Fatalf("SessionNonceSeq = %d, %v", seq, err)
	}
	if _, err := SessionNonceSeq(make([]byte, SessionNonceBufSize)); err == nil {
		t.Fatal("accepted sequence 0")
	}
	bad := append([]byte(nil), n1...)
	bad[0] = 1
	if _, err := SessionNonceSeq(bad); err == nil {
		t.Fatal("accepted a non-zero high prefix")
	}
	if _, err := SessionNonceSeq(n1[:11]); err == nil {
		t.Fatal("accepted a short nonce")
	}

	var g ReplayGuard
	if !g.Accept(1) || g.Accept(1) {
		t.Fatal("guard did not reject a duplicate")
	}
	if !g.Accept(3) || !g.Accept(2) {
		t.Fatal("guard rejected fresh out-of-order sequences")
	}
	if g.Accept(2) || g.Accept(3) {
		t.Fatal("guard accepted a replayed sequence")
	}
	if g.Accept(0) {
		t.Fatal("guard accepted sequence 0")
	}
	// Move far ahead, then old values outside the 64-entry window are rejected.
	if !g.Accept(1000) || g.Accept(936) {
		t.Fatal("guard window is not bounded")
	}
	if !g.Accept(999) {
		t.Fatal("guard rejected a sequence inside the window")
	}
	if !g.Seen(999) || g.Seen(1) {
		t.Fatal("Seen returned the wrong window state")
	}
}

func TestSessionInitAckWireFormat(t *testing.T) {
	pub, nonce, exitNonce := filled(0xaa)[:PubSize], filled(0xbb), filled(0xcc)
	proof := bytes.Repeat([]byte{0xdd}, sha256.Size)
	init, err := MarshalSessionInit(pub, nonce, proof)
	if err != nil {
		t.Fatal(err)
	}
	if len(init) != SessionInitSize || SessionInitSize != 1+32+32+32 {
		t.Fatalf("init len=%d", len(init))
	}
	gotPub, gotNonce, gotProof, err := ParseSessionInit(init)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotPub, pub) || !bytes.Equal(gotNonce, nonce) || !bytes.Equal(gotProof, proof) {
		t.Fatal("session init round trip mismatch")
	}
	if _, _, _, err := ParseSessionInit(init[:len(init)-1]); err == nil {
		t.Fatal("accepted a short init")
	}
	bad := append([]byte(nil), init...)
	bad[0] = SessionVersion + 1
	if _, _, _, err := ParseSessionInit(bad); err == nil {
		t.Fatal("accepted the wrong init version")
	}

	ack, err := MarshalSessionAck(nonce, exitNonce, proof)
	if err != nil {
		t.Fatal(err)
	}
	if len(ack) != SessionAckSize || SessionAckSize != 1+32+32+32 {
		t.Fatalf("ack len=%d", len(ack))
	}
	gotCN, gotEN, gotAP, err := ParseSessionAck(ack)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotCN, nonce) || !bytes.Equal(gotEN, exitNonce) || !bytes.Equal(gotAP, proof) {
		t.Fatal("session ack round trip mismatch")
	}
	bad[0] = SessionVersion + 1
	if _, _, _, err := ParseSessionAck(bad[:SessionAckSize]); err == nil {
		t.Fatal("accepted the wrong ack version")
	}
	if _, err := MarshalSessionInit(pub[:31], nonce, proof); err == nil {
		t.Fatal("accepted a short client pub")
	}
	if _, err := MarshalSessionAck(nonce[:31], exitNonce, proof); err == nil {
		t.Fatal("accepted a short client nonce")
	}
	if _, err := MarshalSessionInit(pub, nonce, proof[:31]); err == nil {
		t.Fatal("accepted a short init proof")
	}
	if _, err := MarshalSessionAck(nonce, exitNonce, proof[:31]); err == nil {
		t.Fatal("accepted a short ack proof")
	}
}

// Key-confirmation proofs bind the init/ack payloads to the X25519 shared
// secret, so a path relay that re-MACs a modified control frame cannot install
// a session with a substituted client public key or exit nonce.
func TestSessionInitAckProofs(t *testing.T) {
	client, clientPub := x25519Pair(t)
	exit, exitPub := x25519Pair(t)
	cn, en := filled(0x71), filled(0x72)
	cs, err := SessionSecret(client.Bytes(), exitPub)
	if err != nil {
		t.Fatal(err)
	}
	es, err := SessionSecret(exit.Bytes(), clientPub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cs, es) {
		t.Fatal("session secrets differ")
	}
	initProof, err := SessionInitProof(cs, "matrix", 1, clientPub, cn)
	if err != nil {
		t.Fatal(err)
	}
	if len(initProof) != sha256.Size {
		t.Fatalf("init proof len=%d", len(initProof))
	}
	want, err := SessionInitProof(es, "matrix", 1, clientPub, cn)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(initProof, want) {
		t.Fatal("client and exit init proofs differ")
	}
	for name, got := range map[string][]byte{
		"client pub":   mustInitProof(t, cs, "matrix", 1, filled(0x99)[:PubSize], cn),
		"client nonce": mustInitProof(t, cs, "matrix", 1, clientPub, filled(0x98)),
		"session":      mustInitProof(t, cs, "other", 1, clientPub, cn),
		"epoch":        mustInitProof(t, cs, "matrix", 2, clientPub, cn),
	} {
		if bytes.Equal(got, initProof) {
			t.Fatalf("%s did not change the init proof", name)
		}
	}

	ackProof, err := SessionAckProof(es, "matrix", 1, cn, en)
	if err != nil {
		t.Fatal(err)
	}
	want, err = SessionAckProof(cs, "matrix", 1, cn, en)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ackProof, want) {
		t.Fatal("client and exit ack proofs differ")
	}
	for name, got := range map[string][]byte{
		"client nonce": mustAckProof(t, es, "matrix", 1, filled(0x97), en),
		"exit nonce":   mustAckProof(t, es, "matrix", 1, cn, filled(0x96)),
		"session":      mustAckProof(t, es, "other", 1, cn, en),
		"epoch":        mustAckProof(t, es, "matrix", 2, cn, en),
	} {
		if bytes.Equal(got, ackProof) {
			t.Fatalf("%s did not change the ack proof", name)
		}
	}
}

func mustInitProof(t *testing.T, shared []byte, session string, epoch int64, pub, nonce []byte) []byte {
	t.Helper()
	p, err := SessionInitProof(shared, session, epoch, pub, nonce)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func mustAckProof(t *testing.T, shared []byte, session string, epoch int64, cn, en []byte) []byte {
	t.Helper()
	p, err := SessionAckProof(shared, session, epoch, cn, en)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The exact per-frame expansion is 28 bytes. This is the value reported by the
// data-plane stats and it is not reduced by an implicit nonce.
func TestSessionOverheadIsExactlyNoncePlusTag(t *testing.T) {
	if SessionOverhead != 28 || SessionNonceBufSize+SessionTagSize != 28 {
		t.Fatalf("SessionOverhead = %d, want 28", SessionOverhead)
	}
	for _, n := range []int{0, 1, 64, 1200} {
		key := bytes.Repeat([]byte{7}, SessionKeySize)
		sealed, err := SealSession(key, nil, make([]byte, n), 1)
		if err != nil {
			t.Fatalf("n=%d: %v", n, err)
		}
		if len(sealed) != n+28 {
			t.Fatalf("n=%d: sealed=%d, want %d", n, len(sealed), n+28)
		}
	}
}

// Baseline measured through the legacy per-packet functions still used by
// setup/torpath (not by the matrix data plane): a forward packet carried a
// fresh 32-byte ephemeral public key plus a 32-byte client public-key prefix;
// a reverse packet carried only the ephemeral public key. Both carried a
// 12-byte nonce and a 16-byte tag. This test records the exact old expansion
// used in the before/after report.
func TestLegacyPerPacketOverheadBaseline(t *testing.T) {
	pub, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := Seal(pub, make([]byte, 64))
	if err != nil {
		t.Fatal(err)
	}
	if got := len(sealed) - 64; got != 60 {
		t.Fatalf("legacy reverse overhead=%d, want 60", got)
	}
	if got := len(sealed) + 32 - 64; got != 92 {
		t.Fatalf("legacy forward overhead=%d (client pub prefix + legacy Seal), want 92", got)
	}
}
