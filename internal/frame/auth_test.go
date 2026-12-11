package frame

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

func xPair(t *testing.T) (*ecdh.PrivateKey, []byte) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k, k.PublicKey().Bytes()
}

func testCtx(position int, dir Direction) Context {
	return Context{Session: "matrix", Epoch: 1, Position: position, Direction: dir}
}

// Both endpoints must derive the same key from their own private key and the
// other side's public key, for every link and direction in the path.
func TestDeriveKeyIsSymmetricAndContextBound(t *testing.T) {
	a, aPub := xPair(t)
	b, bPub := xPair(t)

	ctx := testCtx(1, Forward)
	ab, err := DeriveKey(a.Bytes(), bPub, ctx)
	if err != nil {
		t.Fatal(err)
	}
	ba, err := DeriveKey(b.Bytes(), aPub, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ab, ba) {
		t.Fatal("the two endpoints derived different link keys")
	}
	if len(ab) != 32 {
		t.Fatalf("derived key len=%d", len(ab))
	}
	if bytes.Equal(ab, a.Bytes()) || bytes.Equal(ab, b.Bytes()) {
		t.Fatal("derived key equals a private key")
	}

	// Direction, session, epoch and link position must each produce a
	// different key for the same ECDH pair.
	for name, other := range map[string]Context{
		"reverse":  testCtx(1, Reverse),
		"position": testCtx(2, Forward),
		"session":  {Session: "other", Epoch: 1, Position: 1, Direction: Forward},
		"epoch":    {Session: "matrix", Epoch: 2, Position: 1, Direction: Forward},
	} {
		k, err := DeriveKey(a.Bytes(), bPub, other)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if bytes.Equal(k, ab) {
			t.Fatalf("%s did not change the derived key", name)
		}
	}
}

func TestDeriveKeyRejectsMalformedInputs(t *testing.T) {
	_, aPub := xPair(t)
	if _, err := DeriveKey(make([]byte, 31), aPub, testCtx(0, Forward)); err == nil {
		t.Fatal("accepted a short private key")
	}
	priv, _ := xPair(t)
	if _, err := DeriveKey(priv.Bytes(), make([]byte, 31), testCtx(0, Forward)); err == nil {
		t.Fatal("accepted a short peer key")
	}
	if _, err := DeriveKey(priv.Bytes(), make([]byte, 32), testCtx(0, Forward)); err == nil {
		t.Fatal("accepted an all-zero low-order peer key")
	}
	bad := testCtx(0, Forward)
	bad.Session = ""
	if _, err := DeriveKey(priv.Bytes(), aPub, bad); err == nil {
		t.Fatal("accepted a context with no session")
	}
	bad = testCtx(3, Forward)
	if _, err := DeriveKey(priv.Bytes(), aPub, bad); err == nil {
		t.Fatal("accepted an out-of-range link position")
	}
}

// The authenticated envelope keeps the 1200-byte frame size and authenticates
// type, tag, seq, inner length, inner bytes and the directed-link context.
func TestAuthFrameRoundTripAndTamper(t *testing.T) {
	priv, pub := xPair(t)
	ctx := testCtx(0, Forward)
	key, err := DeriveKey(priv.Bytes(), pub, ctx)
	if err != nil {
		t.Fatal(err)
	}
	inner := bytes.Repeat([]byte{0xa5}, 900)
	raw, err := EncodeAuth(inner, 1200, TypeSingle, 0xdeadbeef, 42, key, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 1200 {
		t.Fatalf("frame len=%d, want 1200", len(raw))
	}
	af, err := VerifyAuth(raw, key, ctx)
	if err != nil {
		t.Fatalf("valid frame rejected: %v", err)
	}
	if af.Type != TypeSingle || af.Tag != 0xdeadbeef || af.Seq != 42 || !bytes.Equal(af.Inner, inner) {
		t.Fatalf("decoded frame mismatch: type=%d tag=%x seq=%d inner=%d",
			af.Type, af.Tag, af.Seq, len(af.Inner))
	}

	// Every authenticated byte matters. Header, MAC and inner mutations must
	// all fail verification (a length prefix mutation may fail decoding).
	offsets := []int{0, 1, 2, 3, 10, 11, 18, MACOffset, MACOffset + 31, AuthHeaderSize, AuthHeaderSize + len(inner) - 1}
	for _, off := range offsets {
		cp := append([]byte(nil), raw...)
		cp[off] ^= 0xff
		if _, err := VerifyAuth(cp, key, ctx); err == nil {
			t.Fatalf("tampered byte %d accepted", off)
		}
	}

	// The old unauthenticated accessors still parse the legacy layout; an
	// authenticated frame starts with the same length prefix, but Decode must
	// not be used on it because HeaderSize != AuthHeaderSize.
	legacy, err := Encode(inner, 1200, TypeSingle, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(legacy) != 1200 {
		t.Fatalf("legacy frame len=%d", len(legacy))
	}
}

func TestAuthFrameRejectsWrongKeyContextAndDirection(t *testing.T) {
	priv, pub := xPair(t)
	ctx := testCtx(1, Forward)
	key, err := DeriveKey(priv.Bytes(), pub, ctx)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := EncodeAuth([]byte("payload"), 1200, TypeForward, 7, 9, key, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAuth(raw, key, ctx); err != nil {
		t.Fatalf("valid frame rejected: %v", err)
	}

	// Wrong direction: a forward frame must not verify under the reverse key.
	revKey, err := DeriveKey(priv.Bytes(), pub, testCtx(1, Reverse))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAuth(raw, revKey, testCtx(1, Reverse)); err == nil {
		t.Fatal("frame verified under the reverse direction key")
	}
	// Changing only the context, while keeping the right key, must also fail.
	if _, err := VerifyAuth(raw, key, testCtx(2, Forward)); err == nil {
		t.Fatal("frame verified under the wrong link position")
	}
	if _, err := VerifyAuth(raw, key, Context{Session: "other", Epoch: 1, Position: 1, Direction: Forward}); err == nil {
		t.Fatal("frame verified under the wrong session")
	}
	if _, err := VerifyAuth(raw, key, Context{Session: "matrix", Epoch: 2, Position: 1, Direction: Forward}); err == nil {
		t.Fatal("frame verified under the wrong epoch")
	}
	// Wrong key: a third party's key must not verify.
	other, otherPub := xPair(t)
	otherKey, err := DeriveKey(other.Bytes(), otherPub, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAuth(raw, otherKey, ctx); err == nil {
		t.Fatal("frame verified under an unrelated key")
	}
}

func TestAuthFrameSizeBoundary(t *testing.T) {
	priv, pub := xPair(t)
	ctx := testCtx(2, Forward)
	key, err := DeriveKey(priv.Bytes(), pub, ctx)
	if err != nil {
		t.Fatal(err)
	}
	max := 1200 - AuthHeaderSize
	if _, err := EncodeAuth(make([]byte, max), 1200, TypeForward, 1, 1, key, ctx); err != nil {
		t.Fatalf("max-size inner rejected: %v", err)
	}
	if _, err := EncodeAuth(make([]byte, max+1), 1200, TypeForward, 1, 1, key, ctx); err == nil {
		t.Fatal("oversize inner accepted")
	}
	if _, err := EncodeAuth(nil, AuthHeaderSize-1, TypeForward, 1, 1, key, ctx); err == nil {
		t.Fatal("undersized frame accepted")
	}
}

func TestAuthFrameRejectsShortAndOverlongLength(t *testing.T) {
	priv, pub := xPair(t)
	ctx := testCtx(0, Forward)
	key, err := DeriveKey(priv.Bytes(), pub, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeAuth(make([]byte, AuthHeaderSize-1)); err == nil {
		t.Fatal("short authenticated frame accepted")
	}
	raw, err := EncodeAuth([]byte("x"), 1200, TypeSingle, 1, 1, key, ctx)
	if err != nil {
		t.Fatal(err)
	}
	raw[0], raw[1] = 0xff, 0xff
	if _, err := VerifyAuth(raw, key, ctx); err == nil {
		t.Fatal("overlong authenticated length accepted")
	}
}

// Variable frame sizes are first-class: the inner length prefix stays exact,
// padding is excluded from it, and the MAC verifies for every target size.
func TestAuthFrameVariableSizes(t *testing.T) {
	priv, pub := xPair(t)
	ctx := testCtx(1, Forward)
	key, err := DeriveKey(priv.Bytes(), pub, ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{256, 512, 768, 1024, 1200} {
		for _, innerLen := range []int{1, 92, size - AuthHeaderSize} {
			if innerLen <= 0 || MinFrameSize(innerLen) > size {
				continue
			}
			inner := bytes.Repeat([]byte{byte(size)}, innerLen)
			raw, err := EncodeAuth(inner, size, TypeForward, 7, 9, key, ctx)
			if err != nil {
				t.Fatalf("size=%d inner=%d: %v", size, innerLen, err)
			}
			if len(raw) != size {
				t.Fatalf("size=%d: frame len=%d", size, len(raw))
			}
			if got := PaddingSize(innerLen, len(raw)); got != size-AuthHeaderSize-innerLen {
				t.Fatalf("size=%d inner=%d: padding=%d", size, innerLen, got)
			}
			af, err := VerifyAuth(raw, key, ctx)
			if err != nil {
				t.Fatalf("size=%d inner=%d: %v", size, innerLen, err)
			}
			if af.FrameSize != size {
				t.Fatalf("size=%d: decoded FrameSize=%d", size, af.FrameSize)
			}
			if len(af.Inner) != innerLen || !bytes.Equal(af.Inner, inner) {
				t.Fatalf("size=%d inner=%d: decoded inner len=%d", size, innerLen, len(af.Inner))
			}
		}
	}
}

// The total frame length is authenticated, so trimming or extending the
// zero padding changes the MAC input. Padding bytes themselves are required to
// be zero, so a padding byte flip is rejected at decode time.
func TestAuthFrameLengthAndPaddingTamperRejected(t *testing.T) {
	priv, pub := xPair(t)
	ctx := testCtx(0, Reverse)
	key, err := DeriveKey(priv.Bytes(), pub, ctx)
	if err != nil {
		t.Fatal(err)
	}
	inner := bytes.Repeat([]byte{0x42}, 100)
	raw, err := EncodeAuth(inner, 1200, TypeReply, 3, 4, key, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAuth(raw, key, ctx); err != nil {
		t.Fatalf("baseline frame rejected: %v", err)
	}

	// Remove trailing padding but keep the inner cell intact: the frame still
	// parses, but the authenticated total length changed.
	trimmed := append([]byte(nil), raw[:MinFrameSize(len(inner))+17]...)
	if _, err := DecodeAuth(trimmed); err != nil {
		t.Fatalf("trimmed frame should still parse (zero padding): %v", err)
	}
	if _, err := VerifyAuth(trimmed, key, ctx); err == nil {
		t.Fatal("trimmed padding accepted by MAC")
	}
	// Remove all padding.
	if _, err := VerifyAuth(raw[:MinFrameSize(len(inner))], key, ctx); err == nil {
		t.Fatal("zero-padding frame accepted")
	}
	// Append bytes: the frame length is no longer the one the sender MACed.
	extended := append(append([]byte(nil), raw...), 0, 0, 0, 0)
	if _, err := VerifyAuth(extended, key, ctx); err == nil {
		t.Fatal("extended frame accepted")
	}
	// Flip one padding byte.
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := DecodeAuth(tampered); err == nil {
		t.Fatal("nonzero padding accepted at decode")
	}
	if _, err := VerifyAuth(tampered, key, ctx); err == nil {
		t.Fatal("padding byte tamper accepted")
	}
}

// A frame exactly at the inner-capacity boundary has no padding; one byte more
// is rejected. This is the boundary the padding policy must respect.
func TestAuthFramePaddingBoundary(t *testing.T) {
	priv, pub := xPair(t)
	ctx := testCtx(2, Forward)
	key, err := DeriveKey(priv.Bytes(), pub, ctx)
	if err != nil {
		t.Fatal(err)
	}
	inner := make([]byte, 256-AuthHeaderSize)
	raw, err := EncodeAuth(inner, 256, TypeForward, 1, 1, key, ctx)
	if err != nil {
		t.Fatalf("boundary inner rejected: %v", err)
	}
	if PaddingSize(len(inner), len(raw)) != 0 {
		t.Fatalf("expected zero padding, got %d", PaddingSize(len(inner), len(raw)))
	}
	if _, err := EncodeAuth(make([]byte, len(inner)+1), 256, TypeForward, 1, 1, key, ctx); err == nil {
		t.Fatal("oversize inner accepted")
	}
}
