package frame

import (
	"bytes"
	"testing"
)

// AAD includes the session, epoch, direction and canonical data frame type.
// Changing any of them must change the authenticated bytes.
func TestSessionAADBindsContext(t *testing.T) {
	base := SessionAAD("matrix", 1, Forward, TypeForward)
	if len(base) == 0 {
		t.Fatal("empty AAD")
	}
	if !bytes.Contains(base, []byte("matrix")) {
		t.Fatal("AAD does not contain the session id")
	}
	cases := map[string][]byte{
		"session": SessionAAD("other", 1, Forward, TypeForward),
		"epoch":   SessionAAD("matrix", 2, Forward, TypeForward),
		"dir":     SessionAAD("matrix", 1, Reverse, TypeForward),
		"type":    SessionAAD("matrix", 1, Forward, TypeReply),
	}
	for name, aad := range cases {
		if bytes.Equal(aad, base) {
			t.Fatalf("%s did not change the AAD", name)
		}
	}
	// Deterministic for identical inputs.
	if !bytes.Equal(base, SessionAAD("matrix", 1, Forward, TypeForward)) {
		t.Fatal("SessionAAD is not deterministic")
	}
	// A session id prefix must not collide with a longer id.
	a := SessionAAD("matrix", 1, Forward, TypeForward)
	b := SessionAAD("matrix0", 1, Forward, TypeForward)
	if bytes.Equal(a, b) {
		t.Fatal("length ambiguity in session AAD")
	}
}

// Session control frames use the same authenticated envelope as data, so the
// per-hop MAC covers their type and payload before any relay acts on them.
func TestSessionControlFramesUseAuthenticatedEnvelope(t *testing.T) {
	priv, pub := xPair(t)
	ctx := testCtx(0, Forward)
	key, err := DeriveKey(priv.Bytes(), pub, ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, typ := range []byte{TypeSessionInit, TypeSessionAck} {
		inner := bytes.Repeat([]byte{0x5a}, 65)
		raw, err := EncodeAuth(inner, 1200, typ, 0, 0, key, ctx)
		if err != nil {
			t.Fatalf("type %d: %v", typ, err)
		}
		af, err := VerifyAuth(raw, key, ctx)
		if err != nil {
			t.Fatalf("type %d: %v", typ, err)
		}
		if af.Type != typ || !bytes.Equal(af.Inner, inner) {
			t.Fatalf("type %d round trip mismatch", typ)
		}
		// A session-init frame must not verify as a session-ack even though
		// both are forwarded by the same link.
		mutated := append([]byte(nil), raw...)
		if typ == TypeSessionInit {
			mutated[2] = TypeSessionAck
		} else {
			mutated[2] = TypeSessionInit
		}
		if _, err := VerifyAuth(mutated, key, ctx); err == nil {
			t.Fatalf("type %d mutation accepted", typ)
		}
	}
}
