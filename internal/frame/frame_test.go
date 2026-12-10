package frame

import "testing"

func TestRoundTrip(t *testing.T) {
	inner := []byte("hello onion")
	b, err := Encode(inner, 64, TypeForward, 0xdeadbeef, 42)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 64 {
		t.Fatalf("frame len=%d", len(b))
	}
	got, typ, tag, seq, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	if typ != TypeForward || tag != 0xdeadbeef || seq != 42 || string(got) != string(inner) {
		t.Fatalf("typ=%d tag=%x seq=%d got=%q", typ, tag, seq, got)
	}
}

func TestTooLarge(t *testing.T) {
	if _, err := Encode(make([]byte, 100), 64, TypeForward, 1, 1); err == nil {
		t.Fatal("expected error")
	}
}

func TestReplyType(t *testing.T) {
	b, err := Encode([]byte("x"), 32, TypeReply, 7, 9)
	if err != nil {
		t.Fatal(err)
	}
	_, typ, tag, seq, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	if typ != TypeReply || tag != 7 || seq != 9 {
		t.Fatalf("typ=%d tag=%d seq=%d", typ, tag, seq)
	}
}

func TestMeteredRoundTrip(t *testing.T) {
	inner := []byte("hello")
	b, err := EncodeMetered(inner, 64, TypeSingle, 0xdeadbeef, 42, 398)
	if err != nil {
		t.Fatal(err)
	}
	got, typ, tag, seq, metered, err := DecodeMetered(b)
	if err != nil {
		t.Fatal(err)
	}
	if typ != TypeSingle || tag != 0xdeadbeef || seq != 42 || metered != 398 || string(got) != string(inner) {
		t.Fatalf("typ=%d tag=%x seq=%d metered=%d got=%q", typ, tag, seq, metered, got)
	}
	// The legacy four-value Decode still ignores metered but must see the same
	// sequence and inner cell.
	got, typ, tag, seq, err = Decode(b)
	if err != nil || typ != TypeSingle || tag != 0xdeadbeef || seq != 42 || string(got) != string(inner) {
		t.Fatalf("legacy Decode: typ=%d tag=%x seq=%d got=%q err=%v", typ, tag, seq, got, err)
	}
	// Encode leaves metered at zero.
	b, err = Encode(inner, 64, TypeSingle, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, metered, err = DecodeMetered(b); err != nil || metered != 0 {
		t.Fatalf("Encode metered=%d err=%v", metered, err)
	}
}
