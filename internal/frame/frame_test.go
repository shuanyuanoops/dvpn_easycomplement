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

// The metering metric is the decoded inner length, not any sender-declared
// header value. A short inner must be reported exactly as its true length, and
// padding must never be counted.
func TestDecodeReturnsExactInnerLength(t *testing.T) {
	inner := make([]byte, 1181)
	b, err := Encode(inner, 1200, TypeSingle, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	got, _, _, _, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(inner) {
		t.Fatalf("decoded inner len=%d, want %d", len(got), len(inner))
	}
	for _, n := range []int{1, 17, 1000} {
		b, err := Encode(make([]byte, n), 1200, TypeForward, 1, 2)
		if err != nil {
			t.Fatal(err)
		}
		got, _, _, _, err := Decode(b)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != n {
			t.Fatalf("decoded inner len=%d, want %d", len(got), n)
		}
	}
}

func TestDecodeRejectsOverlongLength(t *testing.T) {
	b, err := Encode([]byte("x"), 32, TypeSingle, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	// Claim a length far beyond the datagram.
	b[0], b[1] = 0xff, 0xff
	if _, _, _, _, err := Decode(b); err == nil {
		t.Fatal("overlong length prefix accepted")
	}
}

func TestDecodeRejectsShortFrame(t *testing.T) {
	if _, _, _, _, err := Decode(make([]byte, HeaderSize-1)); err == nil {
		t.Fatal("short frame accepted")
	}
}
