package assign

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func testKeys() map[string][]byte {
	m := map[string][]byte{}
	for _, id := range []string{"entry-0", "middle-0", "exit-0"} {
		k := make([]byte, 32)
		rand.Read(k)
		m[id] = k
	}
	return m
}

func TestRouteBlobHops(t *testing.T) {
	tk := testTicket()
	keys := testKeys()
	blob, err := PackRoute(tk, keys)
	if err != nil {
		t.Fatal(err)
	}
	e, err := OpenRoute(blob, keys["entry-0"])
	if err != nil || e.Next != tk.Middle.Addr {
		t.Fatalf("entry: %+v %v", e, err)
	}
	m, err := OpenRoute(e.Inner, keys["middle-0"])
	if err != nil || m.Next != tk.Exit.Addr {
		t.Fatalf("middle: %+v %v", m, err)
	}
	x, err := OpenRoute(m.Inner, keys["exit-0"])
	if err != nil || x.Next != "dest" {
		t.Fatalf("exit: %+v %v", x, err)
	}
}

func TestThresholdRouteBlob(t *testing.T) {
	tk := testTicket()
	blob, err := PackRoute(tk, testKeys())
	if err != nil {
		t.Fatal(err)
	}
	sealed, shares, err := SealThreshold(blob, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(sealed, blob) {
		t.Fatal("blob not encrypted")
	}
	got, err := OpenThreshold(sealed, shares[:2])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, blob) {
		t.Fatal("threshold open mismatch")
	}
	if _, err := OpenThreshold(sealed, shares[1:]); err != nil {
		t.Fatal("any 2 of 3 should work")
	}
}

func TestShamirBadDuplicate(t *testing.T) {
	s, _ := Split([]byte("secret"), 2, 3)
	s[1].X = s[0].X
	if _, err := Combine(s[:2]); err == nil {
		t.Fatal("duplicate x must fail")
	}
}
