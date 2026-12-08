package torpath

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"
)

func TestSeedSharesQuorum(t *testing.T) {
	var shares []SeedShare
	for i := 0; i < 3; i++ {
		s, err := NewSeedShare(i)
		if err != nil {
			t.Fatal(err)
		}
		shares = append(shares, s)
	}
	seed, err := CombineSeed(shares)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range shares {
		if bytes.Equal(s.Share[:], seed[:]) {
			t.Fatal("single share equals seed")
		}
		if s.Commit != sha256.Sum256(s.Share[:]) {
			t.Fatal("commit mismatch")
		}
	}
	if _, err := CombineSeed(shares[:2]); err == nil {
		t.Fatal("two shares must not combine")
	}
}

func TestBuildBlindSeeded(t *testing.T) {
	c, _ := NewClient("c0", "10.99.0.2")
	relays := mkRelays(t)
	var e, m, x [][]byte
	for _, r := range relays {
		switch {
		case strings.HasPrefix(r.ID, "entry"):
			e = append(e, r.Pub())
		case strings.HasPrefix(r.ID, "middle"):
			m = append(m, r.Pub())
		case strings.HasPrefix(r.ID, "exit"):
			x = append(x, r.Pub())
		}
	}
	var shares []SeedShare
	for i := 0; i < 3; i++ {
		s, _ := NewSeedShare(i)
		shares = append(shares, s)
	}
	seed, _ := CombineSeed(shares)
	n, err := BuildBlindSeeded([][]byte{c.Pub()}, e, m, x, seed)
	if err != nil {
		t.Fatal(err)
	}
	if len(n.Rows) != 1 {
		t.Fatalf("rows=%d", len(n.Rows))
	}
}
