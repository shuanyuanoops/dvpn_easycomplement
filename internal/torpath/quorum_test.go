package torpath

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"
)

func TestSeedSharesQuorum(t *testing.T) {
	shares, err := NewSeedShares(3, 2)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := CombineSeed(shares[:2])
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range shares {
		if bytes.Equal(s.Y[:], seed[:]) {
			t.Fatal("single share equals seed")
		}
		if s.Commit != sha256.Sum256(s.Y[:]) {
			t.Fatal("commit mismatch")
		}
	}
	if _, err := CombineSeed(shares[:1]); err == nil {
		t.Fatal("one share must not combine")
	}
	// Any two distinct shares reconstruct the same seed.
	seed2, err := CombineSeed([]SeedShare{shares[0], shares[2]})
	if err != nil || seed2 != seed {
		t.Fatalf("second pair mismatch: %v %x %x", err, seed, seed2)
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
	shares, _ := NewSeedShares(3, 2)
	seed, _ := CombineSeed(shares[:2])
	n, err := BuildBlindSeeded([][]byte{c.Pub()}, e, m, x, seed)
	if err != nil {
		t.Fatal(err)
	}
	if len(n.Rows) != 1 {
		t.Fatalf("rows=%d", len(n.Rows))
	}
}

func TestASPublishMatrix(t *testing.T) {
	nodes, err := NewASNodes(3, 2)
	if err != nil {
		t.Fatal(err)
	}
	cp, _ := NewClient("c0", "10.99.0.2")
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
	n, err := PublishMatrix(nodes[:2], [][]byte{cp.Pub()}, e, m, x)
	if err != nil {
		t.Fatal(err)
	}
	if len(n.Rows) != 1 {
		t.Fatalf("rows=%d", len(n.Rows))
	}
	for _, node := range nodes {
		if node.Share.Commit == [32]byte{} {
			t.Fatal("empty share commit")
		}
	}
}

func TestTamperedSeedShareFails(t *testing.T) {
	shares, _ := NewSeedShares(3, 2)
	shares[0].Y[0] ^= 1
	if _, err := CombineSeed(shares[:2]); err == nil {
		t.Fatal("tampered share must fail commit check")
	}
}

func TestPublishSubmissions(t *testing.T) {
	nodes, _ := NewASNodes(3, 2)
	cp, _ := NewClient("c0", "10.99.0.2")
	relays := mkRelays(t)
	subs := []Submission{{Role: 3, Pub: cp.Pub()}}
	for _, r := range relays {
		switch {
		case strings.HasPrefix(r.ID, "entry"):
			subs = append(subs, Submission{Role: 0, Pub: r.Pub()})
		case strings.HasPrefix(r.ID, "middle"):
			subs = append(subs, Submission{Role: 1, Pub: r.Pub()})
		case strings.HasPrefix(r.ID, "exit"):
			subs = append(subs, Submission{Role: 2, Pub: r.Pub()})
		}
	}
	n, err := PublishSubmissions(nodes[:2], subs)
	if err != nil {
		t.Fatal(err)
	}
	if len(n.Rows) != 1 {
		t.Fatalf("rows=%d", len(n.Rows))
	}
}
