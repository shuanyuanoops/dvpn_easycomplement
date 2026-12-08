package torpath

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func mkRelays(t *testing.T) []*Relay {
	t.Helper()
	var rs []*Relay
	for i := 0; i < 2; i++ {
		r, err := NewRelay("entry-"+string(rune('0'+i)), "10.0.0.1:1", "AS1")
		if err != nil {
			t.Fatal(err)
		}
		rs = append(rs, r)
	}
	for i := 0; i < 2; i++ {
		r, err := NewRelay("middle-"+string(rune('0'+i)), "10.0.0.2:2", "AS2")
		if err != nil {
			t.Fatal(err)
		}
		rs = append(rs, r)
	}
	for i := 0; i < 2; i++ {
		r, err := NewRelay("exit-"+string(rune('0'+i)), "10.0.0.3:3", "AS3")
		if err != nil {
			t.Fatal(err)
		}
		rs = append(rs, r)
	}
	return rs
}

func TestMatrixHidesIdentity(t *testing.T) {
	c, _ := NewClient("c0", "10.99.0.2")
	n, err := buildTest([]*Client{c}, mkRelays(t))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(n.Rows)
	s := string(b)
	for _, bad := range []string{"entry-", "middle-", "exit-", "10.0.0", "AS1", "AS2", "AS3"} {
		if strings.Contains(s, bad) {
			t.Fatalf("matrix leaks %q: %s", bad, s)
		}
	}
}

func TestPathLookupAndData(t *testing.T) {
	c, _ := NewClient("c0", "10.99.0.2")
	n, err := buildTest([]*Client{c}, mkRelays(t))
	if err != nil {
		t.Fatal(err)
	}
	neigh, err := n.Lookup()
	if err != nil {
		t.Fatal(err)
	}
	if c.EntryIP == "" {
		t.Fatal("client got no entry IP")
	}
	if len(neigh) == 0 {
		t.Fatal("no relay neighbors")
	}
	cell, err := n.SealData(c, []byte("hello torpath"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := n.PeelData(c.Row, cell)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte("hello torpath")) {
		t.Fatalf("got %q", got)
	}
}

func TestPathLookupRelayNeighbors(t *testing.T) {
	c, _ := NewClient("c0", "10.99.0.2")
	rs := mkRelays(t)
	n, err := buildTest([]*Client{c}, rs)
	if err != nil {
		t.Fatal(err)
	}
	neigh, err := n.Lookup()
	if err != nil {
		t.Fatal(err)
	}
	row := n.Rows[0]
	var entryID, middleID, exitID string
	for _, r := range rs {
		switch {
		case bytes.Equal(r.Pub(), row.EntryPub):
			entryID = r.ID
		case bytes.Equal(r.Pub(), row.MiddlePub):
			middleID = r.ID
		case bytes.Equal(r.Pub(), row.ExitPub):
			exitID = r.ID
		}
	}
	if entryID == "" || middleID == "" || exitID == "" {
		t.Fatal("row did not match relays")
	}
	if got := neigh[entryID]; got[0] != c.IP || got[1] == "" {
		t.Fatalf("entry sees %v", got)
	}
	if got := neigh[exitID]; got[0] == "" || got[1] != "" {
		t.Fatalf("exit sees %v", got)
	}
}
