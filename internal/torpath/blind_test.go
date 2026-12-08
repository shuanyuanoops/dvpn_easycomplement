package torpath

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBlindBuildHasOnlyPublicKeys(t *testing.T) {
	cp, _ := NewClient("c0", "10.99.0.2")
	cpub := cp.Pub()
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
	n, err := BuildBlind([][]byte{cpub}, e, m, x)
	if err != nil {
		t.Fatal(err)
	}
	if len(n.Rows) != 1 {
		t.Fatalf("rows=%d", len(n.Rows))
	}
	if _, ok := n.RowForClient(cpub); !ok {
		t.Fatal("client row not found by temp pub")
	}
	b, _ := json.Marshal(n.Rows)
	s := string(b)
	for _, bad := range []string{"entry-", "middle-", "exit-", "10.0.0", "AS"} {
		if strings.Contains(s, bad) {
			t.Fatalf("blind matrix leaks %q: %s", bad, s)
		}
	}
}

func TestBlindLookupAndData(t *testing.T) {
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
	n, err := BuildBlind([][]byte{c.Pub()}, e, m, x)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.Lookup([]*Client{c}, relays); err != nil {
		t.Fatal(err)
	}
	if c.EntryIP == "" {
		t.Fatal("no entry IP")
	}
	cell, err := n.SealData(c, []byte("blind data"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := n.PeelData(c, cell)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "blind data" {
		t.Fatalf("got %q", got)
	}
}
