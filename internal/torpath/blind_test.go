package torpath

import (
	"bytes"
	"encoding/json"
	"slices"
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
	// A public key's random base64 can contain "AS". Check the wire fields
	// and exact source keys instead of searching inside opaque key values.
	b, err := json.Marshal(n.Rows)
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		ID                                      int
		ClientPub, EntryPub, MiddlePub, ExitPub []byte
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rows); err != nil {
		t.Fatal(err)
	}
	contains := func(keys [][]byte, key []byte) bool {
		return slices.ContainsFunc(keys, func(k []byte) bool { return bytes.Equal(k, key) })
	}
	if len(rows) != 1 || !bytes.Equal(rows[0].ClientPub, cpub) || !contains(e, rows[0].EntryPub) ||
		!contains(m, rows[0].MiddlePub) || !contains(x, rows[0].ExitPub) {
		t.Fatal("blind row did not contain only the expected public keys")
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
