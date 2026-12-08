package dht

import (
	"fmt"
	"testing"
)

func TestRelayDirectory(t *testing.T) {
	var nodes []*Node
	for i := 0; i < 20; i++ {
		nodes = append(nodes, NewNode(fmt.Sprintf("n%d", i)))
	}
	for _, n := range nodes {
		for _, p := range nodes {
			n.AddPeer(p)
		}
	}
	rec := RelayRecord{ID: "entry-0", Role: "entry", Addr: "10.0.0.1:9000", Pub: "abc", AS: "AS1"}
	if err := PutRelay(nodes[0], rec, 3); err != nil {
		t.Fatal(err)
	}
	got, err := GetRelay(nodes[17], "entry-0", 3)
	if err != nil {
		t.Fatal(err)
	}
	if got != rec {
		t.Fatalf("got %+v want %+v", got, rec)
	}
}
