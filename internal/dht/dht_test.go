package dht

import (
	"fmt"
	"testing"
)

func TestPutGetReplicatesToKClosest(t *testing.T) {
	var nodes []*Node
	for i := 0; i < 20; i++ {
		nodes = append(nodes, NewNode(fmt.Sprintf("node-%d", i)))
	}
	for _, n := range nodes {
		for _, p := range nodes {
			n.AddPeer(p)
		}
	}
	nodes[0].Put("relay-entry-0", []byte("10.0.0.1:9000"), 3)
	// The value must be found from a different node, without any central store.
	got, err := nodes[11].Get("relay-entry-0", 3)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "10.0.0.1:9000" {
		t.Fatalf("got %q", got)
	}
	// It should not be replicated to all 20 nodes.
	count := 0
	for _, n := range nodes {
		n.mu.RLock()
		_, ok := n.store["relay-entry-0"]
		n.mu.RUnlock()
		if ok {
			count++
		}
	}
	if count != 3 {
		t.Fatalf("replicas=%d, want 3", count)
	}
}
