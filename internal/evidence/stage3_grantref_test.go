package evidence

import (
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/linkmeter"
)

// A grant_ref must name an ExpectedNode, not an arbitrary node label.
func TestManifestGrantRefsRejectUnknownNode(t *testing.T) {
	client, pos0, pos1, exit := newKey(t), newKey(t), newKey(t), newKey(t)
	m := buildManifest(t, client, pos0, pos1, exit, false, nil, fixedNow().Add(30*time.Minute))
	m.GrantRefs = []GrantRef{{
		Node:      "unknown-node",
		Link:      linkmeter.LinkID(testSession, 1),
		Direction: DirectionForward,
		GrantHash: strings.Repeat("c", 64),
	}}
	err := m.Sign(client.Priv)
	if err == nil || !strings.Contains(err.Error(), "unknown node") {
		t.Fatalf("unknown grant_ref node error=%v, want unknown node error", err)
	}
	// The expected exit/relay node is accepted.
	m.GrantRefs[0].Node = EncodeKey(exit.Pub)
	if err := m.Sign(client.Priv); err != nil {
		t.Fatalf("valid grant_ref rejected: %v", err)
	}
}
