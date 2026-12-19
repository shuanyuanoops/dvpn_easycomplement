package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"

	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/usage"
)

func testGrant(t *testing.T, node, link, direction string) usage.Grant {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	g := usage.Grant{
		Version: usage.GrantSchemaVersion, GrantVersion: 1,
		Session: "matrix", Client: "client", BudgetSubject: "budget", Node: node,
		Link: link, Direction: direction, Epoch: 1,
		MaxBytes: 1000, MaxPackets: 10, Price: 1,
		Expiry: time.Now().Add(time.Hour).Unix(), Nonce: "nonce",
		ReceiptPub: receipt.Pub,
	}
	usage.SignGrant(&g, priv)
	return g
}

func TestUsageQuotaRejectsBeforeForwarding(t *testing.T) {
	g := testGrant(t, "node", "matrix/1", usage.DirectionForward)
	q := newUsageQuota(&g)
	if !q.Allow(600, 1) || !q.Consume(600, 1) {
		t.Fatal("first frame should fit")
	}
	if q.Allow(500, 1) {
		t.Fatal("second frame would exceed the byte cap but was allowed")
	}
	if !q.Allow(400, 1) || !q.Consume(400, 1) {
		t.Fatal("exact remaining bytes should fit")
	}
	if q.Allow(1, 1) {
		t.Fatal("quota allowed a frame after the cap was reached")
	}
	usedBytes, usedPackets := q.Used()
	if usedBytes != 1000 || usedPackets != 2 {
		t.Fatalf("used=%d/%d", usedBytes, usedPackets)
	}
}

func TestUsageQuotaPackets(t *testing.T) {
	g := testGrant(t, "node", "matrix/1", usage.DirectionForward)
	g.MaxBytes = 100000
	g.MaxPackets = 1
	q := newUsageQuota(&g)
	if !q.Allow(1, 1) || !q.Consume(1, 1) {
		t.Fatal("first packet should fit")
	}
	if q.Allow(1, 1) {
		t.Fatal("packet cap not enforced")
	}
}

func TestRelayGrantLink(t *testing.T) {
	cases := []struct {
		pos    int
		exit   bool
		dir    linkmeter.Direction
		suffix string
	}{
		{0, false, linkmeter.Forward, "matrix/1"},
		{1, false, linkmeter.Forward, "matrix/2"},
		{2, true, linkmeter.Forward, "matrix/2"},
		{0, false, linkmeter.Reverse, "matrix/0/reverse"},
		{1, false, linkmeter.Reverse, "matrix/1/reverse"},
		{2, true, linkmeter.Reverse, "matrix/2/reverse"},
	}
	for _, tc := range cases {
		if got := relayGrantLink("matrix", tc.pos, tc.exit, tc.dir); got != tc.suffix {
			t.Fatalf("pos=%d exit=%v dir=%s got=%s want=%s", tc.pos, tc.exit, tc.dir, got, tc.suffix)
		}
	}
}

func TestLoadRelayGrantBindsNodeLinkDirection(t *testing.T) {
	dir := t.TempDir()
	node := "node-1"
	g := testGrant(t, node, "matrix/1", usage.DirectionForward)
	path := filepath.Join(dir, "grant.json")
	if err := writeUsageJSON(path, g); err != nil {
		t.Fatal(err)
	}
	got, hash, err := loadRelayGrant(path, "matrix", 1, node, "matrix/1", usage.DirectionForward, time.Now())
	if err != nil {
		t.Fatalf("load valid grant: %v", err)
	}
	if got.MaxBytes != g.MaxBytes || hash == "" {
		t.Fatalf("loaded=%+v hash=%q", got, hash)
	}
	if _, _, err := loadRelayGrant(path, "matrix", 1, node, "matrix/2", usage.DirectionForward, time.Now()); err == nil {
		t.Fatal("grant for another link accepted")
	}
	if _, _, err := loadRelayGrant(path, "matrix", 1, node, "matrix/1", usage.DirectionReverse, time.Now()); err == nil {
		t.Fatal("grant for another direction accepted")
	}
	if _, _, err := loadRelayGrant(path, "matrix", 1, "other-node", "matrix/1", usage.DirectionForward, time.Now()); err == nil {
		t.Fatal("grant for another node accepted")
	}
	// Expired grant must be rejected by the relay before it forwards anything.
	if _, _, err := loadRelayGrant(path, "matrix", 1, node, "matrix/1", usage.DirectionForward, time.Now().Add(2*time.Hour)); err == nil {
		t.Fatal("expired grant accepted")
	}
}
