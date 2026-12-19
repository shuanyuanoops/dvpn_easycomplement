package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"net/http"
	"testing"

	"dvpn-sim/internal/chainstore"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/usage"
)

// registerLegacyTestGrant posts a signed GrantRecord matching req's legacy exit
// scope (L2 forward/reverse, registered node, locked price 2) and updates
// req.GrantHash. Legacy settlement must reference a registered Grant; there is
// no node.Price fallback.
func registerLegacyTestGrant(t *testing.T, srvURL string, req *chainstore.SettleRequest, clientPriv ed25519.PrivateKey) {
	t.Helper()
	direction := usage.DirectionForward
	dir := chainstore.DirectionForward
	link := linkmeter.LinkID(req.Session, 2)
	if req.Direction == chainstore.DirectionReverse {
		direction = usage.DirectionReverse
		dir = chainstore.DirectionReverse
		link = linkmeter.ReverseLinkID(req.Session, 2)
	}
	_ = dir
	receipt := sha256.Sum256([]byte("legacy-receipt|" + req.Session + "|" + req.Node))
	g := usage.Grant{
		Version: usage.GrantSchemaVersion, GrantVersion: 1,
		Session: req.Session, Client: req.Client, BudgetSubject: "budget", Node: req.Node,
		Link: link, Direction: direction, Epoch: req.Epoch,
		MaxBytes: req.Bytes, MaxPackets: req.Packets, Price: 2,
		Expiry: 2000000000, Nonce: "legacy-nonce|" + req.Session + "|" + req.Node,
		ReceiptPub: receipt[:],
		Pub:        append([]byte(nil), clientPriv.Public().(ed25519.PublicKey)...),
	}
	usage.SignGrant(&g, clientPriv)
	if status, body := postJSON(t, srvURL+"/grant", chainstore.GrantRequest{Grant: g}); status != http.StatusOK {
		t.Fatalf("register legacy grant: status=%d body=%s", status, body)
	}
	hash, err := usage.GrantHash(g)
	if err != nil {
		t.Fatal(err)
	}
	req.GrantHash = hash
}
