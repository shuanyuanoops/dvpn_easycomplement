package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/chainstore"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/nodesettle"
	"dvpn-sim/internal/usage"
)

// TestHTTPGrantRegisterAndPermissionlessSettle exercises the P1 HTTP surface:
// the client posts one signed grant before the session, then a node report is
// settled without a second client signature.
func TestHTTPGrantRegisterAndPermissionlessSettle(t *testing.T) {
	auditorPriv := newKey(t)
	auditorPub := auditorPriv.Public().(ed25519.PublicKey)
	store, err := chainstore.OpenWithOptions("", chainstore.Options{AuditorPub: auditorPub})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(newMux(store))
	defer srv.Close()

	nodePriv := newKey(t)
	nodeID := hex.EncodeToString(nodePriv.Public().(ed25519.PublicKey))
	reg := chainstore.RegisterRequest{
		Node: nodeID, Endpoint: "127.0.0.1:17001", Region: "r1", Price: 2, Stake: 500,
	}
	chainstore.SignRegister(&reg, nodePriv)
	if status, body := postJSON(t, srv.URL+"/register", reg); status != http.StatusOK {
		t.Fatalf("register: status=%d body=%s", status, body)
	}

	clientPriv := newKey(t)
	receipt, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().Add(time.Hour).Unix()
	g := usage.Grant{
		Version: usage.GrantSchemaVersion, GrantVersion: 1,
		Session: "matrix", Client: "client", BudgetSubject: "budget", Node: nodeID,
		Link: "matrix/0", Direction: usage.DirectionForward, Epoch: 1,
		MaxBytes: 100, MaxPackets: 1, Price: 2,
		Expiry: expiry, Nonce: "nonce", ReceiptPub: receipt.Pub,
	}
	usage.SignGrant(&g, clientPriv)
	grantHash, err := usage.GrantHash(g)
	if err != nil {
		t.Fatal(err)
	}
	if status, body := postJSON(t, srv.URL+"/grant", chainstore.GrantRequest{Grant: g}); status != http.StatusOK {
		t.Fatalf("grant: status=%d body=%s", status, body)
	}
	// Registering the same document again is idempotent.
	if status, body := postJSON(t, srv.URL+"/grant", chainstore.GrantRequest{Grant: g}); status != http.StatusOK {
		t.Fatalf("idempotent grant: status=%d body=%s", status, body)
	}

	peer, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	receiptHash := strings.Repeat("e", 64)
	report := &nodesettle.Report{
		Version: nodesettle.Version,
		Session: "matrix", Client: "client", Node: nodeID, Epoch: 1,
		Direction: nodesettle.DirectionForward, Role: nodesettle.RoleSender,
		VerifiedBytes: 100, VerifiedPackets: 1,
		LinkIDs: []string{"matrix/0"}, ReceiptHashes: []string{receiptHash},
		Links: []nodesettle.Link{{
			LinkID: "matrix/0", Sender: nodeID, Receiver: hex.EncodeToString(peer.Pub),
			AcceptedBytes: 100, AcceptedFrames: 1, ReceiptHashes: []string{receiptHash},
		}},
		CoverageBPS: 10000,
		GrantHash:   grantHash,
		ClaimHash:   strings.Repeat("f", 64),
		CreatedAt:   time.Now().UTC().Format(time.RFC3339Nano),
	}
	if err := report.Sign(auditorPriv); err != nil {
		t.Fatal(err)
	}
	reportHash, err := report.Hash()
	if err != nil {
		t.Fatal(err)
	}
	req := chainstore.SettleRequest{
		Session: "matrix", Client: "client", Node: nodeID, Epoch: 1,
		Direction: chainstore.DirectionForward, Bytes: 100, Packets: 1, Amount: 200,
		GrantHash: grantHash, ClaimHash: report.ClaimHash,
		NodeReport: report, AuditHash: reportHash, Permissionless: true,
	}
	status, body := postJSON(t, srv.URL+"/settle", req)
	if status != http.StatusOK {
		t.Fatalf("permissionless settle: status=%d body=%s", status, body)
	}
	if !strings.Contains(string(body), `"permissionless":true`) {
		t.Fatalf("settlement did not record permissionless mode: %s", body)
	}
	rec, ok := store.GrantStatus(grantHash)
	if !ok || rec.UsedBytes != 100 || rec.UsedPackets != 1 {
		t.Fatalf("grant usage not recorded: %+v ok=%v", rec, ok)
	}

	// A second settlement of the same lineage would exceed the cap; the exact
	// idempotency key is already settled, so duplicate detection fires first.
	if status, body := postJSON(t, srv.URL+"/settle", req); status != http.StatusConflict {
		t.Fatalf("duplicate settle: status=%d body=%s", status, body)
	}
}
