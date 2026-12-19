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

func stage3HTTPFixture(t *testing.T) (*chainstore.Store, *httptest.Server, ed25519.PrivateKey, ed25519.PrivateKey, string, string) {
	t.Helper()
	auditorPriv := newKey(t)
	auditorPub := auditorPriv.Public().(ed25519.PublicKey)
	store, err := chainstore.OpenWithOptions("", chainstore.Options{AuditorPub: auditorPub})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(newMux(store))
	t.Cleanup(srv.Close)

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
	g := usage.Grant{
		Version: usage.GrantSchemaVersion, GrantVersion: 1,
		Session: "matrix", Client: "client", BudgetSubject: "budget", Node: nodeID,
		Link: "matrix/0", Direction: usage.DirectionForward, Epoch: 1,
		MaxBytes: 100, MaxPackets: 1, Price: 2,
		Expiry: time.Now().Add(time.Hour).Unix(), Nonce: "nonce",
		ReceiptPub: receipt.Pub, Pub: clientPriv.Public().(ed25519.PublicKey),
	}
	usage.SignGrant(&g, clientPriv)
	grantHash, err := usage.GrantHash(g)
	if err != nil {
		t.Fatal(err)
	}
	if status, body := postJSON(t, srv.URL+"/grant", chainstore.GrantRequest{Grant: g}); status != http.StatusOK {
		t.Fatalf("grant: status=%d body=%s", status, body)
	}
	return store, srv, auditorPriv, clientPriv, nodeID, grantHash
}

func stage3Report(t *testing.T, auditorPriv ed25519.PrivateKey, nodeID, grantHash string, verified, held uint64) *nodesettle.Report {
	t.Helper()
	peer, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	receiptHash := strings.Repeat("e", 64)
	r := &nodesettle.Report{
		Version: nodesettle.Version,
		Session: "matrix", Client: "client", Node: nodeID, Epoch: 1,
		Direction: nodesettle.DirectionForward, Role: nodesettle.RoleSender,
		VerifiedBytes: verified, VerifiedPackets: 1,
		HeldBytes: held, HeldPackets: 0, HeldReason: "",
		LinkIDs: []string{"matrix/0"}, ReceiptHashes: []string{receiptHash},
		Links: []nodesettle.Link{{
			LinkID: "matrix/0", Sender: nodeID, Receiver: hex.EncodeToString(peer.Pub),
			AcceptedBytes: verified, AcceptedFrames: 1, ReceiptHashes: []string{receiptHash},
		}},
		CoverageBPS: 10000,
		GrantHash:   grantHash,
		ClaimHash:   strings.Repeat("f", 64),
		CreatedAt:   time.Now().UTC().Format(time.RFC3339Nano),
	}
	if held > 0 {
		r.HeldReason = "UNCONFIRMED_RECEIPTS"
	}
	if err := r.Sign(auditorPriv); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestHTTPNodeReportImpliedClaimOverCapRejected(t *testing.T) {
	store, srv, auditorPriv, _, nodeID, grantHash := stage3HTTPFixture(t)
	// Verified 100 fits the cap, but Held 1 implies Claim 101 > cap 100.
	report := stage3Report(t, auditorPriv, nodeID, grantHash, 100, 1)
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
	if status != http.StatusBadRequest || !strings.Contains(string(body), "grant cap") {
		t.Fatalf("over-cap implied claim: status=%d body=%s", status, body)
	}
	if st := store.Snapshot(); len(st.Settlements) != 0 || st.Paid != 0 {
		t.Fatalf("over-cap implied claim mutated state: %+v", st)
	}
}

func TestHTTPLegacySettlementCannotBypassRegisteredGrant(t *testing.T) {
	store, srv, auditorPriv, clientPriv, nodeID, _ := stage3HTTPFixture(t)
	// Use an unregistered grant hash on the legacy Audit path: no node.Price
	// fallback is permitted.
	req := chainstore.SettleRequest{
		Session: "matrix", Client: "client", Node: nodeID, Epoch: 1,
		Direction: chainstore.DirectionForward, Bytes: 100, Packets: 1, Amount: 200,
		GrantHash: strings.Repeat("a", 64), ClaimHash: strings.Repeat("b", 64),
	}
	report, reportHash := httpAuditReport(t, req, auditorPriv)
	req.Audit, req.AuditHash = report, reportHash
	chainstore.SignSettle(&req, clientPriv)
	status, body := postJSON(t, srv.URL+"/settle", req)
	if status != http.StatusBadRequest || !strings.Contains(string(body), "registered client grant required") {
		t.Fatalf("legacy missing grant: status=%d body=%s", status, body)
	}
	if st := store.Snapshot(); len(st.Settlements) != 0 || st.Paid != 0 {
		t.Fatalf("legacy bypass mutated state: %+v", st)
	}
}
