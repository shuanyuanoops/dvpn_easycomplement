package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/chainstore"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/nodesettle"
	"dvpn-sim/internal/usage"
)

func stage4HTTPReport(t *testing.T, auditorPriv ed25519.PrivateKey, nodeID, grantHash, linkID string) *nodesettle.Report {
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
		VerifiedBytes: 100, VerifiedPackets: 1,
		LinkIDs: []string{linkID}, ReceiptHashes: []string{receiptHash},
		Links: []nodesettle.Link{{
			LinkID: linkID, Sender: nodeID, Receiver: hex.EncodeToString(peer.Pub),
			AcceptedBytes: 100, AcceptedFrames: 1, ReceiptHashes: []string{receiptHash},
		}},
		CoverageBPS: 10000,
		GrantHash:   grantHash,
		ClaimHash:   strings.Repeat("f", 64),
		CreatedAt:   time.Now().UTC().Format(time.RFC3339Nano),
	}
	if err := r.Sign(auditorPriv); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestHTTPMultiLinkSettlementAndStatusQuery(t *testing.T) {
	_, srv, auditorPriv, clientPriv, nodeID, grantHash0 := stage3HTTPFixture(t)
	report0 := stage4HTTPReport(t, auditorPriv, nodeID, grantHash0, linkmeter.LinkID("matrix", 0))
	hash0, err := report0.Hash()
	if err != nil {
		t.Fatal(err)
	}
	req0 := chainstore.SettleRequest{
		Session: "matrix", Client: "client", Node: nodeID, Epoch: 1,
		Direction: chainstore.DirectionForward, Bytes: 100, Packets: 1, Amount: 200,
		GrantHash: grantHash0, ClaimHash: report0.ClaimHash,
		NodeReport: report0, AuditHash: hash0, Permissionless: true,
	}
	if status, body := postJSON(t, srv.URL+"/settle", req0); status != http.StatusOK {
		t.Fatalf("settle link0: status=%d body=%s", status, body)
	}

	// Register a second Grant for the same client/session/node/epoch/direction
	// but a different Link scope.
	receipt, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	link1 := linkmeter.LinkID("matrix", 1)
	g1 := usage.Grant{
		Version: usage.GrantSchemaVersion, GrantVersion: 1,
		Session: "matrix", Client: "client", BudgetSubject: "budget", Node: nodeID,
		Link: link1, Direction: usage.DirectionForward, Epoch: 1,
		MaxBytes: 100, MaxPackets: 1, Price: 2,
		Expiry: time.Now().Add(time.Hour).Unix(), Nonce: "nonce-link-1",
		ReceiptPub: receipt.Pub, Pub: clientPriv.Public().(ed25519.PublicKey),
	}
	usage.SignGrant(&g1, clientPriv)
	grantHash1, err := usage.GrantHash(g1)
	if err != nil {
		t.Fatal(err)
	}
	if status, body := postJSON(t, srv.URL+"/grant", chainstore.GrantRequest{Grant: g1}); status != http.StatusOK {
		t.Fatalf("register link1 grant: status=%d body=%s", status, body)
	}
	report1 := stage4HTTPReport(t, auditorPriv, nodeID, grantHash1, link1)
	hash1, err := report1.Hash()
	if err != nil {
		t.Fatal(err)
	}
	req1 := req0
	req1.GrantHash = grantHash1
	req1.ClaimHash = report1.ClaimHash
	req1.NodeReport = report1
	req1.AuditHash = hash1
	if status, body := postJSON(t, srv.URL+"/settle", req1); status != http.StatusOK {
		t.Fatalf("settle link1: status=%d body=%s", status, body)
	}

	for _, tc := range []struct {
		link string
		want string
	}{
		{"matrix/0", `"link":"matrix/0"`},
		{"matrix/1", `"link":"matrix/1"`},
	} {
		url := srv.URL + "/settlement?session=matrix&node=" + nodeID +
			"&epoch=1&direction=FORWARD&client=client&link=" + tc.link
		status, body := getJSON(t, url)
		if status != http.StatusOK || !strings.Contains(string(body), `"status":"SETTLED"`) ||
			!strings.Contains(string(body), tc.want) {
			t.Fatalf("status %s: status=%d body=%s", tc.link, status, body)
		}
	}
	// Old query without Link is ambiguous when two Links match; it must fail
	// closed instead of picking one.
	amb := srv.URL + "/settlement?session=matrix&node=" + nodeID +
		"&epoch=1&direction=FORWARD&client=client"
	status, body := getJSON(t, amb)
	if status != http.StatusBadRequest || !strings.Contains(string(body), "ambiguous") {
		t.Fatalf("ambiguous query: status=%d body=%s", status, body)
	}
	missingURL := srv.URL + "/settlement?session=matrix&node=" + nodeID +
		"&epoch=1&direction=FORWARD&link=matrix/2"
	status, body = getJSON(t, missingURL)
	if status != http.StatusOK || !strings.Contains(string(body), `"status":"NOT_FOUND"`) {
		t.Fatalf("missing link query: status=%d body=%s", status, body)
	}

	_, body = getJSON(t, srv.URL+"/state")
	var state chainstore.State
	if err := json.Unmarshal(body, &state); err != nil {
		t.Fatal(err)
	}
	if state.Version != chainstore.StateVersion || len(state.Settlements) != 2 || state.Paid != 400 {
		t.Fatalf("state after multi-link settle: %+v", state)
	}
	links := map[string]bool{}
	for _, s := range state.Settlements {
		links[s.Link] = true
	}
	if !links["matrix/0"] || !links["matrix/1"] {
		t.Fatalf("persisted settlement links=%v", links)
	}
}
