package main

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/chainstore"
	"dvpn-sim/internal/linkmeter"
)

func httpAuditReport(t *testing.T, session string, auditor ed25519.PrivateKey, bytes, packets int64) (*linkmeter.AuditReport, string) {
	t.Helper()
	var keys [4]linkmeter.Key
	for i := range keys {
		key, err := linkmeter.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = key
	}
	links := make([]linkmeter.AuditLink, 3)
	for i := 0; i < 3; i++ {
		links[i] = linkmeter.AuditLink{
			Position:    i,
			LinkID:      linkmeter.LinkID(session, i),
			Status:      linkmeter.AuditPass,
			Count:       int(packets),
			FirstSeq:    1,
			LastSeq:     uint64(packets),
			Bytes:       bytes,
			Packets:     packets,
			SenderPub:   keys[i].Pub,
			ReceiverPub: keys[i+1].Pub,
		}
	}
	report := &linkmeter.AuditReport{
		Version:   linkmeter.AuditVersion,
		Session:   session,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Status:    linkmeter.AuditPass,
		Links:     links,
		Totals: linkmeter.AuditTotals{
			Bytes: bytes, Packets: packets, Count: packets, Match: true,
		},
	}
	if err := report.Sign(auditor); err != nil {
		t.Fatal(err)
	}
	hash, err := report.Hash()
	if err != nil {
		t.Fatal(err)
	}
	if err := report.CheckConsistency(); err != nil {
		t.Fatalf("test report inconsistent: %v", err)
	}
	return report, hash
}

func TestHTTPAuditGate(t *testing.T) {
	auditorPriv := newKey(t)
	auditorPub := auditorPriv.Public().(ed25519.PublicKey)
	store, err := chainstore.OpenWithOptions("", chainstore.Options{AuditorPub: auditorPub})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(newMux(store))
	defer srv.Close()

	if status, body := getJSON(t, srv.URL+"/health"); status != http.StatusOK ||
		!strings.Contains(string(body), `"audit_required":true`) {
		t.Fatalf("health audit flag: status=%d body=%s", status, body)
	}

	nodePriv := newKey(t)
	reg := chainstore.RegisterRequest{
		Node: "exit-0", Endpoint: "127.0.0.1:17001", Region: "r1", Price: 2, Stake: 500,
	}
	chainstore.SignRegister(&reg, nodePriv)
	if status, body := postJSON(t, srv.URL+"/register", reg); status != http.StatusOK {
		t.Fatalf("register: status=%d body=%s", status, body)
	}

	clientPriv := newKey(t)
	base := chainstore.SettleRequest{
		Session:   "session-1",
		Client:    "client-1",
		Node:      "exit-0",
		Epoch:     1,
		Bytes:     2048,
		Packets:   16,
		Amount:    4096,
		GrantHash: strings.Repeat("a", 64),
		ClaimHash: strings.Repeat("b", 64),
	}

	// Missing report.
	noAudit := base
	chainstore.SignSettle(&noAudit, clientPriv)
	if status, body := postJSON(t, srv.URL+"/settle", noAudit); status != http.StatusBadRequest ||
		!strings.Contains(string(body), "auditor report required") {
		t.Fatalf("missing audit: status=%d body=%s", status, body)
	}

	// Report signed by an unpinned key.
	strangerPriv := newKey(t)
	wrongSigner, wrongHash := httpAuditReport(t, base.Session, strangerPriv, 2048, 16)
	badSig := base
	badSig.Audit, badSig.AuditHash = wrongSigner, wrongHash
	chainstore.SignSettle(&badSig, clientPriv)
	if status, body := postJSON(t, srv.URL+"/settle", badSig); status != http.StatusUnauthorized {
		t.Fatalf("wrong auditor: status=%d body=%s", status, body)
	}

	// Valid auditor, wrong session and then wrong totals.
	wrongSession, wrongSessionHash := httpAuditReport(t, "other-session", auditorPriv, 2048, 16)
	badSession := base
	badSession.Audit, badSession.AuditHash = wrongSession, wrongSessionHash
	chainstore.SignSettle(&badSession, clientPriv)
	if status, body := postJSON(t, srv.URL+"/settle", badSession); status != http.StatusBadRequest {
		t.Fatalf("wrong session: status=%d body=%s", status, body)
	}

	wrongTotals, wrongTotalsHash := httpAuditReport(t, base.Session, auditorPriv, 1000, 16)
	badTotals := base
	badTotals.Audit, badTotals.AuditHash = wrongTotals, wrongTotalsHash
	chainstore.SignSettle(&badTotals, clientPriv)
	if status, body := postJSON(t, srv.URL+"/settle", badTotals); status != http.StatusBadRequest ||
		!strings.Contains(string(body), "mismatch") {
		t.Fatalf("wrong totals: status=%d body=%s", status, body)
	}

	// None of the rejected requests reached the ledger.
	if state := store.Snapshot(); len(state.Settlements) != 0 || state.Paid != 0 {
		t.Fatalf("rejected settlements mutated state: %+v", state)
	}

	good, goodHash := httpAuditReport(t, base.Session, auditorPriv, 2048, 16)
	okReq := base
	okReq.Audit, okReq.AuditHash = good, goodHash
	chainstore.SignSettle(&okReq, clientPriv)
	if status, body := postJSON(t, srv.URL+"/settle", okReq); status != http.StatusOK {
		t.Fatalf("valid audit settle: status=%d body=%s", status, body)
	}

	status, body := getJSON(t, srv.URL+"/state")
	if status != http.StatusOK {
		t.Fatalf("state: status=%d body=%s", status, body)
	}
	stateJSON := string(body)
	if !strings.Contains(stateJSON, goodHash) {
		t.Fatalf("state missing audit hash: %s", stateJSON)
	}
	for _, forbidden := range []string{"auditor_sig", "sender_pub", "receiver_pub", `"audit":`} {
		if strings.Contains(stateJSON, forbidden) {
			t.Fatalf("state exposes raw report field %q: %s", forbidden, stateJSON)
		}
	}
	var state chainstore.State
	if err := json.Unmarshal(body, &state); err != nil {
		t.Fatal(err)
	}
	if len(state.Settlements) != 1 || state.Settlements[0].AuditHash != goodHash ||
		state.Paid != 4096 || state.Nodes["exit-0"].Earned != 4096 {
		t.Fatalf("unexpected state: %+v", state)
	}
}

func TestHTTPAuditNotRequiredByDefault(t *testing.T) {
	store, err := chainstore.Open("")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(newMux(store))
	defer srv.Close()

	if status, body := getJSON(t, srv.URL+"/health"); status != http.StatusOK ||
		!strings.Contains(string(body), `"audit_required":false`) {
		t.Fatalf("health audit flag: status=%d body=%s", status, body)
	}
}
