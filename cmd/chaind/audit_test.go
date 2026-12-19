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

// httpAuditReport builds a validly signed report for req. It is a report
// constructor, not a ledger verifier: this file exercises chaind's audit gate,
// while internal/linkmeter tests exercise real ledger verification.
func httpAuditReport(t *testing.T, req chainstore.SettleRequest, auditor ed25519.PrivateKey) (*linkmeter.AuditReport, string) {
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
			LinkID:      linkmeter.LinkID(req.Session, i),
			Status:      linkmeter.AuditPass,
			Count:       int(req.Packets),
			FirstSeq:    1,
			LastSeq:     uint64(req.Packets),
			Bytes:       req.Bytes,
			Packets:     req.Packets,
			SenderPub:   keys[i].Pub,
			ReceiverPub: keys[i+1].Pub,
		}
	}
	report := &linkmeter.AuditReport{
		Version:     linkmeter.AuditVersion,
		Session:     req.Session,
		Client:      req.Client,
		Node:        req.Node,
		Epoch:       req.Epoch,
		GrantHash:   req.GrantHash,
		ClaimHash:   req.ClaimHash,
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
		Status:      linkmeter.AuditPass,
		Links:       links,
		Totals:      linkmeter.AuditTotals{Bytes: req.Bytes, Packets: req.Packets, Count: req.Packets, Match: true},
		PaidBytes:   req.Bytes,
		PaidPackets: req.Packets,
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
	registerLegacyTestGrant(t, srv.URL, &base, clientPriv)

	// Missing report.
	noAudit := base
	chainstore.SignSettle(&noAudit, clientPriv)
	if status, body := postJSON(t, srv.URL+"/settle", noAudit); status != http.StatusBadRequest ||
		!strings.Contains(string(body), "auditor report required") {
		t.Fatalf("missing audit: status=%d body=%s", status, body)
	}

	// Report signed by an unpinned key.
	strangerPriv := newKey(t)
	wrongSigner, wrongHash := httpAuditReport(t, base, strangerPriv)
	badSig := base
	badSig.Audit, badSig.AuditHash = wrongSigner, wrongHash
	chainstore.SignSettle(&badSig, clientPriv)
	if status, body := postJSON(t, srv.URL+"/settle", badSig); status != http.StatusUnauthorized {
		t.Fatalf("wrong auditor: status=%d body=%s", status, body)
	}

	// Valid auditor, wrong identity fields.
	for name, mutate := range map[string]func(*chainstore.SettleRequest){
		"session": func(r *chainstore.SettleRequest) { r.Session = "other-session" },
		"client":  func(r *chainstore.SettleRequest) { r.Client = "other-client" },
		"node":    func(r *chainstore.SettleRequest) { r.Node = "other-node" },
		"epoch":   func(r *chainstore.SettleRequest) { r.Epoch = 2 },
		"grant":   func(r *chainstore.SettleRequest) { r.GrantHash = strings.Repeat("c", 64) },
		"claim":   func(r *chainstore.SettleRequest) { r.ClaimHash = strings.Repeat("d", 64) },
	} {
		other := base
		mutate(&other)
		// Build the report for the mutated identity so only the mismatch with
		// the settlement request remains as the reason to reject.
		rep, repHash := httpAuditReport(t, other, auditorPriv)
		req := base
		req.Audit, req.AuditHash = rep, repHash
		chainstore.SignSettle(&req, clientPriv)
		if status, body := postJSON(t, srv.URL+"/settle", req); status != http.StatusBadRequest {
			t.Fatalf("%s mismatch: status=%d body=%s", name, status, body)
		}
	}

	// Valid auditor, wrong totals.
	wrongTotalsReq := base
	wrongTotalsReq.Bytes = 1000
	wrongTotals, wrongTotalsHash := httpAuditReport(t, wrongTotalsReq, auditorPriv)
	badTotals := base
	badTotals.Audit, badTotals.AuditHash = wrongTotals, wrongTotalsHash
	chainstore.SignSettle(&badTotals, clientPriv)
	if status, body := postJSON(t, srv.URL+"/settle", badTotals); status != http.StatusBadRequest ||
		!strings.Contains(string(body), "mismatch") {
		t.Fatalf("wrong totals: status=%d body=%s", status, body)
	}

	// Amount is not bytes * node.Price (node price is 2).
	badAmount := base
	badAmount.Amount = 4095
	amountReport, amountHash := httpAuditReport(t, badAmount, auditorPriv)
	badAmount.Audit, badAmount.AuditHash = amountReport, amountHash
	chainstore.SignSettle(&badAmount, clientPriv)
	if status, body := postJSON(t, srv.URL+"/settle", badAmount); status != http.StatusBadRequest ||
		!strings.Contains(string(body), "amount") {
		t.Fatalf("amount mismatch: status=%d body=%s", status, body)
	}

	// None of the rejected requests reached the ledger.
	if state := store.Snapshot(); len(state.Settlements) != 0 || state.Paid != 0 {
		t.Fatalf("rejected settlements mutated state: %+v", state)
	}

	good, goodHash := httpAuditReport(t, base, auditorPriv)
	okReq := base
	okReq.Audit, okReq.AuditHash = good, goodHash
	chainstore.SignSettle(&okReq, clientPriv)
	if status, body := postJSON(t, srv.URL+"/settle", okReq); status != http.StatusOK {
		t.Fatalf("valid audit settle: status=%d body=%s", status, body)
	}

	// The exact same request (and therefore the same audit hash) is a replay.
	replay := base
	replay.Audit, replay.AuditHash = good, goodHash
	chainstore.SignSettle(&replay, clientPriv)
	if status, body := postJSON(t, srv.URL+"/settle", replay); status != http.StatusConflict {
		t.Fatalf("audit replay: status=%d body=%s", status, body)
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

// A chaind without a provisioned auditor must reject settlements instead of
// trusting the key embedded in an attached report.
func TestHTTPAuditFailsClosedWithoutAnchor(t *testing.T) {
	store, err := chainstore.Open("")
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

	// Attach a perfectly self-consistent report from a key the request names.
	auditorPriv := newKey(t)
	clientPriv := newKey(t)
	req := chainstore.SettleRequest{
		Session: "session-1", Client: "client-1", Node: "exit-0", Epoch: 1,
		Bytes: 2048, Packets: 16, Amount: 4096,
		GrantHash: strings.Repeat("a", 64), ClaimHash: strings.Repeat("b", 64),
	}
	report, hash := httpAuditReport(t, req, auditorPriv)
	req.Audit, req.AuditHash = report, hash
	chainstore.SignSettle(&req, clientPriv)
	if status, body := postJSON(t, srv.URL+"/settle", req); status != http.StatusBadRequest ||
		!strings.Contains(string(body), "trust anchor") {
		t.Fatalf("no-anchor settle: status=%d body=%s", status, body)
	}
	if state := store.Snapshot(); len(state.Settlements) != 0 {
		t.Fatalf("no-anchor settle mutated state: %+v", state)
	}
}
