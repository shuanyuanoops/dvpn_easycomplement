package main

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"dvpn-sim/internal/chainstore"
)

const httpAuditSummaryHash = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

func TestHTTPAuditSummaryHashPersistsAndIsExposed(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "chaind-state.json")
	auditorPriv := newKey(t)
	auditorPub := auditorPriv.Public().(ed25519.PublicKey)
	opts := chainstore.Options{AuditorPub: auditorPub}

	store, err := chainstore.OpenWithOptions(statePath, opts)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(newMux(store))

	nodePriv := newKey(t)
	reg := chainstore.RegisterRequest{
		Node: "exit-0", Endpoint: "127.0.0.1:17001", Region: "r1", Price: 2, Stake: 500,
	}
	chainstore.SignRegister(&reg, nodePriv)
	if status, body := postJSON(t, srv.URL+"/register", reg); status != http.StatusOK {
		t.Fatalf("register: status=%d body=%s", status, body)
	}

	clientPriv := newKey(t)
	settle := chainstore.SettleRequest{
		Session: "session-summary", Client: "client-1", Node: "exit-0", Epoch: 1,
		Bytes: 2048, Packets: 16, Amount: 4096,
		GrantHash:        strings.Repeat("a", 64),
		ClaimHash:        strings.Repeat("b", 64),
		AuditSummaryHash: httpAuditSummaryHash,
	}
	registerLegacyTestGrant(t, srv.URL, &settle, clientPriv)
	report, auditHash := httpAuditReport(t, settle, auditorPriv)
	settle.Audit, settle.AuditHash = report, auditHash
	chainstore.SignSettle(&settle, clientPriv)

	status, body := postJSON(t, srv.URL+"/settle", settle)
	if status != http.StatusOK {
		t.Fatalf("settle: status=%d body=%s", status, body)
	}
	var settleResp struct {
		Settlement chainstore.Settlement `json:"settlement"`
	}
	if err := json.Unmarshal(body, &settleResp); err != nil {
		t.Fatalf("decode settle response: %v\n%s", err, body)
	}
	if settleResp.Settlement.AuditSummaryHash != httpAuditSummaryHash {
		t.Fatalf("settle response summary=%q, want %q",
			settleResp.Settlement.AuditSummaryHash, httpAuditSummaryHash)
	}
	if settleResp.Settlement.AuditHash != auditHash {
		t.Fatalf("settle response audit hash=%q, want %q",
			settleResp.Settlement.AuditHash, auditHash)
	}

	// GET /state exposes the hash but no raw summary evidence.
	status, body = getJSON(t, srv.URL+"/state")
	if status != http.StatusOK {
		t.Fatalf("state: status=%d body=%s", status, body)
	}
	stateJSON := string(body)
	if !strings.Contains(stateJSON, `"audit_summary_hash":"`+httpAuditSummaryHash+`"`) {
		t.Fatalf("state missing audit summary hash: %s", stateJSON)
	}
	for _, forbidden := range []string{`"audit_summary":`, "raw_evidence", "summary_document"} {
		if strings.Contains(stateJSON, forbidden) {
			t.Fatalf("state exposes raw audit summary data %q: %s", forbidden, stateJSON)
		}
	}
	var state chainstore.State
	if err := json.Unmarshal(body, &state); err != nil {
		t.Fatal(err)
	}
	if len(state.Settlements) != 1 || state.Paid != 4096 ||
		state.Settlements[0].AuditSummaryHash != httpAuditSummaryHash {
		t.Fatalf("unexpected state: %+v", state)
	}

	// GET /settlement returns the same binding.
	status, body = getJSON(t,
		srv.URL+"/settlement?session=session-summary&node=exit-0&epoch=1&direction=FORWARD")
	if status != http.StatusOK ||
		!strings.Contains(string(body), `"status":"SETTLED"`) ||
		!strings.Contains(string(body), `"audit_summary_hash":"`+httpAuditSummaryHash+`"`) {
		t.Fatalf("settlement status: status=%d body=%s", status, body)
	}

	// Malformed summary is rejected without reaching the ledger.
	malformed := chainstore.SettleRequest{
		Session: "session-summary", Client: "client-1", Node: "exit-0", Epoch: 2,
		Bytes: 2048, Packets: 16, Amount: 4096,
		GrantHash:        strings.Repeat("a", 64),
		ClaimHash:        strings.Repeat("b", 64),
		AuditSummaryHash: strings.ToUpper(httpAuditSummaryHash),
	}
	malformedReport, malformedHash := httpAuditReport(t, malformed, auditorPriv)
	malformed.Audit, malformed.AuditHash = malformedReport, malformedHash
	chainstore.SignSettle(&malformed, clientPriv)
	if status, body := postJSON(t, srv.URL+"/settle", malformed); status != http.StatusBadRequest ||
		!strings.Contains(string(body), "audit_summary_hash") {
		t.Fatalf("malformed summary: status=%d body=%s", status, body)
	}
	if got := len(store.Snapshot().Settlements); got != 1 {
		t.Fatalf("malformed summary created a settlement: %d", got)
	}

	// Tampering with a signed summary invalidates the client signature.
	tampered := chainstore.SettleRequest{
		Session: "session-summary", Client: "client-1", Node: "exit-0", Epoch: 3,
		Bytes: 2048, Packets: 16, Amount: 4096,
		GrantHash:        strings.Repeat("a", 64),
		ClaimHash:        strings.Repeat("b", 64),
		AuditSummaryHash: httpAuditSummaryHash,
	}
	tamperedReport, tamperedHash := httpAuditReport(t, tampered, auditorPriv)
	tampered.Audit, tampered.AuditHash = tamperedReport, tamperedHash
	chainstore.SignSettle(&tampered, clientPriv)
	tampered.AuditSummaryHash = strings.Repeat("d", 64)
	if status, body := postJSON(t, srv.URL+"/settle", tampered); status != http.StatusUnauthorized {
		t.Fatalf("tampered summary: status=%d body=%s", status, body)
	}
	if got := len(store.Snapshot().Settlements); got != 1 {
		t.Fatalf("tampered summary created a settlement: %d", got)
	}

	// Restart with the same state file and re-read both endpoints.
	srv.Close()
	reloaded, err := chainstore.OpenWithOptions(statePath, opts)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	srv2 := httptest.NewServer(newMux(reloaded))
	defer srv2.Close()

	status, body = getJSON(t, srv2.URL+"/state")
	if status != http.StatusOK ||
		!strings.Contains(string(body), `"audit_summary_hash":"`+httpAuditSummaryHash+`"`) {
		t.Fatalf("state after restart: status=%d body=%s", status, body)
	}
	status, body = getJSON(t,
		srv2.URL+"/settlement?session=session-summary&node=exit-0&epoch=1&direction=FORWARD")
	if status != http.StatusOK ||
		!strings.Contains(string(body), `"status":"SETTLED"`) ||
		!strings.Contains(string(body), `"audit_summary_hash":"`+httpAuditSummaryHash+`"`) {
		t.Fatalf("settlement status after restart: status=%d body=%s", status, body)
	}
}
