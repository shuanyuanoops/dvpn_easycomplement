package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"dvpn-sim/internal/chainstore"
)

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func postJSON(t *testing.T, url string, body any) (int, []byte) {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, out
}

func getJSON(t *testing.T, url string) (int, []byte) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, out
}

func TestHTTPRegisterSettleAndRestart(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "chaind-state.json")

	auditorPriv := newKey(t)
	auditorPub := auditorPriv.Public().(ed25519.PublicKey)
	opts := chainstore.Options{AuditorPub: auditorPub}
	store, err := chainstore.OpenWithOptions(statePath, opts)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	srv := httptest.NewServer(newMux(store))
	defer srv.Close()

	if status, body := getJSON(t, srv.URL+"/health"); status != http.StatusOK ||
		!strings.Contains(string(body), "simulated-ledger") {
		t.Fatalf("health: status=%d body=%s", status, body)
	}

	nodePriv := newKey(t)
	reg := chainstore.RegisterRequest{
		Node:     "exit-0",
		Endpoint: "127.0.0.1:17001",
		Region:   "test-region",
		Price:    2,
		Stake:    500,
	}
	chainstore.SignRegister(&reg, nodePriv)
	if status, body := postJSON(t, srv.URL+"/register", reg); status != http.StatusOK {
		t.Fatalf("register: status=%d body=%s", status, body)
	}
	if status, body := postJSON(t, srv.URL+"/register", reg); status != http.StatusConflict {
		t.Fatalf("duplicate register: status=%d body=%s", status, body)
	}

	clientPriv := newKey(t)
	settle := chainstore.SettleRequest{
		Session:   "session-1",
		Client:    "client-1",
		Node:      "exit-0",
		Epoch:     1,
		Bytes:     2048,
		Packets:   16,
		Amount:    4096,
		GrantHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		ClaimHash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
	}
	registerLegacyTestGrant(t, srv.URL, &settle, clientPriv)
	report, auditHash := httpAuditReport(t, settle, auditorPriv)
	settle.Audit, settle.AuditHash = report, auditHash
	chainstore.SignSettle(&settle, clientPriv)
	if status, body := postJSON(t, srv.URL+"/settle", settle); status != http.StatusOK {
		t.Fatalf("settle: status=%d body=%s", status, body)
	}

	// Settlement lookup is direction-aware: the forward record exists, the
	// reverse key for the same session/node/epoch does not.
	status, body := getJSON(t, srv.URL+"/settlement?session=session-1&node=exit-0&epoch=1&direction=FORWARD")
	if status != http.StatusOK || !strings.Contains(string(body), `"status":"SETTLED"`) {
		t.Fatalf("forward settlement status: status=%d body=%s", status, body)
	}
	status, body = getJSON(t, srv.URL+"/settlement?session=session-1&node=exit-0&epoch=1&direction=REVERSE")
	if status != http.StatusOK || !strings.Contains(string(body), `"status":"NOT_FOUND"`) {
		t.Fatalf("reverse settlement status: status=%d body=%s", status, body)
	}

	// The adapter's UpdateStake path is exposed and signed by the node key.
	stake := chainstore.StakeRequest{Node: "exit-0", Stake: 800}
	chainstore.SignStake(&stake, nodePriv)
	if status, body := postJSON(t, srv.URL+"/stake", stake); status != http.StatusOK {
		t.Fatalf("stake: status=%d body=%s", status, body)
	}

	bad := settle
	bad.Epoch = 2
	bad.Amount++
	if status, body := postJSON(t, srv.URL+"/settle", bad); status != http.StatusUnauthorized {
		t.Fatalf("bad client signature: status=%d body=%s", status, body)
	}

	unknown := settle
	unknown.Node = "ghost"
	unknown.Epoch = 3
	chainstore.SignSettle(&unknown, clientPriv)
	if status, body := postJSON(t, srv.URL+"/settle", unknown); status != http.StatusNotFound {
		t.Fatalf("unknown node: status=%d body=%s", status, body)
	}

	status, body = getJSON(t, srv.URL+"/state")
	if status != http.StatusOK {
		t.Fatalf("state: status=%d body=%s", status, body)
	}
	if strings.Contains(string(body), `"sig"`) || strings.Contains(string(body), `"payload"`) {
		t.Fatalf("state exposes forbidden data: %s", body)
	}
	var before chainstore.State
	if err := json.Unmarshal(body, &before); err != nil {
		t.Fatalf("decode state: %v\n%s", err, body)
	}
	if len(before.Nodes) != 1 || len(before.Settlements) != 1 ||
		before.Paid != 4096 || before.Treasury != 800 ||
		before.Nodes["exit-0"].Earned != 4096 {
		t.Fatalf("unexpected live state: %+v", before)
	}

	// Simulate a process restart: close the listener, reopen the same state
	// file in a fresh store, and serve again.
	srv.Close()
	reloaded, err := chainstore.OpenWithOptions(statePath, opts)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	srv2 := httptest.NewServer(newMux(reloaded))
	defer srv2.Close()

	status, body = getJSON(t, srv2.URL+"/state")
	if status != http.StatusOK {
		t.Fatalf("state after restart: status=%d body=%s", status, body)
	}
	var after chainstore.State
	if err := json.Unmarshal(body, &after); err != nil {
		t.Fatalf("decode restarted state: %v\n%s", err, body)
	}
	if len(after.Nodes) != 1 || len(after.Settlements) != 1 ||
		after.Paid != before.Paid || after.Treasury != before.Treasury ||
		after.Nodes["exit-0"].Earned != before.Nodes["exit-0"].Earned {
		t.Fatalf("state changed across restart:\nbefore=%+v\nafter=%+v", before, after)
	}
	if after.Settlements[0] != before.Settlements[0] {
		t.Fatalf("settlement changed across restart:\nbefore=%+v\nafter=%+v",
			before.Settlements[0], after.Settlements[0])
	}

	// New writes still work after reload, with a fresh audit report.
	settle.Epoch = 2
	registerLegacyTestGrant(t, srv2.URL, &settle, clientPriv)
	report2, auditHash2 := httpAuditReport(t, settle, auditorPriv)
	settle.Audit, settle.AuditHash = report2, auditHash2
	chainstore.SignSettle(&settle, clientPriv)
	if status, body := postJSON(t, srv2.URL+"/settle", settle); status != http.StatusOK {
		t.Fatalf("settle after restart: status=%d body=%s", status, body)
	}
}

func TestHTTPMethodAndMalformedBody(t *testing.T) {
	store, err := chainstore.Open("")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(newMux(store))
	defer srv.Close()

	if status, _ := getJSON(t, srv.URL+"/register"); status != http.StatusMethodNotAllowed {
		t.Fatalf("GET /register status = %d, want 405", status)
	}
	if status, _ := getJSON(t, srv.URL+"/nope"); status != http.StatusNotFound {
		t.Fatalf("GET /nope status = %d, want 404", status)
	}

	resp, err := http.Post(srv.URL+"/register", "application/json", strings.NewReader("{"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed JSON status = %d, want 400", resp.StatusCode)
	}
}
