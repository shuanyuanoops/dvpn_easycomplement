package scenario

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"dvpn-sim/internal/lab/auth"
	"dvpn-sim/internal/runtimeview"
)

func shortScenarioTempRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "dl-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestServerRoleIsolationCSRFAndZeroSecretLeakage(t *testing.T) {
	runRoot := shortScenarioTempRoot(t)
	mgr, err := NewManager(ManagerConfig{
		RepoRoot:   ".",
		RunRoot:    runRoot,
		StrictAuth: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	srv := httptest.NewServer(NewServer(mgr))
	defer srv.Close()

	labTok, _ := mgr.Auth().TokenFor(auth.ScopeLab)
	cliTok, _ := mgr.Auth().TokenFor(auth.ScopeClient)
	destTok, _ := mgr.Auth().TokenFor(auth.ScopeDest)
	audTok, _ := mgr.Auth().TokenFor(auth.ScopeAuditor)
	mktTok, _ := mgr.Auth().TokenFor(auth.ScopeMarket)
	r1Tok, _ := mgr.Auth().TokenFor(auth.RelayScope("relay-1"))
	r2Tok, _ := mgr.Auth().TokenFor(auth.RelayScope("relay-2"))
	allSecrets := append(allAnvilDevSecretKeys(), mgr.Auth().AllSecretTokens()...)

	doReq := func(method, path, token string, body any) *http.Response {
		var rdr io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			rdr = bytes.NewReader(raw)
		}
		req, err := http.NewRequest(method, srv.URL+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 1. HTML pages MUST NOT leak any secret tokens, keys, or permissive CORS headers.
	for _, page := range []string{"/", "/lab", "/auditor", "/market", "/client", "/dest", "/relay/relay-1", "/relay/relay-2", "/relay/relay-3", "/relay/relay-4", "/relay/relay-5"} {
		resp := doReq(http.MethodGet, page, "", nil)
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d", page, resp.StatusCode)
		}
		if resp.Header.Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("GET %s must not set Access-Control-Allow-Origin", page)
		}
		for _, sec := range allSecrets {
			if strings.Contains(string(body), sec) {
				t.Fatalf("GET %s leaked secret token/key into HTML!", page)
			}
		}
	}

	// 2. Unauthenticated API calls -> 401.
	for _, ep := range []string{"/api/lab/status", "/api/auditor/state", "/api/market/state", "/api/client/state", "/api/dest/state", "/api/relay/relay-1/state", "/api/events"} {
		resp := doReq(http.MethodGet, ep, "", nil)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET %s want 401, got %d", ep, resp.StatusCode)
		}
	}

	// 3. T11 Cross-role isolation checks -> strictly 403 Forbidden!
	crossChecks := []struct {
		name   string
		method string
		path   string
		token  string
		body   any
	}{
		{"client reading relay-1", http.MethodGet, "/api/relay/relay-1/state", cliTok, nil},
		{"client reading lab status", http.MethodGet, "/api/lab/status", cliTok, nil},
		{"client creating lab run", http.MethodPost, "/api/lab/runs", cliTok, map[string]any{"profile": "component"}},
		{"relay-1 reading relay-2", http.MethodGet, "/api/relay/relay-2/state", r1Tok, nil},
		{"relay-1 reading client wallet", http.MethodGet, "/api/client/state", r1Tok, nil},
		{"relay-1 settling relay-2", http.MethodPost, "/api/relay/relay-2/settle", r1Tok, map[string]any{}},
		{"relay-1 calling lab status", http.MethodGet, "/api/lab/status", r1Tok, nil},
		{"relay-2 reading relay-1", http.MethodGet, "/api/relay/relay-1/state", r2Tok, nil},
		{"lab token reading client private API", http.MethodGet, "/api/client/state", labTok, nil},
		{"lab token reading relay-1 private API", http.MethodGet, "/api/relay/relay-1/state", labTok, nil},
		{"lab token reading dest API", http.MethodGet, "/api/dest/state", labTok, nil},
		{"client token reading dest API", http.MethodGet, "/api/dest/state", cliTok, nil},
		{"relay-1 token reading dest API", http.MethodGet, "/api/dest/state", r1Tok, nil},
		{"dest token reading client API", http.MethodGet, "/api/client/state", destTok, nil},
		{"dest token reading lab API", http.MethodGet, "/api/lab/status", destTok, nil},
		{"dest token reading relay-1 API", http.MethodGet, "/api/relay/relay-1/state", destTok, nil},
		{"client token posting dest reply", http.MethodPost, "/api/dest/reply", cliTok, map[string]any{"reply": "hi"}},
		{"lab token posting dest reply", http.MethodPost, "/api/dest/reply", labTok, map[string]any{"reply": "hi"}},
		{"relay-1 token posting dest reply", http.MethodPost, "/api/dest/reply", r1Tok, map[string]any{"reply": "hi"}},
		{"lab token reading auditor API", http.MethodGet, "/api/auditor/state", labTok, nil},
		{"client token reading auditor API", http.MethodGet, "/api/auditor/state", cliTok, nil},
		{"dest token reading auditor API", http.MethodGet, "/api/auditor/state", destTok, nil},
		{"relay-1 token reading auditor API", http.MethodGet, "/api/auditor/state", r1Tok, nil},
		{"auditor token reading client API", http.MethodGet, "/api/client/state", audTok, nil},
		{"auditor token reading lab API", http.MethodGet, "/api/lab/status", audTok, nil},
		{"auditor token creating lab run", http.MethodPost, "/api/lab/runs", audTok, map[string]any{"profile": "component"}},
		{"auditor token reading dest API", http.MethodGet, "/api/dest/state", audTok, nil},
		{"auditor token reading relay-1 API", http.MethodGet, "/api/relay/relay-1/state", audTok, nil},
		{"lab token reading market API", http.MethodGet, "/api/market/state", labTok, nil},
		{"client token reading market API", http.MethodGet, "/api/market/state", cliTok, nil},
		{"dest token reading market API", http.MethodGet, "/api/market/state", destTok, nil},
		{"auditor token reading market API", http.MethodGet, "/api/market/state", audTok, nil},
		{"relay-1 token reading market API", http.MethodGet, "/api/market/state", r1Tok, nil},
		{"market token reading lab API", http.MethodGet, "/api/lab/status", mktTok, nil},
		{"market token creating lab run", http.MethodPost, "/api/lab/runs", mktTok, map[string]any{"profile": "component"}},
		{"market token reading auditor API", http.MethodGet, "/api/auditor/state", mktTok, nil},
		{"market token reading client API", http.MethodGet, "/api/client/state", mktTok, nil},
		{"market token reading dest API", http.MethodGet, "/api/dest/state", mktTok, nil},
		{"market token reading relay-1 API", http.MethodGet, "/api/relay/relay-1/state", mktTok, nil},
	}
	for _, tc := range crossChecks {
		resp := doReq(tc.method, tc.path, tc.token, tc.body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("T11 violation [%s]: want 403, got %d", tc.name, resp.StatusCode)
		}
	}

	// 4. Authorized role requests succeed and pass strict secret audit!
	resp := doReq(http.MethodPost, "/api/lab/runs", labTok, map[string]any{"profile": "component", "padding_mode": "fixed"})
	if resp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("POST /api/lab/runs want 201, got %d: %s", resp.StatusCode, string(raw))
	}
	var manifest map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&manifest)
	resp.Body.Close()
	if err := runtimeview.AuditNoSecrets(manifest, allSecrets...); err != nil {
		t.Fatalf("manifest response leaked secret: %v", err)
	}

	for _, okEP := range []struct {
		path  string
		token string
	}{
		{"/api/lab/status", labTok},
		{"/api/auditor/state", audTok},
		{"/api/market/state", mktTok},
		{"/api/client/state", cliTok},
		{"/api/dest/state", destTok},
		{"/api/relay/relay-1/state", r1Tok},
		{"/api/relay/relay-2/state", r2Tok},
	} {
		r := doReq(http.MethodGet, okEP.path, okEP.token, nil)
		var doc map[string]any
		_ = json.NewDecoder(r.Body).Decode(&doc)
		r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("authorized GET %s want 200, got %d", okEP.path, r.StatusCode)
		}
		if err := runtimeview.AuditNoSecrets(doc, allSecrets...); err != nil {
			t.Fatalf("GET %s leaked secret: %v", okEP.path, err)
		}
	}

	// 5. ListenLoopback refuses non-loopback addresses (0.0.0.0).
	if _, err := ListenLoopback("0.0.0.0:17800"); err == nil {
		t.Fatal("expected ListenLoopback(0.0.0.0) to fail")
	}

	// 6. Explicit /api/auth/login with ScopeMarket issues dvpn_market_session cookie and unlocks /api/market/state.
	loginResp := doReq(http.MethodPost, "/api/auth/login", "", map[string]any{
		"scope": auth.ScopeMarket,
		"token": mktTok,
	})
	loginCookies := loginResp.Cookies()
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/auth/login scope=market want 200, got %d", loginResp.StatusCode)
	}
	if len(loginCookies) != 1 || loginCookies[0].Name != "dvpn_market_session" || loginCookies[0].Path != "/api/market" {
		t.Fatalf("expected dvpn_market_session cookie from /api/auth/login, got %+v", loginCookies)
	}
	mktReq, err := http.NewRequest(http.MethodGet, srv.URL+"/api/market/state", nil)
	if err != nil {
		t.Fatal(err)
	}
	mktReq.AddCookie(loginCookies[0])
	mktResp, err := http.DefaultClient.Do(mktReq)
	if err != nil {
		t.Fatal(err)
	}
	mktResp.Body.Close()
	if mktResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/market/state with login cookie want 200, got %d", mktResp.StatusCode)
	}
}

func TestWebUIPreflightRejectsMissingPrerequisitesBeforeCreatingRunDir(t *testing.T) {
	runRoot := shortScenarioTempRoot(t)
	mgr, err := NewManager(ManagerConfig{
		RepoRoot: ".",
		RunRoot:  runRoot,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	// Simulate an environment lacking /dev/net/tun while still allowing component and evm-local.
	mgr.preflightFn = func(profile string) error {
		if profileUsesDataPlane(profile) {
			return errors.New("/dev/net/tun is unavailable")
		}
		return nil
	}

	srv := httptest.NewServer(NewServer(mgr))
	defer srv.Close()
	labTok, _ := mgr.Auth().TokenFor(auth.ScopeLab)

	postRun := func(profile string) *http.Response {
		raw, _ := json.Marshal(map[string]any{"profile": profile, "padding_mode": "fixed"})
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/lab/runs", bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+labTok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 1. Data-plane profile MUST fail preflight BEFORE creating any RunDir.
	resp := postRun(ProfileSchemeAEVMLocal)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "preflight") {
		t.Fatalf("expected 400 preflight error for %s, got %d: %s", ProfileSchemeAEVMLocal, resp.StatusCode, string(body))
	}
	entries, err := os.ReadDir(runRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("preflight failure MUST NOT leave any RunDir behind, found %d entries", len(entries))
	}

	// 2. Component profile does NOT require TUN and succeeds.
	resp2 := postRun(ProfileComponent)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusCreated {
		t.Fatalf("component profile want 201, got %d", resp2.StatusCode)
	}
	entries2, _ := os.ReadDir(runRoot)
	if len(entries2) != 1 {
		t.Fatalf("expected exactly 1 RunDir for component, got %d", len(entries2))
	}

	// 3. Another failing data-plane request must neither create a 2nd RunDir nor disturb the existing run.
	activeBefore := mgr.ActiveRunID()
	resp3 := postRun(ProfileOnionLocal)
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusBadRequest {
		t.Fatalf("onion-local without TUN want 400, got %d", resp3.StatusCode)
	}
	entries3, _ := os.ReadDir(runRoot)
	if len(entries3) != 1 || mgr.ActiveRunID() != activeBefore {
		t.Fatalf("failed preflight disturbed runRoot (%d entries) or active run (%q vs %q)",
			len(entries3), mgr.ActiveRunID(), activeBefore)
	}
}
