package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/lab/auth"
	"dvpn-sim/internal/lab/marketui"
	"dvpn-sim/internal/runtimeview"
)

func TestMarketUICLILoopbackRejection(t *testing.T) {
	var stdout, stderr bytes.Buffer
	err := run(context.Background(), []string{"-listen", "0.0.0.0:17801"}, &stdout, &stderr, nil)
	if err == nil || !strings.Contains(err.Error(), "non-loopback") {
		t.Fatalf("expected non-loopback rejection error, got %v", err)
	}
}

func TestMarketUICLISmokeLoopbackServe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stdout, stderr bytes.Buffer
	addrCh := make(chan string, 1)
	doneCh := make(chan error, 1)

	go func() {
		doneCh <- run(ctx, []string{"-listen", "127.0.0.1:0"}, &stdout, &stderr, func(addr string) {
			addrCh <- addr
		})
	}()

	var addr string
	select {
	case addr = <-addrCh:
	case err := <-doneCh:
		t.Fatalf("server exited early: %v (stderr=%s)", err, stderr.String())
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for server startup")
	}

	tr := &http.Transport{Proxy: nil}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. GET / redirects to /market.
	rRoot, err := client.Get("http://" + addr + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	_, _ = io.Copy(io.Discard, rRoot.Body)
	rRoot.Body.Close()
	if rRoot.StatusCode != http.StatusFound || rRoot.Header.Get("Location") != "/market" {
		t.Fatalf("GET / want 302 -> /market, got %d %q", rRoot.StatusCode, rRoot.Header.Get("Location"))
	}

	// 2. GET /market serves HTML and issues Path=/api/market HttpOnly cookie.
	rPage, err := client.Get("http://" + addr + "/market")
	if err != nil {
		t.Fatalf("GET /market: %v", err)
	}
	pageRaw, _ := io.ReadAll(rPage.Body)
	rPage.Body.Close()
	if rPage.StatusCode != http.StatusOK || !strings.Contains(string(pageRaw), "/market/market.js") {
		t.Fatalf("GET /market unexpected response: status=%d len=%d", rPage.StatusCode, len(pageRaw))
	}
	cookies := rPage.Cookies()
	if len(cookies) != 1 || cookies[0].Name != "dvpn_market_session" || cookies[0].Path != "/api/market" {
		t.Fatalf("expected dvpn_market_session cookie, got %+v", cookies)
	}

	// 3. GET /api/market/state succeeds with that cookie and passes AuditNoSecrets.
	req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/api/market/state", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(cookies[0])
	rState, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET /api/market/state: %v", err)
	}
	stateRaw, _ := io.ReadAll(rState.Body)
	rState.Body.Close()
	if rState.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/market/state want 200, got %d: %s", rState.StatusCode, string(stateRaw))
	}
	var snap marketui.MarketSnapshot
	if err := json.Unmarshal(stateRaw, &snap); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if len(snap.Relays) != 8 || snap.PrimaryRoute == nil {
		t.Fatalf("unexpected snapshot content: relays=%d primary=%+v", len(snap.Relays), snap.PrimaryRoute)
	}
	if err := runtimeview.AuditNoSecrets(snap, cookies[0].Value); err != nil {
		t.Fatalf("snapshot failed AuditNoSecrets: %v", err)
	}

	// 4. Stdout banner prints loopback URL and zero secret cookie/tokens.
	cancel()
	if err := <-doneCh; err != nil {
		t.Fatalf("graceful shutdown error: %v", err)
	}
	out := stdout.String()
	if !strings.Contains(out, "http://"+addr+"/market") {
		t.Fatalf("expected loopback URL in stdout, got %q", out)
	}
	if strings.Contains(out, cookies[0].Value) {
		t.Fatalf("stdout leaked session token!")
	}
}

func TestMarketUICLIStrictAuthAccessFile(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	accessPath := filepath.Join(t.TempDir(), "keys", "market-access.json")
	var stdout, stderr bytes.Buffer
	addrCh := make(chan string, 1)
	doneCh := make(chan error, 1)

	go func() {
		doneCh <- run(ctx, []string{
			"-listen", "127.0.0.1:0",
			"-strict-auth=true",
			"-access-file", accessPath,
		}, &stdout, &stderr, func(addr string) {
			addrCh <- addr
		})
	}()

	var addr string
	select {
	case addr = <-addrCh:
	case err := <-doneCh:
		t.Fatalf("server exited early: %v (stderr=%s)", err, stderr.String())
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for server startup")
	}

	// 1. Access file exists with strict 0600 permissions and contains ScopeMarket token.
	info, err := os.Stat(accessPath)
	if err != nil {
		t.Fatalf("stat access file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("access file permissions want 0600, got %#o", perm)
	}
	rawAccess, err := os.ReadFile(accessPath)
	if err != nil {
		t.Fatalf("read access file: %v", err)
	}
	var tokens map[string]string
	if err := json.Unmarshal(rawAccess, &tokens); err != nil {
		t.Fatalf("decode access file JSON: %v", err)
	}
	marketTok := strings.TrimSpace(tokens[auth.ScopeMarket])
	if marketTok == "" {
		t.Fatalf("access file missing %q token: %+v", auth.ScopeMarket, tokens)
	}

	tr := &http.Transport{Proxy: nil}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 2. Unauthenticated GET /api/market/state returns 401 in strict-auth mode.
	unauthResp, err := client.Get("http://" + addr + "/api/market/state")
	if err != nil {
		t.Fatalf("unauth GET /api/market/state: %v", err)
	}
	_, _ = io.Copy(io.Discard, unauthResp.Body)
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("strict-auth unauth GET /api/market/state want 401, got %d", unauthResp.StatusCode)
	}

	// 3. POST /api/auth/login with ScopeMarket token from access file succeeds and sets cookie.
	loginBody, err := json.Marshal(map[string]string{
		"scope": auth.ScopeMarket,
		"token": marketTok,
	})
	if err != nil {
		t.Fatal(err)
	}
	loginResp, err := client.Post("http://"+addr+"/api/auth/login", "application/json", bytes.NewReader(loginBody))
	if err != nil {
		t.Fatalf("POST /api/auth/login: %v", err)
	}
	loginRaw, _ := io.ReadAll(loginResp.Body)
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/auth/login want 200, got %d: %s", loginResp.StatusCode, string(loginRaw))
	}
	var loginDoc struct {
		OK        bool   `json:"ok"`
		Scope     string `json:"scope"`
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(loginRaw, &loginDoc); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	if !loginDoc.OK || loginDoc.Scope != auth.ScopeMarket || loginDoc.CSRFToken == "" {
		t.Fatalf("unexpected login response: %+v", loginDoc)
	}
	cookies := loginResp.Cookies()
	if len(cookies) != 1 || cookies[0].Name != "dvpn_market_session" || cookies[0].Path != "/api/market" {
		t.Fatalf("expected dvpn_market_session cookie, got %+v", cookies)
	}

	// 4. GET /api/market/state succeeds with login cookie and passes AuditNoSecrets.
	stateReq, err := http.NewRequest(http.MethodGet, "http://"+addr+"/api/market/state", nil)
	if err != nil {
		t.Fatal(err)
	}
	stateReq.AddCookie(cookies[0])
	stateResp, err := client.Do(stateReq)
	if err != nil {
		t.Fatalf("GET /api/market/state: %v", err)
	}
	stateRaw, _ := io.ReadAll(stateResp.Body)
	stateResp.Body.Close()
	if stateResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/market/state want 200, got %d: %s", stateResp.StatusCode, string(stateRaw))
	}
	var snap marketui.MarketSnapshot
	if err := json.Unmarshal(stateRaw, &snap); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if len(snap.Relays) != 8 || snap.PrimaryRoute == nil {
		t.Fatalf("unexpected snapshot: relays=%d primary=%+v", len(snap.Relays), snap.PrimaryRoute)
	}

	allSecrets := make([]string, 0, len(tokens)+2)
	for _, tok := range tokens {
		if tok != "" {
			allSecrets = append(allSecrets, tok)
		}
	}
	allSecrets = append(allSecrets, loginDoc.CSRFToken, cookies[0].Value)
	if err := runtimeview.AuditNoSecrets(snap, allSecrets...); err != nil {
		t.Fatalf("snapshot failed AuditNoSecrets: %v", err)
	}

	// 5. Graceful shutdown and verify stdout leaks zero tokens.
	cancel()
	if err := <-doneCh; err != nil {
		t.Fatalf("graceful shutdown error: %v", err)
	}
	out := stdout.String()
	if !strings.Contains(out, "http://"+addr+"/market") || !strings.Contains(out, "strict-auth=true") {
		t.Fatalf("unexpected stdout banner: %q", out)
	}
	for _, sec := range allSecrets {
		if len(sec) >= 8 && strings.Contains(out, sec) {
			t.Fatalf("stdout leaked secret token!")
		}
	}
}
