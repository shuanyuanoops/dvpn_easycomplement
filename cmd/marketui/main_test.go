package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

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
