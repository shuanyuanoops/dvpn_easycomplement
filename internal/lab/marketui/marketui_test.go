package marketui

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"dvpn-sim/internal/lab/auth"
	"dvpn-sim/internal/lab/events"
	"dvpn-sim/internal/qosroute"
	"dvpn-sim/internal/runtimeview"
)

func newTestHandler(svc *Service, authMgr *auth.Manager, bus *events.Bus) http.Handler {
	mux := http.NewServeMux()
	NewHandler(svc, authMgr, bus, func() string { return "market-sandbox" }).RegisterRoutes(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		mux.ServeHTTP(w, r)
	})
}

func newTestFixture(t *testing.T, strictAuth bool) (*Service, *auth.Manager, *events.Bus, *httptest.Server) {
	t.Helper()
	authMgr, err := auth.NewManager([]string{"relay-1", "relay-2", "relay-3"}, strictAuth)
	if err != nil {
		t.Fatalf("new auth manager: %v", err)
	}
	bus := events.NewBus(128)
	svc, err := NewDefaultService()
	if err != nil {
		t.Fatalf("new default service: %v", err)
	}
	srv := httptest.NewServer(newTestHandler(svc, authMgr, bus))
	t.Cleanup(srv.Close)
	return svc, authMgr, bus, srv
}

func doJSONReq(t *testing.T, method, url string, headers map[string]string, cookies []*http.Cookie, body any) (*http.Response, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	tr := &http.Transport{Proxy: nil}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("http %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp, data
}

func bootstrapMarketCookie(t *testing.T, baseURL string) (*http.Cookie, string) {
	t.Helper()
	resp, _ := doJSONReq(t, http.MethodGet, baseURL+"/market", nil, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /market want 200, got %d", resp.StatusCode)
	}
	cookies := resp.Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 market session cookie, got %d: %+v", len(cookies), cookies)
	}
	c := cookies[0]
	if c.Name != "dvpn_market_session" || c.Path != "/api/market" || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected cookie attributes: %+v", c)
	}
	sessResp, sessRaw := doJSONReq(t, http.MethodGet, baseURL+"/api/market/session", nil, []*http.Cookie{c}, nil)
	if sessResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/market/session want 200, got %d: %s", sessResp.StatusCode, string(sessRaw))
	}
	var sessDoc struct {
		OK        bool   `json:"ok"`
		Scope     string `json:"scope"`
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(sessRaw, &sessDoc); err != nil {
		t.Fatalf("decode session: %v", err)
	}
	if !sessDoc.OK || sessDoc.Scope != auth.ScopeMarket || sessDoc.CSRFToken == "" {
		t.Fatalf("invalid session payload: %+v", sessDoc)
	}
	return c, sessDoc.CSRFToken
}

func TestMarketUIRoleIsolationAndAuth(t *testing.T) {
	_, authMgr, _, srv := newTestFixture(t, false)

	// 1. Unauthenticated requests -> 401.
	for _, ep := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/market/session"},
		{http.MethodGet, "/api/market/state"},
		{http.MethodGet, "/api/market/events"},
		{http.MethodPost, "/api/market/strategy"},
		{http.MethodPost, "/api/market/quote"},
		{http.MethodPost, "/api/market/simulate-fault"},
		{http.MethodPost, "/api/market/benchmark"},
	} {
		resp, _ := doJSONReq(t, ep.method, srv.URL+ep.path, nil, nil, nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauth %s %s want 401, got %d", ep.method, ep.path, resp.StatusCode)
		}
	}

	// 3. Cross-role tokens (lab, client, dest, auditor, relay-1) -> 403.
	otherScopes := []string{
		auth.ScopeLab,
		auth.ScopeClient,
		auth.ScopeDest,
		auth.ScopeAuditor,
		auth.RelayScope("relay-1"),
	}
	for _, sc := range otherScopes {
		tok, ok := authMgr.TokenFor(sc)
		if !ok {
			t.Fatalf("missing token for %s", sc)
		}
		resp, _ := doJSONReq(t, http.MethodGet, srv.URL+"/api/market/state", map[string]string{
			"Authorization": "Bearer " + tok,
		}, nil, nil)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("cross-role %s -> /api/market/state want 403, got %d", sc, resp.StatusCode)
		}
		postResp, _ := doJSONReq(t, http.MethodPost, srv.URL+"/api/market/strategy", map[string]string{
			"Authorization": "Bearer " + tok,
		}, nil, map[string]any{"strategy": "low_cost"})
		if postResp.StatusCode != http.StatusForbidden {
			t.Fatalf("cross-role %s -> POST /api/market/strategy want 403, got %d", sc, postResp.StatusCode)
		}
	}

	// 4. Non-loopback Host header -> 403 (direct handler call to bypass httptest URL host rewrite).
	marketTok, _ := authMgr.TokenFor(auth.ScopeMarket)
	svc, err := NewDefaultService()
	if err != nil {
		t.Fatal(err)
	}
	handler := newTestHandler(svc, authMgr, nil)
	badReq := httptest.NewRequest(http.MethodGet, "http://evil.example.com:17800/api/market/state", nil)
	badReq.Header.Set("Authorization", "Bearer "+marketTok)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, badReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-loopback Host want 403, got %d", rec.Code)
	}

	// 5. Cookie attributes: Path=/api/market, HttpOnly, SameSite=Strict.
	cookie, _ := bootstrapMarketCookie(t, srv.URL)
	if cookie.Path != "/api/market" || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected market cookie: %+v", cookie)
	}
}

func TestMarketUICSRFAndOriginEnforcement(t *testing.T) {
	_, _, _, srv := newTestFixture(t, false)
	cookie, csrf := bootstrapMarketCookie(t, srv.URL)

	endpoints := []struct {
		path string
		body map[string]any
	}{
		{"/api/market/strategy", map[string]any{"strategy": "low_cost", "required_tier": "basic"}},
		{"/api/market/quote", map[string]any{"relay_id": "relay-4", "mode": "manual", "price_per_byte": 4}},
		{"/api/market/simulate-fault", map[string]any{"relay_id": "relay-1", "action": "jitter"}},
		{"/api/market/benchmark", map[string]any{}},
	}

	for _, ep := range endpoints {
		// Missing CSRF -> 403.
		r1, _ := doJSONReq(t, http.MethodPost, srv.URL+ep.path, map[string]string{
			"Origin": srv.URL,
		}, []*http.Cookie{cookie}, ep.body)
		if r1.StatusCode != http.StatusForbidden {
			t.Fatalf("POST %s missing CSRF want 403, got %d", ep.path, r1.StatusCode)
		}

		// Bad CSRF -> 403.
		r2, _ := doJSONReq(t, http.MethodPost, srv.URL+ep.path, map[string]string{
			"Origin":        srv.URL,
			auth.CSRFHeader: "deadbeef-wrong-csrf",
		}, []*http.Cookie{cookie}, ep.body)
		if r2.StatusCode != http.StatusForbidden {
			t.Fatalf("POST %s bad CSRF want 403, got %d", ep.path, r2.StatusCode)
		}

		// Cross-Origin -> 403.
		r3, _ := doJSONReq(t, http.MethodPost, srv.URL+ep.path, map[string]string{
			"Origin":        "http://evil.local:9999",
			auth.CSRFHeader: csrf,
		}, []*http.Cookie{cookie}, ep.body)
		if r3.StatusCode != http.StatusForbidden {
			t.Fatalf("POST %s cross-origin want 403, got %d", ep.path, r3.StatusCode)
		}

		// Cross-Referer (when Origin absent) -> 403.
		r4, _ := doJSONReq(t, http.MethodPost, srv.URL+ep.path, map[string]string{
			"Referer":       "http://evil.local:9999/phish",
			auth.CSRFHeader: csrf,
		}, []*http.Cookie{cookie}, ep.body)
		if r4.StatusCode != http.StatusForbidden {
			t.Fatalf("POST %s cross-referer want 403, got %d", ep.path, r4.StatusCode)
		}

		// Valid cookie + CSRF + same-origin -> 200.
		r5, raw := doJSONReq(t, http.MethodPost, srv.URL+ep.path, map[string]string{
			"Origin":        srv.URL,
			auth.CSRFHeader: csrf,
		}, []*http.Cookie{cookie}, ep.body)
		if r5.StatusCode != http.StatusOK {
			t.Fatalf("POST %s valid request want 200, got %d: %s", ep.path, r5.StatusCode, string(raw))
		}
	}
}

func TestMarketUIHotPathZeroRebuild(t *testing.T) {
	// Verify NewDefaultService spawns zero background goroutines.
	beforeG := runtime.NumGoroutine()
	svc, authMgr, _, srv := newTestFixture(t, false)
	// httptest.Server spawns its own accept goroutines, so check NewDefaultService in isolation too.
	isolated, err := NewDefaultService()
	if err != nil {
		t.Fatal(err)
	}
	_ = isolated.Snapshot()
	afterG := runtime.NumGoroutine()
	// Allow small runtime noise from httptest, but verify isolated NewDefaultService adds 0 goroutines.
	beforeIso := runtime.NumGoroutine()
	for i := 0; i < 3; i++ {
		if _, err := NewDefaultService(); err != nil {
			t.Fatal(err)
		}
	}
	afterIso := runtime.NumGoroutine()
	if afterIso > beforeIso+1 {
		t.Fatalf("NewDefaultService leaked background goroutines: before=%d after=%d (initial=%d, withSrv=%d)", beforeIso, afterIso, beforeG, afterG)
	}

	tok, _ := authMgr.TokenFor(auth.ScopeMarket)
	rebuildsBefore := svc.RebuildCount()
	if rebuildsBefore == 0 {
		t.Fatal("expected initial snapshot build count >= 1")
	}

	const concurrency = 50
	hotTr := &http.Transport{Proxy: nil}
	defer hotTr.CloseIdleConnections()
	hotClient := &http.Client{Transport: hotTr}
	var wg sync.WaitGroup
	errCh := make(chan error, concurrency)
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, err := http.NewRequest(http.MethodGet, srv.URL+"/api/market/state", nil)
			if err != nil {
				errCh <- err
				return
			}
			req.Header.Set("Authorization", "Bearer "+tok)
			resp, err := hotClient.Do(req)
			if err != nil {
				errCh <- err
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				errCh <- io.ErrUnexpectedEOF
				return
			}
			var snap MarketSnapshot
			if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
				errCh <- err
				return
			}
			if len(snap.Relays) != 8 || snap.PrimaryRoute == nil {
				errCh <- io.ErrShortBuffer
				return
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent GET /api/market/state error: %v", err)
	}

	if got := svc.RebuildCount(); got != rebuildsBefore {
		t.Fatalf("GET /api/market/state hot path triggered rebuilds: before=%d after=%d", rebuildsBefore, got)
	}
}

func TestMarketUIEndToEndMutations(t *testing.T) {
	_, _, bus, srv := newTestFixture(t, false)
	cookie, csrf := bootstrapMarketCookie(t, srv.URL)
	headers := map[string]string{
		"Origin":        srv.URL,
		auth.CSRFHeader: csrf,
	}

	// Subscribe to ScopeMarket events to verify mutations emit ScopeMarket events.
	_, ch, unsub := bus.Subscribe(events.ScopeFilterFor(runtimeview.ScopeMarket), 0)
	defer unsub()

	// 1. Strategy switch: low_cost vs low_latency.
	rLowCost, rawLC := doJSONReq(t, http.MethodPost, srv.URL+"/api/market/strategy", headers, []*http.Cookie{cookie}, StrategyRequest{
		Strategy:     "low_cost",
		RequiredTier: "basic",
	})
	if rLowCost.StatusCode != http.StatusOK {
		t.Fatalf("strategy low_cost failed: %d %s", rLowCost.StatusCode, string(rawLC))
	}
	var srLC StrategyResponse
	if err := json.Unmarshal(rawLC, &srLC); err != nil {
		t.Fatal(err)
	}
	if srLC.Snapshot.PrimaryRoute == nil || srLC.Snapshot.BackupRoute == nil || !srLC.Snapshot.BackupRoute.DisjointFromMain {
		t.Fatalf("expected primary + disjoint backup route, got primary=%+v backup=%+v", srLC.Snapshot.PrimaryRoute, srLC.Snapshot.BackupRoute)
	}
	if srLC.Snapshot.BudgetEstimate == nil || !srLC.Snapshot.BudgetEstimate.WithinBudget {
		t.Fatalf("expected valid budget estimate: %+v", srLC.Snapshot.BudgetEstimate)
	}

	rLowLat, rawLL := doJSONReq(t, http.MethodPost, srv.URL+"/api/market/strategy", headers, []*http.Cookie{cookie}, StrategyRequest{
		Strategy:     "low_latency",
		RequiredTier: "basic",
	})
	if rLowLat.StatusCode != http.StatusOK {
		t.Fatalf("strategy low_latency failed: %d %s", rLowLat.StatusCode, string(rawLL))
	}
	var srLL StrategyResponse
	if err := json.Unmarshal(rawLL, &srLL); err != nil {
		t.Fatal(err)
	}
	if srLL.Snapshot.PrimaryRoute.RawLatencyMs >= srLC.Snapshot.PrimaryRoute.RawLatencyMs {
		t.Fatalf("expected low_latency route (%.2fms) faster than low_cost (%.2fms)",
			srLL.Snapshot.PrimaryRoute.RawLatencyMs, srLC.Snapshot.PrimaryRoute.RawLatencyMs)
	}
	if srLC.Snapshot.PrimaryRoute.RawBiPrice >= srLL.Snapshot.PrimaryRoute.RawBiPrice {
		t.Fatalf("expected low_cost route (%d) cheaper than low_latency (%d)",
			srLC.Snapshot.PrimaryRoute.RawBiPrice, srLL.Snapshot.PrimaryRoute.RawBiPrice)
	}

	// 2. Manual & dynamic quote updates.
	// Out-of-band manual quote must fail (400).
	badQ, _ := doJSONReq(t, http.MethodPost, srv.URL+"/api/market/quote", headers, []*http.Cookie{cookie}, QuoteRequest{
		RelayID:      "relay-7",
		Mode:         "manual",
		PricePerByte: 99,
	})
	if badQ.StatusCode != http.StatusBadRequest {
		t.Fatalf("out-of-band manual quote want 400, got %d", badQ.StatusCode)
	}

	// Valid manual quote within standard band [2, 6].
	manQ, manRaw := doJSONReq(t, http.MethodPost, srv.URL+"/api/market/quote", headers, []*http.Cookie{cookie}, QuoteRequest{
		RelayID:      "relay-4",
		Mode:         "manual",
		PricePerByte: 5,
	})
	if manQ.StatusCode != http.StatusOK {
		t.Fatalf("manual quote failed: %d %s", manQ.StatusCode, string(manRaw))
	}
	var qRes1 QuoteResponse
	if err := json.Unmarshal(manRaw, &qRes1); err != nil {
		t.Fatal(err)
	}
	if qRes1.NewPrice != 5 || qRes1.QuoteNonce != 2 || qRes1.QuoteHash == "" {
		t.Fatalf("unexpected manual quote result: %+v", qRes1)
	}

	// Dynamic quote under high load (0.95) on relay-5 (standard base=4 -> should step up to 5).
	highLoad := 0.95
	dynQ, dynRaw := doJSONReq(t, http.MethodPost, srv.URL+"/api/market/quote", headers, []*http.Cookie{cookie}, QuoteRequest{
		RelayID:   "relay-5",
		Mode:      "dynamic",
		LoadRatio: &highLoad,
	})
	if dynQ.StatusCode != http.StatusOK {
		t.Fatalf("dynamic quote failed: %d %s", dynQ.StatusCode, string(dynRaw))
	}
	var qRes2 QuoteResponse
	if err := json.Unmarshal(dynRaw, &qRes2); err != nil {
		t.Fatal(err)
	}
	if qRes2.NewPrice <= qRes2.OldPrice || qRes2.QuoteNonce != 2 {
		t.Fatalf("expected dynamic quote price increase under 95%% load, got %+v", qRes2)
	}

	// 3. Jitter -> suppressed by hysteresis (suppressed_count increments, 0 failovers).
	jitResp, jitRaw := doJSONReq(t, http.MethodPost, srv.URL+"/api/market/simulate-fault", headers, []*http.Cookie{cookie}, SimulateFaultRequest{
		RelayID: "relay-1",
		Action:  "jitter",
	})
	if jitResp.StatusCode != http.StatusOK {
		t.Fatalf("jitter failed: %d %s", jitResp.StatusCode, string(jitRaw))
	}
	var fJit SimulateFaultResponse
	if err := json.Unmarshal(jitRaw, &fJit); err != nil {
		t.Fatal(err)
	}
	if !fJit.HysteresisSuppressed || fJit.FailoverTriggered || fJit.Snapshot.Failover.SuppressedCount != 1 {
		t.Fatalf("expected hysteresis suppression with 0 failovers, got %+v", fJit)
	}

	// 4. High loss on high_assurance relay-2: NORMAL -> WATCH -> RESTRICTED, NEVER SLASHED.
	hl1, hl1Raw := doJSONReq(t, http.MethodPost, srv.URL+"/api/market/simulate-fault", headers, []*http.Cookie{cookie}, SimulateFaultRequest{
		RelayID: "relay-2",
		Action:  "high_loss",
	})
	if hl1.StatusCode != http.StatusOK {
		t.Fatalf("high_loss #1 failed: %d %s", hl1.StatusCode, string(hl1Raw))
	}
	var fHL1 SimulateFaultResponse
	if err := json.Unmarshal(hl1Raw, &fHL1); err != nil {
		t.Fatal(err)
	}
	if fHL1.StatusBefore != "NORMAL" || fHL1.StatusAfter != "WATCH" || fHL1.EvidencePackHash == "" {
		t.Fatalf("expected NORMAL -> WATCH with evidence pack, got %+v", fHL1)
	}

	hl2, hl2Raw := doJSONReq(t, http.MethodPost, srv.URL+"/api/market/simulate-fault", headers, []*http.Cookie{cookie}, SimulateFaultRequest{
		RelayID: "relay-2",
		Action:  "high_loss",
	})
	if hl2.StatusCode != http.StatusOK {
		t.Fatalf("high_loss #2 failed: %d %s", hl2.StatusCode, string(hl2Raw))
	}
	var fHL2 SimulateFaultResponse
	if err := json.Unmarshal(hl2Raw, &fHL2); err != nil {
		t.Fatal(err)
	}
	if fHL2.StatusAfter != "RESTRICTED" || fHL2.Snapshot.Summary.SlashedCount != 0 {
		t.Fatalf("expected WATCH -> RESTRICTED and 0 SLASHED, got %+v", fHL2)
	}

	// Extra high_loss call must stay RESTRICTED and NEVER become SLASHED.
	hl3, hl3Raw := doJSONReq(t, http.MethodPost, srv.URL+"/api/market/simulate-fault", headers, []*http.Cookie{cookie}, SimulateFaultRequest{
		RelayID: "relay-2",
		Action:  "high_loss",
	})
	if hl3.StatusCode != http.StatusOK {
		t.Fatalf("high_loss #3 failed: %d %s", hl3.StatusCode, string(hl3Raw))
	}
	var fHL3 SimulateFaultResponse
	if err := json.Unmarshal(hl3Raw, &fHL3); err != nil {
		t.Fatal(err)
	}
	if fHL3.StatusAfter != "RESTRICTED" || fHL3.Snapshot.Summary.SlashedCount != 0 {
		t.Fatalf("relay must stay RESTRICTED (0 SLASHED), got %+v", fHL3)
	}

	// Recover relay-2 back to NORMAL.
	recR2, recR2Raw := doJSONReq(t, http.MethodPost, srv.URL+"/api/market/simulate-fault", headers, []*http.Cookie{cookie}, SimulateFaultRequest{
		RelayID: "relay-2",
		Action:  "recover",
	})
	if recR2.StatusCode != http.StatusOK {
		t.Fatalf("recover relay-2 failed: %d %s", recR2.StatusCode, string(recR2Raw))
	}
	var fRecR2 SimulateFaultResponse
	if err := json.Unmarshal(recR2Raw, &fRecR2); err != nil {
		t.Fatal(err)
	}
	if fRecR2.StatusAfter != "NORMAL" {
		t.Fatalf("expected relay-2 recovered to NORMAL, got %+v", fRecR2)
	}

	// 5. Outage on active primary hop -> 3 unreachable rounds -> HardFault failover preserving retired circuit!
	activeHop := fRecR2.Snapshot.PrimaryRoute.Hops[0].RelayID
	prevCirc := fRecR2.Snapshot.ActiveCircuitID
	prevRetired := fRecR2.Snapshot.Failover.RetiredCircuitsPreserved
	outResp, outRaw := doJSONReq(t, http.MethodPost, srv.URL+"/api/market/simulate-fault", headers, []*http.Cookie{cookie}, SimulateFaultRequest{
		RelayID: activeHop,
		Action:  "outage",
	})
	if outResp.StatusCode != http.StatusOK {
		t.Fatalf("outage failed: %d %s", outResp.StatusCode, string(outRaw))
	}
	var fOut SimulateFaultResponse
	if err := json.Unmarshal(outRaw, &fOut); err != nil {
		t.Fatal(err)
	}
	if !fOut.FailoverTriggered {
		t.Fatalf("expected HardFault failover on active hop %s, got %+v", activeHop, fOut)
	}
	if fOut.Snapshot.ActiveCircuitID == prevCirc {
		t.Fatalf("expected circuit ID to change after failover, stayed %q", prevCirc)
	}
	if fOut.Snapshot.Failover.RetiredCircuitsPreserved <= prevRetired {
		t.Fatalf("expected retired_circuits_preserved to increment: before=%d after=%d",
			prevRetired, fOut.Snapshot.Failover.RetiredCircuitsPreserved)
	}
	if fOut.Snapshot.Failover.HardFaultFailovers < 1 || len(fOut.Snapshot.Failover.Events) < 1 || fOut.Snapshot.Failover.Events[len(fOut.Snapshot.Failover.Events)-1].Reason != qosroute.HardFault {
		t.Fatalf("expected HardFault event recorded, got %+v", fOut.Snapshot.Failover)
	}
	for _, h := range fOut.Snapshot.PrimaryRoute.Hops {
		if h.RelayID == activeHop {
			t.Fatalf("faulted hop %s must not remain in primary route after failover", activeHop)
		}
	}

	// Recover the outage hop.
	recOut, recOutRaw := doJSONReq(t, http.MethodPost, srv.URL+"/api/market/simulate-fault", headers, []*http.Cookie{cookie}, SimulateFaultRequest{
		RelayID: activeHop,
		Action:  "recover",
	})
	if recOut.StatusCode != http.StatusOK {
		t.Fatalf("recover outage hop failed: %d %s", recOut.StatusCode, string(recOutRaw))
	}
	var fRecOut SimulateFaultResponse
	if err := json.Unmarshal(recOutRaw, &fRecOut); err != nil {
		t.Fatal(err)
	}
	if fRecOut.StatusAfter != "NORMAL" {
		t.Fatalf("expected outage hop recovered to NORMAL, got %+v", fRecOut)
	}

	// 6. Benchmark -> all 6 strategies present and hard constraints passed.
	bResp, bRaw := doJSONReq(t, http.MethodPost, srv.URL+"/api/market/benchmark", headers, []*http.Cookie{cookie}, BenchmarkRequest{})
	if bResp.StatusCode != http.StatusOK {
		t.Fatalf("benchmark failed: %d %s", bResp.StatusCode, string(bRaw))
	}
	var bRes BenchmarkResponse
	if err := json.Unmarshal(bRaw, &bRes); err != nil {
		t.Fatal(err)
	}
	if len(bRes.Benchmark.Rows) != 6 || bRes.Benchmark.RelayCount != 18 || bRes.Benchmark.ClientCount != 60 {
		t.Fatalf("unexpected benchmark summary: %+v", bRes.Benchmark)
	}
	seenStrats := map[string]bool{}
	for _, row := range bRes.Benchmark.Rows {
		seenStrats[row.Strategy] = true
		if !row.HardConstraintsPassed {
			t.Fatalf("benchmark strategy %s failed hard constraints: %+v", row.Strategy, row)
		}
	}
	for _, want := range []string{"random", "low_latency", "low_cost", "load_balanced", "high_stability", "balanced"} {
		if !seenStrats[want] {
			t.Fatalf("benchmark missing strategy %q", want)
		}
	}

	// Verify ScopeMarket bus events were emitted.
	select {
	case ev := <-ch:
		if ev.Scope != runtimeview.ScopeMarket || ev.Type != runtimeview.EventMarketStateChanged {
			t.Fatalf("unexpected bus event: %+v", ev)
		}
	default:
		t.Fatal("expected at least one EventMarketStateChanged on ScopeMarket bus")
	}

	// Verify GET /api/market/events SSE replays ScopeMarket events with cookie auth.
	sseCtx, sseCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer sseCancel()
	sseReq, err := http.NewRequestWithContext(sseCtx, http.MethodGet, srv.URL+"/api/market/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	sseReq.AddCookie(cookie)
	sseTr := &http.Transport{Proxy: nil}
	defer sseTr.CloseIdleConnections()
	sseResp, err := (&http.Client{Transport: sseTr}).Do(sseReq)
	if err != nil {
		t.Fatalf("GET /api/market/events: %v", err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK || !strings.HasPrefix(sseResp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("GET /api/market/events want 200 text/event-stream, got %d %q", sseResp.StatusCode, sseResp.Header.Get("Content-Type"))
	}
	scanner := bufio.NewScanner(sseResp.Body)
	foundEvent := false
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "event: "+runtimeview.EventMarketStateChanged) {
			foundEvent = true
			break
		}
	}
	if !foundEvent {
		t.Fatal("expected SSE stream to emit market.state_changed event")
	}
}

func TestMarketUIZeroSecretLeakageAndNoXSS(t *testing.T) {
	svc, authMgr, _, srv := newTestFixture(t, false)
	cookie, csrf := bootstrapMarketCookie(t, srv.URL)
	headers := map[string]string{
		"Origin":        srv.URL,
		auth.CSRFHeader: csrf,
	}

	allSecrets := append(authMgr.AllSecretTokens(), svc.secretSeedsForAudit()...)

	checkHeadersAndSecrets := func(label string, resp *http.Response, body []byte, isJSON bool) {
		t.Helper()
		if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("%s missing X-Content-Type-Options: nosniff", label)
		}
		if resp.Header.Get("X-Frame-Options") != "DENY" {
			t.Fatalf("%s missing X-Frame-Options: DENY", label)
		}
		if resp.Header.Get("Referrer-Policy") != "same-origin" {
			t.Fatalf("%s missing Referrer-Policy: same-origin", label)
		}
		if resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s missing Cache-Control: no-store", label)
		}
		if resp.Header.Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("%s must NOT set Access-Control-Allow-Origin, got %q", label, resp.Header.Get("Access-Control-Allow-Origin"))
		}
		rawStr := string(body)
		for _, sec := range allSecrets {
			if len(sec) >= 8 && strings.Contains(rawStr, sec) {
				t.Fatalf("%s leaked secret material!", label)
			}
		}
		if isJSON {
			var parsed any
			if err := json.Unmarshal(body, &parsed); err != nil {
				t.Fatalf("%s invalid JSON: %v", label, err)
			}
			if err := runtimeview.AuditNoSecrets(parsed, allSecrets...); err != nil {
				t.Fatalf("%s failed runtimeview.AuditNoSecrets: %v", label, err)
			}
		}
	}

	// Scan static HTML and JS assets.
	htmlResp, htmlRaw := doJSONReq(t, http.MethodGet, srv.URL+"/market", nil, nil, nil)
	if htmlResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /market want 200, got %d", htmlResp.StatusCode)
	}
	checkHeadersAndSecrets("GET /market", htmlResp, htmlRaw, false)

	jsResp, jsRaw := doJSONReq(t, http.MethodGet, srv.URL+"/market/market.js", nil, nil, nil)
	if jsResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /market/market.js want 200, got %d", jsResp.StatusCode)
	}
	checkHeadersAndSecrets("GET /market/market.js", jsResp, jsRaw, false)

	cssResp, cssRaw := doJSONReq(t, http.MethodGet, srv.URL+"/market/market.css", nil, nil, nil)
	if cssResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /market/market.css want 200, got %d", cssResp.StatusCode)
	}
	checkHeadersAndSecrets("GET /market/market.css", cssResp, cssRaw, false)

	// Scan GET /api/market/state.
	stResp, stRaw := doJSONReq(t, http.MethodGet, srv.URL+"/api/market/state", nil, []*http.Cookie{cookie}, nil)
	if stResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/market/state want 200, got %d", stResp.StatusCode)
	}
	checkHeadersAndSecrets("GET /api/market/state", stResp, stRaw, true)

	// Scan all 4 POST mutation responses.
	postCases := []struct {
		label string
		path  string
		body  any
	}{
		{"POST /api/market/strategy", "/api/market/strategy", StrategyRequest{Strategy: "high_stability", RequiredTier: "basic"}},
		{"POST /api/market/quote", "/api/market/quote", QuoteRequest{RelayID: "relay-6", Mode: "manual", PricePerByte: 3}},
		{"POST /api/market/simulate-fault", "/api/market/simulate-fault", SimulateFaultRequest{RelayID: "relay-3", Action: "high_loss"}},
		{"POST /api/market/benchmark", "/api/market/benchmark", BenchmarkRequest{}},
	}
	for _, tc := range postCases {
		resp, raw := doJSONReq(t, http.MethodPost, srv.URL+tc.path, headers, []*http.Cookie{cookie}, tc.body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s want 200, got %d: %s", tc.label, resp.StatusCode, string(raw))
		}
		checkHeadersAndSecrets(tc.label, resp, raw, true)
	}

	// Static zero-XSS check on web/market/market.js and web/market/index.html.
	jsPath := filepath.Join("..", "..", "..", "web", "market", "market.js")
	jsBytes, err := os.ReadFile(jsPath)
	if err != nil {
		t.Fatalf("read web/market/market.js: %v", err)
	}
	jsSrc := string(jsBytes)
	for _, forbidden := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML"} {
		if strings.Contains(jsSrc, forbidden) {
			t.Fatalf("web/market/market.js must not contain %q", forbidden)
		}
	}
	htmlPath := filepath.Join("..", "..", "..", "web", "market", "index.html")
	htmlBytes, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatalf("read web/market/index.html: %v", err)
	}
	htmlSrc := string(htmlBytes)
	if strings.Contains(htmlSrc, "<script>") || strings.Contains(htmlSrc, "http://") || strings.Contains(htmlSrc, "https://") {
		t.Fatalf("web/market/index.html must not contain inline scripts or external CDNs")
	}
}

func TestMarketUIStrictAuthMode(t *testing.T) {
	_, authMgr, _, srv := newTestFixture(t, true)

	// 1. In strict-auth mode, GET /market MUST NOT auto-issue a session cookie.
	resp, _ := doJSONReq(t, http.MethodGet, srv.URL+"/market", nil, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /market want 200, got %d", resp.StatusCode)
	}
	if len(resp.Cookies()) != 0 {
		t.Fatalf("strict-auth GET /market must not auto-set cookies, got %+v", resp.Cookies())
	}

	// 2. Without login, /api/market/state returns 401.
	st1, _ := doJSONReq(t, http.MethodGet, srv.URL+"/api/market/state", nil, nil, nil)
	if st1.StatusCode != http.StatusUnauthorized {
		t.Fatalf("strict-auth unauth state want 401, got %d", st1.StatusCode)
	}

	// 3. Cross-role or invalid Bearer token -> 403 (per auth.AuthorizeScope).
	for _, other := range []string{auth.ScopeLab, auth.ScopeClient, auth.ScopeDest, auth.ScopeAuditor, auth.RelayScope("relay-1")} {
		tok, _ := authMgr.TokenFor(other)
		r, _ := doJSONReq(t, http.MethodGet, srv.URL+"/api/market/state", map[string]string{
			"Authorization": "Bearer " + tok,
		}, nil, nil)
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("strict-auth cross-role scope=%s want 403, got %d", other, r.StatusCode)
		}
	}
	badTokResp, _ := doJSONReq(t, http.MethodGet, srv.URL+"/api/market/state", map[string]string{
		"Authorization": "Bearer not-the-right-token",
	}, nil, nil)
	if badTokResp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad market bearer token want 403, got %d", badTokResp.StatusCode)
	}

	// 4. Valid ScopeMarket Bearer token -> 200.
	marketTok, _ := authMgr.TokenFor(auth.ScopeMarket)
	st2, _ := doJSONReq(t, http.MethodGet, srv.URL+"/api/market/state", map[string]string{
		"Authorization": "Bearer " + marketTok,
	}, nil, nil)
	if st2.StatusCode != http.StatusOK {
		t.Fatalf("authenticated strict-auth state want 200, got %d", st2.StatusCode)
	}
}

func TestMarketUIRelayExhaustionAndFullRecovery(t *testing.T) {
	_, _, _, srv := newTestFixture(t, false)
	cookie, csrf := bootstrapMarketCookie(t, srv.URL)
	headers := map[string]string{
		"Origin":        srv.URL,
		auth.CSRFHeader: csrf,
	}

	fetchState := func() *MarketSnapshot {
		t.Helper()
		resp, raw := doJSONReq(t, http.MethodGet, srv.URL+"/api/market/state", nil, []*http.Cookie{cookie}, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/market/state want 200, got %d: %s", resp.StatusCode, string(raw))
		}
		var snap MarketSnapshot
		if err := json.Unmarshal(raw, &snap); err != nil {
			t.Fatalf("decode snapshot: %v", err)
		}
		return &snap
	}

	assertInvariants := func(label string, snap *MarketSnapshot) {
		t.Helper()
		if snap == nil {
			t.Fatalf("%s: nil snapshot", label)
		}
		if snap.Summary.SlashedCount != 0 {
			t.Fatalf("%s: invariant violation SlashedCount=%d", label, snap.Summary.SlashedCount)
		}
		byID := make(map[string]RelayMarketView, len(snap.Relays))
		for _, r := range snap.Relays {
			byID[r.RelayID] = r
			if r.Status == "SLASHED" {
				t.Fatalf("%s: relay %s must never be SLASHED", label, r.RelayID)
			}
			if r.Faulted || !r.Online || r.Status == "RESTRICTED" {
				if r.RouteMembership != "EXCLUDED" {
					t.Fatalf("%s: excluded relay %s (faulted=%t online=%t status=%s) labeled %q, want EXCLUDED",
						label, r.RelayID, r.Faulted, r.Online, r.Status, r.RouteMembership)
				}
				if strings.HasPrefix(r.RouteMembership, "PRIMARY") || strings.HasPrefix(r.RouteMembership, "BACKUP") {
					t.Fatalf("%s: excluded relay %s must never be labeled PRIMARY/BACKUP (%q)", label, r.RelayID, r.RouteMembership)
				}
			}
		}
		checkRoute := func(kind string, rv *RouteSelectionView) {
			if rv == nil {
				return
			}
			if len(rv.Hops) != 3 {
				t.Fatalf("%s: %s route want 3 hops, got %d", label, kind, len(rv.Hops))
			}
			seenAS := map[string]bool{}
			for _, h := range rv.Hops {
				rel, ok := byID[h.RelayID]
				if !ok {
					t.Fatalf("%s: %s route hop %s missing from relays", label, kind, h.RelayID)
				}
				if rel.Faulted || !rel.Online || rel.Status == "RESTRICTED" {
					t.Fatalf("%s: %s route contains ineligible relay %s (faulted=%t online=%t status=%s)",
						label, kind, h.RelayID, rel.Faulted, rel.Online, rel.Status)
				}
				if seenAS[rel.AS] {
					t.Fatalf("%s: %s route duplicates AS %s", label, kind, rel.AS)
				}
				seenAS[rel.AS] = true
			}
		}
		checkRoute("primary", snap.PrimaryRoute)
		checkRoute("backup", snap.BackupRoute)

		// Verify GET /api/market/state stays 100% synchronized with returned snapshot.
		live := fetchState()
		if live.Version != snap.Version || live.ActiveCircuitID != snap.ActiveCircuitID ||
			(live.PrimaryRoute == nil) != (snap.PrimaryRoute == nil) ||
			(live.BackupRoute == nil) != (snap.BackupRoute == nil) {
			t.Fatalf("%s: snapshot desync between response (v=%d circ=%q primary=%v) and GET state (v=%d circ=%q primary=%v)",
				label, snap.Version, snap.ActiveCircuitID, snap.PrimaryRoute != nil,
				live.Version, live.ActiveCircuitID, live.PrimaryRoute != nil)
		}
	}

	postFault := func(relayID, action string) (*http.Response, []byte, *SimulateFaultResponse) {
		t.Helper()
		resp, raw := doJSONReq(t, http.MethodPost, srv.URL+"/api/market/simulate-fault", headers, []*http.Cookie{cookie}, SimulateFaultRequest{
			RelayID: relayID,
			Action:  action,
		})
		if resp.StatusCode == http.StatusOK {
			var parsed SimulateFaultResponse
			if err := json.Unmarshal(raw, &parsed); err != nil {
				t.Fatalf("decode fault %s/%s: %v", relayID, action, err)
			}
			return resp, raw, &parsed
		}
		return resp, raw, nil
	}

	// 1. Restrict relay-1, relay-2, relay-3 via high_loss (2 windows each -> NORMAL -> WATCH -> RESTRICTED).
	for _, id := range []string{"relay-1", "relay-2", "relay-3"} {
		for step := 1; step <= 2; step++ {
			resp, raw, parsed := postFault(id, "high_loss")
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("high_loss #%d on %s want 200, got %d: %s", step, id, resp.StatusCode, string(raw))
			}
			assertInvariants("high_loss-"+id, parsed.Snapshot)
		}
	}

	// 2. Outage relay-4, relay-5, relay-6. After relay-6 goes down, only relay-7 (AS1) and relay-8 (AS2)
	// remain eligible (< 3), so the sandbox MUST enter degraded state (200 OK, PrimaryRoute == nil).
	var degradedSnap *MarketSnapshot
	for _, id := range []string{"relay-4", "relay-5", "relay-6"} {
		resp, raw, parsed := postFault(id, "outage")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("outage on %s want 200, got %d: %s", id, resp.StatusCode, string(raw))
		}
		assertInvariants("outage-"+id, parsed.Snapshot)
		degradedSnap = parsed.Snapshot
	}
	if degradedSnap.PrimaryRoute != nil || degradedSnap.BackupRoute != nil || degradedSnap.ActiveCircuitID != "" {
		t.Fatalf("expected degraded state with PrimaryRoute==nil after <3 relays remain, got primary=%+v backup=%+v circ=%q",
			degradedSnap.PrimaryRoute, degradedSnap.BackupRoute, degradedSnap.ActiveCircuitID)
	}
	if degradedSnap.BackupNote == "" {
		t.Fatal("expected non-empty BackupNote explaining degraded state")
	}

	// 3. While degraded (2 relays still healthy), jitter and quote MUST NOT panic or desync snapshot.
	jitResp, _, _ := postFault("relay-7", "jitter")
	if jitResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("jitter while degraded want clean 400, got %d", jitResp.StatusCode)
	}
	assertInvariants("after-degraded-jitter", fetchState())

	// Quote on healthy relay-7 while degraded succeeds cleanly (200, PrimaryRoute stays nil, updated price reflected).
	qResp, qRaw := doJSONReq(t, http.MethodPost, srv.URL+"/api/market/quote", headers, []*http.Cookie{cookie}, QuoteRequest{
		RelayID:      "relay-7",
		Mode:         "manual",
		PricePerByte: 2,
	})
	if qResp.StatusCode != http.StatusOK {
		t.Fatalf("quote on healthy relay-7 while degraded want 200, got %d: %s", qResp.StatusCode, string(qRaw))
	}
	var qParsed QuoteResponse
	if err := json.Unmarshal(qRaw, &qParsed); err != nil {
		t.Fatalf("decode quote response: %v", err)
	}
	if qParsed.NewPrice != 2 || qParsed.Snapshot.PrimaryRoute != nil {
		t.Fatalf("expected degraded quote update with price=2 and PrimaryRoute==nil, got %+v", qParsed)
	}
	assertInvariants("after-degraded-quote-healthy", qParsed.Snapshot)

	// Quote on offline/restricted relay returns clean 400 without mutating snapshot.
	badQResp, _ := doJSONReq(t, http.MethodPost, srv.URL+"/api/market/quote", headers, []*http.Cookie{cookie}, QuoteRequest{
		RelayID:      "relay-1",
		Mode:         "manual",
		PricePerByte: 6,
	})
	if badQResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("quote on RESTRICTED relay-1 want 400, got %d", badQResp.StatusCode)
	}
	assertInvariants("after-degraded-quote-restricted", fetchState())

	// 4. Exhaust the remaining 2 relays (relay-7 is TierBasic -> RestrictedWindows=3, relay-8 via outage -> offline).
	for step := 1; step <= 3; step++ {
		resp, raw, parsed := postFault("relay-7", "high_loss")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("high_loss #%d on relay-7 want 200, got %d: %s", step, resp.StatusCode, string(raw))
		}
		wantStatus := "WATCH"
		if step == 3 {
			wantStatus = "RESTRICTED"
		}
		if parsed.StatusAfter != wantStatus {
			t.Fatalf("high_loss #%d on TierBasic relay-7 want StatusAfter=%s, got %q", step, wantStatus, parsed.StatusAfter)
		}
		assertInvariants("high_loss-relay-7", parsed.Snapshot)
	}
	resp8, raw8, parsed8 := postFault("relay-8", "outage")
	if resp8.StatusCode != http.StatusOK {
		t.Fatalf("outage on relay-8 want 200, got %d: %s", resp8.StatusCode, string(raw8))
	}
	allDownSnap := parsed8.Snapshot
	assertInvariants("all-8-faulted", allDownSnap)
	if allDownSnap.PrimaryRoute != nil || allDownSnap.BackupRoute != nil || allDownSnap.ActiveCircuitID != "" {
		t.Fatalf("expected nil routes when all 8 relays faulted, got primary=%+v backup=%+v circ=%q",
			allDownSnap.PrimaryRoute, allDownSnap.BackupRoute, allDownSnap.ActiveCircuitID)
	}
	for _, r := range allDownSnap.Relays {
		if r.RouteMembership != "EXCLUDED" {
			t.Fatalf("all-8-faulted: relay %s want EXCLUDED, got %q", r.RelayID, r.RouteMembership)
		}
	}

	// Jitter and quote with 0 eligible relays remain panic-free and keep snapshot consistent.
	if r, _, _ := postFault("relay-8", "jitter"); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("jitter with 0 relays want 400, got %d", r.StatusCode)
	}
	if r, _ := doJSONReq(t, http.MethodPost, srv.URL+"/api/market/quote", headers, []*http.Cookie{cookie}, QuoteRequest{
		RelayID:      "relay-8",
		Mode:         "manual",
		PricePerByte: 2,
	}); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("quote with 0 healthy relays want 400, got %d", r.StatusCode)
	}
	assertInvariants("zero-relays-after-jitter-quote", fetchState())

	// 5. Recover relays one by one:
	// - First 2 relays (AS1, AS2): still degraded (PrimaryRoute == nil).
	// - 3rd relay (AS3): PrimaryRoute + active circuit MUST immediately restore!
	// - Remaining relays (AS4..AS6, AS1, AS2): both PrimaryRoute + disjoint BackupRoute restore!
	recoverOrder := []string{"relay-1", "relay-2", "relay-3", "relay-4", "relay-5", "relay-6", "relay-7", "relay-8"}
	var finalSnap *MarketSnapshot
	for idx, id := range recoverOrder {
		resp, raw, parsed := postFault(id, "recover")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("recover %s want 200, got %d: %s", id, resp.StatusCode, string(raw))
		}
		if parsed.StatusAfter != "NORMAL" {
			t.Fatalf("recover %s want StatusAfter=NORMAL, got %q", id, parsed.StatusAfter)
		}
		assertInvariants("recover-"+id, parsed.Snapshot)
		if idx < 2 {
			if parsed.Snapshot.PrimaryRoute != nil {
				t.Fatalf("after recovering %d relays, PrimaryRoute must remain nil", idx+1)
			}
		} else {
			if parsed.Snapshot.PrimaryRoute == nil || len(parsed.Snapshot.PrimaryRoute.Hops) != 3 || parsed.Snapshot.ActiveCircuitID == "" {
				t.Fatalf("after recovering %d distinct-AS relays, expected valid 3-hop PrimaryRoute + active circuit, got primary=%+v circ=%q",
					idx+1, parsed.Snapshot.PrimaryRoute, parsed.Snapshot.ActiveCircuitID)
			}
		}
		finalSnap = parsed.Snapshot
	}

	if finalSnap.PrimaryRoute == nil || finalSnap.BackupRoute == nil || !finalSnap.BackupRoute.DisjointFromMain {
		t.Fatalf("after full recovery want valid PrimaryRoute + disjoint BackupRoute, got primary=%+v backup=%+v",
			finalSnap.PrimaryRoute, finalSnap.BackupRoute)
	}
	if finalSnap.Summary.OnlineRelays != 8 || finalSnap.Summary.NormalCount != 8 || finalSnap.Summary.RestrictedCount != 0 {
		t.Fatalf("after full recovery unexpected summary: %+v", finalSnap.Summary)
	}

	// Verify restored FailoverController works cleanly for both jitter suppression and HardFault failover.
	jitOK, jitRaw, jitParsed := postFault(finalSnap.PrimaryRoute.Hops[0].RelayID, "jitter")
	if jitOK.StatusCode != http.StatusOK || !jitParsed.HysteresisSuppressed {
		t.Fatalf("post-recovery jitter want 200 suppressed, got %d: %s", jitOK.StatusCode, string(jitRaw))
	}
	outOK, outRaw, outParsed := postFault(finalSnap.PrimaryRoute.Hops[0].RelayID, "outage")
	if outOK.StatusCode != http.StatusOK || !outParsed.FailoverTriggered {
		t.Fatalf("post-recovery outage want 200 failover, got %d: %s", outOK.StatusCode, string(outRaw))
	}
	assertInvariants("post-recovery-failover", outParsed.Snapshot)

	// 6. Verify UpdateQuote price-hike budget exhaustion enters clean degraded state (PrimaryRoute==nil)
	// and price reduction restores routing.
	recBack, recBackRaw, _ := postFault(finalSnap.PrimaryRoute.Hops[0].RelayID, "recover")
	if recBack.StatusCode != http.StatusOK {
		t.Fatalf("recover before budget test failed: %d %s", recBack.StatusCode, string(recBackRaw))
	}
	// Require high_assurance (only relay-1=6, relay-2=7, relay-3=5 -> biPrice = 2*(6+7+5)=36).
	stResp, stRaw := doJSONReq(t, http.MethodPost, srv.URL+"/api/market/strategy", headers, []*http.Cookie{cookie}, StrategyRequest{
		Strategy:            "low_cost",
		RequiredTier:        "high_assurance",
		MaxPathPricePerByte: 36,
	})
	if stResp.StatusCode != http.StatusOK {
		t.Fatalf("strategy high_assurance cap=36 failed: %d %s", stResp.StatusCode, string(stRaw))
	}
	// Hike relay-3 from 5 -> 9 (biPrice becomes 44 > 36) -> must degrade cleanly (200, PrimaryRoute==nil).
	hikeResp, hikeRaw := doJSONReq(t, http.MethodPost, srv.URL+"/api/market/quote", headers, []*http.Cookie{cookie}, QuoteRequest{
		RelayID:      "relay-3",
		Mode:         "manual",
		PricePerByte: 9,
	})
	if hikeResp.StatusCode != http.StatusOK {
		t.Fatalf("budget-exceeding quote hike want 200 degraded, got %d: %s", hikeResp.StatusCode, string(hikeRaw))
	}
	var hikeParsed QuoteResponse
	if err := json.Unmarshal(hikeRaw, &hikeParsed); err != nil {
		t.Fatal(err)
	}
	if hikeParsed.Snapshot.PrimaryRoute != nil {
		t.Fatalf("expected PrimaryRoute==nil after budget-exceeding quote hike, got %+v", hikeParsed.Snapshot.PrimaryRoute)
	}
	assertInvariants("after-budget-hike-degraded", hikeParsed.Snapshot)

	// Lower relay-3 back to 5 -> biPrice=36 <= 36 -> restores PrimaryRoute cleanly!
	dropResp, dropRaw := doJSONReq(t, http.MethodPost, srv.URL+"/api/market/quote", headers, []*http.Cookie{cookie}, QuoteRequest{
		RelayID:      "relay-3",
		Mode:         "manual",
		PricePerByte: 5,
	})
	if dropResp.StatusCode != http.StatusOK {
		t.Fatalf("quote drop recovery want 200, got %d: %s", dropResp.StatusCode, string(dropRaw))
	}
	var dropParsed QuoteResponse
	if err := json.Unmarshal(dropRaw, &dropParsed); err != nil {
		t.Fatal(err)
	}
	if dropParsed.Snapshot.PrimaryRoute == nil || len(dropParsed.Snapshot.PrimaryRoute.Hops) != 3 {
		t.Fatalf("expected PrimaryRoute restored after price drop, got %+v", dropParsed.Snapshot.PrimaryRoute)
	}
	assertInvariants("after-budget-drop-restored", dropParsed.Snapshot)
}

func TestMarketUILiveClockMonotonicAndZeroGETRebuild(t *testing.T) {
	svc, _, _, srv := newTestFixture(t, false)
	cookie, csrf := bootstrapMarketCookie(t, srv.URL)
	headers := map[string]string{
		"Origin":        srv.URL,
		auth.CSRFHeader: csrf,
	}

	t0 := svc.now()
	if diff := time.Since(t0); diff < -2*time.Second || diff > 5*time.Second {
		t.Fatalf("expected initial live clock near wall time, got %v (diff=%v)", t0, diff)
	}
	time.Sleep(25 * time.Millisecond)
	t1 := svc.now()
	if !t1.After(t0) {
		t.Fatalf("expected live clock to advance naturally: t0=%v t1=%v", t0, t1)
	}

	// GET /api/market/state must remain strictly zero-rebuild even as wall clock ticks.
	rebuildsBefore := svc.RebuildCount()
	resp, raw := doJSONReq(t, http.MethodGet, srv.URL+"/api/market/state", nil, []*http.Cookie{cookie}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/market/state want 200, got %d", resp.StatusCode)
	}
	if svc.RebuildCount() != rebuildsBefore {
		t.Fatalf("GET /api/market/state triggered rebuild: %d -> %d", rebuildsBefore, svc.RebuildCount())
	}
	var snap0 MarketSnapshot
	if err := json.Unmarshal(raw, &snap0); err != nil {
		t.Fatal(err)
	}
	if snap0.ClockOffsetSec != 0 {
		t.Fatalf("initial clock_offset_sec want 0, got %d", snap0.ClockOffsetSec)
	}

	// Simulated dynamic quote advances offset by +35s (cooldown skip) monotonically.
	highLoad := 0.90
	qResp, qRaw := doJSONReq(t, http.MethodPost, srv.URL+"/api/market/quote", headers, []*http.Cookie{cookie}, QuoteRequest{
		RelayID:   "relay-1",
		Mode:      "dynamic",
		LoadRatio: &highLoad,
	})
	if qResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/market/quote want 200, got %d: %s", qResp.StatusCode, string(qRaw))
	}
	var qParsed QuoteResponse
	if err := json.Unmarshal(qRaw, &qParsed); err != nil {
		t.Fatal(err)
	}
	if qParsed.Snapshot.ClockOffsetSec < 35 {
		t.Fatalf("expected clock_offset_sec >= 35 after dynamic quote cooldown advance, got %d", qParsed.Snapshot.ClockOffsetSec)
	}
	if !qParsed.Snapshot.SimTime.After(snap0.SimTime.Add(30 * time.Second)) {
		t.Fatalf("expected SimTime to jump forward cleanly: before=%v after=%v", snap0.SimTime, qParsed.Snapshot.SimTime)
	}
}
