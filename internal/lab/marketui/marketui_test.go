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
	srv := httptest.NewServer(NewStandaloneHandler(svc, authMgr, bus))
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

	// 1. ListenLoopback refuses non-loopback addresses.
	if _, err := ListenLoopback("0.0.0.0:17801"); err == nil {
		t.Fatal("expected ListenLoopback(0.0.0.0:17801) to return error")
	}

	// 2. Unauthenticated requests -> 401.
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
	handler := NewStandaloneHandler(svc, authMgr, nil)
	badReq := httptest.NewRequest(http.MethodGet, "http://evil.example.com:17801/api/market/state", nil)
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

	// 3. /api/auth/login rejects every scope != "market" with 403 even with valid tokens!
	for _, other := range []string{auth.ScopeLab, auth.ScopeClient, auth.ScopeDest, auth.ScopeAuditor, auth.RelayScope("relay-1")} {
		tok, _ := authMgr.TokenFor(other)
		r, _ := doJSONReq(t, http.MethodPost, srv.URL+"/api/auth/login", nil, nil, map[string]string{
			"scope": other,
			"token": tok,
		})
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("standalone /api/auth/login scope=%s want 403, got %d", other, r.StatusCode)
		}
	}

	// 4. Wrong token for scope "market" -> 401.
	badLogin, _ := doJSONReq(t, http.MethodPost, srv.URL+"/api/auth/login", nil, nil, map[string]string{
		"scope": auth.ScopeMarket,
		"token": "not-the-right-token",
	})
	if badLogin.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad market login want 401, got %d", badLogin.StatusCode)
	}

	// 5. Valid market token -> 200 + Path=/api/market HttpOnly cookie + CSRF token.
	marketTok, _ := authMgr.TokenFor(auth.ScopeMarket)
	okLogin, raw := doJSONReq(t, http.MethodPost, srv.URL+"/api/auth/login", nil, nil, map[string]string{
		"scope": auth.ScopeMarket,
		"token": marketTok,
	})
	if okLogin.StatusCode != http.StatusOK {
		t.Fatalf("valid market login want 200, got %d: %s", okLogin.StatusCode, string(raw))
	}
	cookies := okLogin.Cookies()
	if len(cookies) != 1 || cookies[0].Name != "dvpn_market_session" || cookies[0].Path != "/api/market" || !cookies[0].HttpOnly {
		t.Fatalf("unexpected login cookie: %+v", cookies)
	}

	st2, _ := doJSONReq(t, http.MethodGet, srv.URL+"/api/market/state", nil, cookies, nil)
	if st2.StatusCode != http.StatusOK {
		t.Fatalf("authenticated strict-auth state want 200, got %d", st2.StatusCode)
	}
}
