package scenario

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/lab/auth"
	"dvpn-sim/internal/lab/events"
	"dvpn-sim/internal/onionmeter"
	"dvpn-sim/internal/runtimeview"
)

type controllableMockEscrow struct {
	mu           sync.Mutex
	calls        atomic.Int64
	fail         bool
	acctBal      uint64
	refundBal    uint64
	relayBal     uint64
	activeKeyID  string
	denomination uint64
	srv          *httptest.Server
}

func newControllableMockEscrow() *controllableMockEscrow {
	m := &controllableMockEscrow{
		acctBal:      420000,
		refundBal:    77000,
		relayBal:     9900,
		activeKeyID:  "ks-active-1",
		denomination: 60000,
	}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.calls.Add(1)
		m.mu.Lock()
		fail := m.fail
		acctBal := m.acctBal
		refundBal := m.refundBal
		relayBal := m.relayBal
		keyID := m.activeKeyID
		denom := m.denomination
		m.mu.Unlock()

		if fail {
			http.Error(w, "simulated rpc outage", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/admin/status":
			_ = json.NewEncoder(w).Encode(&escrow.StatusResponse{
				Paused: false,
				Conservation: escrow.ConservationReport{
					Conserved:         true,
					TotalDeposited:    600000,
					AccountsTotal:     acctBal,
					IssuerReserve:     120000,
					GrantLockedTotal:  50100,
					RelayBalanceTotal: relayBal,
				},
			})
		case "/v1/account/balance":
			bal := acctBal
			if strings.Contains(r.URL.Query().Get("account"), "refund") {
				bal = refundBal
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"balance": bal})
		case "/v1/offerings":
			_ = json.NewEncoder(w).Encode(&escrow.StatusResponse{
				KeySets: []*blindvoucher.PublicKeySet{
					{KeyID: keyID, Status: blindvoucher.KeyStatusActive, Denomination: denom},
				},
			})
		case "/v1/relay/balance":
			_ = json.NewEncoder(w).Encode(map[string]any{"balance": relayBal})
		default:
			http.NotFound(w, r)
		}
	}))
	return m
}

func (m *controllableMockEscrow) Close() { m.srv.Close() }

func TestStateGETsPerformZeroEscrowRPCAndRecordPerfMetrics(t *testing.T) {
	mockEscrow := newControllableMockEscrow()
	defer mockEscrow.Close()

	mgr, err := NewManager(ManagerConfig{
		RepoRoot: ".",
		RunRoot:  shortScenarioTempRoot(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	mgr.preflightFn = func(string) error { return nil }

	if _, err := mgr.CreateRun(ProfileSchemeALocal, "fixed"); err != nil {
		t.Fatal(err)
	}
	mgr.mu.Lock()
	mgr.runState = "RUNNING"
	mgr.escrowURL = mockEscrow.srv.URL
	mgr.relayIdentities["relay-1"] = DPRelayIdentity{
		RelayID:       "relay-1",
		ReceiptPubHex: strings.Repeat("11", 32),
		ListenAddr:    "127.0.0.1:41001",
	}
	mgr.mu.Unlock()

	// Warm caches via background slow-state updater (NOT inside GET handlers).
	mgr.refreshSlowState(context.Background())
	if mockEscrow.calls.Load() == 0 {
		t.Fatal("expected refreshSlowState to query mock escrow at least once")
	}

	// Reset counter: subsequent HTTP GETs MUST perform ZERO Escrow/RPC calls!
	mockEscrow.calls.Store(0)

	srv := httptest.NewServer(NewServer(mgr))
	defer srv.Close()

	labTok, _ := mgr.Auth().TokenFor(auth.ScopeLab)
	cliTok, _ := mgr.Auth().TokenFor(auth.ScopeClient)
	r1Tok, _ := mgr.Auth().TokenFor(auth.RelayScope("relay-1"))

	doGET := func(path, tok string) (int, map[string]any) {
		req, err := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var doc map[string]any
		_ = json.Unmarshal(raw, &doc)
		return resp.StatusCode, doc
	}

	for i := 0; i < 20; i++ {
		code, labDoc := doGET("/api/lab/status", labTok)
		if code != http.StatusOK || labDoc["escrow_reachable"] != "VERIFIED" {
			t.Fatalf("GET /api/lab/status #%d code=%d reach=%v", i, code, labDoc["escrow_reachable"])
		}
		code, cliDoc := doGET("/api/client/state", cliTok)
		if code != http.StatusOK {
			t.Fatalf("GET /api/client/state #%d code=%d", i, code)
		}
		wMap := cliDoc["wallet"].(map[string]any)
		if wMap["balance_status"] != "VERIFIED" || uint64(wMap["balance"].(float64)) != 420000 {
			t.Fatalf("unexpected cached wallet: %+v", wMap)
		}
		code, r1Doc := doGET("/api/relay/relay-1/state", r1Tok)
		if code != http.StatusOK {
			t.Fatalf("GET /api/relay/relay-1/state #%d code=%d", i, code)
		}
		if r1Doc["settled_balance_status"] != "VERIFIED" || uint64(r1Doc["settled_balance"].(float64)) != 9900 {
			t.Fatalf("unexpected cached relay balance: %+v", r1Doc)
		}
	}

	if got := mockEscrow.calls.Load(); got != 0 {
		t.Fatalf("HOT PATH VIOLATION: 60 state GETs triggered %d Escrow RPC calls (want 0)", got)
	}

	// Verify /api/lab/metrics role isolation & recorded latency stats.
	if code, _ := doGET("/api/lab/metrics", cliTok); code != http.StatusForbidden {
		t.Fatalf("client token on /api/lab/metrics want 403, got %d", code)
	}
	if code, _ := doGET("/api/lab/metrics", r1Tok); code != http.StatusForbidden {
		t.Fatalf("relay-1 token on /api/lab/metrics want 403, got %d", code)
	}
	code, mDoc := doGET("/api/lab/metrics", labTok)
	if code != http.StatusOK {
		t.Fatalf("lab token on /api/lab/metrics want 200, got %d", code)
	}
	pm := mDoc["perf_metrics"].(map[string]any)
	for _, route := range []string{"GET /api/lab/status", "GET /api/client/state", "GET /api/relay/{id}/state"} {
		st, ok := pm[route].(map[string]any)
		if !ok {
			t.Fatalf("missing perf_metrics entry for %q: %+v", route, pm)
		}
		if uint64(st["count"].(float64)) != 20 {
			t.Fatalf("route %q count want 20, got %v", route, st["count"])
		}
		if st["p95_ms"].(float64) > 100 {
			t.Fatalf("route %q P95 too slow for cached GET: %vms", route, st["p95_ms"])
		}
	}
}

func TestMetricsOnlyTelemetryPreservesCachedDetailsAndUntruncatedTotals(t *testing.T) {
	mgr, err := NewManager(ManagerConfig{
		RepoRoot: ".",
		RunRoot:  shortScenarioTempRoot(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	mgr.preflightFn = func(string) error { return nil }

	m, err := mgr.CreateRun(ProfileSchemeALocal, "fixed")
	if err != nil {
		t.Fatal(err)
	}

	_, r1Ch, unsubR1 := mgr.Bus().Subscribe(events.ScopeFilterFor(runtimeview.RelayScope("relay-1")), 0)
	defer unsubR1()
	_, labCh, unsubLab := mgr.Bus().Subscribe(events.ScopeFilterFor(runtimeview.ScopeLab), 0)
	defer unsubLab()

	// Construct 50 truncated UI summary receipts while full untruncated aggregates
	// cover 75 total streams (TotalConfirmedWireBytes=270000, TotalPendingEstimateAmount=540000).
	uiReceipts := make([]runtimeview.ReceiptSummary, runtimeview.DefaultMaxSummaryItems)
	for i := range uiReceipts {
		uiReceipts[i] = runtimeview.ReceiptSummary{
			GrantHash:       "gh",
			Seq:             uint64(i + 1),
			CumBytes:        3600,
			PricePerByte:    2,
			EstimatedAmount: 7200,
			DualSigned:      true,
		}
	}

	// 1. Send full RelaySnapshot with 50 truncated UI summaries + full 75-stream aggregates.
	mgr.onTelemetryEnvelope(runtimeview.TelemetryEnvelope{
		RunID:     m.RunID,
		SenderID:  "relay-1",
		Role:      "relay",
		EventType: runtimeview.EventRelayMetricsSnapshot,
		Relay: &runtimeview.RelaySnapshot{
			RunID:                      m.RunID,
			RelayID:                    "relay-1",
			ProcessState:               runtimeview.ProcessRunning,
			UpdatedAt:                  time.Now().UTC(),
			ByteUnit:                   onionmeter.ByteUnitOnionCellWire,
			ForwardFrames:              10,
			ForwardWireBytes:           12000,
			GrantCount:                 75,
			ReceiptCount:               75,
			TotalConfirmedWireBytes:    270000,
			TotalPendingEstimateAmount: 540000,
			DetailsVersion:             1,
			GrantsTruncated:            true,
			ReceiptsTruncated:          true,
			Grants:                     []runtimeview.GrantSummary{{GrantHash: "gh1", MaxBytes: 24000, PricePerByte: 2}},
			Receipts:                   uiReceipts,
		},
	})

	// 2. Send compact MetricsOnly tick (Grants=nil, Receipts=nil, Totals omitted/0) with incremented counters.
	// Must preserve BOTH cached 50 UI details AND full 75-stream untruncated totals (never reset to 0).
	mgr.onTelemetryEnvelope(runtimeview.TelemetryEnvelope{
		RunID:     m.RunID,
		SenderID:  "relay-1",
		Role:      "relay",
		EventType: runtimeview.EventRelayMetricsSnapshot,
		Relay: &runtimeview.RelaySnapshot{
			RunID:            m.RunID,
			RelayID:          "relay-1",
			ProcessState:     runtimeview.ProcessRunning,
			UpdatedAt:        time.Now().UTC(),
			ByteUnit:         onionmeter.ByteUnitOnionCellWire,
			ForwardFrames:    42,
			ForwardWireBytes: 50400,
			GrantCount:       75,
			ReceiptCount:     75,
			MetricsOnly:      true,
			DetailsVersion:   1,
		},
	})

	view, err := mgr.RelayStateView(context.Background(), "relay-1")
	if err != nil {
		t.Fatal(err)
	}
	rs := view["relay"].(*runtimeview.RelaySnapshot)
	if rs.ForwardFrames != 42 || rs.ForwardWireBytes != 50400 {
		t.Fatalf("expected updated counters 42/50400, got %d/%d", rs.ForwardFrames, rs.ForwardWireBytes)
	}
	if len(rs.Grants) != 1 || len(rs.Receipts) != runtimeview.DefaultMaxSummaryItems {
		t.Fatalf("MetricsOnly tick erased cached details: grants=%d receipts=%d", len(rs.Grants), len(rs.Receipts))
	}
	if view["confirmed_wire_bytes"].(uint64) != 270000 || view["pending_estimate_amount"].(uint64) != 540000 {
		t.Fatalf("expected full untruncated totals 270000/540000 (not 50-item sum 180000/360000), got %+v", view)
	}

	// Verify SSE payload for relay-1 never carries large grants/receipts arrays.
	select {
	case ev := <-r1Ch:
		if _, has := ev.Payload["grants"]; has {
			t.Fatalf("relay SSE payload must not carry grants array: %+v", ev.Payload)
		}
		if _, has := ev.Payload["receipts"]; has {
			t.Fatalf("relay SSE payload must not carry receipts array: %+v", ev.Payload)
		}
	case <-time.After(time.Second):
		t.Fatal("expected relay-1 SSE event")
	}

	// Verify Lab SSE receives ZERO relay.metrics_snapshot events.
	select {
	case ev := <-labCh:
		if ev.Type == runtimeview.EventRelayMetricsSnapshot {
			t.Fatalf("lab SSE must not receive relay.metrics_snapshot: %+v", ev)
		}
	case <-time.After(50 * time.Millisecond):
		// Expected: no relay.metrics_snapshot delivered to lab.
	}
}

func TestConsecutiveRPCFailuresPreserveStaleUntilRecovery(t *testing.T) {
	mockEscrow := newControllableMockEscrow()
	defer mockEscrow.Close()

	mgr, err := NewManager(ManagerConfig{
		RepoRoot: ".",
		RunRoot:  shortScenarioTempRoot(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	mgr.preflightFn = func(string) error { return nil }

	if _, err := mgr.CreateRun(ProfileSchemeALocal, "fixed"); err != nil {
		t.Fatal(err)
	}
	mgr.mu.Lock()
	mgr.runState = "RUNNING"
	mgr.escrowURL = mockEscrow.srv.URL
	mgr.relayIdentities["relay-1"] = DPRelayIdentity{
		RelayID:       "relay-1",
		ReceiptPubHex: strings.Repeat("22", 32),
	}
	mgr.mu.Unlock()

	ctx := context.Background()

	// Phase 1: Never verified -> 3 consecutive RPC failures must stay UNVERIFIED (never fake verified zero).
	mockEscrow.mu.Lock()
	mockEscrow.fail = true
	mockEscrow.mu.Unlock()
	for attempt := 1; attempt <= 3; attempt++ {
		mgr.refreshSlowState(ctx)
		if lab := mgr.LabStatusView(ctx); lab["escrow_reachable"] != "UNVERIFIED" {
			t.Fatalf("never-verified attempt %d: lab want UNVERIFIED, got %v", attempt, lab["escrow_reachable"])
		}
		w := mgr.ClientStateView(ctx)["wallet"].(runtimeview.WalletSummary)
		if w.BalanceStatus != "UNVERIFIED" || w.Balance != 0 {
			t.Fatalf("never-verified attempt %d: wallet want UNVERIFIED/0, got %+v", attempt, w)
		}
		r1, _ := mgr.RelayStateView(ctx, "relay-1")
		if r1["settled_balance_status"] != "UNVERIFIED" || r1["settled_balance"].(uint64) != 0 {
			t.Fatalf("never-verified attempt %d: relay want UNVERIFIED/0, got status=%v bal=%v",
				attempt, r1["settled_balance_status"], r1["settled_balance"])
		}
	}

	// Phase 2: Initial RPC success -> VERIFIED with concrete values.
	mockEscrow.mu.Lock()
	mockEscrow.fail = false
	mockEscrow.mu.Unlock()
	mgr.refreshSlowState(ctx)
	if w := mgr.ClientStateView(ctx)["wallet"].(runtimeview.WalletSummary); w.BalanceStatus != "VERIFIED" || w.Balance != 420000 || w.RefundBalance != 77000 || w.ActiveKeyID != "ks-active-1" || w.Denomination != 60000 {
		t.Fatalf("expected VERIFIED initial wallet, got %+v", w)
	}
	if r1, _ := mgr.RelayStateView(ctx, "relay-1"); r1["settled_balance_status"] != "VERIFIED" || r1["settled_balance"].(uint64) != 9900 {
		t.Fatalf("expected VERIFIED initial relay balance, got %+v", r1)
	}

	// Phase 3: 3 CONSECUTIVE RPC failures -> MUST keep last-known values & STALE every single time!
	mockEscrow.mu.Lock()
	mockEscrow.fail = true
	mockEscrow.mu.Unlock()
	for attempt := 1; attempt <= 3; attempt++ {
		mgr.refreshSlowState(ctx)
		lab := mgr.LabStatusView(ctx)
		if lab["escrow_reachable"] != "STALE" || lab["escrow_status"] == nil {
			t.Fatalf("consecutive failure #%d: lab want STALE with preserved snapshot, got reach=%v", attempt, lab["escrow_reachable"])
		}
		w := mgr.ClientStateView(ctx)["wallet"].(runtimeview.WalletSummary)
		if w.BalanceStatus != "STALE" || w.Balance != 420000 || w.RefundBalance != 77000 || w.ActiveKeyID != "ks-active-1" || w.Denomination != 60000 {
			t.Fatalf("consecutive failure #%d: wallet lost last-known values or status: %+v", attempt, w)
		}
		r1, _ := mgr.RelayStateView(ctx, "relay-1")
		if r1["settled_balance_status"] != "STALE" || r1["settled_balance"].(uint64) != 9900 {
			t.Fatalf("consecutive failure #%d: relay lost last-known balance or status: status=%v bal=%v",
				attempt, r1["settled_balance_status"], r1["settled_balance"])
		}
	}

	// Phase 4: RPC recovers with updated values -> back to VERIFIED with fresh numbers!
	mockEscrow.mu.Lock()
	mockEscrow.fail = false
	mockEscrow.acctBal = 360000
	mockEscrow.refundBal = 88000
	mockEscrow.relayBal = 14400
	mockEscrow.activeKeyID = "ks-active-2"
	mockEscrow.mu.Unlock()
	mgr.refreshSlowState(ctx)

	if lab := mgr.LabStatusView(ctx); lab["escrow_reachable"] != "VERIFIED" {
		t.Fatalf("recovery: lab want VERIFIED, got %v", lab["escrow_reachable"])
	}
	w := mgr.ClientStateView(ctx)["wallet"].(runtimeview.WalletSummary)
	if w.BalanceStatus != "VERIFIED" || w.Balance != 360000 || w.RefundBalance != 88000 || w.ActiveKeyID != "ks-active-2" {
		t.Fatalf("recovery: wallet did not refresh to VERIFIED updated values: %+v", w)
	}
	r1, _ := mgr.RelayStateView(ctx, "relay-1")
	if r1["settled_balance_status"] != "VERIFIED" || r1["settled_balance"].(uint64) != 14400 {
		t.Fatalf("recovery: relay did not refresh to VERIFIED updated balance: status=%v bal=%v",
			r1["settled_balance_status"], r1["settled_balance"])
	}
}
