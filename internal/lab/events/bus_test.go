package events

import (
	"testing"

	"dvpn-sim/internal/runtimeview"
)

func TestBusSanitizesAndFiltersByScope(t *testing.T) {
	b := NewBus(16)
	b.Publish("run-1", runtimeview.EventClientMeterSnapshot, runtimeview.ScopeClient, "onion-client", map[string]any{
		"forward_frames": 5,
		"redeem_priv":    "MUST_BE_DROPPED",
		"note":           "Bearer supersecrettoken12345",
	})
	b.Publish("run-1", runtimeview.EventRelayMetricsSnapshot, runtimeview.RelayScope("relay-1"), "onion-relay", map[string]any{
		"relay_id": "relay-1",
	})
	b.Publish("run-1", runtimeview.EventRelayMetricsSnapshot, runtimeview.RelayScope("relay-2"), "onion-relay", map[string]any{
		"relay_id": "relay-2",
	})

	cliHist, _, unsubCli := b.Subscribe(ScopeFilterFor(runtimeview.ScopeClient), 0)
	defer unsubCli()
	if len(cliHist) != 1 || cliHist[0].Scope != runtimeview.ScopeClient {
		t.Fatalf("client subscriber should only receive client events, got %+v", cliHist)
	}
	if err := runtimeview.AuditNoSecrets(cliHist[0], "MUST_BE_DROPPED", "supersecrettoken12345"); err != nil {
		t.Fatalf("event leaked secret: %v", err)
	}

	r1Hist, _, unsubR1 := b.Subscribe(ScopeFilterFor(runtimeview.RelayScope("relay-1")), 0)
	defer unsubR1()
	if len(r1Hist) != 1 || r1Hist[0].Scope != runtimeview.RelayScope("relay-1") {
		t.Fatalf("relay-1 subscriber should only receive relay-1 events, got %+v", r1Hist)
	}
}

func TestLabScopeExcludesHighFreqMetricsAndTracksBusStats(t *testing.T) {
	b := NewBus(32)
	b.Publish("run-1", runtimeview.EventRelayMetricsSnapshot, runtimeview.RelayScope("relay-1"), "onion-relay", map[string]any{"forward_frames": 10})
	b.Publish("run-1", runtimeview.EventRelayMetricsSnapshot, runtimeview.RelayScope("relay-2"), "onion-relay", map[string]any{"forward_frames": 20})
	b.Publish("run-1", runtimeview.EventClientMeterSnapshot, runtimeview.ScopeClient, "onion-client", map[string]any{"forward_frames": 10})
	b.Publish("run-1", runtimeview.EventProcessStateChanged, runtimeview.ScopeLab, "lab-manager", map[string]any{"state": "RUNNING"})
	b.Publish("run-1", runtimeview.EventSettlementCompleted, runtimeview.RelayScope("relay-1"), "escrowd", map[string]any{"delta_amount": 100})
	b.Publish("run-1", runtimeview.EventRuntimeError, runtimeview.RelayScope("relay-2"), "onion-relay", map[string]any{"error": "boom"})

	labHist, _, unsubLab := b.Subscribe(ScopeFilterFor(runtimeview.ScopeLab), 0)
	defer unsubLab()
	if len(labHist) != 3 {
		t.Fatalf("expected lab scope to receive exactly 3 low-frequency events (no relay.metrics_snapshot / client.meter_snapshot), got %d: %+v", len(labHist), labHist)
	}
	for _, ev := range labHist {
		if ev.Type == runtimeview.EventRelayMetricsSnapshot || ev.Type == runtimeview.EventClientMeterSnapshot {
			t.Fatalf("lab scope must never receive high-frequency metric snapshot event: %+v", ev)
		}
	}

	st := b.Stats()
	if st.PublishedTotal != 6 || st.Subscribers != 1 || st.RingBuffered != 6 {
		t.Fatalf("unexpected bus stats: %+v", st)
	}

	// Verify DroppedSlow increments when subscriber channel (capacity 64) overflows.
	for i := 0; i < 80; i++ {
		b.Publish("run-1", runtimeview.EventProcessStateChanged, runtimeview.ScopeLab, "lab-manager", map[string]any{"seq": i})
	}
	st2 := b.Stats()
	if st2.DroppedSlow == 0 {
		t.Fatalf("expected DroppedSlow > 0 when subscriber is unread, got %+v", st2)
	}
}

func TestBusMarketScopeBidirectionalIsolation(t *testing.T) {
	b := NewBus(32)
	b.Publish("run-1", runtimeview.EventProcessStateChanged, runtimeview.ScopeLab, "lab-manager", map[string]any{"state": "RUNNING"})
	b.Publish("run-1", runtimeview.EventClientMeterSnapshot, runtimeview.ScopeClient, "onion-client", map[string]any{"forward_frames": 3})
	b.Publish("run-1", runtimeview.EventDestInboxUpdated, runtimeview.ScopeDest, "dest", map[string]any{"count": 1})
	b.Publish("run-1", runtimeview.EventRelayMetricsSnapshot, runtimeview.RelayScope("relay-1"), "onion-relay", map[string]any{"relay_id": "relay-1"})
	b.Publish("run-1", runtimeview.EventMarketStateChanged, runtimeview.ScopeMarket, "market-ui", map[string]any{
		"strategy": "low_cost",
		"secret":   "MUST_BE_DROPPED",
	})

	// Market subscriber receives ONLY market-scoped events, sanitized.
	mktHist, _, unsubMkt := b.Subscribe(ScopeFilterFor(runtimeview.ScopeMarket), 0)
	defer unsubMkt()
	if len(mktHist) != 1 || mktHist[0].Scope != runtimeview.ScopeMarket || mktHist[0].Type != runtimeview.EventMarketStateChanged {
		t.Fatalf("market subscriber should receive only market events, got %+v", mktHist)
	}
	if err := runtimeview.AuditNoSecrets(mktHist[0], "MUST_BE_DROPPED"); err != nil {
		t.Fatalf("market event leaked secret: %v", err)
	}

	// Non-market subscribers NEVER receive market-scoped events.
	for _, other := range []string{runtimeview.ScopeLab, runtimeview.ScopeClient, runtimeview.ScopeDest, runtimeview.ScopeAuditor, runtimeview.RelayScope("relay-1")} {
		hist, _, unsub := b.Subscribe(ScopeFilterFor(other), 0)
		unsub()
		for _, ev := range hist {
			if ev.Scope == runtimeview.ScopeMarket || ev.Type == runtimeview.EventMarketStateChanged {
				t.Fatalf("scope %q leaked market event: %+v", other, ev)
			}
		}
	}
}
