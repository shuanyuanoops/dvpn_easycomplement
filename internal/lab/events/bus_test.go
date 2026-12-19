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
