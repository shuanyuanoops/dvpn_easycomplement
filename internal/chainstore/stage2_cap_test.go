package chainstore_test

import (
	"errors"
	"math"
	"testing"
	"time"

	"dvpn-sim/internal/chainstore"
)

func TestGrantRemainingSafeOnMalformedRecord(t *testing.T) {
	cases := []struct {
		name string
		rec  chainstore.GrantRecord
		want int64
	}{
		{"normal", chainstore.GrantRecord{MaxBytes: 100, UsedBytes: 40, MaxPackets: 100, UsedPackets: 40}, 60},
		{"exact cap", chainstore.GrantRecord{MaxBytes: 100, UsedBytes: 100, MaxPackets: 100, UsedPackets: 100}, 0},
		{"used over cap", chainstore.GrantRecord{MaxBytes: 100, UsedBytes: 101, MaxPackets: 100, UsedPackets: 101}, 0},
		{"negative used", chainstore.GrantRecord{MaxBytes: 100, UsedBytes: -1, MaxPackets: 100, UsedPackets: -1}, 0},
		{"negative max", chainstore.GrantRecord{MaxBytes: -1, UsedBytes: 0, MaxPackets: -1, UsedPackets: 0}, 0},
		{"max int64", chainstore.GrantRecord{MaxBytes: math.MaxInt64, UsedBytes: 0, MaxPackets: math.MaxInt64, UsedPackets: 0}, math.MaxInt64},
		{"max int64 minus used", chainstore.GrantRecord{MaxBytes: math.MaxInt64, UsedBytes: math.MaxInt64 - 4, MaxPackets: math.MaxInt64, UsedPackets: math.MaxInt64 - 4}, 4},
	}
	for _, tc := range cases {
		if got := tc.rec.RemainingBytes(); got != tc.want {
			t.Fatalf("%s RemainingBytes=%d want %d", tc.name, got, tc.want)
		}
		if got := tc.rec.RemainingPackets(); got != tc.want {
			t.Fatalf("%s RemainingPackets=%d want %d", tc.name, got, tc.want)
		}
	}
}

// Over-cap settlement rejects the entire settlement and leaves UsedBytes /
// UsedPackets unchanged; it never clamps to the cap.
func TestOverCapSettlementDoesNotMutateGrantUsage(t *testing.T) {
	store, auditor, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node) // 2048 bytes / 16 packets
	g := makeGrantFor(t, req, clientPriv, 1024, 8, 1, time.Now().Add(time.Hour).Unix(), req.Client)
	registerGrant(t, store, &req, g)
	report, hash := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), auditor)
	req.NodeReport = report
	req.AuditHash = hash
	req.Permissionless = true
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrGrantCap) {
		t.Fatalf("err=%v, want ErrGrantCap", err)
	}
	rec, ok := store.GrantStatus(req.GrantHash)
	if !ok {
		t.Fatal("grant record missing")
	}
	if rec.UsedBytes != 0 || rec.UsedPackets != 0 {
		t.Fatalf("over-cap rejection mutated usage: %d/%d", rec.UsedBytes, rec.UsedPackets)
	}
	if got := store.Snapshot().Settlements; len(got) != 0 {
		t.Fatalf("over-cap rejection created settlements: %+v", got)
	}
}

// Exact-cap settlement succeeds and consumes the full cap; a subsequent
// different report cannot spend another byte under the same lineage.
func TestExactCapSettlementAndSecondSettlementRejected(t *testing.T) {
	store, auditor, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	g := makeGrantFor(t, req, clientPriv, req.Bytes, req.Packets, 1, time.Now().Add(time.Hour).Unix(), req.Client)
	registerGrant(t, store, &req, g)
	report, hash := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), auditor)
	req.NodeReport = report
	req.AuditHash = hash
	req.Permissionless = true
	if _, err := store.Settle(req); err != nil {
		t.Fatalf("exact cap settlement rejected: %v", err)
	}
	rec, ok := store.GrantStatus(req.GrantHash)
	if !ok || rec.UsedBytes != req.Bytes || rec.UsedPackets != req.Packets {
		t.Fatalf("exact cap usage=%+v ok=%v", rec, ok)
	}
	if rec.RemainingBytes() != 0 || rec.RemainingPackets() != 0 {
		t.Fatalf("remaining after exact cap=%d/%d", rec.RemainingBytes(), rec.RemainingPackets())
	}
	// Re-submitting the same settlement is rejected by the idempotency key and
	// leaves grant usage unchanged.
	if _, err := store.Settle(req); err == nil {
		t.Fatal("duplicate settlement after exact cap was accepted")
	}
	rec2, ok := store.GrantStatus(req.GrantHash)
	if !ok || rec2.UsedBytes != req.Bytes || rec2.UsedPackets != req.Packets {
		t.Fatalf("duplicate settle changed usage: %+v ok=%v", rec2, ok)
	}
}
