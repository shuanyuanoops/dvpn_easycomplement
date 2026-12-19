package onionmeter

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestReceiptWALBatchIdempotencyPartialWriteRepairAndHotCacheMissFallback(t *testing.T) {
	sPub, sPriv := genEd(t)
	rPub, rPriv := genEd(t)
	escrowPub, escrowPriv := genEd(t)
	cid := "8182838485868788898a8b8c8d8e8f90"

	mkGrant := func(idx int, ttl time.Duration) *LinkGrant {
		g := makeTestGrant(t, 1, cid, DirectionForward, sPub, rPub, 2400, 3, ttl, escrowPriv)
		nullHex := make([]byte, 64)
		for i := range nullHex {
			nullHex[i] = "0123456789abcdef"[(idx+i)%16]
		}
		if err := g.AttachEscrowBacking(string(nullHex), 7200, escrowPriv); err != nil {
			t.Fatal(err)
		}
		return g
	}

	walPath := filepath.Join(t.TempDir(), "receipts.wal.jsonl")
	wal, err := OpenReceiptWAL(walPath)
	if err != nil {
		t.Fatalf("OpenReceiptWAL: %v", err)
	}
	defer wal.Close()

	// Configure SenderMeter with tiny HotDedupCacheSize=2 + authoritative WAL LookupByGrant!
	g0 := mkGrant(0, 10*time.Minute)
	sm, err := NewSenderMeterForGrant(g0, CreditWindowConfig{
		MinWindowBytes:    64 << 10,
		MaxWindowBytes:    64 << 10,
		MaxRetiringGrants: 8,
		HotDedupCacheSize: 2,
		ArchiveLookup:     wal.LookupByGrant,
	}, sPriv)
	if err != nil {
		t.Fatal(err)
	}
	rm, err := NewReceiverMeterForGrant(g0, 4800, rPriv)
	if err != nil {
		t.Fatal(err)
	}

	// Produce 4 dual-signed receipts across Grants G0..G3, append all 4 in ONE batch!
	var closingAcks []*LinkReceipt
	var duals []*LinkReceipt
	grants := []*LinkGrant{g0}
	for round := 1; round <= 4; round++ {
		res, err := sm.TryReserve(1200)
		if err != nil {
			t.Fatal(err)
		}
		_ = sm.MarkSent(res)
		if _, err := rm.RecordReceived(1200); err != nil {
			t.Fatal(err)
		}
		nextG := mkGrant(round, 10*time.Minute)
		grants = append(grants, nextG)
		ack, err := rm.RenewGrant(nextG, escrowPub)
		if err != nil || ack == nil {
			t.Fatalf("round %d rm.RenewGrant: %v", round, err)
		}
		if _, err := sm.RenewGrant(nextG, escrowPub); err != nil {
			t.Fatalf("round %d sm.RenewGrant: %v", round, err)
		}
		dual, err := sm.AcceptReceiverAck(ack)
		if err != nil {
			t.Fatalf("round %d AcceptReceiverAck: %v", round, err)
		}
		closingAcks = append(closingAcks, ack)
		duals = append(duals, dual)
	}

	// 1. Batch persist all 4 receipts with a single Sync(), then verify idempotent duplicate rewrite!
	if err := wal.AppendBatch(duals); err != nil {
		t.Fatalf("AppendBatch 4 receipts: %v", err)
	}
	if wal.EntryCount() != 4 {
		t.Fatalf("WAL EntryCount=%d, want 4", wal.EntryCount())
	}
	if err := wal.AppendBatch(duals); err != nil {
		t.Fatalf("idempotent duplicate AppendBatch: %v", err)
	}
	if wal.EntryCount() != 4 {
		t.Fatalf("duplicate AppendBatch increased EntryCount to %d, want 4", wal.EntryCount())
	}
	for _, d := range duals {
		sm.MarkReceiptArchived(d)
		dig, _ := d.Digest()
		if del, err := rm.ConfirmRetiredAck(d.GrantHash, d.Seq, dig); err != nil || !del {
			t.Fatalf("ConfirmRetiredAck %s: del=%v err=%v", d.GrantHash[:8], del, err)
		}
	}

	// 2. G0 and G1 have now been EVICTED from SenderMeter's 2-entry hot cache (only G2, G3 in RAM),
	//    yet resending G0's ACK MUST succeed via authoritative WAL fallback!
	if len(sm.archivedDedup) != 2 {
		t.Fatalf("hot cache size=%d, want 2", len(sm.archivedDedup))
	}
	if _, inHot := sm.archivedDedup[g0.GrantHash]; inHot {
		t.Fatal("expected G0 to be evicted from 2-entry hot cache")
	}
	recoveredG0, err := sm.AcceptReceiverAck(closingAcks[0])
	if err != nil || recoveredG0 == nil || recoveredG0.GrantHash != g0.GrantHash || recoveredG0.CumBytes != 1200 {
		t.Fatalf("WAL fallback on hot-cache miss for G0 failed: rec=%+v err=%v", recoveredG0, err)
	}

	// 3. Replay guard for still-valid retired Grant G0 MUST reject re-installation even after hot-cache eviction!
	if _, err := rm.RenewGrant(g0, escrowPub); err == nil {
		t.Fatal("ReceiverMeter allowed re-installing non-expired retired Grant G0")
	}
	if _, err := sm.RenewGrant(g0, escrowPub); err == nil {
		t.Fatal("SenderMeter allowed re-installing non-expired retired Grant G0")
	}

	// 4. Simulate partial/torn write crash on batch #2 -> OpenReceiptWAL repairs corrupt tail cleanly!
	res5, _ := sm.TryReserve(1200)
	_ = sm.MarkSent(res5)
	_, _ = rm.RecordReceived(1200)
	g5 := mkGrant(5, 10*time.Minute)
	ack4, _ := rm.RenewGrant(g5, escrowPub)
	_, _ = sm.RenewGrant(g5, escrowPub)
	dual4, _ := sm.AcceptReceiverAck(ack4)

	diskCrash := errors.New("simulated power loss mid-batch")
	restore := SetWALPersistHook(func(stage, path string) error {
		if stage == "after_partial_write" && path == walPath {
			return diskCrash
		}
		return nil
	})
	if err := wal.AppendBatch([]*LinkReceipt{dual4}); !errors.Is(err, diskCrash) {
		restore()
		t.Fatalf("expected diskCrash on partial write, got %v", err)
	}
	restore()
	_ = wal.Close()

	// Reopen WAL -> MUST truncate incomplete tail and keep all 4 previously synced receipts intact!
	reopened, err := OpenReceiptWAL(walPath)
	if err != nil {
		t.Fatalf("OpenReceiptWAL after torn write: %v", err)
	}
	defer reopened.Close()
	if reopened.EntryCount() != 4 {
		t.Fatalf("reopened WAL EntryCount=%d, want 4 after tail truncation", reopened.EntryCount())
	}
	all, err := reopened.AllReceipts()
	if err != nil || len(all) != 4 {
		t.Fatalf("reopened AllReceipts got %d err=%v, want 4", len(all), err)
	}
	// Now re-append dual4 cleanly -> succeeds and brings WAL to 5!
	if err := reopened.AppendBatch([]*LinkReceipt{dual4}); err != nil {
		t.Fatalf("retry AppendBatch after repair: %v", err)
	}
	if reopened.EntryCount() != 5 {
		t.Fatalf("WAL EntryCount after retry=%d, want 5", reopened.EntryCount())
	}

	// 5. Expiry-based pruning on confirmedRetired: advancing clock past ExpiresAt prunes expired entries cleanly!
	rm.nowFn = func() time.Time { return time.Unix(g0.ExpiresAt+60, 0).UTC() }
	rm.mu.Lock()
	rm.recordConfirmedRetiredLocked("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", g0.ExpiresAt+120)
	_, g0StillPresent := rm.confirmedRetired[g0.GrantHash]
	rm.mu.Unlock()
	if g0StillPresent {
		t.Fatal("expired Grant G0 was not pruned from ReceiverMeter.confirmedRetired")
	}
}
