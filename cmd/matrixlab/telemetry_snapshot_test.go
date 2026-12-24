package main

import (
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/onionmeter"
	"dvpn-sim/internal/runtimeview"
)

func TestTelemetryDetailTrackerExpiryTransitionAndUntruncatedTotals(t *testing.T) {
	baseTime := time.Unix(1_750_000_000, 0).UTC()
	expSoon := baseTime.Add(30 * time.Second)

	grants := make([]*onionmeter.LinkGrant, 0, 65)
	receipts := make([]*onionmeter.LinkReceipt, 0, 67)
	var wantBytes, wantAmt uint64
	for i := 0; i < 65; i++ {
		gh := fmt.Sprintf("%064x", i+1)
		exp := baseTime.Add(600 * time.Second)
		if i == 64 {
			// Newest grant (will appear at index 0 of sorted summary) expires at expSoon.
			exp = expSoon
		}
		grants = append(grants, &onionmeter.LinkGrant{
			GrantHash:    gh,
			GrantID:      gh,
			Epoch:        1,
			CircID:       "00112233445566778899aabbccddeeff",
			LinkID:       fmt.Sprintf("%064x", i+1000),
			Direction:    onionmeter.DirectionForward,
			ByteUnit:     onionmeter.ByteUnitOnionCellWire,
			MaxBytes:     12000,
			PricePerByte: 2,
			IssuedAt:     baseTime.Unix() + int64(i),
			ExpiresAt:    exp.Unix(),
		})
		if i == 0 {
			// Add an older cumulative Seq=1 for the same LinkKey to confirm no double-counting.
			receipts = append(receipts, &onionmeter.LinkReceipt{
				GrantHash:   gh,
				Epoch:       1,
				CircID:      "00112233445566778899aabbccddeeff",
				LinkID:      fmt.Sprintf("%064x", i+1000),
				Direction:   onionmeter.DirectionForward,
				ByteUnit:    onionmeter.ByteUnitOnionCellWire,
				Seq:         1,
				CumBytes:    1200,
				CumPackets:  1,
				MaxBytes:    12000,
				SenderSig:   []byte{1},
				ReceiverSig: []byte{2},
			})
		}
		receipts = append(receipts, &onionmeter.LinkReceipt{
			GrantHash:   gh,
			Epoch:       1,
			CircID:      "00112233445566778899aabbccddeeff",
			LinkID:      fmt.Sprintf("%064x", i+1000),
			Direction:   onionmeter.DirectionForward,
			ByteUnit:    onionmeter.ByteUnitOnionCellWire,
			Seq:         2,
			CumBytes:    2400,
			CumPackets:  2,
			MaxBytes:    12000,
			SenderSig:   []byte{1},
			ReceiverSig: []byte{2},
		})
		wantBytes += 2400
		wantAmt += 4800
	}

	var tracker telemetryDetailTracker

	// Tick 1: initial detail emission before expiry.
	r1 := tracker.Evaluate(grants, receipts, expSoon.Add(-10*time.Second), false)
	if !r1.IncludeDetails || r1.Version != 1 {
		t.Fatalf("tick 1 want IncludeDetails=true Version=1, got %+v", r1)
	}
	if len(r1.Grants) != runtimeview.DefaultMaxSummaryItems || !r1.GrantsTruncated {
		t.Fatalf("tick 1 want truncated 50 grants, got len=%d trunc=%v", len(r1.Grants), r1.GrantsTruncated)
	}
	if len(r1.Receipts) != runtimeview.DefaultMaxSummaryItems || !r1.ReceiptsTruncated {
		t.Fatalf("tick 1 want truncated 50 receipts, got len=%d trunc=%v", len(r1.Receipts), r1.ReceiptsTruncated)
	}
	if r1.Totals.ConfirmedWireBytes != wantBytes || r1.Totals.PendingEstimateAmount != wantAmt {
		t.Fatalf("tick 1 totals want %d/%d, got %+v", wantBytes, wantAmt, r1.Totals)
	}
	if r1.Grants[0].Expired {
		t.Fatal("tick 1 newest grant must not be expired before expSoon")
	}

	// Tick 2 & 3: ordinary 1s ticks before expiry -> MetricsOnly (no detail arrays), same version, preserved totals.
	for _, dt := range []time.Duration{-5 * time.Second, -1 * time.Second} {
		rt := tracker.Evaluate(grants, receipts, expSoon.Add(dt), false)
		if rt.IncludeDetails || rt.Version != 1 || len(rt.Grants) != 0 || len(rt.Receipts) != 0 {
			t.Fatalf("ordinary pre-expiry tick must be MetricsOnly without arrays: %+v", rt)
		}
		if rt.Totals.ConfirmedWireBytes != wantBytes || rt.Totals.PendingEstimateAmount != wantAmt {
			t.Fatalf("ordinary tick lost full totals: %+v", rt.Totals)
		}
	}

	// Tick 4: crosses expSoon -> Version increments ONCE, emits details with Expired=true.
	r4 := tracker.Evaluate(grants, receipts, expSoon, false)
	if !r4.IncludeDetails || r4.Version != 2 {
		t.Fatalf("expiry tick want IncludeDetails=true Version=2, got %+v", r4)
	}
	if len(r4.Grants) == 0 || !r4.Grants[0].Expired {
		t.Fatalf("expiry tick expected newest grant Expired=true, got %+v", r4.Grants[0])
	}

	// Tick 5: ordinary tick after expiry -> back to MetricsOnly without detail arrays.
	r5 := tracker.Evaluate(grants, receipts, expSoon.Add(5*time.Second), false)
	if r5.IncludeDetails || r5.Version != 2 || len(r5.Grants) != 0 || len(r5.Receipts) != 0 {
		t.Fatalf("ordinary post-expiry tick must return to MetricsOnly: %+v", r5)
	}
}

func TestFormatClientRecvErrorTranslatesRawEOF(t *testing.T) {
	for _, raw := range []error{io.EOF, io.ErrUnexpectedEOF, fmt.Errorf("read tls: %w", io.EOF)} {
		got := formatClientRecvError(raw)
		if got == "EOF" || !strings.Contains(got, "断开连接") {
			t.Fatalf("formatClientRecvError(%v) = %q, want clear Chinese disconnect guidance", raw, got)
		}
	}
	if got := formatClientRecvError(net.ErrClosed); !strings.Contains(got, "断开连接") {
		t.Fatalf("formatClientRecvError(net.ErrClosed) = %q", got)
	}
}
