package onionmeter

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestQuotaWaitRenewalAndOldCredit(t *testing.T) {
	sp, sk := genEd(t)
	rp, rk := genEd(t)
	grant := func() *LinkGrant {
		return makeTestGrant(t, 1, "0102030405060708090a0b0c0d0e0f10", DirectionReverse, sp, rp, 1200, 3, time.Minute, sk)
	}
	first := grant()
	wait := make(chan time.Duration, 1)
	sm, err := NewSenderMeterForGrant(first, CreditWindowConfig{
		MinWindowBytes: 1200, MaxWindowBytes: 1200, WaitForRenewal: true, BackpressureTimeout: 300 * time.Millisecond,
		OnRenewalWait: func(d time.Duration) { wait <- d },
	}, sk)
	if err != nil {
		t.Fatal(err)
	}
	res, err := sm.TryReserve(1200)
	if err != nil || sm.MarkSent(res) != nil {
		t.Fatal("initial reservation")
	}
	rm, err := NewReceiverMeterForGrant(first, 1200, rk)
	if err != nil {
		t.Fatal(err)
	}
	old, err := rm.RecordReceived(1200)
	if err != nil {
		t.Fatal(err)
	}
	probe := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		r, err := sm.WaitReserveWithProbe(t.Context(), 1200, func() { close(probe) })
		if err == nil {
			err = sm.MarkSent(r)
		}
		done <- err
	}()
	select {
	case <-probe:
	case <-time.After(time.Second):
		t.Fatal("control probe blocked")
	}
	if _, err = sm.RenewGrant(grant(), nil); err != nil {
		t.Fatal(err)
	}
	// A larger grant cannot erase unconfirmed risk from a retired one.
	if _, err = sm.TryReserve(1200); !errors.Is(err, ErrCreditWindowExhausted) {
		t.Fatalf("retired credit bypass: %v", err)
	}
	if _, err = sm.AcceptReceiverAck(old); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil || <-wait <= 0 {
		t.Fatal("did not resume after ACK")
	}
	if q := sm.QuotaSnapshot(); q.SentToTransportBytes != 1200 || q.AvailableBytes != 0 {
		t.Fatal("wrong new grant debit")
	}
}

func TestQuotaWaitExpiryTimeoutAndClose(t *testing.T) {
	sp, sk := genEd(t)
	rp, _ := genEd(t)
	g := makeTestGrant(t, 1, "0102030405060708090a0b0c0d0e0f10", DirectionReverse, sp, rp, 1200, 3, time.Minute, sk)
	sm, err := NewSenderMeterForGrant(g, CreditWindowConfig{WaitForRenewal: true, BackpressureTimeout: 35 * time.Millisecond}, sk)
	if err != nil {
		t.Fatal(err)
	}
	res, err := sm.TryReserve(1200)
	if err != nil {
		t.Fatal(err)
	}
	sm.nowFn = func() time.Time { return time.Unix(g.ExpiresAt, 1) }
	err = sm.WriteReserved(res, func() error {
		t.Fatal("wrote a packet after expiry")
		return nil
	})
	if !errors.Is(err, ErrGrantExpired) || sm.QuotaSnapshot().ReservedPendingBytes != 0 {
		t.Fatal("expired reservation not released")
	}
	if _, err = sm.WaitReserve(t.Context(), 1200); !errors.Is(err, ErrGrantExpired) {
		t.Fatalf("expiry: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = sm.WaitReserve(ctx, 1200); err == nil || sm.QuotaSnapshot().ReservedPendingBytes != 0 {
		t.Fatal("cancelled sender used expired grant")
	}
}

func TestWaitDeliveredNeedsFinalAcknowledgement(t *testing.T) {
	sp, sk := genEd(t)
	rp, rk := genEd(t)
	g := makeTestGrant(t, 1, "0102030405060708090a0b0c0d0e0f10", DirectionReverse, sp, rp, 12000, 3, time.Minute, sk)
	sm, err := NewSenderMeterForGrant(g, CreditWindowConfig{WaitForRenewal: true}, sk)
	if err != nil {
		t.Fatal(err)
	}
	rm, err := NewReceiverMeterForGrant(g, 2400, rk)
	if err != nil {
		t.Fatal(err)
	}
	res, err := sm.TryReserve(1200)
	if err != nil || sm.MarkSent(res) != nil {
		t.Fatal("write")
	}
	if ack, err := rm.RecordReceived(1200); err != nil || ack != nil {
		t.Fatal("expected a partial ACK batch")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancel()
	if err = sm.WaitDelivered(ctx, func(string) {}); !errors.Is(err, context.DeadlineExceeded) || sm.QuotaSnapshot().SentUnconfirmedBytes != 1200 {
		t.Fatal("lost ACK released unconfirmed risk")
	}
	ctx2, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	err = sm.WaitDelivered(ctx2, func(hash string) {
		if hash != g.GrantHash {
			t.Fatal("probe on wrong generation")
		}
		ack, err := rm.AckForGrant(hash)
		if err != nil || ack == nil {
			t.Fatal("could not flush old receipt")
		}
		if _, err = sm.AcceptReceiverAck(ack); err != nil {
			t.Fatal(err)
		}
	})
	if err != nil || sm.QuotaSnapshot().CommittedBytes != 1200 {
		t.Fatal("final ACK did not release barrier")
	}
	stop()
	if err := sm.WaitDelivered(ctx2, func(string) { t.Fatal("canceled probe") }); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled gate opened")
	}
}
