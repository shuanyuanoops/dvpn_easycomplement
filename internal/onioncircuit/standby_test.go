package onioncircuit

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/onionmeter"
)

// A real funded standby has a recovery record and consumes reserve even
// though it has not changed the sender or earned a single receipt.
func TestStandbyIdempotentPrepareAndUnusedRefund(t *testing.T) {
	const denom = 60000
	now := time.Now().UTC().Truncate(time.Second)
	svc, err := escrow.OpenService("", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := blindvoucher.GenerateIssuerKeySet(denom, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.RegisterKeySet(ks); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Deposit("test", denom*3); err != nil {
		t.Fatal(err)
	}
	w := mintWalletEntries(t, svc, "test", &ks.Public, 3, now)
	sender, sk, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	peer, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	makeOrder := func(i int) *blindvoucher.FundedVoucherOrder {
		key, err := w[i].PrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		auth, err := blindvoucher.SignRedeemAuthorization(w[i].Voucher, key, 1, onionmeter.DirectionReverse, sender, peer, 12000, 3, now.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		return &blindvoucher.FundedVoucherOrder{Voucher: w[i].Voucher, Auth: auth}
	}
	a, b, c := makeOrder(0), makeOrder(1), makeOrder(2)
	const cid = "0102030405060708090a0b0c0d0e0f10"
	g, err := svc.RedeemVoucherForGrant(a.Voucher, a.Auth, cid, now)
	if err != nil {
		t.Fatal(err)
	}
	m, err := onionmeter.NewSenderMeterForGrant(g, onionmeter.CreditWindowConfig{MinWindowBytes: 2400, MaxWindowBytes: 2400}, sk)
	if err != nil {
		t.Fatal(err)
	}
	var slot standbySlot
	calls := 0
	redeem := func() (*onionmeter.LinkGrant, error) {
		calls++
		return svc.RedeemVoucherForGrant(b.Voucher, b.Auth, cid, now)
	}
	selectOrder := func(op byte, parent string, order *blindvoucher.FundedVoucherOrder) (*onionmeter.LinkGrant, error) {
		return slot.selectGrant(m.Grant(), op, parent, order, redeem)
	}
	if _, err = selectOrder(activateVoucher, g.GrantHash, b); !errors.Is(err, errStandby) {
		t.Fatal("activated before preparation")
	}
	next, err := selectOrder(prepareVoucher, g.GrantHash, b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = selectOrder(prepareVoucher, g.GrantHash, b); err != nil || calls != 1 {
		t.Fatal("retried prepare repeated funding")
	}
	for _, op := range []byte{prepareVoucher, activateVoucher} {
		if _, err = selectOrder(op, g.GrantHash, c); !errors.Is(err, errStandby) {
			t.Fatal("substituted standby")
		}
		if _, err = selectOrder(op, next.GrantHash, b); !errors.Is(err, errStandby) {
			t.Fatal("stale generation")
		}
	}
	recovered, ok, err := svc.RecoverGrantByVoucher(b.Voucher, b.Auth)
	if err != nil || !ok || recovered.GrantHash != next.GrantHash {
		t.Fatal("missing recovery")
	}
	// Continue using the old grant without borrowing the new credit.
	res, err := m.TryReserve(1200)
	if err != nil || res.GrantHash != g.GrantHash || m.MarkSent(res) != nil {
		t.Fatal("prepare changed active meter")
	}
	if c := svc.Status().Conservation; !c.Conserved || c.GrantLockedTotal != 2*denom || c.PeakGrantLocked != 2*denom || c.IssuerReserve != denom {
		t.Fatal("premature payment or missing locked credit")
	}
	if svc.PublicOfferings().Conservation.PeakGrantLocked != 0 {
		t.Fatal("admin-only peak exposed")
	}
	rfa, err := blindvoucher.SignRefundAuthorization(next.GrantHash, "refund", ed25519.PrivateKey(w[1].RedeemPriv))
	if err != nil {
		t.Fatal(err)
	}
	boundary := time.Unix(next.ExpiresAt+2, 0)
	if _, err = svc.ClaimGrantRefund(next.GrantHash, rfa, boundary); err == nil {
		t.Fatal("early refund")
	}
	resolved, err := svc.ClaimGrantRefund(next.GrantHash, rfa, boundary.Add(time.Millisecond))
	if err != nil || resolved.Amount != denom || svc.AccountBalance("refund") != denom {
		t.Fatal("standby not refunded")
	}
	if _, err = svc.ClaimGrantRefund(next.GrantHash, rfa, boundary.Add(time.Second)); err == nil || !svc.AuditConservation().Conserved || calls != 1 {
		t.Fatal("duplicate reimbursement")
	}
}

func TestStandbyPartialFailureAndCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := &ClientCircuit{ctx: ctx, meterCfg: &MeterConfig{DoubleBuffer: true}}
	s := &streamController{c: c}
	s.rev.pending = make(chan struct{})
	// The first order is already durably funded. A failure preparing the
	// rest must leave that slot available for reconciliation, never install it.
	p := &preparedGrant{grant: &onionmeter.LinkGrant{ExpiresAt: time.Now().Add(time.Minute).Unix()}}
	s.rev.next[0] = p
	s.rev.stats.Grants = 1
	s.rev.stats.Prepared = 1
	for range 2 {
		c.spareVouchers = append(c.spareVouchers, &blindvoucher.WalletEntry{Voucher: &blindvoucher.BlindVoucher{}})
	}
	s.renew(true)
	if !s.rev.failed || s.rev.next[0] != p || s.rev.stats.Activated != 0 || s.rev.stats.Failures != 1 || s.rev.pending != nil || len(c.spareVouchers) != 2 {
		t.Fatal("ambiguous group reused or activated")
	}
	s.rev = forecast{pending: make(chan struct{})}
	p.grant.ExpiresAt = time.Now().Unix() - 1
	s.rev.next[0] = p
	s.renew(true)
	if s.rev.next[0] != nil || s.rev.stats.ExpiredStandby != 1 || !s.rev.empty || len(c.spareVouchers) != 2 {
		t.Fatal("expired standby still usable or partial group spent")
	}
	cancel()
	s.fwd.pending = make(chan struct{})
	s.renew(false)
	if !s.fwd.failed || len(c.spareVouchers) != 2 || s.fwd.stats.Activated != 0 {
		t.Fatal("canceled activation used a voucher")
	}
}

func TestReversePredictionLimitIndependentOfForward(t *testing.T) {
	var f forecast
	f.rate = 9000000
	if f.predicted(33600/2, 1200, 2400) != 16800 || f.lead(33600, 1200, 2400) != 11200 {
		t.Fatal("wrong prediction ceiling")
	}
	f.rate = 30000
	if f.predicted(33600/2, 1200, 2400) != f.lead(33600, 1200, 2400) {
		t.Fatal("changed an unclipped forecast")
	}
}
