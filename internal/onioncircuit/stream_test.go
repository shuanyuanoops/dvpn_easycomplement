package onioncircuit

import (
	"bytes"
	"context"
	"sync/atomic"
	"testing"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/privroute"
	"dvpn-sim/internal/threshold"
	"dvpn-sim/internal/torpath"
)

func TestStreamForecast(t *testing.T) {
	var f forecast
	const cap = 96000
	now := time.Now()
	f.add(now, 1200)
	cold := f.lead(cap, 1200, 0)
	f.add(now.Add(20*time.Millisecond), 3600)
	fast := f.lead(cap, 1200, 0)
	f.feedback(50 * time.Millisecond)
	slow := f.lead(cap, 1200, 0)
	if !(cold < fast && fast < slow && slow < f.lead(cap, 1200, 2400)) {
		t.Fatal("rate, observed round trip or in-flight margin ignored")
	}
	f.feedback(2 * time.Second)
	if f.lead(cap, 1200, 2400) != cap/3 {
		t.Fatal("unbounded lead")
	}
	f.add(now.Add(time.Second), 1200)
	if f.rate != 120000 || f.latency == 0 {
		t.Fatal("idle reset lost latency or retained burst")
	}
}

func TestStreamEmptyOrIncomplete(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	c := &ClientCircuit{ctx: ctx}
	s := &streamController{c: c, work: make(chan bool, 2)}
	s.rev.pending = make(chan struct{})
	s.renew(true)
	if !s.rev.empty || s.rev.pending != nil || s.rev.stats.NoVouchers != 1 {
		t.Fatal("empty renewal was not suppressed")
	}
	// Unusable test entries exercise the pre-send failure path.
	for range 2 {
		c.spareVouchers = append(c.spareVouchers, &blindvoucher.WalletEntry{Voucher: &blindvoucher.BlindVoucher{}})
	}
	s.fwd.pending = make(chan struct{})
	s.renew(false)
	if !s.fwd.failed || s.forwardValid() || len(c.spareVouchers) != 2 {
		t.Fatal("failed funding was treated as installed")
	}
	cancel()
}

func TestAdaptiveThreeHopConcurrentRotation(t *testing.T) {
	runPaidRotations(t, false, false)
}

func TestBufferedThreeHopConcurrentRotation(t *testing.T) {
	runPaidRotations(t, true, false)
}

func TestBufferedLostControlReplies(t *testing.T) {
	runPaidRotations(t, true, true)
}

func runPaidRotations(t *testing.T, buffered, loss bool) {
	now := time.Now().UTC().Truncate(time.Second)
	svc, err := escrow.OpenService("", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	const n = 25
	const denom = 60000
	ks, err := blindvoucher.GenerateIssuerKeySet(denom, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.RegisterKeySet(ks); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Deposit("test", n*denom); err != nil {
		t.Fatal(err)
	}
	wallet := mintWalletEntries(t, svc, "test", &ks.Public, n, now)
	d, dir, signer, relays := setupMeteredThreeHopNet(t, 4800, 2400, 12000)
	var armed, lostVoucher, lostInstall atomic.Bool
	for _, r := range relays {
		if loss {
			r.node.WireDropHook = func(_ string, cmd byte, _ []byte) bool {
				if !armed.Load() {
					return false
				}
				switch cmd {
				case CmdVoucherAck:
					return lostVoucher.CompareAndSwap(false, true)
				case CmdGrantInstallAck:
					return lostInstall.CompareAndSwap(false, true)
				}
				return false
			}
		}
		m := r.node.Meter
		m.RequireEscrowBacked = true
		m.EscrowPub = svc.EscrowPub()
		m.EscrowRedeemer = &escrow.LocalRedeemer{Svc: svc}
		m.PricePerByte = 3
		m.StreamPolicy = "adaptive"
		m.DoubleBuffer = buffered
		m.CreditWindow.BackpressureTimeout = 2 * time.Second
	}
	suite := threshold.NewSuite()
	pub, priv := genX25519Key(t)
	// setupMeteredThreeHopNet signs the directory after the mint. Its
	// validity can start in a later second than the wallet timestamp.
	now = time.Now().UTC().Truncate(time.Second)
	env, _, err := privroute.AssignPrivateRoutes(t.Context(), suite, d.PublicView(), dir, [][]byte{pub}, [32]byte{1, 2, 3}, torpath.SelectionConstraints{MinStake: 1000, ReuseCap: 4}, now, 5*time.Minute, signer)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := privroute.OpenRoute(priv, env[0], suite, d.PublicView(), dir, now)
	if err != nil {
		t.Fatal(err)
	}
	var exit *meteredRelayEnv
	for _, r := range relays {
		if bytes.Equal(r.xPub, bundle.Hops[2].Pub) {
			exit = r
		}
	}
	cc, err := DialOnionCircuitWithMeter(dialUDPFrame(t, bundle.Hops[0].Addr), bundle, 1200, nil, &MeterConfig{
		StreamPolicy: "adaptive", DoubleBuffer: buffered, ReverseHalf: buffered, AutoRenew: true, RequireEscrowBacked: true, EscrowPub: svc.EscrowPub(), Vouchers: wallet, MaxBytes: 12000, PricePerByte: 3, WindowBytes: 4800, AckIntervalBytes: 2400, GrantTTL: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	armed.Store(true)
	const frames = 22
	got := make(chan []byte, frames)
	go func() {
		for {
			p, err := cc.RecvPacket()
			if err != nil {
				return
			}
			got <- p
		}
	}()
	deadline := time.After(6 * time.Second)
	if err = cc.SendPacket([]byte{0}); err != nil {
		t.Fatal(err)
	}
	var cid CircID
	select {
	case f := <-exit.exitQ:
		cid = f.cid
	case <-deadline:
		t.Fatal("first forward")
	}
	results := make(chan error, 2)
	go func() {
		for i := 1; i < frames; i++ {
			if e := cc.SendPacket([]byte{byte(i)}); e != nil {
				results <- e
				return
			}
		}
		results <- nil
	}()
	go func() {
		for i := 0; i < frames; i++ {
			if e := exit.node.SendReverse(cid, []byte{byte(i)}, 1200); e != nil {
				results <- e
				return
			}
		}
		results <- nil
	}()
	for range 2 {
		select {
		case e := <-results:
			if e != nil {
				t.Fatal(e)
			}
		case <-deadline:
			t.Fatal("stalled sender")
		}
	}
	for i := 0; i < frames; i++ {
		select {
		case b := <-got:
			if !bytes.Equal(b, []byte{byte(i)}) {
				t.Fatal("reverse sequence")
			}
		case <-deadline:
			t.Fatal("missing reverse data")
		}
		if i > 0 {
			select {
			case f := <-exit.exitQ:
				if !bytes.Equal(f.msg, []byte{byte(i)}) {
					t.Fatal("forward sequence")
				}
			case <-deadline:
				t.Fatal("missing forward data")
			}
		}
	}
	for {
		s := cc.StreamStats()
		if s.Forward.Rounds >= 2 && s.Reverse.Rounds >= 2 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("missing renewals")
		case <-time.After(time.Millisecond):
		}
	}
	if buffered {
		x := cc.StreamStats()
		if x.Reverse.Activated < 6 || x.Forward.Activated < 4 || x.Forward.Prepared < x.Forward.Activated ||
			x.Reverse.Prepared < x.Reverse.Activated || x.Reverse.Failures+x.Forward.Failures != 0 {
			t.Fatal("missing activation or unconfirmed prepayment")
		}
	}
	cc.FlushReceipts()
	time.Sleep(80 * time.Millisecond)
	if cc.MeterDropped.Load() != 0 {
		t.Fatal("client meter drops")
	}
	count := map[string]bool{}
	for _, v := range cc.FundedGrants() {
		if count[v.Grant.VoucherNullifier] {
			t.Fatal("voucher reused")
		}
		count[v.Grant.VoucherNullifier] = true
	}
	for _, r := range relays {
		if r.node.Stats.MeterDropped.Load() != 0 || r.node.Stats.DroppedAuth.Load() != 0 {
			t.Fatal("relay drops")
		}
		for _, rc := range r.node.Receipts() {
			if _, err = svc.SettleReceipt(rc, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
	}
	if loss && (!lostVoucher.Load() || !lostInstall.Load()) {
		t.Fatal("control loss not exercised")
	}
	if a := svc.AuditConservation(); !a.Conserved || a.FundedGrants != len(count) || a.SpentNullifiers != len(count) || a.RelayBalanceTotal != frames*1200*5*3 {
		t.Fatalf("incomplete signed coverage: %d", a.RelayBalanceTotal)
	}
}

func TestStreamClosedDoesNotReserve(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c := &ClientCircuit{ctx: ctx}
	s := startStream(c, true)
	select {
	case <-s.done:
	case <-time.After(time.Second):
		t.Fatal("worker leaked")
	}
	s.drain()
	s.schedule(true, time.Now(), 0)
	if !s.stopping || len(s.work) != 0 || s.rev.pending != nil {
		t.Fatal("queued on a closed circuit")
	}
}
