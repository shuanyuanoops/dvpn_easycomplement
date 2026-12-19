package scenario

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/onioncircuit"
	"dvpn-sim/internal/onionmeter"
	"dvpn-sim/internal/runtimeview"
)

func TestTransferConfiguration(t *testing.T) {
	demo := StartOptions{}
	if err := demo.configureTransfer(ProfileSchemeALocal, "fixed"); err != nil || demo.SeedAlice != 600000 || demo.Transfer.Grant != 9600 || demo.Transfer.Payload != 6400 || demo.Transfer.streaming() {
		t.Fatal("demo changed")
	}
	for _, profile := range []string{ProfileSchemeALocal, ProfileSchemeAEVMLocal} {
		a := StartOptions{Transfer: TransferConfig{Mode: "stream"}}
		b := StartOptions{Transfer: TransferConfig{Mode: "control"}}
		if a.configureTransfer(profile, "fixed") != nil || b.configureTransfer(profile, "fixed") != nil {
			t.Fatal("stream settings")
		}
		b.Transfer.Mode = "stream"
		b.Transfer.ReverseCap = "third"
		if a != b || a.Transfer.cost() != a.SeedAlice || a.Transfer.Window >= a.Transfer.Grant || a.GraceSec == 0 {
			t.Fatal("unequal control or missing limits")
		}
	}
	for _, c := range []TransferConfig{{Mode: "invalid"}, {Mode: "stream", Denomination: 50000}, {Mode: "stream", Grant: 20000}, {Mode: "stream", Window: 33600}, {Mode: "stream", Vouchers: 51}, {Mode: "stream", PaceMS: -1}} {
		if (&StartOptions{Transfer: c}).configureTransfer(ProfileSchemeALocal, "fixed") == nil {
			t.Fatal("invalid settings accepted")
		}
	}
	s := StartOptions{Transfer: TransferConfig{Mode: "stream"}, AutoBuy: 10, SeedAlice: 600000}
	if s.configureTransfer(ProfileSchemeALocal, "fixed") == nil || s.SeedAlice != 600000 {
		t.Fatal("implicit top-up")
	}
	if s.configureTransfer(ProfileOnionLocal, "fixed") == nil || s.configureTransfer(ProfileSchemeAEVMLocal, "probabilistic") == nil {
		t.Fatal("invalid path")
	}
}

func TestPaymentTriggersAndHTTPInterval(t *testing.T) {
	if shouldPay(0, time.Hour, 0, true) || shouldPay(1200, 0, time.Hour, false) || !shouldPay(7200, 0, time.Hour, false) ||
		!shouldPay(1200, 150*time.Millisecond, time.Hour, false) || !shouldPay(1200, 0, time.Second, false) || !shouldPay(1200, 0, time.Hour, true) {
		t.Fatal("payment triggers")
	}
	s := &backgroundSettlement{times: []payout{{9, 100}, {11, 200}, {21, 400}}}
	if got := s.measure(&DPTrafficResp{StartedUS: 10, TotalUS: 10}); got.DuringHTTP != 200 || got.FirstHTTPUS != 1 {
		t.Fatal("attributed warmup or final drain to HTTP")
	}
}

// Real local escrow, two grants, a partial WAL tail, old expired receipt,
// transient server failure, late ACK, concurrent manual settlement and restart.
func TestBackgroundSettlementRecovery(t *testing.T) {
	m, id := reviewRun(t, ProfileSchemeALocal)
	rd := m.runDir
	state := filepath.Join(rd.EscrowDir, "escrow-state.json")
	svc, err := escrow.OpenService(state, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ks, err := blindvoucher.GenerateIssuerKeySet(60000, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.RegisterKeySet(ks); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Deposit("alice", 120000); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	h := escrow.HTTPHandler(svc)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/settle") {
			if r.Header.Get("Authorization") != "" {
				t.Error("anonymous settlement acquired credentials")
			}
			if calls.Add(1) == 1 {
				http.Error(w, "temporary", 503)
				return
			}
		}
		h.ServeHTTP(w, r)
	}))
	defer server.Close()
	m.escrowURL, m.escrowPubHex = server.URL, hex.EncodeToString(svc.EscrowPub())
	m.runState = runtimeview.ProcessRunning
	sp, sk, _ := ed25519.GenerateKey(nil)
	rp, rk, _ := ed25519.GenerateKey(nil)
	sender := hex.EncodeToString(sp)
	m.relayIdentities["relay-1"] = DPRelayIdentity{ReceiptPubHex: sender}
	j, err := blindvoucher.OpenRedemptionJournal(filepath.Join(rd.ClientDir, "journal.json"))
	if err != nil {
		t.Fatal(err)
	}
	meter := func(exp time.Time) *onionmeter.ReceiverMeter {
		t.Helper()
		b, st, err := blindvoucher.PrepareAndBlind(&ks.Public)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := svc.MintBlindVoucher("alice", ks.Public.KeyID, b, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		v, err := blindvoucher.Finalize(&ks.Public, st, sig, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		auth, err := blindvoucher.SignRedeemAuthorization(v, st.RedeemPriv, 1, onionmeter.DirectionReverse, sp, rp, 9600, 3, exp)
		if err != nil {
			t.Fatal(err)
		}
		if err = j.RecordPending(0, auth.Direction, false, v, auth, st.RedeemPriv); err != nil {
			t.Fatal(err)
		}
		g, err := svc.RedeemVoucherForGrant(v, auth, strings.Repeat("01", 16), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(g)
		if err != nil || j.RecordConfirmed(v.Nullifier, g.GrantHash, raw) != nil {
			t.Fatal("journal")
		}
		rm, err := onionmeter.NewReceiverMeterForGrant(g, 1200, rk)
		if err != nil {
			t.Fatal(err)
		}
		return rm
	}
	next := func(rm *onionmeter.ReceiverMeter) *onionmeter.LinkReceipt {
		t.Helper()
		r, e := rm.RecordReceived(1200)
		if e != nil || r == nil || r.CountersignSender(sk) != nil {
			t.Fatal("receipt")
		}
		return r
	}
	old := meter(time.Now().Add(2 * time.Second))
	closed := next(old)
	live := meter(time.Now().Add(time.Minute))
	first := next(live)
	dir := rd.RelayDir("relay-1")
	if err = os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	wal := filepath.Join(dir, "receipts.wal.jsonl")
	write := func(r *onionmeter.LinkReceipt, newline bool) {
		t.Helper()
		f, err := os.OpenFile(wal, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if r != nil {
			raw, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = f.Write(raw); err != nil {
				t.Fatal(err)
			}
		}
		if newline {
			if _, err = f.WriteString("\n"); err != nil {
				t.Fatal(err)
			}
		}
	}
	write(closed, true)
	write(first, false)
	worker := func() *backgroundSettlement {
		return &backgroundSettlement{offsets: map[string]int64{}, queue: map[string]*payable{}}
	}
	s := worker()
	if err = s.scan("relay-1", wal, sender); !errors.Is(err, io.ErrUnexpectedEOF) || len(s.queue) != 1 {
		t.Fatal("partial record consumed")
	}
	write(nil, true)
	time.Sleep(time.Until(time.Unix(old.Grant().ExpiresAt+1, 0).Add(time.Millisecond)))
	if err = m.payPass(t.Context(), s, true); err == nil || calls.Load() != 1 || s.snapshot().Unpaid != 1200 {
		t.Fatal("lost failed payment or expired row blocked live row")
	}
	if err = m.payPass(t.Context(), s, true); err != nil || svc.RelayBalance(sp) != 3600 {
		t.Fatalf("retry %v", err)
	}
	second := next(live)
	write(second, true)
	if err = onionmeter.SaveReceiptsJSON(filepath.Join(dir, "receipts.json"), []*onionmeter.LinkReceipt{closed, second}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := m.payPass(t.Context(), s, true); err != nil {
			t.Error(err)
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := m.RelaySettle(t.Context(), id, "relay-1"); err != nil {
			t.Error(err)
		}
	}()
	wg.Wait()
	before := calls.Load()
	if err = m.payPass(t.Context(), worker(), true); err != nil || calls.Load() != before || svc.RelayBalance(sp) != 7200 || !svc.AuditConservation().Conserved {
		t.Fatal("replay or lost late ACK")
	}
}

func TestStreamRequiresCleanExitAndFinalCounters(t *testing.T) {
	clean, bad := 0, 66
	if checkClientExit(&clean) != nil || checkClientExit(&bad) == nil {
		t.Fatal("abnormal process exit ignored")
	}
	// Telemetry can precede the last TCP ACK. Only post-join counters
	// must match the complete WAL, even if an earlier sample advanced.
	before := counters{}
	observed := counters{fb: 1200, rb: 1200}
	renew := onioncircuit.StreamStats{ForwardBytes: 2400, ReverseBytes: 3600}
	stats := probeMetrics{
		FlowControlBytes: 2400, PaidBytes: 15600, Paid: 46800,
		Relays: map[string]relayMeter{
			"entry":  {Forward: 2400, Reverse: 3600},
			"middle": {Forward: 2400, Reverse: 3600},
			"exit":   {Reverse: 3600},
		},
	}
	check := func() error { return verifyStreamCoverage(stats, renew, paymentStats{Paid: 46800}, before, observed) }
	if err := check(); err != nil {
		t.Fatal(err)
	}
	observed.fb = 3600
	if check() == nil {
		t.Fatal("regressing counter")
	}
	observed.fb = 1200
	renew.MeterDrops = 1
	if check() == nil {
		t.Fatal("meter drop hidden")
	}
	renew.MeterDrops = 0
	stats.Relays["exit"] = relayMeter{Reverse: 2400}
	if check() == nil {
		t.Fatal("missing final frame")
	}
}

func TestBufferSelectionAndAblationIsolation(t *testing.T) {
	for _, profile := range []string{ProfileSchemeALocal, ProfileSchemeAEVMLocal} {
		var base StartOptions
		base.Transfer.Mode = "stream"
		if err := base.configureTransfer(profile, "fixed"); err != nil {
			t.Fatal(err)
		}
		for _, double := range []bool{false, true} {
			for _, cap := range []string{"third", "half"} {
				opts := StartOptions{Transfer: TransferConfig{Mode: "stream", DoubleBuffer: double, ReverseCap: cap}}
				if err := opts.configureTransfer(profile, "fixed"); err != nil {
					t.Fatal(err)
				}
				a := opts.Transfer.meterArgs(nil)
				var gotDouble, gotHalf bool
				for _, arg := range a {
					gotDouble = gotDouble || arg == "-double-buffer"
					gotHalf = gotHalf || arg == "-reverse-half"
				}
				if gotDouble != double || gotHalf != (cap == "half") {
					t.Fatal("wrong data-plane policy")
				}
				opts.Transfer.DoubleBuffer = false
				opts.Transfer.ReverseCap = "third"
				if opts != base {
					t.Fatal("ablation changed budget, timeouts, grant or credit window")
				}
			}
		}
	}
	for _, invalid := range []TransferConfig{{Mode: "control", DoubleBuffer: true}, {Mode: "demo", ReverseCap: "third"}, {Mode: "stream", ReverseCap: "open"}} {
		if err := (&StartOptions{Transfer: invalid}).configureTransfer(ProfileSchemeALocal, "fixed"); err == nil {
			t.Fatal("ambiguous policy accepted")
		}
	}
}
