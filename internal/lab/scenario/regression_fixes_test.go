package scenario

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/lab/events"
	"dvpn-sim/internal/runtimeview"
)

func TestSpendRefundedCreditsMultiUserAndLabConservationSSE(t *testing.T) {
	m, id := reviewRun(t, ProfileSchemeALocal)
	state := filepath.Join(m.runDir.EscrowDir, "escrow-state.json")
	svc, err := escrow.OpenService(state, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ks, err := blindvoucher.GenerateIssuerKeySet(defaultVoucherDen, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterKeySet(ks); err != nil {
		t.Fatal(err)
	}
	// Seed Alice's independent refund account directly AND Bob's future account.
	if _, err := svc.Deposit("alice-refund", defaultVoucherDen*3); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Deposit("bob", defaultVoucherDen*2); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(escrow.HTTPHandlerWithConfig(svc, escrow.HTTPConfig{
		AdminAuthToken: "test-admin-tok",
	}))
	defer srv.Close()

	m.mu.Lock()
	m.runState = runtimeview.ProcessRunning
	m.escrowURL = srv.URL
	m.escrowAdminToken = "test-admin-tok"
	m.mu.Unlock()

	_, labCh, unsubLab := m.Bus().Subscribe(events.ScopeFilterFor(runtimeview.ScopeLab), 0)
	defer unsubLab()

	ctx := context.Background()

	// 1. Alice has 0 on primary account -> buying from "buyer" fails cleanly.
	if _, err := m.ClientBuyVouchersFrom(ctx, id, "alice-primary-0", 1, "buyer"); !errors.Is(err, escrow.ErrInsufficientBalance) {
		t.Fatalf("expected ErrInsufficientBalance on empty primary account, got %v", err)
	}

	// 2. Alice spends her independent refund account ("alice-refund") to buy 2 blind vouchers!
	res, err := m.ClientBuyVouchersFrom(ctx, id, "alice-refund-buy-1", 2, "refund")
	if err != nil {
		t.Fatalf("buying from refund account failed: %v", err)
	}
	if res["source"] != "refund" || res["buyer_address"] != "alice-refund" {
		t.Fatalf("unexpected refund buy response: %+v", res)
	}
	if got := svc.AccountBalance("alice-refund"); got != defaultVoucherDen {
		t.Fatalf("alice-refund balance want %d, got %d", defaultVoucherDen, got)
	}

	// Verify Bug #7 fix: Lab Console SSE received conservation_updated without leaking user identity!
	gotLabUpdate := false
	deadline := time.After(time.Second)
	for !gotLabUpdate {
		select {
		case ev := <-labCh:
			if ev.Payload["action"] == "conservation_updated" {
				if _, leaked := ev.Payload["buyer_address"]; leaked {
					t.Fatalf("Lab SSE leaked buyer_address: %+v", ev.Payload)
				}
				gotLabUpdate = true
			}
		case <-deadline:
			t.Fatal("Lab Console SSE did not receive conservation_updated after client voucher purchase")
		}
	}

	// 3. Create a second local demo user "Bob" and verify wallet isolation.
	bob, err := m.ClientCreateUser(ctx, id, "Bob")
	if err != nil {
		t.Fatalf("ClientCreateUser(Bob) failed: %v", err)
	}
	if bob.ID != "bob" || bob.Account != "bob" || bob.RefundDest != "bob-refund" {
		t.Fatalf("unexpected Bob user record: %+v", bob)
	}
	bobView := m.ClientStateView(ctx)
	bobWallet := bobView["wallet"].(runtimeview.WalletSummary)
	if bobWallet.Account != "bob" || bobWallet.Balance != defaultVoucherDen*2 || bobWallet.AvailableVouchers != 0 {
		t.Fatalf("unexpected Bob initial wallet: %+v", bobWallet)
	}
	if _, err := m.ClientBuyVouchersFrom(ctx, id, "bob-buy-1", 2, "buyer"); err != nil {
		t.Fatalf("Bob voucher purchase failed: %v", err)
	}
	bobWallet2 := m.ClientStateView(ctx)["wallet"].(runtimeview.WalletSummary)
	if bobWallet2.AvailableVouchers != 2 || bobWallet2.Balance != 0 {
		t.Fatalf("unexpected Bob post-buy wallet: %+v", bobWallet2)
	}

	// 4. Switch back to Alice and verify her wallet is completely isolated from Bob's.
	if _, err := m.ClientSelectUser(ctx, id, "alice"); err != nil {
		t.Fatalf("ClientSelectUser(alice) failed: %v", err)
	}
	aliceWallet := m.ClientStateView(ctx)["wallet"].(runtimeview.WalletSummary)
	if aliceWallet.Account != "alice" || aliceWallet.AvailableVouchers != 2 || aliceWallet.RefundBalance != defaultVoucherDen {
		t.Fatalf("unexpected Alice restored wallet: %+v", aliceWallet)
	}

	// 5. Verify LabStatusView exposes public accounts list WITHOUT refund destinations.
	labView := m.LabStatusView(ctx)
	rawLab, _ := json.Marshal(labView)
	if strings.Contains(string(rawLab), "alice-refund") || strings.Contains(string(rawLab), "bob-refund") {
		t.Fatalf("LabStatusView leaked private refund destination: %s", string(rawLab))
	}
}

func TestHighCapacityTierAndSelectableTargets(t *testing.T) {
	// Default demo configuration remains 100% backward compatible.
	def := StartOptions{}
	if err := def.configureTransfer(ProfileSchemeAEVMLocal, "fixed"); err != nil {
		t.Fatal(err)
	}
	if def.Transfer.PricePerByte != 3 || def.Transfer.Denomination != 60000 || def.Transfer.Grant != 9600 || def.SeedAlice != 600000 {
		t.Fatalf("default demo config drifted: %+v", def)
	}

	// High-capacity interactive demo tier: 1 CR (1,000,000 uCR) per voucher at 1 uCR/B -> ~1 MB/voucher.
	hi := StartOptions{
		Transfer: TransferConfig{
			Mode:         "demo",
			Denomination: 1000000,
			PricePerByte: 1,
			Grant:        960000,
			Vouchers:     10,
		},
	}
	if err := hi.configureTransfer(ProfileSchemeAEVMLocal, "fixed"); err != nil {
		t.Fatalf("high-capacity tier rejected: %v", err)
	}
	if hi.SeedAlice != 10000000 || hi.Transfer.effectivePrice() != 1 || hi.Transfer.Grant != 960000 {
		t.Fatalf("unexpected high-capacity normalized config: %+v", hi)
	}

	// Selectable local target HTTP endpoints work cleanly via probeTargetHTTP.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/site/echo":
			_, _ = w.Write([]byte("echo:" + r.URL.Query().Get("msg")))
		default:
			_, _ = w.Write([]byte(`{"service":"dvpn-exit-privacy-api"}`))
		}
	}))
	defer ts.Close()

	rEcho, err := probeTargetHTTP(ts.URL+"/site/echo?msg=hello-onion", "echo", 2*time.Second)
	if err != nil || !rEcho.OK || !strings.Contains(rEcho.ResponseText, "hello-onion") {
		t.Fatalf("probeTargetHTTP echo failed: resp=%+v err=%v", rEcho, err)
	}
	rAPI, err := probeTargetHTTP(ts.URL+"/site/api", "api", 2*time.Second)
	if err != nil || !rAPI.OK || !strings.Contains(rAPI.ResponseText, "dvpn-exit-privacy-api") {
		t.Fatalf("probeTargetHTTP api failed: resp=%+v err=%v", rAPI, err)
	}

	// Balanced interactive tier (0.10 CR / voucher = 100 KB at 1 uCR/B).
	bal := StartOptions{
		Transfer: TransferConfig{
			Mode:         "demo",
			Denomination: 100000,
			PricePerByte: 1,
			Grant:        96000,
			Vouchers:     10,
		},
		AutoSettle: true,
	}
	if err := bal.configureTransfer(ProfileSchemeAEVMLocal, "fixed"); err != nil {
		t.Fatalf("balanced tier rejected: %v", err)
	}
	if bal.SeedAlice != 1000000 || bal.Transfer.Grant != 96000 || !bal.AutoSettle {
		t.Fatalf("unexpected balanced tier config: %+v", bal)
	}
}

func TestTransientReadBookFailurePreservesStaleGrantBook(t *testing.T) {
	m, _ := reviewRun(t, ProfileSchemeAEVMLocal)
	m.mu.Lock()
	m.runState = runtimeview.ProcessRunning
	// Seed previously verified grant-book figures (simulating an active session
	// whose Anvil RPC transiently fails or hits a block-tick race).
	m.cachedWalletRPC = walletRPCState{
		hasGrantBook:          true,
		currentLocked:         420000,
		refundedGrantsCount:   2,
		refundedAmount:        120000,
		refundableGrantsCount: 5,
		refundableAmount:      300000,
	}
	m.mu.Unlock()

	// readBook fails because evmInfo is nil; wallet summary MUST preserve STALE values!
	w := m.refreshWalletSummary(context.Background())
	if w.GrantBalanceStatus != "STALE" || w.CurrentLocked != 420000 || w.RefundableAmount != 300000 || w.RefundedAmount != 120000 {
		t.Fatalf("Bug #6 regression: transient readBook failure wiped grant book: %+v", w)
	}
}

func TestDestStateViewIsolationAndCounts(t *testing.T) {
	m, _ := reviewRun(t, ProfileSchemeAEVMLocal)
	m.mu.Lock()
	m.runState = runtimeview.ProcessRunning
	m.ports["http_target"] = 18981
	m.cachedInbox = []DeliveredMessage{
		{
			ID:             "msg-1",
			To:             "bob",
			FromLabel:      "Alice (默认用户)",
			Body:           "你好 Bob，这是三跳密文消息",
			ObservedRemote: "10.97.0.2:41234",
			ReceivedAt:     "2026-12-23 11:00:00 UTC",
			SizeBytes:      32,
		},
		{
			ID:             "msg-2",
			To:             "public",
			FromLabel:      "Alice (默认用户)",
			Body:           "公共公告测试",
			ObservedRemote: "10.97.0.2:41235",
			ReceivedAt:     "2026-12-23 11:00:05 UTC",
			SizeBytes:      18,
		},
	}
	m.mu.Unlock()

	ctx := context.Background()
	destView := m.DestStateView(ctx)
	counts, ok := destView["recipient_counts"].(map[string]int)
	if !ok || counts["bob"] != 1 || counts["public"] != 1 || counts["alice"] != 0 {
		t.Fatalf("unexpected dest recipient_counts: %+v", destView["recipient_counts"])
	}
	rawDest, err := json.Marshal(destView)
	if err != nil {
		t.Fatal(err)
	}
	// Dest view MUST NEVER expose buyer EVM account, refund address, or private keys.
	for _, forbidden := range []string{anvilAliceAddr, anvilRefundAddr, anvilAliceKeyHex, "wallet"} {
		if strings.Contains(strings.ToLower(string(rawDest)), strings.ToLower(forbidden)) {
			t.Fatalf("DestStateView leaked client/wallet field %q: %s", forbidden, string(rawDest))
		}
	}

	// ClientStateView exposes inbox_counts so Alice sees Bob's delivery count immediately.
	cliView := m.ClientStateView(ctx)
	cliCounts, ok := cliView["inbox_counts"].(map[string]int)
	if !ok || cliCounts["bob"] != 1 || cliCounts["public"] != 1 {
		t.Fatalf("unexpected client inbox_counts: %+v", cliView["inbox_counts"])
	}
}

func TestTargetTLS13HTTPSProbeAndNegotiation(t *testing.T) {
	caPath, leafCert, err := generateTargetTLS(t.TempDir())
	if err != nil {
		t.Fatalf("generateTargetTLS: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{leafCert},
	})
	mux := http.NewServeMux()
	mux.HandleFunc("/site/echo", func(w http.ResponseWriter, r *http.Request) {
		enc, info := formatTLSState(r.TLS)
		if !enc {
			http.Error(w, "expected TLS", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte("ok:" + info + ":" + r.URL.Query().Get("msg")))
	})
	srv := &http.Server{Handler: mux}
	defer srv.Close()
	go func() { _ = srv.Serve(tlsLn) }()

	resp, err := probeTargetHTTPWithCA("https://"+ln.Addr().String()+"/site/echo?msg=tls13-ok", "echo", caPath, 3*time.Second)
	if err != nil {
		t.Fatalf("probeTargetHTTPWithCA TLS 1.3 failed: %v", err)
	}
	if !resp.OK || !resp.Encrypted || !strings.Contains(resp.TLSInfo, "TLS 1.3") || !strings.Contains(resp.ResponseText, "tls13-ok") {
		t.Fatalf("unexpected TLS 1.3 probe result: %+v", resp)
	}

	// Verify PayExitForward demo transfer config normalizes cleanly to 6 minVouchers & 12 default vouchers.
	opts := StartOptions{
		Transfer: TransferConfig{
			Mode:           "demo",
			PayExitForward: true,
			Denomination:   100000,
			PricePerByte:   1,
			Grant:          96000,
		},
	}
	if err := opts.configureTransfer(ProfileSchemeAEVMLocal, "fixed"); err != nil {
		t.Fatalf("configureTransfer PayExitForward: %v", err)
	}
	if opts.Transfer.minVouchers() != 6 || opts.Transfer.Vouchers != 12 || opts.SeedAlice != 1200000 || opts.GrantTTLSec != 86400 {
		t.Fatalf("unexpected PayExitForward config: %+v seed=%d ttl=%d", opts.Transfer, opts.SeedAlice, opts.GrantTTLSec)
	}
}
