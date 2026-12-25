package onioncircuit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/market"
	"dvpn-sim/internal/onionmeter"
	"dvpn-sim/internal/privroute"
	"dvpn-sim/internal/qosroute"
	"dvpn-sim/internal/threshold"
	"dvpn-sim/internal/torpath"
)

// ---------------------------------------------------------------------------
// Shared test fixtures & socket/recovery helpers for C7
// ---------------------------------------------------------------------------

type exitDeliveredMsg struct {
	cid CircID
	msg []byte
}

type failoverRelayEnv struct {
	label        string
	as           string
	tier         string
	price        uint64
	operator     escrow.EVMAddress
	opKey        *escrow.EVMKey
	xPub         []byte
	xPriv        []byte
	rcptPub      ed25519.PublicKey
	rcptPriv     ed25519.PrivateKey
	node         *RelayNode
	walPath      string
	exitQ        chan exitDeliveredMsg
	healthAddr   netip.AddrPort
	healthCancel context.CancelFunc
	healthDone   chan struct{}
	engine       *market.PricingEngine
	nonce        uint64
	dropHook     atomic.Pointer[func(label string, cmd byte, raw []byte) bool]
	killOnce     sync.Once
}

func (r *failoverRelayEnv) xPubHex() string {
	return hex.EncodeToString(r.xPub)
}

func (r *failoverRelayEnv) nodePub32() [32]byte {
	var out [32]byte
	copy(out[:], r.rcptPub)
	return out
}

func (r *failoverRelayEnv) xPub32() [32]byte {
	var out [32]byte
	copy(out[:], r.xPub)
	return out
}

func (r *failoverRelayEnv) setDropHook(fn func(label string, cmd byte, raw []byte) bool) {
	if fn == nil {
		r.dropHook.Store(nil)
		return
	}
	r.dropHook.Store(&fn)
}

func (r *failoverRelayEnv) kill() {
	r.killOnce.Do(func() {
		if r.healthCancel != nil {
			r.healthCancel()
		}
		if r.healthDone != nil {
			<-r.healthDone
		}
		if r.node != nil {
			_ = r.node.Close()
		}
	})
}

type connTracker struct {
	mu      sync.Mutex
	opened  int
	closed  int
	onWrite func(addr string, raw []byte) bool // optional: return true to drop outgoing client frame
}

type trackedFrameConn struct {
	FrameConn
	addr    string
	tracker *connTracker
	once    sync.Once
}

func (c *trackedFrameConn) WriteFrame(raw []byte) error {
	if c.tracker != nil && c.tracker.onWrite != nil && c.tracker.onWrite(c.addr, raw) {
		return nil // simulated silent client->entry UDP loss
	}
	return c.FrameConn.WriteFrame(raw)
}

func (c *trackedFrameConn) SetReadDeadline(t time.Time) error {
	if dl, ok := c.FrameConn.(readDeadliner); ok {
		return dl.SetReadDeadline(t)
	}
	return nil
}

func (c *trackedFrameConn) Close() error {
	c.once.Do(func() {
		c.tracker.mu.Lock()
		c.tracker.closed++
		c.tracker.mu.Unlock()
	})
	return c.FrameConn.Close()
}

func (t *connTracker) dial(ctx context.Context, addr string) (FrameConn, error) {
	fc, err := defaultDialUDPFrame(ctx, addr)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	t.opened++
	t.mu.Unlock()
	return &trackedFrameConn{FrameConn: fc, addr: addr, tracker: t}, nil
}

func (t *connTracker) counts() (opened, closed int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.opened, t.closed
}

type localMultiRelayFixture struct {
	mu        sync.RWMutex
	clock     *testMarketClock
	dkg       *threshold.DKGResult
	signer    *privroute.LocalCommitteeSigner
	svc       *escrow.Service
	redeemer  *escrow.LocalRedeemer
	backend   *market.LocalMarketBackend
	adminAddr escrow.EVMAddress
	relays    []*failoverRelayEnv
	byXPub    map[string]*failoverRelayEnv
	byNodePub map[[32]byte]*failoverRelayEnv
	dirInput  market.DirectoryInput
	dir       *privroute.RelayDirectory
	epoch     uint64
	ks        *blindvoucher.IssuerKeySet
}

func setupLocalMultiRelayFixture(
	t *testing.T,
	prices []uint64,
	tiers []string,
	denom uint64,
	grantTTL time.Duration,
	quoteTTL time.Duration,
) *localMultiRelayFixture {
	t.Helper()
	if len(prices) != len(tiers) || len(prices) < 6 {
		t.Fatalf("need >= 6 matching prices/tiers, got %d/%d", len(prices), len(tiers))
	}

	baseNow := time.Now().UTC().Truncate(time.Second)
	clk := newTestMarketClock(baseNow)
	suite := threshold.NewSuite()
	d, err := threshold.RunDKG(suite, threshold.NumNodes, threshold.DefaultThreshold)
	if err != nil {
		t.Fatalf("RunDKG: %v", err)
	}
	sh0, _ := threshold.NewASShareFromDKG(d, 0)
	sh1, _ := threshold.NewASShareFromDKG(d, 1)
	signer := &privroute.LocalCommitteeSigner{
		Suite:  suite,
		PubDKG: d.PublicView(),
		Shares: []*threshold.ASShare{sh0, sh1},
	}

	svc, err := escrow.OpenService(filepath.Join(t.TempDir(), "escrow.json"), 60*time.Second)
	if err != nil {
		t.Fatalf("OpenService: %v", err)
	}
	ks, err := blindvoucher.GenerateIssuerKeySet(denom, baseNow.Add(-time.Minute), baseNow.Add(2*time.Hour))
	if err != nil {
		t.Fatalf("GenerateIssuerKeySet: %v", err)
	}
	if err := svc.RegisterKeySet(ks); err != nil {
		t.Fatalf("RegisterKeySet: %v", err)
	}
	redeemer := &escrow.LocalRedeemer{Svc: svc}

	adminAddr := testEVMAddr(0x01)
	mb, err := market.OpenLocalMarketBackend(filepath.Join(t.TempDir(), "market.json"), adminAddr, 1000, market.Options{NowFn: clk.Now})
	if err != nil {
		t.Fatalf("OpenLocalMarketBackend: %v", err)
	}
	t.Cleanup(func() { _ = mb.Close() })

	const epoch = uint64(1)
	fx := &localMultiRelayFixture{
		clock:     clk,
		dkg:       d,
		signer:    signer,
		svc:       svc,
		redeemer:  redeemer,
		backend:   mb,
		adminAddr: adminAddr,
		relays:    make([]*failoverRelayEnv, len(prices)),
		byXPub:    make(map[string]*failoverRelayEnv, len(prices)),
		byNodePub: make(map[[32]byte]*failoverRelayEnv, len(prices)),
		dirInput: market.DirectoryInput{
			Epoch:     epoch,
			Endpoints: make(map[[32]byte]market.Endpoint, len(prices)),
			Quotes:    make(map[[32]byte]market.SignedServiceQuote, len(prices)),
		},
		epoch: epoch,
		ks:    ks,
	}

	walDir := t.TempDir()
	peerEngines := make(map[[32]byte]*market.PricingEngine, len(prices))
	for i := range prices {
		xPub, xPriv := genX25519Key(t)
		rPub, rPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		eq := make(chan exitDeliveredMsg, 32)
		lbl := fmt.Sprintf("relay-%d", i)
		rn, err := NewRelayNode(lbl, "127.0.0.1:0", xPriv, d.PublicView(), func(cid CircID, payload []byte) {
			eq <- exitDeliveredMsg{cid: cid, msg: append([]byte(nil), payload...)}
		})
		if err != nil {
			t.Fatalf("NewRelayNode %s: %v", lbl, err)
		}

		// Dedicated loopback UDP health server.
		hConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			_ = rn.Close()
			t.Fatalf("ListenUDP health %s: %v", lbl, err)
		}
		hCtx, hCancel := context.WithCancel(context.Background())
		hDone := make(chan struct{})
		go func(c *net.UDPConn) {
			defer close(hDone)
			_ = qosroute.ServeHealth(hCtx, c, func() (uint64, float64) {
				return 100_000_000, 0.1
			})
		}(hConn)

		opAddr := testEVMAddr(byte(0x20 + i))
		asName := fmt.Sprintf("AS%d", i+1)
		var nodePub, xPub32 [32]byte
		copy(nodePub[:], rPub)
		copy(xPub32[:], xPub)

		opView := mb.AsAccount(opAddr)
		reg := market.RelayRegistration{
			NodePub:      nodePub,
			X25519Pub:    xPub32,
			ASIDHash:     market.ASIDHash(asName),
			Tier:         tiers[i],
			VirtualStake: 3000,
			MaxPaths:     16,
			MaxBytes:     60000,
		}
		if err := opView.RegisterRelay(context.Background(), reg); err != nil {
			t.Fatalf("RegisterRelay %s: %v", lbl, err)
		}
		if err := opView.SetRelayOnline(context.Background(), nodePub, true); err != nil {
			t.Fatalf("SetRelayOnline %s: %v", lbl, err)
		}

		pol := market.DefaultPricingPolicy(tiers[i], prices[i])
		eng, err := market.NewPricingEngine(pol, clk.Now)
		if err != nil {
			t.Fatalf("NewPricingEngine %s: %v", lbl, err)
		}
		walPath := filepath.Join(walDir, fmt.Sprintf("%s.wal.jsonl", lbl))

		env := &failoverRelayEnv{
			label:        lbl,
			as:           asName,
			tier:         tiers[i],
			price:        prices[i],
			operator:     opAddr,
			xPub:         xPub,
			xPriv:        xPriv,
			rcptPub:      rPub,
			rcptPriv:     rPriv,
			node:         rn,
			walPath:      walPath,
			exitQ:        eq,
			healthAddr:   hConn.LocalAddr().(*net.UDPAddr).AddrPort(),
			healthCancel: hCancel,
			healthDone:   hDone,
			engine:       eng,
		}
		t.Cleanup(env.kill)

		fx.relays[i] = env
		fx.byXPub[env.xPubHex()] = env
		fx.byNodePub[nodePub] = env
		fx.dirInput.Endpoints[xPub32] = market.Endpoint{Addr: rn.Addr(), AS: asName}
		peerEngines[nodePub] = eng

		fx.publishQuoteTTL(t, i, prices[i], quoteTTL)
	}

	if err := mb.Refresh(context.Background(), fx.dirInput); err != nil {
		t.Fatalf("market Refresh: %v", err)
	}
	descs := mb.ExportDirectoryDescriptors(clk.Now())
	dir, _, err := privroute.SignRelayDirectory(
		context.Background(), suite, d.PublicView(), epoch, descs, nil,
		clk.Now(), 30*time.Minute, signer,
	)
	if err != nil {
		t.Fatalf("SignRelayDirectory: %v", err)
	}
	fx.dir = dir

	for _, env := range fx.relays {
		validator, err := NewMarketOrderValidator(MarketOrderValidatorConfig{
			SelfPub:     env.rcptPub,
			SelfEngine:  env.engine,
			PeerEngines: peerEngines,
			OfferLookup: mb,
		})
		if err != nil {
			t.Fatalf("NewMarketOrderValidator %s: %v", env.label, err)
		}
		env.node.mu.Lock()
		env.node.Meter = &MeterConfig{
			ReceiptPriv:          env.rcptPriv,
			Directory:            dir,
			RequireEscrowBacked:  true,
			EscrowPub:            svc.EscrowPub(),
			EscrowRedeemer:       redeemer,
			PricePerByte:         env.price,
			MaxBytes:             60000,
			GrantTTL:             grantTTL,
			WindowBytes:          24000,
			AckIntervalBytes:     1200,
			ReceiptWALPath:       env.walPath,
			ReceiptBatchSize:     1,
			ReceiptFlushInterval: 10 * time.Millisecond,
			ValidateVoucherOrder: validator.Validate,
			NowFn:                clk.Now,
		}
		relayRef := env
		env.node.WireDropHook = func(label string, cmd byte, raw []byte) bool {
			if fn := relayRef.dropHook.Load(); fn != nil && *fn != nil {
				return (*fn)(label, cmd, raw)
			}
			return false
		}
		env.node.mu.Unlock()
		env.node.InitReceiptWAL()
	}

	return fx
}

func (fx *localMultiRelayFixture) publishQuoteTTL(t *testing.T, idx int, newPrice uint64, ttl time.Duration) market.VerifiedOffer {
	t.Helper()
	rf := fx.relays[idx]
	now := fx.clock.Now()
	rf.nonce++
	q := market.ServiceQuote{
		Format:        market.ServiceQuoteFormat,
		Epoch:         fx.epoch,
		NodePub:       rf.rcptPub,
		OperatorAddr:  rf.operator.Hex(),
		Tier:          rf.tier,
		PricePerByte:  newPrice,
		MinGrantBytes: 1200,
		MaxBytes:      60000,
		MaxPaths:      16,
		ValidFrom:     now.Add(-time.Minute).Unix(),
		ValidUntil:    now.Add(ttl).Unix(),
		Nonce:         rf.nonce,
	}
	signed, err := market.SignServiceQuote(q, rf.rcptPriv)
	if err != nil {
		t.Fatalf("SignServiceQuote %s: %v", rf.label, err)
	}
	opView := fx.backend.AsAccount(rf.operator)
	if err := opView.UpdateQuote(context.Background(), signed); err != nil {
		t.Fatalf("UpdateQuote %s: %v", rf.label, err)
	}
	rec, err := fx.backend.GetRelay(context.Background(), rf.nodePub32())
	if err != nil {
		t.Fatalf("GetRelay %s: %v", rf.label, err)
	}
	vo, err := market.VerifyOffer(signed, market.VerifyOptions{
		Epoch:  fx.epoch,
		NowFn:  fx.clock.Now,
		Record: &rec,
	}, 1000)
	if err != nil {
		t.Fatalf("VerifyOffer %s: %v", rf.label, err)
	}
	if err := rf.engine.Activate(vo); err != nil {
		t.Fatalf("Activate %s: %v", rf.label, err)
	}
	fx.mu.Lock()
	fx.dirInput.Quotes[rf.nodePub32()] = signed
	fx.mu.Unlock()
	return vo
}

func (fx *localMultiRelayFixture) lookupQuote(nodePub [32]byte) (market.SignedServiceQuote, bool) {
	fx.mu.RLock()
	defer fx.mu.RUnlock()
	q, ok := fx.dirInput.Quotes[nodePub]
	return q, ok
}

func (fx *localMultiRelayFixture) currentDir() *privroute.RelayDirectory {
	fx.mu.RLock()
	defer fx.mu.RUnlock()
	return fx.dir
}

func (fx *localMultiRelayFixture) walPaths() []string {
	out := make([]string, len(fx.relays))
	for i, r := range fx.relays {
		out[i] = r.walPath
	}
	return out
}

func (fx *localMultiRelayFixture) mintWallet(t *testing.T, acct string, count int) (*blindvoucher.Wallet, string) {
	t.Helper()
	denom := fx.ks.Public.Denomination
	if _, err := fx.svc.Deposit(acct, denom*uint64(count)); err != nil {
		t.Fatalf("Deposit: %v", err)
	}
	entries := mintWalletEntries(t, fx.svc, acct, &fx.ks.Public, count, fx.clock.Now())
	w := &blindvoucher.Wallet{
		EscrowPub: fx.svc.EscrowPub(),
		Entries:   entries,
	}
	wPath := filepath.Join(t.TempDir(), "wallet.json")
	if err := blindvoucher.SaveWalletJSON(wPath, w); err != nil {
		t.Fatalf("SaveWalletJSON: %v", err)
	}
	return w, wPath
}

func (fx *localMultiRelayFixture) assignDisjointTierPool(
	t *testing.T,
	poolSize int,
	ticketTTL time.Duration,
	metrics map[string]torpath.RelayMetrics,
	within func([3]torpath.RelayInfo) bool,
) ([]*privroute.ClientRouteBundle, privroute.RoutePoolBundle) {
	t.Helper()
	suite := threshold.NewSuite()
	cPub, cPriv := genX25519Key(t)
	now := fx.clock.Now()
	dir := fx.currentDir()
	pools, _, err := privroute.AssignPrivateRoutePool(
		context.Background(), suite, fx.dkg.PublicView(), dir,
		[][]byte{cPub}, [32]byte{41, 42, 43},
		torpath.MultiObjectiveConstraints{
			SelectionConstraints: torpath.SelectionConstraints{MinStake: 1000, ReuseCap: 8},
			Strategy:             torpath.LowLatency,
			Metrics:              metrics,
			PayExitForward:       true,
			WithinBudget:         within,
		},
		poolSize, privroute.DisjointStrict, now, ticketTTL, fx.signer,
	)
	if err != nil {
		t.Fatalf("AssignPrivateRoutePool: %v", err)
	}
	if len(pools) != 1 || len(pools[0].Envelopes) != poolSize {
		t.Fatalf("expected %d envelopes, got %+v", poolSize, pools)
	}
	bundles := make([]*privroute.ClientRouteBundle, poolSize)
	for slot := 0; slot < poolSize; slot++ {
		b, err := privroute.OpenRouteForSlot(cPriv, pools[0].Envelopes[slot], suite, fx.dkg.PublicView(), dir, now, slot)
		if err != nil {
			t.Fatalf("OpenRouteForSlot(%d): %v", slot, err)
		}
		bundles[slot] = b
	}
	return bundles, pools[0]
}

func waitRelayWALTotal(t *testing.T, walPath string, wantCount int, wantTotalBytes uint64, timeout time.Duration) []*onionmeter.LinkReceipt {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last []*onionmeter.LinkReceipt
	for time.Now().Before(deadline) {
		rs, err := RecoverReceiptsFromWALs([]string{walPath})
		if err == nil {
			last = rs
			var total uint64
			for _, r := range rs {
				total += r.CumBytes
			}
			if len(rs) >= wantCount && total >= wantTotalBytes {
				return rs
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	var gotBytes uint64
	for _, r := range last {
		gotBytes += r.CumBytes
	}
	t.Fatalf("timeout waiting for WAL %s: got %d receipts (%d bytes), want >= %d receipts (>= %d bytes)",
		walPath, len(last), gotBytes, wantCount, wantTotalBytes)
	return nil
}

func assertPublicStatusZeroSecrets(t *testing.T, status ManagedCircuitStatus, funded []*ClientFundedGrant, bundles ...*privroute.ClientRouteBundle) {
	t.Helper()
	raw, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("marshal PublicStatus: %v", err)
	}
	s := strings.ToLower(string(raw))
	sRaw := string(raw)
	for i, fg := range funded {
		if fg == nil || len(fg.RedeemPriv) == 0 {
			continue
		}
		privHex := strings.ToLower(hex.EncodeToString(fg.RedeemPriv))
		seedHex := strings.ToLower(hex.EncodeToString(fg.RedeemPriv[:32]))
		privB64 := base64.StdEncoding.EncodeToString(fg.RedeemPriv)
		if strings.Contains(s, privHex) || strings.Contains(s, seedHex) || strings.Contains(sRaw, privB64) {
			t.Fatalf("PublicStatus leaked RedeemPriv material for grant[%d]!", i)
		}
	}
	for bi, b := range bundles {
		if b == nil {
			continue
		}
		for hi, tk := range b.Tickets {
			if tk == nil || len(tk.Token) == 0 {
				continue
			}
			tokHex := strings.ToLower(hex.EncodeToString(tk.Token))
			tokB64 := base64.StdEncoding.EncodeToString(tk.Token)
			if strings.Contains(s, tokHex) || strings.Contains(sRaw, tokB64) {
				t.Fatalf("PublicStatus leaked raw HopTicket.Token for bundle[%d] hop[%d]!", bi, hi)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Test 1 (P0): HardFault BeginDrain synchronously fences writes & renewals
// BEFORE backup Dial starts, preserves grants/receipts, WaitRetired works
// without closing ManagedCircuit.
// ---------------------------------------------------------------------------

func TestManagedCircuitHardFaultStopsWritesBeforeDial(t *testing.T) {
	const denom = uint64(60_000)
	prices := []uint64{2, 3, 5, 2, 4, 6}
	tiers := []string{
		market.TierBasic, market.TierStandard, market.TierHighAssurance,
		market.TierBasic, market.TierStandard, market.TierHighAssurance,
	}
	fx := setupLocalMultiRelayFixture(t, prices, tiers, denom, 3*time.Minute, 15*time.Minute)

	metrics := map[string]torpath.RelayMetrics{
		fx.relays[0].xPubHex(): {RTTMs: 10, Reputation: 95},
		fx.relays[1].xPubHex(): {RTTMs: 12, Reputation: 95},
		fx.relays[2].xPubHex(): {RTTMs: 14, Reputation: 95},
		fx.relays[3].xPubHex(): {RTTMs: 50, Reputation: 90},
		fx.relays[4].xPubHex(): {RTTMs: 52, Reputation: 90},
		fx.relays[5].xPubHex(): {RTTMs: 54, Reputation: 90},
	}
	tierOrder := func(p [3]torpath.RelayInfo) bool {
		return p[0].Tier == market.TierBasic && p[1].Tier == market.TierStandard && p[2].Tier == market.TierHighAssurance
	}
	bundles, _ := fx.assignDisjointTierPool(t, 2, 15*time.Minute, metrics, tierOrder)
	primaryBundle, backupBundle := bundles[0], bundles[1]

	wallet, walletPath := fx.mintWallet(t, "alice-drain", 14)
	tracker := &connTracker{}

	var (
		oldHandleRef   atomic.Pointer[managedCircuitHandle]
		blockedSendErr = make(chan error, 1)
		beforeDialHit  atomic.Bool
		beforeDialErrs = make(chan error, 4)
		primaryEntry   = fx.byXPub[hex.EncodeToString(primaryBundle.Hops[0].Pub)]
		spareForRenew  = wallet.Entries[13] // held aside for renewal rejection probe
	)

	cfg := ManagedCircuitConfig{
		PubDKG:         fx.dkg.PublicView(),
		Directory:      fx.currentDir,
		Market:         fx.backend,
		OfferLookup:    fx.backend,
		QuoteLookup:    fx.lookupQuote,
		MinStake:       1000,
		Wallet:         wallet,
		WalletPath:     walletPath,
		JournalDir:     t.TempDir(),
		GrantRecoverer: fx.redeemer,
		BudgetSpec: market.BudgetSpec{
			VoucherDenomination: denom,
			PayExitForward:      true,
			CellSize:            DefaultCellSize,
			ClientMaxBytes:      12000,
		},
		BaseMeterConfig: MeterConfig{
			RequireEscrowBacked:  true,
			EscrowPub:            fx.svc.EscrowPub(),
			PayExitForward:       true,
			SyncRoundCap:         true,
			MaxBytes:             12000,
			GrantTTL:             3 * time.Minute,
			WindowBytes:          2400, // exactly 2 cells -> 3rd cell blocks when ACKs paused
			AckIntervalBytes:     1200,
			ControlRetryInterval: 20 * time.Millisecond,
			ControlMaxRetries:    10,
		},
		FailoverPolicy: qosroute.DefaultPolicy(),
		DrainTimeout:   2 * time.Second,
		DialFrame:      tracker.dial,
		NowFn:          fx.clock.Now,
		OnBeforeDial: func(route qosroute.Route) {
			oldH := oldHandleRef.Load()
			if oldH == nil {
				return // initial primary dial
			}
			beforeDialHit.Store(true)

			// 1. Blocked SendPacket MUST already have unblocked synchronously during BeginDrain!
			select {
			case serr := <-blockedSendErr:
				if !errors.Is(serr, ErrCircuitDraining) {
					beforeDialErrs <- fmt.Errorf("blocked SendPacket err=%v, want ErrCircuitDraining", serr)
				}
			case <-time.After(500 * time.Millisecond):
				beforeDialErrs <- errors.New("blocked SendPacket did NOT unblock before backup Dial started")
			}

			// 2. Subsequent SendPacket on old handle MUST immediately fail with ErrCircuitDraining.
			if err := oldH.sendPacket([]byte("late-write")); !errors.Is(err, ErrCircuitDraining) {
				beforeDialErrs <- fmt.Errorf("late oldH.sendPacket err=%v, want ErrCircuitDraining", err)
			}

			// 3. Subsequent renewal on old handle MUST immediately fail with ErrCircuitDraining.
			if _, err := oldH.renewLinkGrant(1, onionmeter.DirectionForward, spareForRenew); !errors.Is(err, ErrCircuitDraining) {
				beforeDialErrs <- fmt.Errorf("late oldH.renewLinkGrant err=%v, want ErrCircuitDraining", err)
			}

			// Allow final ACKs to flush during CloseAndPreserve.
			primaryEntry.setDropHook(nil)
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	mc, err := NewManagedCircuit(ctx, cfg, primaryBundle, []*privroute.ClientRouteBundle{backupBundle})
	if err != nil {
		t.Fatalf("NewManagedCircuit: %v", err)
	}
	defer func() { _ = mc.Close() }()

	oldID := mc.ActiveCircuitID()
	oldH := mc.activeHandle()
	if oldH == nil {
		t.Fatal("missing initial active handle")
	}

	// Send 1 frame + 1 reverse frame first so primary has real dual-signed receipts before blocking.
	primaryExit := fx.byXPub[hex.EncodeToString(primaryBundle.Hops[2].Pub)]
	if err := mc.SendPacket([]byte("prime-0")); err != nil {
		t.Fatalf("prime SendPacket: %v", err)
	}
	var pExitCID CircID
	select {
	case msg := <-primaryExit.exitQ:
		pExitCID = msg.cid
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for prime-0 at primary exit")
	}
	if err := primaryExit.node.SendReverse(pExitCID, []byte("prime-rev"), DefaultCellSize); err != nil {
		t.Fatalf("prime SendReverse: %v", err)
	}
	if _, err := mc.RecvPacket(ctx); err != nil {
		t.Fatalf("prime RecvPacket: %v", err)
	}
	// Wait for Link-0 FORWARD ack to archive on client before pausing ACKs.
	waitDeadline := time.Now().Add(2 * time.Second)
	for len(oldH.cc.Receipts()) == 0 && time.Now().Before(waitDeadline) {
		time.Sleep(15 * time.Millisecond)
	}

	// Now drop CmdMeterAck on Entry so 2 frames saturate WindowBytes=2400 and frame #3 blocks inside SendPacket.
	primaryEntry.setDropHook(func(_ string, cmd byte, _ []byte) bool {
		return cmd == CmdMeterAck
	})
	if err := mc.SendPacket([]byte("fill-1")); err != nil {
		t.Fatalf("fill-1 SendPacket: %v", err)
	}
	if err := mc.SendPacket([]byte("fill-2")); err != nil {
		t.Fatalf("fill-2 SendPacket: %v", err)
	}

	oldHandleRef.Store(oldH)
	sendEntered := make(chan struct{})
	go func() {
		close(sendEntered)
		blockedSendErr <- mc.SendPacket([]byte("blocked-3"))
	}()
	<-sendEntered
	// Wait briefly until goroutine enters WaitReserveWithProbe on saturated credit window.
	time.Sleep(40 * time.Millisecond)
	select {
	case unexpected := <-blockedSendErr:
		t.Fatalf("expected frame #3 to block on saturated credit window, but got early err=%v", unexpected)
	default:
	}

	// Trigger HardFault failover.
	faultNode := hex.EncodeToString(primaryBundle.Hops[1].Pub)
	ev, err := mc.Step(ctx, qosroute.Observation{
		CircuitID:    oldID,
		Disconnected: true,
		FaultNode:    faultNode,
	})
	if err != nil {
		t.Fatalf("Step(HardFault): %v", err)
	}
	if ev == nil || ev.Reason != qosroute.HardFault || ev.OldCircuitID != oldID || ev.NewCircuitID == "" || ev.NewCircuitID == oldID {
		t.Fatalf("unexpected FailoverEvent: %+v", ev)
	}
	if !beforeDialHit.Load() {
		t.Fatal("OnBeforeDial hook was not invoked for backup dial")
	}
	close(beforeDialErrs)
	for berr := range beforeDialErrs {
		t.Fatalf("BeginDrain pre-dial invariant failed: %v", berr)
	}

	// WaitRetired MUST complete for oldID WITHOUT closing ManagedCircuit!
	if err := mc.WaitRetired(ctx, oldID); err != nil {
		t.Fatalf("WaitRetired(%s): %v", oldID, err)
	}

	// ManagedCircuit MUST still be alive and forwarding on the backup circuit!
	backupExit := fx.byXPub[hex.EncodeToString(backupBundle.Hops[2].Pub)]
	if err := mc.SendPacket([]byte("backup-alive")); err != nil {
		t.Fatalf("SendPacket on active backup after WaitRetired: %v", err)
	}
	var bExitCID CircID
	select {
	case msg := <-backupExit.exitQ:
		if string(msg.msg) != "backup-alive" {
			t.Fatalf("backup exit got %q, want backup-alive", string(msg.msg))
		}
		bExitCID = msg.cid
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for backup-alive at backup exit")
	}

	// Deterministic BeginDrain isolation check (before CloseAndPreserve runs):
	// BeginDrain MUST cancel sendCtx and fence writes/renewals WITHOUT canceling
	// cc.ctx or tearing down RecvPacket()!
	backupH := mc.activeHandle()
	if backupH == nil {
		t.Fatal("missing active backup handle")
	}
	backupH.BeginDrain()
	if backupH.cc.sendOpCtx().Err() == nil {
		t.Fatal("BeginDrain did not cancel sendOpCtx")
	}
	if err := backupH.cc.ctx.Err(); err != nil {
		t.Fatalf("BeginDrain unexpectedly canceled cc.ctx: %v", err)
	}
	if err := backupH.sendPacket([]byte("post-drain-write")); !errors.Is(err, ErrCircuitDraining) {
		t.Fatalf("post-BeginDrain sendPacket err=%v, want ErrCircuitDraining", err)
	}
	if _, err := backupH.renewLinkGrant(1, onionmeter.DirectionForward, spareForRenew); !errors.Is(err, ErrCircuitDraining) {
		t.Fatalf("post-BeginDrain renewLinkGrant err=%v, want ErrCircuitDraining", err)
	}
	if err := backupExit.node.SendReverse(bExitCID, []byte("still-recv-after-drain"), DefaultCellSize); err != nil {
		t.Fatalf("SendReverse after BeginDrain: %v", err)
	}
	pkt, err := mc.RecvPacket(ctx)
	if err != nil {
		t.Fatalf("RecvPacket after BeginDrain failed: %v", err)
	}
	if string(pkt.Payload) != "still-recv-after-drain" {
		t.Fatalf("RecvPacket after BeginDrain got %q, want still-recv-after-drain", string(pkt.Payload))
	}

	// Old circuit funded grants & client receipts MUST be preserved alongside new circuit's!
	funded := mc.PrivateFundedGrants()
	if len(funded) != 12 {
		t.Fatalf("PrivateFundedGrants len=%d, want 12 (6 primary + 6 backup)", len(funded))
	}
	if len(oldH.receiptsSnapshot()) == 0 {
		t.Fatal("expected old circuit receipts to be preserved")
	}

	if err := mc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	opened, closed := tracker.counts()
	if opened != closed || opened != 2 {
		t.Fatalf("socket count mismatch: opened=%d closed=%d (want 2/2)", opened, closed)
	}
}

// ---------------------------------------------------------------------------
// Test 2 (P0 R3-05): Partial-funding recovery on voucher #3 / #4 failures,
// transient recoverer fail-closed locking, refundability, and zero socket leak.
// ---------------------------------------------------------------------------

type flakyGrantRecoverer struct {
	inner blindvoucher.GrantRecoverer
	fail  atomic.Bool
}

func (f *flakyGrantRecoverer) RecoverGrantRaw(ctx context.Context, v *blindvoucher.BlindVoucher, auth *blindvoucher.RedeemAuthorization) (string, []byte, bool, error) {
	if f.fail.Load() {
		return "", nil, false, errors.New("transient escrow recover outage")
	}
	return f.inner.RecoverGrantRaw(ctx, v, auth)
}

func TestPartialFundingRecovery(t *testing.T) {
	const denom = uint64(60_000)
	prices := []uint64{2, 3, 5, 2, 4, 6, 2, 3, 4}
	tiers := []string{
		market.TierBasic, market.TierStandard, market.TierHighAssurance,
		market.TierBasic, market.TierStandard, market.TierHighAssurance,
		market.TierBasic, market.TierStandard, market.TierHighAssurance,
	}
	fx := setupLocalMultiRelayFixture(t, prices, tiers, denom, 3*time.Minute, 15*time.Minute)

	// Build 3 pairwise-disjoint 3-hop bundles directly via 3 separate pool slots
	// (Primary: R0-R1-R2, Backup1: R3-R4-R5, Backup2: R6-R7-R8).
	tierOrder := func(p [3]torpath.RelayInfo) bool {
		return p[0].Tier == market.TierBasic && p[1].Tier == market.TierStandard && p[2].Tier == market.TierHighAssurance
	}
	primaryBundles, _ := fx.assignDisjointTierPool(t, 1, 15*time.Minute, map[string]torpath.RelayMetrics{
		fx.relays[0].xPubHex(): {RTTMs: 5, Reputation: 99},
		fx.relays[1].xPubHex(): {RTTMs: 5, Reputation: 99},
		fx.relays[2].xPubHex(): {RTTMs: 5, Reputation: 99},
		fx.relays[3].xPubHex(): {RTTMs: 80, Reputation: 80},
		fx.relays[4].xPubHex(): {RTTMs: 80, Reputation: 80},
		fx.relays[5].xPubHex(): {RTTMs: 80, Reputation: 80},
		fx.relays[6].xPubHex(): {RTTMs: 90, Reputation: 80},
		fx.relays[7].xPubHex(): {RTTMs: 90, Reputation: 80},
		fx.relays[8].xPubHex(): {RTTMs: 90, Reputation: 80},
	}, tierOrder)
	backup1Bundles, _ := fx.assignDisjointTierPool(t, 1, 15*time.Minute, map[string]torpath.RelayMetrics{
		fx.relays[0].xPubHex(): {RTTMs: 80, Reputation: 80},
		fx.relays[1].xPubHex(): {RTTMs: 80, Reputation: 80},
		fx.relays[2].xPubHex(): {RTTMs: 80, Reputation: 80},
		fx.relays[3].xPubHex(): {RTTMs: 5, Reputation: 99},
		fx.relays[4].xPubHex(): {RTTMs: 5, Reputation: 99},
		fx.relays[5].xPubHex(): {RTTMs: 5, Reputation: 99},
		fx.relays[6].xPubHex(): {RTTMs: 90, Reputation: 80},
		fx.relays[7].xPubHex(): {RTTMs: 90, Reputation: 80},
		fx.relays[8].xPubHex(): {RTTMs: 90, Reputation: 80},
	}, tierOrder)
	backup2Bundles, _ := fx.assignDisjointTierPool(t, 1, 15*time.Minute, map[string]torpath.RelayMetrics{
		fx.relays[0].xPubHex(): {RTTMs: 80, Reputation: 80},
		fx.relays[1].xPubHex(): {RTTMs: 80, Reputation: 80},
		fx.relays[2].xPubHex(): {RTTMs: 80, Reputation: 80},
		fx.relays[3].xPubHex(): {RTTMs: 90, Reputation: 80},
		fx.relays[4].xPubHex(): {RTTMs: 90, Reputation: 80},
		fx.relays[5].xPubHex(): {RTTMs: 90, Reputation: 80},
		fx.relays[6].xPubHex(): {RTTMs: 5, Reputation: 99},
		fx.relays[7].xPubHex(): {RTTMs: 5, Reputation: 99},
		fx.relays[8].xPubHex(): {RTTMs: 5, Reputation: 99},
	}, tierOrder)
	primaryBundle, backup1Bundle, backup2Bundle := primaryBundles[0], backup1Bundles[0], backup2Bundles[0]

	// --- Subcase A: Failure at voucher #3 (dropped before Escrow) -> #1..#2 preserved
	//     with RedeemPriv, #3..#6 reconciled UNSPENT and reused by Backup2! ---
	// Exactly 14 vouchers: 6 (Primary) + 2 (Backup1 partial #1..#2) + 6 (Backup2) = 14!
	// If voucher #3..#6 were NOT reconciled & unlocked, Backup2 would fail with ErrVoucherPoolExhausted!
	walletA, walletPathA := fx.mintWallet(t, "alice-partial-a", 14)
	b1EntryAddr := backup1Bundle.Hops[0].Addr
	var b1VoucherFunds atomic.Int32
	trackerA := &connTracker{
		onWrite: func(addr string, raw []byte) bool {
			if addr == b1EntryAddr && len(raw) > 0 && raw[0] == CmdVoucherFund {
				// Allow vouchers #1 and #2 to reach Entry/Escrow; drop voucher #3+ before Escrow!
				return b1VoucherFunds.Add(1) >= 3
			}
			return false
		},
	}
	budgetA := NewBudgetTracker(14 * denom)
	b1Entry := fx.byXPub[hex.EncodeToString(backup1Bundle.Hops[0].Pub)]

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	mcA, err := NewManagedCircuit(ctx, ManagedCircuitConfig{
		PubDKG:         fx.dkg.PublicView(),
		Directory:      fx.currentDir,
		Market:         fx.backend,
		OfferLookup:    fx.backend,
		QuoteLookup:    fx.lookupQuote,
		MinStake:       1000,
		Wallet:         walletA,
		WalletPath:     walletPathA,
		JournalDir:     t.TempDir(),
		GrantRecoverer: fx.redeemer,
		BudgetTracker:  budgetA,
		BudgetSpec: market.BudgetSpec{
			VoucherDenomination: denom,
			PayExitForward:      true,
			CellSize:            DefaultCellSize,
			ClientMaxBytes:      12000,
		},
		BaseMeterConfig: MeterConfig{
			RequireEscrowBacked:  true,
			EscrowPub:            fx.svc.EscrowPub(),
			PayExitForward:       true,
			SyncRoundCap:         true,
			MaxBytes:             12000,
			GrantTTL:             3 * time.Minute,
			WindowBytes:          24000,
			AckIntervalBytes:     1200,
			ControlRetryInterval: 15 * time.Millisecond,
			ControlMaxRetries:    3,
		},
		FailoverPolicy: qosroute.DefaultPolicy(),
		DrainTimeout:   2 * time.Second,
		DialFrame:      trackerA.dial,
		NowFn:          fx.clock.Now,
	}, primaryBundle, []*privroute.ClientRouteBundle{backup1Bundle, backup2Bundle})
	if err != nil {
		t.Fatalf("NewManagedCircuit Subcase A: %v", err)
	}

	oldID := mcA.ActiveCircuitID()
	ev, err := mcA.Step(ctx, qosroute.Observation{
		CircuitID:    oldID,
		Disconnected: true,
		FaultNode:    hex.EncodeToString(primaryBundle.Hops[1].Pub),
	})
	if err != nil {
		t.Fatalf("Step failover past partial Backup1 -> Backup2: %v", err)
	}
	if ev == nil || ev.NewCircuitID == "" || ev.NewCircuitID == oldID {
		t.Fatalf("unexpected failover event: %+v", ev)
	}
	// Active route MUST be Backup2 (Hops[0] == backup2Bundle.Hops[0]).
	if mcA.ActiveRoute().Hops[0] != hex.EncodeToString(backup2Bundle.Hops[0].Pub) {
		t.Fatalf("active hop0=%s, want Backup2 hop0=%s", mcA.ActiveRoute().Hops[0], hex.EncodeToString(backup2Bundle.Hops[0].Pub))
	}
	b1Entry.setDropHook(nil)

	// Verify FailoverController retained BOTH Primary AND the partial Backup1 handle!
	retired := mcA.RetiredRecords()
	var foundPartial bool
	for _, rec := range retired {
		if strings.HasPrefix(rec.Circuit.ID(), "partial-") {
			foundPartial = true
		}
	}
	if !foundPartial {
		t.Fatalf("expected partial-funding circuit record in RetiredRecords, got %d records", len(retired))
	}

	// Verify ALL 14 funded grants (6 Primary + 2 partial Backup1 + 6 Backup2) have intact RedeemPriv!
	fundedA := mcA.PrivateFundedGrants()
	if len(fundedA) != 14 {
		t.Fatalf("Subcase A PrivateFundedGrants=%d, want 14", len(fundedA))
	}
	for _, fg := range fundedA {
		if len(fg.RedeemPriv) != ed25519.PrivateKeySize {
			t.Fatalf("grant %s missing RedeemPriv", fg.Grant.GrantHash)
		}
	}
	// BudgetTracker must show 14 confirmed, 0 reserved (voucher #3 was cleanly released and reused!).
	bStatsA := budgetA.Stats()
	if bStatsA.ConfirmedCount != 14 || bStatsA.ReservedCount != 0 || bStatsA.RemainingCredits != 0 {
		t.Fatalf("unexpected Subcase A BudgetStats: %+v", bStatsA)
	}

	if err := mcA.Close(); err != nil {
		t.Fatalf("mcA.Close: %v", err)
	}
	// Verify zero leaked sockets (Primary + failed Backup1 + Backup2 = 3 opened, 3 closed!).
	openedA, closedA := trackerA.counts()
	if openedA != 3 || closedA != 3 {
		t.Fatalf("Subcase A socket leak: opened=%d closed=%d (want 3/3)", openedA, closedA)
	}

	// --- Subcase B: Lost CmdVoucherAck on voucher #4 AFTER Escrow ALREADY redeemed it ->
	//     ReconcilePending recovers grant #4 with intact RedeemPriv! ---
	freshB1, _ := fx.assignDisjointTierPool(t, 1, 15*time.Minute, map[string]torpath.RelayMetrics{
		fx.relays[3].xPubHex(): {RTTMs: 5, Reputation: 99},
		fx.relays[4].xPubHex(): {RTTMs: 5, Reputation: 99},
		fx.relays[5].xPubHex(): {RTTMs: 5, Reputation: 99},
		fx.relays[0].xPubHex(): {RTTMs: 80, Reputation: 80},
		fx.relays[1].xPubHex(): {RTTMs: 80, Reputation: 80},
		fx.relays[2].xPubHex(): {RTTMs: 80, Reputation: 80},
		fx.relays[6].xPubHex(): {RTTMs: 90, Reputation: 80},
		fx.relays[7].xPubHex(): {RTTMs: 90, Reputation: 80},
		fx.relays[8].xPubHex(): {RTTMs: 90, Reputation: 80},
	}, tierOrder)
	freshB2, _ := fx.assignDisjointTierPool(t, 1, 15*time.Minute, map[string]torpath.RelayMetrics{
		fx.relays[6].xPubHex(): {RTTMs: 5, Reputation: 99},
		fx.relays[7].xPubHex(): {RTTMs: 5, Reputation: 99},
		fx.relays[8].xPubHex(): {RTTMs: 5, Reputation: 99},
		fx.relays[0].xPubHex(): {RTTMs: 80, Reputation: 80},
		fx.relays[1].xPubHex(): {RTTMs: 80, Reputation: 80},
		fx.relays[2].xPubHex(): {RTTMs: 80, Reputation: 80},
		fx.relays[3].xPubHex(): {RTTMs: 90, Reputation: 80},
		fx.relays[4].xPubHex(): {RTTMs: 90, Reputation: 80},
		fx.relays[5].xPubHex(): {RTTMs: 90, Reputation: 80},
	}, tierOrder)

	walletB, walletPathB := fx.mintWallet(t, "alice-partial-b", 10)
	budgetB := NewBudgetTracker(10 * denom)
	poolB, err := NewVoucherPool(walletB, walletPathB, t.TempDir(), budgetB)
	if err != nil {
		t.Fatal(err)
	}
	trackerB := &connTracker{}

	// Drop CmdVoucherAck on Backup1 Entry starting on the 4th ack (Escrow ALREADY redeemed voucher #4!).
	var ackDrops atomic.Int32
	b1Entry.setDropHook(func(_ string, cmd byte, _ []byte) bool {
		if cmd == CmdVoucherAck {
			return ackDrops.Add(1) >= 4
		}
		return false
	})

	mcB := &ManagedCircuit{
		cfg: ManagedCircuitConfig{
			PubDKG:         fx.dkg.PublicView(),
			Directory:      fx.currentDir,
			Market:         fx.backend,
			OfferLookup:    fx.backend,
			QuoteLookup:    fx.lookupQuote,
			MinStake:       1000,
			GrantRecoverer: fx.redeemer,
			BudgetSpec: market.BudgetSpec{
				VoucherDenomination: denom,
				PayExitForward:      true,
				CellSize:            DefaultCellSize,
				ClientMaxBytes:      12000,
			},
			BaseMeterConfig: MeterConfig{
				RequireEscrowBacked:  true,
				EscrowPub:            fx.svc.EscrowPub(),
				PayExitForward:       true,
				SyncRoundCap:         true,
				MaxBytes:             12000,
				GrantTTL:             3 * time.Minute,
				WindowBytes:          24000,
				AckIntervalBytes:     1200,
				ControlRetryInterval: 15 * time.Millisecond,
				ControlMaxRetries:    3,
			},
			DialFrame: trackerB.dial,
			NowFn:     fx.clock.Now,
		},
		suite:       threshold.NewSuite(),
		nowFn:       fx.clock.Now,
		vouchers:    poolB,
		budget:      budgetB,
		bundles:     make(map[string]*privroute.ClientRouteBundle),
		faultedHops: make(map[string]bool),
		fundedByGH:  make(map[string]*ClientFundedGrant),
		receipts:    make(map[string]*onionmeter.LinkReceipt),
		grantsByGH:  make(map[string]*onionmeter.LinkGrant),
		recvCh:      make(chan ManagedRecvPacket, 16),
		recvClosed:  make(chan struct{}),
	}
	routeB1, err := mcB.registerBundle(freshB1[0])
	if err != nil {
		t.Fatal(err)
	}
	partialCircB, dialErrB := mcB.Dial(ctx, routeB1)
	b1Entry.setDropHook(nil)
	if dialErrB == nil {
		t.Fatal("expected Subcase B dial to fail on dropped 4th CmdVoucherAck")
	}
	if partialCircB == nil {
		t.Fatal("expected non-nil partial handle when 4 grants were redeemed")
	}
	// All 4 grants (#1..#3 via OnFundedGrant + #4 recovered via ReconcilePending!) MUST be preserved!
	fundedB := mcB.PrivateFundedGrants()
	if len(fundedB) != 4 {
		t.Fatalf("Subcase B recovered grants=%d, want 4", len(fundedB))
	}
	// Remaining 6 vouchers (2 unused from failed dial + 4 untouched) must be cleanly available!
	if gotAvail := poolB.AvailableCount(); gotAvail != 6 {
		t.Fatalf("Subcase B available vouchers=%d, want 6", gotAvail)
	}
	if st := budgetB.Stats(); st.ConfirmedCount != 4 || st.ReservedCount != 0 {
		t.Fatalf("Subcase B BudgetStats=%+v, want confirmed=4 reserved=0", st)
	}
	openedB, closedB := trackerB.counts()
	if openedB != 1 || closedB != 1 {
		t.Fatalf("Subcase B failed dial socket leak: opened=%d closed=%d", openedB, closedB)
	}

	// --- Subcase C: Transient GrantRecoverer failure keeps pending voucher locked
	//     (Pending=true, reserved, Budget reserved) and NEVER double-allocates it! ---
	walletC, walletPathC := fx.mintWallet(t, "alice-partial-c", 8)
	budgetC := NewBudgetTracker(8 * denom)
	jDirC := t.TempDir()
	poolC, err := NewVoucherPool(walletC, walletPathC, jDirC, budgetC)
	if err != nil {
		t.Fatal(err)
	}
	flaky := &flakyGrantRecoverer{inner: fx.redeemer}
	flaky.fail.Store(true)
	b2EntryAddr := freshB2[0].Hops[0].Addr
	var b2Drops atomic.Int32
	trackerC := &connTracker{
		onWrite: func(addr string, raw []byte) bool {
			if addr == b2EntryAddr && len(raw) > 0 && raw[0] == CmdVoucherFund {
				// Allow vouchers #1 and #2; drop voucher #3+ before Escrow!
				return b2Drops.Add(1) >= 3
			}
			return false
		},
	}

	mcC := &ManagedCircuit{
		cfg: ManagedCircuitConfig{
			PubDKG:         fx.dkg.PublicView(),
			Directory:      fx.currentDir,
			Market:         fx.backend,
			OfferLookup:    fx.backend,
			QuoteLookup:    fx.lookupQuote,
			MinStake:       1000,
			GrantRecoverer: flaky,
			BudgetSpec: market.BudgetSpec{
				VoucherDenomination: denom,
				PayExitForward:      true,
				CellSize:            DefaultCellSize,
				ClientMaxBytes:      12000,
			},
			BaseMeterConfig: MeterConfig{
				RequireEscrowBacked:  true,
				EscrowPub:            fx.svc.EscrowPub(),
				PayExitForward:       true,
				SyncRoundCap:         true,
				MaxBytes:             12000,
				GrantTTL:             3 * time.Minute,
				WindowBytes:          24000,
				AckIntervalBytes:     1200,
				ControlRetryInterval: 15 * time.Millisecond,
				ControlMaxRetries:    3,
			},
			DialFrame: trackerC.dial,
			NowFn:     fx.clock.Now,
		},
		suite:       threshold.NewSuite(),
		nowFn:       fx.clock.Now,
		vouchers:    poolC,
		budget:      budgetC,
		bundles:     make(map[string]*privroute.ClientRouteBundle),
		faultedHops: make(map[string]bool),
		fundedByGH:  make(map[string]*ClientFundedGrant),
		receipts:    make(map[string]*onionmeter.LinkReceipt),
		grantsByGH:  make(map[string]*onionmeter.LinkGrant),
		recvCh:      make(chan ManagedRecvPacket, 16),
		recvClosed:  make(chan struct{}),
	}
	routeC, err := mcC.registerBundle(freshB2[0])
	if err != nil {
		t.Fatal(err)
	}
	partialCircC, dialErrC := mcC.Dial(ctx, routeC)
	if dialErrC == nil || partialCircC == nil {
		t.Fatalf("Subcase C expected partial handle + error, got handle=%v err=%v", partialCircC, dialErrC)
	}
	// Vouchers 0,1 confirmed (Spent=true); voucher 2 failed with transient recoverer -> MUST stay Pending & reserved!
	pendingNull := walletC.Entries[2].Voucher.Nullifier
	if !walletC.Entries[2].Pending || walletC.Entries[2].Spent {
		t.Fatalf("Subcase C voucher #3 expected Pending=true Spent=false, got Pending=%v Spent=%v",
			walletC.Entries[2].Pending, walletC.Entries[2].Spent)
	}
	if !poolC.IsReserved(pendingNull) {
		t.Fatal("Subcase C voucher #3 MUST stay locked in VoucherPool.reserved after transient recoverer failure")
	}
	if st := budgetC.Stats(); st.ConfirmedCount != 2 || st.ReservedCount != 1 || st.ReservedCredits != denom {
		t.Fatalf("Subcase C BudgetStats=%+v, want confirmed=2 reserved=1", st)
	}
	// Available count must be 5 (8 total - 2 spent - 1 pending = 5), and Allocate(5) MUST NEVER include voucher #3!
	if avail := poolC.AvailableCount(); avail != 5 {
		t.Fatalf("Subcase C available=%d, want 5", avail)
	}
	nextAlloc, err := poolC.Allocate("check-no-double-alloc", 5)
	if err != nil {
		t.Fatalf("Allocate(5): %v", err)
	}
	for _, we := range nextAlloc {
		if strings.EqualFold(we.Voucher.Nullifier, pendingNull) {
			t.Fatal("CRITICAL: pending voucher #3 was double-allocated!")
		}
	}
	_, _ = poolC.ReleaseUnused(ctx, "check-no-double-alloc", nextAlloc, nil, fx.redeemer)

	// Once recoverer recovers, re-reconciling the dial journal unlocks voucher #3 cleanly!
	flaky.fail.Store(false)
	jPathC := poolC.JournalPathFor("dial-1")
	jC, err := blindvoucher.OpenRedemptionJournal(jPathC)
	if err != nil {
		t.Fatalf("OpenRedemptionJournal: %v", err)
	}
	if _, err := poolC.ReleaseUnused(ctx, "dial-1", walletC.Entries[:6], jC, flaky); err != nil {
		t.Fatalf("retry ReleaseUnused after recoverer healthy: %v", err)
	}
	if walletC.Entries[2].Pending || walletC.Entries[2].Spent || poolC.IsReserved(pendingNull) {
		t.Fatalf("expected voucher #3 cleanly unlocked after recovery: pending=%v spent=%v reserved=%v",
			walletC.Entries[2].Pending, walletC.Entries[2].Spent, poolC.IsReserved(pendingNull))
	}
	if st := budgetC.Stats(); st.ConfirmedCount != 2 || st.ReservedCount != 0 {
		t.Fatalf("post-recovery BudgetStats=%+v, want confirmed=2 reserved=0", st)
	}
	openedC, closedC := trackerC.counts()
	if openedC != 1 || closedC != 1 {
		t.Fatalf("Subcase C socket leak: opened=%d closed=%d", openedC, closedC)
	}

	// --- Refund ALL partial & recovered grants from Subcases A, B, C after expiry + grace! ---
	refundNow := fx.clock.Advance(5 * time.Minute)
	allRefundable := append(append(fundedA, fundedB...), mcC.PrivateFundedGrants()...)
	var totalRefunded uint64
	for _, fg := range allRefundable {
		rPriv := ed25519.PrivateKey(fg.RedeemPriv)
		rfAuth, err := blindvoucher.SignRefundAuthorization(fg.Grant.GrantHash, "alice-refund-partial", rPriv)
		if err != nil {
			t.Fatalf("SignRefundAuthorization(%s): %v", fg.Grant.GrantHash, err)
		}
		res, err := fx.svc.ClaimGrantRefund(fg.Grant.GrantHash, rfAuth, refundNow)
		if err != nil {
			t.Fatalf("ClaimGrantRefund(%s): %v", fg.Grant.GrantHash, err)
		}
		totalRefunded += res.Amount
	}
	if wantRefunded := uint64(len(allRefundable)) * denom; totalRefunded != wantRefunded {
		t.Fatalf("total refunded=%d, want %d (%d grants * %d)", totalRefunded, wantRefunded, len(allRefundable), denom)
	}
	if cons := fx.svc.AuditConservation(); !cons.Conserved {
		t.Fatalf("conservation violated after partial funding recovery & refunds: %+v", cons)
	}
}

// ---------------------------------------------------------------------------
// Test 3 (R3-07): Pre-dial revalidation rejects stale backups on RESTRICTED,
// rotated X25519Pub, expired quote, and over-budget price hike; PublicStatus
// leaks zero RedeemPriv or raw ticket tokens.
// ---------------------------------------------------------------------------

func TestPreDialRevalidationRejectsStaleBackup(t *testing.T) {
	const denom = uint64(60_000)
	prices := []uint64{2, 3, 5, 2, 4, 6}
	tiers := []string{
		market.TierBasic, market.TierStandard, market.TierHighAssurance,
		market.TierBasic, market.TierStandard, market.TierHighAssurance,
	}
	tierOrder := func(p [3]torpath.RelayInfo) bool {
		return p[0].Tier == market.TierBasic && p[1].Tier == market.TierStandard && p[2].Tier == market.TierHighAssurance
	}

	makeMetrics := func(fx *localMultiRelayFixture) map[string]torpath.RelayMetrics {
		return map[string]torpath.RelayMetrics{
			fx.relays[0].xPubHex(): {RTTMs: 10, Reputation: 95},
			fx.relays[1].xPubHex(): {RTTMs: 12, Reputation: 95},
			fx.relays[2].xPubHex(): {RTTMs: 14, Reputation: 95},
			fx.relays[3].xPubHex(): {RTTMs: 50, Reputation: 90},
			fx.relays[4].xPubHex(): {RTTMs: 52, Reputation: 90},
			fx.relays[5].xPubHex(): {RTTMs: 54, Reputation: 90},
		}
	}

	newMC := func(t *testing.T, fx *localMultiRelayFixture, maxPathPrice uint64, quoteTTL, ticketTTL time.Duration) (*ManagedCircuit, *privroute.ClientRouteBundle, *privroute.ClientRouteBundle) {
		t.Helper()
		bundles, _ := fx.assignDisjointTierPool(t, 2, ticketTTL, makeMetrics(fx), tierOrder)
		wallet, walletPath := fx.mintWallet(t, "alice-reval", 12)
		mc, err := NewManagedCircuit(context.Background(), ManagedCircuitConfig{
			PubDKG:         fx.dkg.PublicView(),
			Directory:      fx.currentDir,
			Market:         fx.backend,
			OfferLookup:    fx.backend,
			QuoteLookup:    fx.lookupQuote,
			MinStake:       1000,
			Wallet:         wallet,
			WalletPath:     walletPath,
			JournalDir:     t.TempDir(),
			GrantRecoverer: fx.redeemer,
			BudgetSpec: market.BudgetSpec{
				VoucherDenomination: denom,
				PayExitForward:      true,
				CellSize:            DefaultCellSize,
				ClientMaxBytes:      12000,
				MaxPathPricePerByte: maxPathPrice,
			},
			BaseMeterConfig: MeterConfig{
				RequireEscrowBacked:  true,
				EscrowPub:            fx.svc.EscrowPub(),
				PayExitForward:       true,
				SyncRoundCap:         true,
				MaxBytes:             12000,
				GrantTTL:             3 * time.Minute,
				WindowBytes:          24000,
				AckIntervalBytes:     1200,
				ControlRetryInterval: 20 * time.Millisecond,
				ControlMaxRetries:    5,
			},
			FailoverPolicy: qosroute.DefaultPolicy(),
			DrainTimeout:   2 * time.Second,
			NowFn:          fx.clock.Now,
		}, bundles[0], []*privroute.ClientRouteBundle{bundles[1]})
		if err != nil {
			t.Fatalf("NewManagedCircuit: %v", err)
		}
		t.Cleanup(func() { _ = mc.Close() })
		return mc, bundles[0], bundles[1]
	}

	t.Run("restricted_hop", func(t *testing.T) {
		fx := setupLocalMultiRelayFixture(t, prices, tiers, denom, 3*time.Minute, 15*time.Minute)
		mc, primary, backup := newMC(t, fx, 30, 15*time.Minute, 15*time.Minute)

		// Verify zero-secret PublicStatus while active!
		assertPublicStatusZeroSecrets(t, mc.PublicStatus(), mc.PrivateFundedGrants(), primary, backup)

		beforeAvail := mc.VoucherPool().AvailableCount()
		beforeBudget := mc.BudgetStats()

		// Admin marks Backup Middle hop RESTRICTED after route pool was issued.
		bMid := fx.byXPub[hex.EncodeToString(backup.Hops[1].Pub)]
		if err := fx.backend.SetRelayStatus(context.Background(), bMid.nodePub32(), market.StatusRestricted, [32]byte{0xaa}); err != nil {
			t.Fatalf("SetRelayStatus RESTRICTED: %v", err)
		}

		_, err := mc.Step(context.Background(), qosroute.Observation{
			CircuitID:    mc.ActiveCircuitID(),
			Disconnected: true,
			FaultNode:    hex.EncodeToString(primary.Hops[1].Pub),
		})
		if !errors.Is(err, ErrRouteRevalidationFailed) {
			t.Fatalf("expected ErrRouteRevalidationFailed for RESTRICTED backup hop, got %v", err)
		}
		if mc.VoucherPool().AvailableCount() != beforeAvail || mc.BudgetStats() != beforeBudget {
			t.Fatalf("stale RESTRICTED backup consumed vouchers/budget: avail %d->%d budget %+v->%+v",
				beforeAvail, mc.VoucherPool().AvailableCount(), beforeBudget, mc.BudgetStats())
		}
		assertPublicStatusZeroSecrets(t, mc.PublicStatus(), mc.PrivateFundedGrants(), primary, backup)
	})

	t.Run("rotated_x25519_key", func(t *testing.T) {
		fx := setupLocalMultiRelayFixture(t, prices, tiers, denom, 3*time.Minute, 15*time.Minute)
		mc, primary, backup := newMC(t, fx, 30, 15*time.Minute, 15*time.Minute)
		beforeAvail := mc.VoucherPool().AvailableCount()

		// Operator rotates X25519 key of Backup Entry after bundle issuance.
		bEntry := fx.byXPub[hex.EncodeToString(backup.Hops[0].Pub)]
		newXPub, _ := genX25519Key(t)
		var newX32 [32]byte
		copy(newX32[:], newXPub)
		if err := fx.backend.AsAccount(bEntry.operator).RotateX25519Key(context.Background(), bEntry.nodePub32(), newX32); err != nil {
			t.Fatalf("RotateX25519Key: %v", err)
		}

		_, err := mc.Step(context.Background(), qosroute.Observation{
			CircuitID:    mc.ActiveCircuitID(),
			Disconnected: true,
			FaultNode:    hex.EncodeToString(primary.Hops[1].Pub),
		})
		if !errors.Is(err, ErrRouteRevalidationFailed) {
			t.Fatalf("expected ErrRouteRevalidationFailed for rotated X25519Pub, got %v", err)
		}
		if mc.VoucherPool().AvailableCount() != beforeAvail {
			t.Fatalf("stale rotated-key backup consumed vouchers: %d -> %d", beforeAvail, mc.VoucherPool().AvailableCount())
		}
	})

	t.Run("expired_quote_before_ticket_expiry", func(t *testing.T) {
		// Quote TTL (2m) is strictly shorter than Ticket & Directory TTL (15m/30m).
		fx := setupLocalMultiRelayFixture(t, prices, tiers, denom, 3*time.Minute, 2*time.Minute)
		mc, primary, backup := newMC(t, fx, 30, 2*time.Minute, 15*time.Minute)
		beforeAvail := mc.VoucherPool().AvailableCount()

		// Advance clock past quote expiry (2m05s), while HopTickets (15m) and Directory (30m) remain valid!
		fx.clock.Advance(2*time.Minute + 5*time.Second)

		// Direct pre-dial revalidation MUST reject with ErrRouteRevalidationFailed.
		if _, err := mc.revalidateRouteBeforeDial(context.Background(), backup, nil, fx.clock.Now()); !errors.Is(err, ErrRouteRevalidationFailed) {
			t.Fatalf("expected ErrRouteRevalidationFailed for expired quote, got %v", err)
		}
		// Failover Step MUST also refuse to dial the expired backup (either ErrNoBackup via unified Route.ExpiresAt or ErrRouteRevalidationFailed) with 0 vouchers spent!
		_, err := mc.Step(context.Background(), qosroute.Observation{
			CircuitID:    mc.ActiveCircuitID(),
			Disconnected: true,
			FaultNode:    hex.EncodeToString(primary.Hops[1].Pub),
		})
		if err == nil {
			t.Fatal("expected failover to reject backup with expired quote")
		}
		if mc.VoucherPool().AvailableCount() != beforeAvail {
			t.Fatalf("expired-quote backup consumed vouchers: %d -> %d", beforeAvail, mc.VoucherPool().AvailableCount())
		}
	})

	t.Run("price_exceeds_budget", func(t *testing.T) {
		// Primary 2/3/5 -> bidir price = 20; Backup initially 2/4/6 -> bidir price = 24 <= 26.
		fx := setupLocalMultiRelayFixture(t, prices, tiers, denom, 3*time.Minute, 15*time.Minute)
		mc, primary, backup := newMC(t, fx, 26, 15*time.Minute, 15*time.Minute)
		beforeAvail := mc.VoucherPool().AvailableCount()

		// Backup Exit (high_assurance, band [4, 12]) hikes price from 6 -> 10 -> new bidir price = 2*(2+4+10) = 32 > 26!
		fx.publishQuoteTTL(t, 5, 10, 15*time.Minute)
		if err := fx.backend.Refresh(context.Background(), fx.dirInput); err != nil {
			t.Fatalf("market Refresh: %v", err)
		}

		_, err := mc.Step(context.Background(), qosroute.Observation{
			CircuitID:    mc.ActiveCircuitID(),
			Disconnected: true,
			FaultNode:    hex.EncodeToString(primary.Hops[1].Pub),
		})
		if !errors.Is(err, ErrRouteRevalidationFailed) || !errors.Is(err, market.ErrBudget) {
			t.Fatalf("expected ErrRouteRevalidationFailed + market.ErrBudget, got %v", err)
		}
		if mc.VoucherPool().AvailableCount() != beforeAvail {
			t.Fatalf("over-budget backup consumed vouchers: %d -> %d", beforeAvail, mc.VoucherPool().AvailableCount())
		}
		assertPublicStatusZeroSecrets(t, mc.PublicStatus(), mc.PrivateFundedGrants(), primary, backup)
	})

	t.Run("min_stake_offer_lookup_only", func(t *testing.T) {
		for _, withMarket := range []bool{false, true} {
			name := "market_nil"
			if withMarket {
				name = "market_non_nil"
			}
			t.Run(name, func(t *testing.T) {
				fx := setupLocalMultiRelayFixture(t, prices, tiers, denom, 3*time.Minute, 15*time.Minute)
				bundles, _ := fx.assignDisjointTierPool(t, 2, 15*time.Minute, makeMetrics(fx), tierOrder)
				wallet, walletPath := fx.mintWallet(t, "alice-minstake-"+name, 12)

				cfg := ManagedCircuitConfig{
					PubDKG:         fx.dkg.PublicView(),
					Directory:      fx.currentDir,
					OfferLookup:    fx.backend,
					QuoteLookup:    nil, // OfferLookup-only mode
					MinStake:       3000,
					Wallet:         wallet,
					WalletPath:     walletPath,
					JournalDir:     t.TempDir(),
					GrantRecoverer: fx.redeemer,
					BudgetSpec: market.BudgetSpec{
						VoucherDenomination: denom,
						PayExitForward:      true,
						CellSize:            DefaultCellSize,
						ClientMaxBytes:      12000,
						MaxPathPricePerByte: 30,
					},
					BaseMeterConfig: MeterConfig{
						RequireEscrowBacked:  true,
						EscrowPub:            fx.svc.EscrowPub(),
						PayExitForward:       true,
						SyncRoundCap:         true,
						MaxBytes:             12000,
						GrantTTL:             3 * time.Minute,
						WindowBytes:          24000,
						AckIntervalBytes:     1200,
						ControlRetryInterval: 20 * time.Millisecond,
						ControlMaxRetries:    5,
					},
					FailoverPolicy: qosroute.DefaultPolicy(),
					DrainTimeout:   2 * time.Second,
					NowFn:          fx.clock.Now,
				}
				if withMarket {
					cfg.Market = fx.backend
				}

				mc, err := NewManagedCircuit(context.Background(), cfg, bundles[0], []*privroute.ClientRouteBundle{bundles[1]})
				if err != nil {
					t.Fatalf("NewManagedCircuit (MinStake=3000): %v", err)
				}
				t.Cleanup(func() { _ = mc.Close() })

				beforeAvail := mc.VoucherPool().AvailableCount()
				beforeBudget := mc.BudgetStats()

				// Raise MinStake above relay VirtualStake (3000) to enforce rejection
				// in both OfferLookup-only branches before dialing or touching vouchers.
				mc.cfg.MinStake = 4000

				if _, err := mc.revalidateRouteBeforeDial(context.Background(), bundles[1], nil, fx.clock.Now()); !errors.Is(err, ErrRouteRevalidationFailed) {
					t.Fatalf("expected ErrRouteRevalidationFailed for VirtualStake < MinStake (%s), got %v", name, err)
				}
				_, err = mc.Step(context.Background(), qosroute.Observation{
					CircuitID:    mc.ActiveCircuitID(),
					Disconnected: true,
					FaultNode:    hex.EncodeToString(bundles[0].Hops[1].Pub),
				})
				if !errors.Is(err, ErrRouteRevalidationFailed) {
					t.Fatalf("expected failover Step ErrRouteRevalidationFailed (%s), got %v", name, err)
				}
				if mc.VoucherPool().AvailableCount() != beforeAvail || mc.BudgetStats() != beforeBudget {
					t.Fatalf("under-staked backup consumed vouchers/budget (%s): avail %d->%d budget %+v->%+v",
						name, beforeAvail, mc.VoucherPool().AvailableCount(), beforeBudget, mc.BudgetStats())
				}
			})
		}
	})
}

// ---------------------------------------------------------------------------
// Test 4 (P0 R3-06): Real 6-relay local Escrow failover after relay death,
// WAL recovery (incl. killed relay + torn tail + conflict detection), dual
// settlement, replay idempotency, zero payout for unconfirmed post-kill cells.
// ---------------------------------------------------------------------------

func TestRetiredCircuitSettlementAfterRelayDeath(t *testing.T) {
	const denom = uint64(60_000)
	prices := []uint64{2, 3, 5, 2, 4, 6}
	tiers := []string{
		market.TierBasic, market.TierStandard, market.TierHighAssurance,
		market.TierBasic, market.TierStandard, market.TierHighAssurance,
	}
	fx := setupLocalMultiRelayFixture(t, prices, tiers, denom, 3*time.Minute, 15*time.Minute)

	metrics := map[string]torpath.RelayMetrics{
		fx.relays[0].xPubHex(): {RTTMs: 10, Reputation: 95},
		fx.relays[1].xPubHex(): {RTTMs: 12, Reputation: 95},
		fx.relays[2].xPubHex(): {RTTMs: 14, Reputation: 95},
		fx.relays[3].xPubHex(): {RTTMs: 50, Reputation: 90},
		fx.relays[4].xPubHex(): {RTTMs: 52, Reputation: 90},
		fx.relays[5].xPubHex(): {RTTMs: 54, Reputation: 90},
	}
	tierOrder := func(p [3]torpath.RelayInfo) bool {
		return p[0].Tier == market.TierBasic && p[1].Tier == market.TierStandard && p[2].Tier == market.TierHighAssurance
	}
	bundles, poolRes := fx.assignDisjointTierPool(t, 2, 15*time.Minute, metrics, tierOrder)
	if len(poolRes.OverlapCount) != 2 || poolRes.OverlapCount[0] != 0 || poolRes.OverlapCount[1] != 0 {
		t.Fatalf("expected disjoint OverlapCount [0 0], got %v", poolRes.OverlapCount)
	}
	primaryBundle, backupBundle := bundles[0], bundles[1]
	pEntry := fx.byXPub[hex.EncodeToString(primaryBundle.Hops[0].Pub)]
	pMid := fx.byXPub[hex.EncodeToString(primaryBundle.Hops[1].Pub)]
	pExit := fx.byXPub[hex.EncodeToString(primaryBundle.Hops[2].Pub)]
	bEntry := fx.byXPub[hex.EncodeToString(backupBundle.Hops[0].Pub)]
	bMid := fx.byXPub[hex.EncodeToString(backupBundle.Hops[1].Pub)]
	bExit := fx.byXPub[hex.EncodeToString(backupBundle.Hops[2].Pub)]

	wallet, walletPath := fx.mintWallet(t, "alice-death", 12)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	mc, err := NewManagedCircuit(ctx, ManagedCircuitConfig{
		PubDKG:         fx.dkg.PublicView(),
		Directory:      fx.currentDir,
		Market:         fx.backend,
		OfferLookup:    fx.backend,
		QuoteLookup:    fx.lookupQuote,
		MinStake:       1000,
		Wallet:         wallet,
		WalletPath:     walletPath,
		JournalDir:     t.TempDir(),
		GrantRecoverer: fx.redeemer,
		BudgetSpec: market.BudgetSpec{
			VoucherDenomination: denom,
			PayExitForward:      true,
			CellSize:            DefaultCellSize,
			ClientMaxBytes:      12000,
		},
		BaseMeterConfig: MeterConfig{
			RequireEscrowBacked:  true,
			EscrowPub:            fx.svc.EscrowPub(),
			PayExitForward:       true,
			SyncRoundCap:         true,
			MaxBytes:             12000,
			GrantTTL:             3 * time.Minute,
			WindowBytes:          24000,
			AckIntervalBytes:     1200,
			ControlRetryInterval: 20 * time.Millisecond,
			ControlMaxRetries:    10,
		},
		FailoverPolicy: qosroute.DefaultPolicy(),
		DrainTimeout:   2 * time.Second,
		NowFn:          fx.clock.Now,
	}, primaryBundle, []*privroute.ClientRouteBundle{backupBundle})
	if err != nil {
		t.Fatalf("NewManagedCircuit: %v", err)
	}

	// Transfer 2 forward (2400B) + 1 reverse (1200B) on Primary.
	var pExitCID CircID
	for i := 0; i < 2; i++ {
		if err := mc.SendPacket([]byte(fmt.Sprintf("primary-fwd-%d", i))); err != nil {
			t.Fatalf("primary SendPacket %d: %v", i, err)
		}
		select {
		case msg := <-pExit.exitQ:
			pExitCID = msg.cid
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout waiting for primary-fwd-%d at exit", i)
		}
	}
	if err := pExit.node.SendReverse(pExitCID, []byte("primary-rev-0"), DefaultCellSize); err != nil {
		t.Fatalf("primary SendReverse: %v", err)
	}
	if _, err := mc.RecvPacket(ctx); err != nil {
		t.Fatalf("primary RecvPacket: %v", err)
	}
	for _, r := range []*failoverRelayEnv{pEntry, pMid, pExit} {
		waitRelayWALTotal(t, r.walPath, 2, 3600, 3*time.Second)
	}

	// Abruptly kill active Primary Middle relay mid-transfer!
	pMid.kill()

	// Append a simulated torn partial JSON tail to killed relay's WAL to verify R3-06 torn-tail repair!
	if f, oerr := os.OpenFile(pMid.walPath, os.O_APPEND|os.O_WRONLY, 0o600); oerr == nil {
		_, _ = f.WriteString(`{"format":"dvpn-sim/p4-link-receipt/v2","torn_tail":`)
		_ = f.Close()
	}

	// Send 1 post-kill forward frame on dead Primary circuit -> MUST earn 0 extra credits!
	_ = mc.SendPacket([]byte("post-kill-unconfirmed"))
	time.Sleep(60 * time.Millisecond)

	// Failover to Backup and await Primary retirement without closing ManagedCircuit.
	oldCID := mc.ActiveCircuitID()
	ev, err := mc.Step(ctx, qosroute.Observation{
		CircuitID:    oldCID,
		Disconnected: true,
		FaultNode:    pMid.xPubHex(),
	})
	if err != nil {
		t.Fatalf("Step failover after relay death: %v", err)
	}
	if ev == nil || ev.Reason != qosroute.HardFault || ev.OldCircuitID != oldCID || ev.NewCircuitID == oldCID {
		t.Fatalf("unexpected failover event: %+v", ev)
	}
	if err := mc.WaitRetired(ctx, oldCID); err != nil {
		t.Fatalf("WaitRetired: %v", err)
	}

	// Transfer 2 forward (2400B) + 1 reverse (1200B) on Backup.
	var bExitCID CircID
	for i := 0; i < 2; i++ {
		if err := mc.SendPacket([]byte(fmt.Sprintf("backup-fwd-%d", i))); err != nil {
			t.Fatalf("backup SendPacket %d: %v", i, err)
		}
		select {
		case msg := <-bExit.exitQ:
			bExitCID = msg.cid
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout waiting for backup-fwd-%d at exit", i)
		}
	}
	if err := bExit.node.SendReverse(bExitCID, []byte("backup-rev-0"), DefaultCellSize); err != nil {
		t.Fatalf("backup SendReverse: %v", err)
	}
	if _, err := mc.RecvPacket(ctx); err != nil {
		t.Fatalf("backup RecvPacket: %v", err)
	}
	for _, r := range []*failoverRelayEnv{bEntry, bMid, bExit} {
		waitRelayWALTotal(t, r.walPath, 2, 3600, 3*time.Second)
	}
	if err := mc.Close(); err != nil {
		t.Fatalf("mc.Close: %v", err)
	}

	// Recover all dual-signed receipts from all 6 relay WALs (including killed relay with torn tail!).
	recovered, err := RecoverReceiptsFromWALs(fx.walPaths())
	if err != nil {
		t.Fatalf("RecoverReceiptsFromWALs: %v", err)
	}
	if len(recovered) != 12 {
		t.Fatalf("recovered receipts=%d, want 12 (6 primary + 6 backup)", len(recovered))
	}

	// Verify RecoverReceiptsFromWALs rejects conflicting dual-signed receipts at equal Seq!
	// Craft a real dual-signed conflict for Link 1 FORWARD (pEntry -> pMid) at same Seq with different CumBytes.
	for _, r := range recovered {
		if bytes.Equal(r.SenderPub, pEntry.rcptPub) && bytes.Equal(r.ReceiverPub, pMid.rcptPub) {
			conflict := r.Clone()
			conflict.CumBytes = r.CumBytes - 1200
			if conflict.CumBytes == 0 {
				conflict.CumBytes = 1200
			}
			if err := conflict.SignReceiver(pMid.rcptPriv); err != nil {
				t.Fatal(err)
			}
			if err := conflict.CountersignSender(pEntry.rcptPriv); err != nil {
				t.Fatal(err)
			}
			if _, cerr := RecoverReceiptsFromWALs(nil, r, conflict); !errors.Is(cerr, ErrReceiptConflict) {
				t.Fatalf("expected ErrReceiptConflict on conflicting equal-seq receipts, got %v", cerr)
			}
			break
		}
	}

	// Settle all 12 receipts independently, then replay all 12 asserting DeltaAmount == 0!
	settleNow := fx.clock.Now()
	for _, r := range recovered {
		res, err := fx.svc.SettleReceipt(r, settleNow)
		if err != nil {
			t.Fatalf("SettleReceipt(%s): %v", r.LinkKey(), err)
		}
		if res.Idempotent || res.DeltaAmount == 0 {
			t.Fatalf("first SettleReceipt expected positive payout, got %+v", res)
		}
	}
	for _, r := range recovered {
		rep, err := fx.svc.SettleReceipt(r, settleNow)
		if err != nil {
			t.Fatalf("replay SettleReceipt(%s): %v", r.LinkKey(), err)
		}
		if !rep.Idempotent || rep.DeltaAmount != 0 {
			t.Fatalf("replay expected Idempotent=true DeltaAmount=0, got %+v", rep)
		}
	}

	// Exact per-relay payouts (unconfirmed post-kill cell earned 0!).
	wantBals := map[*failoverRelayEnv]uint64{
		pEntry: 7200,
		pMid:   10800,
		pExit:  18000,
		bEntry: 7200,
		bMid:   14400,
		bExit:  21600,
	}
	for env, want := range wantBals {
		if got := fx.svc.RelayBalance(env.rcptPub); got != want {
			t.Fatalf("relay %s (price=%d) balance=%d, want %d", env.label, env.price, got, want)
		}
	}

	// Claim all 12 grant refunds after expiry + grace and verify global conservation!
	refundNow := fx.clock.Advance(5 * time.Minute)
	for _, fg := range mc.PrivateFundedGrants() {
		rfAuth, err := blindvoucher.SignRefundAuthorization(fg.Grant.GrantHash, "alice-death-refund", ed25519.PrivateKey(fg.RedeemPriv))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fx.svc.ClaimGrantRefund(fg.Grant.GrantHash, rfAuth, refundNow); err != nil {
			t.Fatalf("ClaimGrantRefund(%s): %v", fg.Grant.GrantHash, err)
		}
	}
	cons := fx.svc.AuditConservation()
	if !cons.Conserved || cons.RelayBalanceTotal != 79200 || cons.AccountsTotal != 640800 || cons.GrantLockedTotal != 0 {
		t.Fatalf("unexpected local conservation: %+v", cons)
	}
}

// ---------------------------------------------------------------------------
// Test 5 (C7 HARD GATE — EXECUTION_PLAN.md §2.3 #5):
// Shared real Anvil running untouched DVPNVoucherTreasury.sol + DVPNRelayMarket.sol
// + 6 real UDP relays (prices 2/3/5/2/4/6) + 6-voucher PayExitForward + low-price
// rejection without nullifier burn + active relay kill + Monitor failover +
// dual-circuit WAL settlement + replay idempotency + time-warp refunds +
// full on-chain conservation audit!
// ---------------------------------------------------------------------------

func findFoundryBinary(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	candidates := []string{
		filepath.Join("/opt/homebrew/bin", name),
		filepath.Join("/usr/local/bin", name),
	}
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates, filepath.Join(home, ".foundry", "bin", name))
	}
	for _, cand := range candidates {
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
			return cand
		}
	}
	return ""
}

func startSharedAnvilNoTimestamp(t *testing.T) string {
	t.Helper()
	anvilBin := findFoundryBinary("anvil")
	if anvilBin == "" {
		t.Skip("anvil binary unavailable")
	}
	// Shared local Anvil: NO --silent (so we parse OS-assigned port from stdout),
	// NO --timestamp (so block.timestamp tracks time.Now().UTC()), --accounts 0.
	cmd := exec.Command(anvilBin, "--host", "127.0.0.1", "--port", "0", "--chain-id", "31337", "--accounts", "0")
	cmd.Dir = t.TempDir()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("anvil stdout pipe: %v", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start anvil: %v", err)
	}
	drained := make(chan struct{})
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-drained
		_ = cmd.Wait()
	})
	ready := make(chan string, 1)
	go func() {
		defer close(drained)
		defer close(ready)
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			line := sc.Text()
			if addr, ok := strings.CutPrefix(line, "Listening on 127.0.0.1:"); ok {
				ready <- "http://127.0.0.1:" + strings.TrimSpace(addr)
				for sc.Scan() {
					// Drain stdout without printing or buffering.
				}
				return
			}
		}
	}()

	var rpcURL string
	select {
	case rpcURL = <-ready:
		if rpcURL == "" {
			t.Fatalf("anvil exited before listening: %s", stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("anvil startup timeout: %s", stderr.String())
	}

	// Readiness poll with Proxy: nil.
	cli := escrow.NewEVMClient(rpcURL, 1)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		pctx, pcancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		cid, cerr := cli.ChainID(pctx)
		pcancel()
		if cerr == nil && cid.Uint64() == 31337 {
			return rpcURL
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("anvil RPC readiness timeout on %s", rpcURL)
	return ""
}

func anvilDirectRPCCall(t *testing.T, rpcURL, method string, params ...any) json.RawMessage {
	t.Helper()
	if params == nil {
		params = []any{}
	}
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{Proxy: nil},
	}
	defer hc.CloseIdleConnections()
	resp, err := hc.Post(rpcURL, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("anvil RPC %s: %v", method, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read anvil RPC %s: %v", method, err)
	}
	var out struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode anvil RPC %s (%s): %v", method, string(raw), err)
	}
	if out.Error != nil {
		t.Fatalf("anvil RPC %s error %d: %s", method, out.Error.Code, out.Error.Message)
	}
	return out.Result
}

func anvilNewFundedKey(t *testing.T, rpcURL string) (*escrow.EVMKey, string) {
	t.Helper()
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	keyHex := hex.EncodeToString(raw[:])
	k, err := escrow.ParseEVMPrivateKeyHex(keyHex)
	if err != nil {
		t.Fatal(err)
	}
	// Fund 10,000 ETH so gas never runs out.
	anvilDirectRPCCall(t, rpcURL, "anvil_setBalance", k.AddressHex(), "0x21e19e0c9bab2400000")
	return k, keyHex
}

func anvilWarpTime(t *testing.T, rpcURL string, seconds uint64) {
	t.Helper()
	anvilDirectRPCCall(t, rpcURL, "evm_increaseTime", seconds)
	anvilDirectRPCCall(t, rpcURL, "evm_mine")
}

func compileDualContractsToTempDir(t *testing.T) (treasuryBytecodeHex string, marketBytecode []byte) {
	t.Helper()
	forgeBin := findFoundryBinary("forge")
	if forgeBin == "" {
		t.Skip("forge binary unavailable")
	}
	tmpRoot := t.TempDir()
	outDir := filepath.Join(tmpRoot, "out")
	cacheDir := filepath.Join(tmpRoot, "cache")

	cmd := exec.CommandContext(t.Context(), forgeBin, "build", "--root", "../../contracts", "--skip", "test", "script")
	cmd.Env = append(os.Environ(), "FOUNDRY_OUT="+outDir, "FOUNDRY_CACHE_PATH="+cacheDir)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("forge build failed: %v\n%s", err, string(output))
	}

	readArtifact := func(rel string) string {
		raw, err := os.ReadFile(filepath.Join(outDir, rel))
		if err != nil {
			t.Fatalf("read artifact %s: %v", rel, err)
		}
		var art struct {
			Bytecode struct {
				Object string `json:"object"`
			} `json:"bytecode"`
		}
		if err := json.Unmarshal(raw, &art); err != nil || strings.TrimSpace(art.Bytecode.Object) == "" {
			t.Fatalf("decode bytecode %s: %v", rel, err)
		}
		return art.Bytecode.Object
	}

	treasuryBytecodeHex = readArtifact(filepath.Join("DVPNVoucherTreasury.sol", "DVPNVoucherTreasury.json"))
	marketHex := readArtifact(filepath.Join("DVPNRelayMarket.sol", "DVPNRelayMarket.json"))
	var err error
	marketBytecode, err = hex.DecodeString(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(marketHex), "0x"), "0X"))
	if err != nil || len(marketBytecode) == 0 {
		t.Fatalf("decode DVPNRelayMarket bytecode: %v", err)
	}
	return treasuryBytecodeHex, marketBytecode
}

func deployMarketContractOnChain(
	ctx context.Context,
	cli *escrow.EVMClient,
	deployer *escrow.EVMKey,
	creationBytecode []byte,
	adminAddr escrow.EVMAddress,
	minStake uint64,
) (escrow.EVMAddress, error) {
	var w0, w1 [32]byte
	copy(w0[12:], adminAddr[:])
	binary.BigEndian.PutUint64(w1[24:], minStake)
	initData := make([]byte, 0, len(creationBytecode)+64)
	initData = append(initData, creationBytecode...)
	initData = append(initData, w0[:]...)
	initData = append(initData, w1[:]...)

	rcpt, err := cli.SendTx(ctx, deployer, nil, initData)
	if err != nil {
		return escrow.EVMAddress{}, err
	}
	addr, _, err := escrow.ParseCanonicalEVMAddress(rcpt.ContractAddress)
	return addr, err
}

func mintEVMBatchVouchers(
	t *testing.T,
	ctx context.Context,
	be *escrow.EVMTreasuryBackend,
	buyerKey *escrow.EVMKey,
	ks *blindvoucher.IssuerKeySet,
	count int,
	now time.Time,
) []*blindvoucher.WalletEntry {
	t.Helper()
	buyerAddr := buyerKey.AddressHex()
	batch, err := blindvoucher.PrepareVoucherBatch(&ks.Public, buyerAddr, uint32(count))
	if err != nil {
		t.Fatalf("PrepareVoucherBatch: %v", err)
	}
	if _, err := be.BuyVoucherBatchOnChain(ctx, buyerKey, batch.KeyID, batch.Count, batch.BatchID, batch.Commitment); err != nil {
		t.Fatalf("BuyVoucherBatchOnChain: %v", err)
	}
	leaves, err := batch.LeafHashesBytes()
	if err != nil {
		t.Fatalf("LeafHashesBytes: %v", err)
	}
	entries := make([]*blindvoucher.WalletEntry, count)
	for i := 0; i < count; i++ {
		blindSig, err := be.MintBatchItem(ctx, buyerAddr, batch.BatchID, leaves, uint32(i), batch.Items[i].BlindedMsg)
		if err != nil {
			t.Fatalf("MintBatchItem[%d]: %v", i, err)
		}
		we, err := batch.FinalizeItem(&ks.Public, uint32(i), blindSig, now)
		if err != nil {
			t.Fatalf("FinalizeItem[%d]: %v", i, err)
		}
		entries[i] = we
	}
	return entries
}

func TestAnvilDualContractSixRelayHeterogeneousFailoverConservation(t *testing.T) {
	treasuryBytecodeHex, marketBytecode := compileDualContractsToTempDir(t)
	rpcURL := startSharedAnvilNoTimestamp(t)

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	adminKey, adminKeyHex := anvilNewFundedKey(t, rpcURL)
	vvaKey, vvaKeyHex := anvilNewFundedKey(t, rpcURL)
	aliceKey, _ := anvilNewFundedKey(t, rpcURL)
	refundKey, _ := anvilNewFundedKey(t, rpcURL)
	aliceAddr := aliceKey.AddressHex()
	refundAddr := refundKey.AddressHex()

	evmCli := escrow.NewEVMClient(rpcURL, 1)

	// 1. Deploy UNTOUCHED DVPNVoucherTreasury.sol (grace=60s) AND DVPNRelayMarket.sol (minStake=1000) on SAME Anvil!
	const settlementGrace = uint64(60)
	treasuryAddr, _, err := escrow.DeployTreasuryOnChain(
		ctx, evmCli, adminKey, treasuryBytecodeHex,
		adminKey.Address(), vvaKey.Address(), settlementGrace,
	)
	if err != nil {
		t.Fatalf("DeployTreasuryOnChain: %v", err)
	}
	marketAddr, err := deployMarketContractOnChain(ctx, evmCli, adminKey, marketBytecode, adminKey.Address(), 1000)
	if err != nil {
		t.Fatalf("deployMarketContractOnChain: %v", err)
	}

	_, escrowPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	treasuryBE, err := escrow.NewEVMTreasuryBackend(escrow.EVMBackendConfig{
		LabAnvilGasCap:  true,
		ExpectedChainID: escrow.LocalAnvilChainID,
		RPCURL:          rpcURL,
		ContractAddr:    treasuryAddr.Hex(),
		VVAKeyHex:       vvaKeyHex,
		AdminKeyHex:     adminKeyHex,
		EscrowPriv:      escrowPriv,
		DataDir:         t.TempDir(),
	})
	if err != nil {
		t.Fatalf("NewEVMTreasuryBackend: %v", err)
	}
	t.Cleanup(func() { _ = treasuryBE.Close() })
	redeemer := &escrow.BackendRedeemer{Backend: treasuryBE}

	marketBE, err := market.NewEVMMarketBackend(ctx, rpcURL, marketAddr, adminKey, market.Options{})
	if err != nil {
		t.Fatalf("NewEVMMarketBackend: %v", err)
	}
	t.Cleanup(func() { _ = marketBE.Close() })

	// Anchor timestamps to live Anvil block.timestamp (which tracks time.Now().UTC()).
	chainTS, err := evmCli.BlockTimestamp(ctx)
	if err != nil {
		t.Fatalf("BlockTimestamp: %v", err)
	}
	baseNow := time.Unix(int64(chainTS), 0).UTC()
	const (
		epoch    = uint64(1)
		denom    = uint64(60_000)
		grantTTL = 3 * time.Minute
		quoteTTL = 15 * time.Minute
		ksTTL    = 20 * time.Minute
	)

	// 2. Register 6 real UDP relays on DVPNRelayMarket.sol with prices 2/3/5/2/4/6,
	//    AS1..AS6, 6 distinct operators, tiers basic/standard/high_assurance x2,
	//    individual ReceiptWALs, MarketOrderValidators, and 6 qosroute.ServeHealth UDP servers!
	suite := threshold.NewSuite()
	dkg, err := threshold.RunDKG(suite, threshold.NumNodes, threshold.DefaultThreshold)
	if err != nil {
		t.Fatalf("RunDKG: %v", err)
	}
	sh0, _ := threshold.NewASShareFromDKG(dkg, 0)
	sh1, _ := threshold.NewASShareFromDKG(dkg, 1)
	signer := &privroute.LocalCommitteeSigner{
		Suite:  suite,
		PubDKG: dkg.PublicView(),
		Shares: []*threshold.ASShare{sh0, sh1},
	}

	prices := [6]uint64{2, 3, 5, 2, 4, 6}
	tiers := [6]string{
		market.TierBasic, market.TierStandard, market.TierHighAssurance,
		market.TierBasic, market.TierStandard, market.TierHighAssurance,
	}

	relays := make([]*failoverRelayEnv, 6)
	byXPub := make(map[string]*failoverRelayEnv, 6)
	dirIn := market.DirectoryInput{
		Epoch:     epoch,
		Endpoints: make(map[[32]byte]market.Endpoint, 6),
		Quotes:    make(map[[32]byte]market.SignedServiceQuote, 6),
	}
	healthEndpoints := make(map[string]netip.AddrPort, 6)
	walDir := t.TempDir()

	for i := 0; i < 6; i++ {
		opKey, _ := anvilNewFundedKey(t, rpcURL)
		xPub, xPriv := genX25519Key(t)
		rPub, rPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		eq := make(chan exitDeliveredMsg, 32)
		lbl := fmt.Sprintf("R%d", i)
		rn, err := NewRelayNode(lbl, "127.0.0.1:0", xPriv, dkg.PublicView(), func(cid CircID, payload []byte) {
			eq <- exitDeliveredMsg{cid: cid, msg: append([]byte(nil), payload...)}
		})
		if err != nil {
			t.Fatalf("NewRelayNode %s: %v", lbl, err)
		}

		hConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			_ = rn.Close()
			t.Fatalf("ListenUDP health %s: %v", lbl, err)
		}
		hCtx, hCancel := context.WithCancel(context.Background())
		hDone := make(chan struct{})
		go func(c *net.UDPConn) {
			defer close(hDone)
			_ = qosroute.ServeHealth(hCtx, c, func() (uint64, float64) {
				return 100_000_000, 0.1
			})
		}(hConn)

		asName := fmt.Sprintf("AS%d", i+1)
		var nodePub, xPub32 [32]byte
		copy(nodePub[:], rPub)
		copy(xPub32[:], xPub)

		opMarket := marketBE.WithSigner(opKey)
		if err := opMarket.RegisterRelay(ctx, market.RelayRegistration{
			NodePub:      nodePub,
			X25519Pub:    xPub32,
			ASIDHash:     market.ASIDHash(asName),
			Tier:         tiers[i],
			VirtualStake: 3000,
			MaxPaths:     16,
			MaxBytes:     60000,
		}); err != nil {
			t.Fatalf("on-chain RegisterRelay %s: %v", lbl, err)
		}
		if err := opMarket.SetRelayOnline(ctx, nodePub, true); err != nil {
			t.Fatalf("on-chain SetRelayOnline %s: %v", lbl, err)
		}

		q := market.ServiceQuote{
			Format:        market.ServiceQuoteFormat,
			Epoch:         epoch,
			NodePub:       rPub,
			OperatorAddr:  opKey.AddressHex(),
			Tier:          tiers[i],
			PricePerByte:  prices[i],
			MinGrantBytes: 1200,
			MaxBytes:      60000,
			MaxPaths:      16,
			ValidFrom:     baseNow.Add(-time.Minute).Unix(),
			ValidUntil:    baseNow.Add(quoteTTL).Unix(),
			Nonce:         1,
		}
		signedQ, err := market.SignServiceQuote(q, rPriv)
		if err != nil {
			t.Fatalf("SignServiceQuote %s: %v", lbl, err)
		}
		if err := opMarket.UpdateQuote(ctx, signedQ); err != nil {
			t.Fatalf("on-chain UpdateQuote %s: %v", lbl, err)
		}

		walPath := filepath.Join(walDir, fmt.Sprintf("%s.wal.jsonl", lbl))
		env := &failoverRelayEnv{
			label:        lbl,
			as:           asName,
			tier:         tiers[i],
			price:        prices[i],
			operator:     opKey.Address(),
			opKey:        opKey,
			xPub:         xPub,
			xPriv:        xPriv,
			rcptPub:      rPub,
			rcptPriv:     rPriv,
			node:         rn,
			walPath:      walPath,
			exitQ:        eq,
			healthAddr:   hConn.LocalAddr().(*net.UDPAddr).AddrPort(),
			healthCancel: hCancel,
			healthDone:   hDone,
			nonce:        1,
		}
		t.Cleanup(env.kill)

		relays[i] = env
		byXPub[env.xPubHex()] = env
		dirIn.Endpoints[xPub32] = market.Endpoint{Addr: rn.Addr(), AS: asName}
		dirIn.Quotes[nodePub] = signedQ
		healthEndpoints[env.xPubHex()] = env.healthAddr
	}

	// Anchor issuance timestamps slightly in the past (-1m) so wall-clock time.Now()
	// on relays and Anvil's auto-incremented block.timestamp are always strictly inside
	// [IssuedAt, ExpiresAt] even after 20+ mined setup transactions.
	issueNow := baseNow.Add(-time.Minute)
	if err := marketBE.Refresh(ctx, dirIn); err != nil {
		t.Fatalf("EVMMarketBackend.Refresh: %v", err)
	}
	descs := marketBE.ExportDirectoryDescriptors(baseNow)
	if len(descs) != 6 {
		t.Fatalf("ExportDirectoryDescriptors=%d, want 6", len(descs))
	}
	dir, _, err := privroute.SignRelayDirectory(
		ctx, suite, dkg.PublicView(), epoch, descs, nil, issueNow, quoteTTL+time.Minute, signer,
	)
	if err != nil {
		t.Fatalf("SignRelayDirectory: %v", err)
	}

	// Wire MeterConfig + MarketOrderValidator + WAL on all 6 relays.
	for _, r := range relays {
		val, err := NewMarketOrderValidator(MarketOrderValidatorConfig{
			SelfPub:     r.rcptPub,
			OfferLookup: marketBE,
		})
		if err != nil {
			t.Fatalf("NewMarketOrderValidator %s: %v", r.label, err)
		}
		r.node.mu.Lock()
		r.node.Meter = &MeterConfig{
			ReceiptPriv:          r.rcptPriv,
			Directory:            dir,
			RequireEscrowBacked:  true,
			EscrowPub:            treasuryBE.EscrowPub(),
			EscrowRedeemer:       redeemer,
			PricePerByte:         r.price,
			MaxBytes:             60000,
			GrantTTL:             grantTTL,
			WindowBytes:          24000,
			AckIntervalBytes:     1200,
			ReceiptWALPath:       r.walPath,
			ReceiptBatchSize:     1,
			ReceiptFlushInterval: 10 * time.Millisecond,
			ValidateVoucherOrder: val.Validate,
		}
		r.node.mu.Unlock()
		r.node.InitReceiptWAL()
	}

	cPub, cPriv := genX25519Key(t)
	routeMetrics := map[string]torpath.RelayMetrics{
		relays[0].xPubHex(): {RTTMs: 10, Reputation: 95},
		relays[1].xPubHex(): {RTTMs: 12, Reputation: 95},
		relays[2].xPubHex(): {RTTMs: 14, Reputation: 95},
		relays[3].xPubHex(): {RTTMs: 50, Reputation: 90},
		relays[4].xPubHex(): {RTTMs: 52, Reputation: 90},
		relays[5].xPubHex(): {RTTMs: 54, Reputation: 90},
	}
	tierOrder := func(p [3]torpath.RelayInfo) bool {
		return p[0].Tier == market.TierBasic && p[1].Tier == market.TierStandard && p[2].Tier == market.TierHighAssurance
	}
	pools, _, err := privroute.AssignPrivateRoutePool(
		ctx, suite, dkg.PublicView(), dir,
		[][]byte{cPub}, [32]byte{7, 8, 9},
		torpath.MultiObjectiveConstraints{
			SelectionConstraints: torpath.SelectionConstraints{MinStake: 1000, ReuseCap: 8},
			Strategy:             torpath.LowLatency,
			Metrics:              routeMetrics,
			PayExitForward:       true,
			WithinBudget:         tierOrder,
		},
		2, privroute.DisjointStrict, issueNow, quoteTTL+time.Minute, signer,
	)
	if err != nil {
		t.Fatalf("AssignPrivateRoutePool: %v", err)
	}
	if len(pools) != 1 || len(pools[0].Envelopes) != 2 || len(pools[0].OverlapCount) != 2 ||
		pools[0].OverlapCount[0] != 0 || pools[0].OverlapCount[1] != 0 {
		t.Fatalf("unexpected route pool: %+v", pools)
	}
	primaryBundle, err := privroute.OpenRouteForSlot(cPriv, pools[0].Envelopes[0], suite, dkg.PublicView(), dir, baseNow, 0)
	if err != nil {
		t.Fatalf("OpenRouteForSlot(0): %v", err)
	}
	backupBundle, err := privroute.OpenRouteForSlot(cPriv, pools[0].Envelopes[1], suite, dkg.PublicView(), dir, baseNow, 1)
	if err != nil {
		t.Fatalf("OpenRouteForSlot(1): %v", err)
	}
	// Assert exact Primary (2/3/5) and Backup (2/4/6) assignments!
	for i, wantP := range []uint64{2, 3, 5} {
		r := byXPub[hex.EncodeToString(primaryBundle.Hops[i].Pub)]
		if r == nil || r.price != wantP {
			t.Fatalf("Primary hop %d price=%v, want %d", i, r, wantP)
		}
	}
	for i, wantP := range []uint64{2, 4, 6} {
		r := byXPub[hex.EncodeToString(backupBundle.Hops[i].Pub)]
		if r == nil || r.price != wantP {
			t.Fatalf("Backup hop %d price=%v, want %d", i, r, wantP)
		}
	}

	// 4. Mint 14 real 2048-bit RFC 9474 blind vouchers on DVPNVoucherTreasury.sol!
	ks, err := blindvoucher.GenerateIssuerKeySet(denom, baseNow.Add(-time.Minute), baseNow.Add(ksTTL))
	if err != nil {
		t.Fatalf("GenerateIssuerKeySet: %v", err)
	}
	if err := treasuryBE.RegisterKeySet(ks); err != nil {
		t.Fatalf("RegisterKeySet on Anvil: %v", err)
	}
	if bal, err := treasuryBE.Deposit(aliceAddr, denom*14); err != nil || bal != 840_000 {
		t.Fatalf("Deposit(alice, 840000): bal=%d err=%v", bal, err)
	}
	vouchers := mintEVMBatchVouchers(t, ctx, treasuryBE, aliceKey, ks, 14, baseNow)

	// === Step A: Low-price freeloading (PricePerByte=1) rejected by real relay
	//     WITHOUT burning voucher nullifier on DVPNVoucherTreasury.sol! ===
	probeClientPub, probeClientPriv := genX25519Key(t)
	probePools, _, err := privroute.AssignPrivateRoutePool(
		ctx, suite, dkg.PublicView(), dir,
		[][]byte{probeClientPub}, [32]byte{91, 92, 93},
		torpath.MultiObjectiveConstraints{
			SelectionConstraints: torpath.SelectionConstraints{MinStake: 1000, ReuseCap: 8},
			Strategy:             torpath.LowLatency,
			Metrics:              routeMetrics,
			PayExitForward:       true,
			WithinBudget:         tierOrder,
		},
		1, privroute.DisjointStrict, issueNow, quoteTTL+time.Minute, signer,
	)
	if err != nil {
		t.Fatalf("AssignPrivateRoutePool (Step A probe): %v", err)
	}
	probeBundle, err := privroute.OpenRouteForSlot(probeClientPriv, probePools[0].Envelopes[0], suite, dkg.PublicView(), dir, baseNow, 0)
	if err != nil {
		t.Fatalf("OpenRouteForSlot (Step A): %v", err)
	}
	probeEntry := byXPub[hex.EncodeToString(probeBundle.Hops[0].Pub)]
	beforeDrops := probeEntry.node.Stats.DroppedAuth.Load()

	// Use vouchers[12] (plus clones of spare entries to satisfy count=6) at PricePerByte=1.
	stepAVouchers := make([]*blindvoucher.WalletEntry, 6)
	for i := 0; i < 6; i++ {
		src := vouchers[12]
		if i > 0 {
			src = vouchers[i]
		}
		stepAVouchers[i] = &blindvoucher.WalletEntry{
			Voucher:    src.Voucher.Clone(),
			RedeemPriv: bytes.Clone(src.RedeemPriv),
		}
	}
	stepAJournalPath := filepath.Join(t.TempDir(), "step-a.journal.json")
	stepAConn, err := defaultDialUDPFrame(ctx, probeBundle.Hops[0].Addr)
	if err != nil {
		t.Fatalf("Step A dial UDP: %v", err)
	}
	if dl, ok := stepAConn.(readDeadliner); ok {
		_ = dl.SetReadDeadline(time.Now().Add(3 * time.Second))
	}
	_, stepAErr := DialOnionCircuitWithMeter(stepAConn, probeBundle, DefaultCellSize, nil, &MeterConfig{
		RequireEscrowBacked:  true,
		EscrowPub:            treasuryBE.EscrowPub(),
		Vouchers:             stepAVouchers,
		PayExitForward:       true,
		MaxBytes:             12000,
		PricePerByte:         1, // below relay floor (>= 2)!
		GrantTTL:             grantTTL,
		ControlRetryInterval: 20 * time.Millisecond,
		ControlMaxRetries:    3,
		JournalPath:          stepAJournalPath,
	})
	_ = stepAConn.Close()
	if stepAErr == nil {
		t.Fatal("Step A: expected low-price freeloading (PricePerByte=1) to be rejected")
	}
	if afterDrops := probeEntry.node.Stats.DroppedAuth.Load(); afterDrops <= beforeDrops {
		t.Fatalf("Step A: expected Entry DroppedAuth to increment (%d -> %d)", beforeDrops, afterDrops)
	}
	stepAJournal, err := blindvoucher.OpenRedemptionJournal(stepAJournalPath)
	if err != nil {
		t.Fatalf("Step A OpenRedemptionJournal: %v", err)
	}
	pendingStepA := stepAJournal.PendingEntries()
	if len(pendingStepA) != 1 {
		t.Fatalf("Step A expected 1 pending entry in journal, got %d", len(pendingStepA))
	}
	_, foundOnChain, err := treasuryBE.RecoverGrantByVoucher(pendingStepA[0].Voucher, pendingStepA[0].Auth)
	if err != nil {
		t.Fatalf("Step A RecoverGrantByVoucher: %v", err)
	}
	if foundOnChain {
		t.Fatal("Step A: low-price rejected voucher MUST NOT be redeemed on DVPNVoucherTreasury.sol")
	}
	if consA := treasuryBE.AuditConservation(); !consA.Conserved || consA.GrantLockedTotal != 0 {
		t.Fatalf("Step A conservation expected GrantLockedTotal==0, got %+v", consA)
	}

	// === Step B: Dial Primary (2/3/5) via ManagedCircuit (6 vouchers, PayExitForward=true,
	//     SyncRoundCap=true, MaxBytes=12000), send 2 fwd (2400B) + 1 rev (1200B)! ===
	// Give ManagedCircuit the first 12 vouchers (vouchers[0..11]); keep vouchers[12..13] unused for Step F!
	wallet := &blindvoucher.Wallet{
		EscrowPub: treasuryBE.EscrowPub(),
		Entries:   vouchers[:12],
	}
	walletPath := filepath.Join(t.TempDir(), "alice-anvil-wallet.json")
	if err := blindvoucher.SaveWalletJSON(walletPath, wallet); err != nil {
		t.Fatalf("SaveWalletJSON: %v", err)
	}

	quoteLookup := func(nodePub [32]byte) (market.SignedServiceQuote, bool) {
		q, ok := dirIn.Quotes[nodePub]
		return q, ok
	}

	failPolicy := qosroute.DefaultPolicy()
	failPolicy.HardFailThreshold = 3

	mc, err := NewManagedCircuit(ctx, ManagedCircuitConfig{
		PubDKG:         dkg.PublicView(),
		Directory:      func() *privroute.RelayDirectory { return dir },
		Market:         marketBE,
		OfferLookup:    marketBE,
		QuoteLookup:    quoteLookup,
		MinStake:       1000,
		Wallet:         wallet,
		WalletPath:     walletPath,
		JournalDir:     t.TempDir(),
		GrantRecoverer: redeemer,
		BudgetSpec: market.BudgetSpec{
			VoucherDenomination: denom,
			PayExitForward:      true,
			CellSize:            DefaultCellSize,
			ClientMaxBytes:      12000,
		},
		BaseMeterConfig: MeterConfig{
			RequireEscrowBacked:  true,
			EscrowPub:            treasuryBE.EscrowPub(),
			PayExitForward:       true,
			SyncRoundCap:         true,
			MaxBytes:             12000,
			GrantTTL:             grantTTL,
			WindowBytes:          24000,
			AckIntervalBytes:     1200,
			ControlRetryInterval: 100 * time.Millisecond,
			ControlMaxRetries:    15,
		},
		FailoverPolicy: failPolicy,
		DrainTimeout:   3 * time.Second,
	}, primaryBundle, []*privroute.ClientRouteBundle{backupBundle})
	if err != nil {
		t.Fatalf("Step B NewManagedCircuit: %v", err)
	}
	t.Cleanup(func() { _ = mc.Close() })

	primaryCID := mc.ActiveCircuitID()
	primaryFunded := mc.PrivateFundedGrants()
	if len(primaryFunded) != 6 {
		t.Fatalf("Step B funded grants=%d, want 6", len(primaryFunded))
	}
	primaryGrantHashes := make(map[string]bool, 6)
	primaryPriceCounts := make(map[uint64]int)
	for _, fg := range primaryFunded {
		primaryGrantHashes[fg.Grant.GrantHash] = true
		if fg.Grant.MaxBytes != 12000 {
			t.Fatalf("Step B grant %s MaxBytes=%d, want 12000", fg.Grant.GrantHash, fg.Grant.MaxBytes)
		}
		primaryPriceCounts[fg.Grant.PricePerByte]++
	}
	if primaryPriceCounts[2] != 2 || primaryPriceCounts[3] != 2 || primaryPriceCounts[5] != 2 {
		t.Fatalf("Step B grant prices=%v, want 2:2 3:2 5:2", primaryPriceCounts)
	}

	pEntry := relays[0]
	pMid := relays[1]
	pExit := relays[2]
	bEntry := relays[3]
	bMid := relays[4]
	bExit := relays[5]

	var pExitCID CircID
	for i := 0; i < 2; i++ {
		if err := mc.SendPacket([]byte(fmt.Sprintf("anvil-primary-fwd-%d", i))); err != nil {
			t.Fatalf("Step B SendPacket %d: %v", i, err)
		}
		select {
		case msg := <-pExit.exitQ:
			pExitCID = msg.cid
		case <-time.After(3 * time.Second):
			t.Fatalf("Step B timeout waiting for primary fwd %d", i)
		}
	}
	if err := pExit.node.SendReverse(pExitCID, []byte("anvil-primary-rev-0"), DefaultCellSize); err != nil {
		t.Fatalf("Step B SendReverse: %v", err)
	}
	if _, err := mc.RecvPacket(ctx); err != nil {
		t.Fatalf("Step B RecvPacket: %v", err)
	}
	for _, r := range []*failoverRelayEnv{pEntry, pMid, pExit} {
		waitRelayWALTotal(t, r.walPath, 2, 3600, 5*time.Second)
	}

	// === Step C: Kill Primary Middle relay (R1), drive 3 qosroute.Monitor probe
	//     rounds into ManagedCircuit.Step (HardFailThreshold=3), await Primary
	//     WaitRetired without closing ManagedCircuit, verify Backup (2/4/6) ===
	pMid.kill()

	monClk := newTestMarketClock(time.Now().UTC())
	mon, err := qosroute.NewMonitor(qosroute.UDPHealthProber{
		Endpoints: healthEndpoints,
		Timeout:   150 * time.Millisecond,
	}, 8, monClk.Now)
	if err != nil {
		t.Fatalf("NewMonitor: %v", err)
	}
	defer mon.Close()

	primaryHopIDs := []string{pEntry.xPubHex(), pMid.xPubHex(), pExit.xPubHex()}
	var failoverEv *qosroute.FailoverEvent
	for round := 1; round <= 3; round++ {
		monClk.Advance(time.Second)
		samples := make([]qosroute.LinkQualitySample, len(primaryHopIDs))
		for i, id := range primaryHopIDs {
			s, serr := mon.Sample(ctx, id)
			if serr != nil {
				t.Fatalf("Monitor.Sample round %d hop %d: %v", round, i, serr)
			}
			samples[i] = s
		}
		ev, serr := mc.Step(ctx, qosroute.Observation{
			CircuitID: primaryCID,
			RoundID:   uint64(round),
			Samples:   samples,
		})
		if serr != nil {
			t.Fatalf("Step round %d: %v", round, serr)
		}
		if round < 3 && ev != nil {
			t.Fatalf("unexpected early failover on round %d: %+v", round, ev)
		}
		if round == 3 {
			failoverEv = ev
		}
	}
	if failoverEv == nil || failoverEv.Reason != qosroute.HardFault ||
		failoverEv.FaultNode != pMid.xPubHex() ||
		failoverEv.OldCircuitID != primaryCID ||
		failoverEv.NewCircuitID == "" || failoverEv.NewCircuitID == primaryCID {
		t.Fatalf("Step C unexpected FailoverEvent: %+v", failoverEv)
	}
	if err := mc.WaitRetired(ctx, primaryCID); err != nil {
		t.Fatalf("Step C WaitRetired(%s): %v", primaryCID, err)
	}

	// Verify Backup (2/4/6) funded 6 fresh non-overlapping Grants with RoundBytes == 9600
	// (alignDown(60000/6, 1200) = 9600) and prices 2/2/4/4/6/6!
	allFunded := mc.PrivateFundedGrants()
	if len(allFunded) != 12 {
		t.Fatalf("Step C total funded grants=%d, want 12", len(allFunded))
	}
	backupPriceCounts := make(map[uint64]int)
	backupCount := 0
	for _, fg := range allFunded {
		if primaryGrantHashes[fg.Grant.GrantHash] {
			continue
		}
		backupCount++
		if fg.Grant.MaxBytes != 9600 {
			t.Fatalf("Step C backup grant %s MaxBytes=%d, want 9600", fg.Grant.GrantHash, fg.Grant.MaxBytes)
		}
		backupPriceCounts[fg.Grant.PricePerByte]++
	}
	if backupCount != 6 || backupPriceCounts[2] != 2 || backupPriceCounts[4] != 2 || backupPriceCounts[6] != 2 {
		t.Fatalf("Step C backup grants count=%d prices=%v, want 6 with 2:2 4:2 6:2", backupCount, backupPriceCounts)
	}

	// === Step D: Transfer 2 fwd (2400B) + 1 rev (1200B) on Backup, poll Backup WALs, Close ===
	var bExitCID CircID
	for i := 0; i < 2; i++ {
		if err := mc.SendPacket([]byte(fmt.Sprintf("anvil-backup-fwd-%d", i))); err != nil {
			t.Fatalf("Step D SendPacket %d: %v", i, err)
		}
		select {
		case msg := <-bExit.exitQ:
			bExitCID = msg.cid
		case <-time.After(3 * time.Second):
			t.Fatalf("Step D timeout waiting for backup fwd %d", i)
		}
	}
	if err := bExit.node.SendReverse(bExitCID, []byte("anvil-backup-rev-0"), DefaultCellSize); err != nil {
		t.Fatalf("Step D SendReverse: %v", err)
	}
	if _, err := mc.RecvPacket(ctx); err != nil {
		t.Fatalf("Step D RecvPacket: %v", err)
	}
	for _, r := range []*failoverRelayEnv{bEntry, bMid, bExit} {
		waitRelayWALTotal(t, r.walPath, 2, 3600, 5*time.Second)
	}
	if err := mc.Close(); err != nil {
		t.Fatalf("Step D ManagedCircuit.Close: %v", err)
	}

	// === Step E: Recover all 12 dual-signed receipts from all 6 WALs, settle on
	//     DVPNVoucherTreasury.sol, replay all 12 asserting DeltaAmount==0, check exact balances ===
	allWALs := make([]string, 6)
	for i, r := range relays {
		allWALs[i] = r.walPath
	}
	recoveredRcpts, err := RecoverReceiptsFromWALs(allWALs)
	if err != nil {
		t.Fatalf("Step E RecoverReceiptsFromWALs: %v", err)
	}
	if len(recoveredRcpts) != 12 {
		t.Fatalf("Step E recovered receipts=%d, want 12", len(recoveredRcpts))
	}

	for _, rcpt := range recoveredRcpts {
		res, err := treasuryBE.SettleReceipt(rcpt, time.Now().UTC())
		if err != nil {
			t.Fatalf("Step E SettleReceipt(%s): %v", rcpt.LinkKey(), err)
		}
		if res.Idempotent || res.DeltaAmount == 0 {
			t.Fatalf("Step E first settlement expected positive payout, got %+v", res)
		}
	}
	for _, rcpt := range recoveredRcpts {
		rep, err := treasuryBE.SettleReceipt(rcpt, time.Now().UTC())
		if err != nil {
			t.Fatalf("Step E replay SettleReceipt(%s): %v", rcpt.LinkKey(), err)
		}
		if !rep.Idempotent || rep.DeltaAmount != 0 {
			t.Fatalf("Step E replay expected Idempotent=true DeltaAmount=0, got %+v", rep)
		}
	}

	wantRelayBals := [6]uint64{7200, 10800, 18000, 7200, 14400, 21600}
	var sumRelayBals uint64
	for i, r := range relays {
		got, err := treasuryBE.RelayBalanceChecked(ctx, r.rcptPub)
		if err != nil {
			t.Fatalf("Step E RelayBalanceChecked(%s): %v", r.label, err)
		}
		if got != wantRelayBals[i] {
			t.Fatalf("Step E relay %s (price=%d) balance=%d, want %d", r.label, r.price, got, wantRelayBals[i])
		}
		sumRelayBals += got
	}
	if sumRelayBals != 79_200 {
		t.Fatalf("Step E sumRelayBals=%d, want 79200", sumRelayBals)
	}

	// === Step F: Warp Anvil past GrantTTL(180s) + grace(60s), claim all 12 grant refunds
	//     (640,800, proving cheaper hops refund more), warp past KeySetTTL(1200s), refund
	//     2 unused vouchers (+120,000), assert exact on-chain conservation & zero secret leaks! ===
	anvilWarpTime(t, rpcURL, 260)

	finalFunded := mc.PrivateFundedGrants()
	if len(finalFunded) != 12 {
		t.Fatalf("Step F PrivateFundedGrants=%d, want 12", len(finalFunded))
	}
	refundByPricePrimary := make(map[uint64]uint64)
	refundByPriceBackup := make(map[uint64]uint64)
	var totalGrantRefund uint64
	for _, fg := range finalFunded {
		rfAuth, err := blindvoucher.SignRefundAuthorization(fg.Grant.GrantHash, refundAddr, ed25519.PrivateKey(fg.RedeemPriv))
		if err != nil {
			t.Fatalf("Step F SignRefundAuthorization(%s): %v", fg.Grant.GrantHash, err)
		}
		res, err := treasuryBE.ClaimGrantRefund(fg.Grant.GrantHash, rfAuth, time.Now().UTC())
		if err != nil {
			t.Fatalf("Step F ClaimGrantRefund(%s): %v", fg.Grant.GrantHash, err)
		}
		totalGrantRefund += res.Amount
		if primaryGrantHashes[fg.Grant.GrantHash] {
			refundByPricePrimary[fg.Grant.PricePerByte] += res.Amount
		} else {
			refundByPriceBackup[fg.Grant.PricePerByte] += res.Amount
		}
	}
	if totalGrantRefund != 640_800 {
		t.Fatalf("Step F totalGrantRefund=%d, want 640800", totalGrantRefund)
	}
	// Prove cheaper hops refund strictly more than expensive hops!
	if !(refundByPricePrimary[2] > refundByPricePrimary[3] && refundByPricePrimary[3] > refundByPricePrimary[5]) {
		t.Fatalf("Step F primary refunds did not decrease with price: %v", refundByPricePrimary)
	}
	if !(refundByPriceBackup[2] > refundByPriceBackup[4] && refundByPriceBackup[4] > refundByPriceBackup[6]) {
		t.Fatalf("Step F backup refunds did not decrease with price: %v", refundByPriceBackup)
	}

	// Warp past KeySet expiry (20m = 1200s) and refund the 2 unused vouchers (including Step A's rejected voucher!).
	anvilWarpTime(t, rpcURL, 1200)
	var totalUnusedRefund uint64
	for _, idx := range []int{12, 13} {
		we := vouchers[idx]
		rPriv, err := we.PrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		rfAuth, err := blindvoucher.SignRefundAuthorization(we.Voucher.Nullifier, refundAddr, rPriv)
		if err != nil {
			t.Fatalf("Step F SignRefundAuthorization(unused %d): %v", idx, err)
		}
		res, err := treasuryBE.RefundUnusedVoucher(we.Voucher, rfAuth, time.Now().UTC())
		if err != nil {
			t.Fatalf("Step F RefundUnusedVoucher(unused %d): %v", idx, err)
		}
		totalUnusedRefund += res.Amount
	}
	if totalUnusedRefund != 120_000 {
		t.Fatalf("Step F totalUnusedRefund=%d, want 120000", totalUnusedRefund)
	}

	cons := treasuryBE.AuditConservation()
	if !cons.Conserved ||
		cons.TotalDeposited != 840_000 ||
		cons.RelayBalanceTotal != 79_200 ||
		cons.AccountsTotal != 760_800 ||
		cons.GrantLockedTotal != 0 ||
		cons.IssuerReserve != 0 ||
		cons.SumCheck != 840_000 {
		t.Fatalf("Step F on-chain conservation mismatch: %+v", cons)
	}

	// Verify PublicStatus() JSON leaks ZERO RedeemPriv bytes and ZERO raw HopTicket tokens!
	assertPublicStatusZeroSecrets(t, mc.PublicStatus(), finalFunded, primaryBundle, backupBundle)
}
