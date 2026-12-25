package onioncircuit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/market"
	"dvpn-sim/internal/onionmeter"
	"dvpn-sim/internal/privroute"
	"dvpn-sim/internal/threshold"
	"dvpn-sim/internal/torpath"
)

type testMarketClock struct {
	mu  sync.RWMutex
	now time.Time
}

func newTestMarketClock(start time.Time) *testMarketClock {
	return &testMarketClock{now: start.UTC()}
}

func (c *testMarketClock) Now() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.now
}

func (c *testMarketClock) Advance(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	return c.now
}

type marketRelayFixture struct {
	env      *meteredRelayEnv
	tier     string
	operator escrow.EVMAddress
	as       string
	engine   *market.PricingEngine
	nonce    uint64
	dropHook atomic.Pointer[func(label string, cmd byte, raw []byte) bool]
}

type marketThreeHopFixture struct {
	mu         sync.Mutex
	clock      *testMarketClock
	dkg        *threshold.DKGResult
	dir        *privroute.RelayDirectory
	signer     *privroute.LocalCommitteeSigner
	backend    *market.LocalMarketBackend
	relays     [3]*marketRelayFixture // ordered by [Entry, Middle, Exit] for bundle
	byPub      map[[32]byte]*marketRelayFixture
	dirInput   market.DirectoryInput
	bundle     *privroute.ClientRouteBundle
	clientPub  []byte
	clientPriv []byte
	epoch      uint64
}

func testEVMAddr(b byte) escrow.EVMAddress {
	var a escrow.EVMAddress
	a[19] = b
	return a
}

func setupMarketThreeHopFixture(t *testing.T, prices [3]uint64, tiers [3]string, svc *escrow.Service, grace time.Duration) *marketThreeHopFixture {
	t.Helper()
	d, dir, signer, rawRelays := setupMeteredThreeHopNet(t, 24000, 1200, 60000)
	baseNow := time.Now().UTC().Truncate(time.Second)
	if dirValid := time.Unix(dir.IssuedAt, 0).UTC(); baseNow.Before(dirValid) {
		baseNow = dirValid
	}
	clk := newTestMarketClock(baseNow)
	suite := threshold.NewSuite()
	cPub, cPriv := genX25519Key(t)
	envs, _, err := privroute.AssignPrivateRoutes(
		context.Background(), suite, d.PublicView(), dir,
		[][]byte{cPub}, [32]byte{71, 72, 73},
		torpath.SelectionConstraints{MinStake: 1000, ReuseCap: 4},
		baseNow, 15*time.Minute, signer,
	)
	if err != nil {
		t.Fatalf("AssignPrivateRoutes: %v", err)
	}
	bundle, err := privroute.OpenRoute(cPriv, envs[0], suite, d.PublicView(), dir, baseNow)
	if err != nil {
		t.Fatalf("OpenRoute: %v", err)
	}

	var ordered [3]*meteredRelayEnv
	for _, r := range rawRelays {
		for hop := 0; hop < 3; hop++ {
			if bytes.Equal(r.xPub, bundle.Hops[hop].Pub) {
				ordered[hop] = r
			}
		}
	}
	for hop := 0; hop < 3; hop++ {
		if ordered[hop] == nil {
			t.Fatalf("missing relay for hop %d", hop)
		}
	}

	adminAddr := testEVMAddr(0x01)
	mb, err := market.OpenLocalMarketBackend(filepath.Join(t.TempDir(), "market.json"), adminAddr, 1000, market.Options{NowFn: clk.Now})
	if err != nil {
		t.Fatalf("OpenLocalMarketBackend: %v", err)
	}
	t.Cleanup(func() { _ = mb.Close() })

	const epoch = uint64(1)
	dirIn := market.DirectoryInput{
		Epoch:     epoch,
		Endpoints: make(map[[32]byte]market.Endpoint, 3),
		Quotes:    make(map[[32]byte]market.SignedServiceQuote, 3),
	}
	fx := &marketThreeHopFixture{
		clock:      clk,
		dkg:        d,
		dir:        dir,
		signer:     signer,
		backend:    mb,
		byPub:      make(map[[32]byte]*marketRelayFixture, 3),
		dirInput:   dirIn,
		bundle:     bundle,
		clientPub:  cPub,
		clientPriv: cPriv,
		epoch:      epoch,
	}

	peerEngines := make(map[[32]byte]*market.PricingEngine, 3)
	for hop := 0; hop < 3; hop++ {
		r := ordered[hop]
		opAddr := testEVMAddr(byte(0x10 + hop))
		opView := mb.AsAccount(opAddr)
		desc, ok := dir.Lookup(r.xPub)
		if !ok {
			t.Fatalf("relay hop %d missing from directory", hop)
		}
		var nodePub, xPub [32]byte
		copy(nodePub[:], r.rcptPub)
		copy(xPub[:], r.xPub)
		reg := market.RelayRegistration{
			NodePub:      nodePub,
			X25519Pub:    xPub,
			ASIDHash:     market.ASIDHash(desc.AS),
			Tier:         tiers[hop],
			VirtualStake: 3000,
			MaxPaths:     16,
			MaxBytes:     60000,
		}
		if err := opView.RegisterRelay(context.Background(), reg); err != nil {
			t.Fatalf("RegisterRelay hop %d: %v", hop, err)
		}
		if err := opView.SetRelayOnline(context.Background(), nodePub, true); err != nil {
			t.Fatalf("SetRelayOnline hop %d: %v", hop, err)
		}

		policy := market.DefaultPricingPolicy(tiers[hop], prices[hop])
		policy.GraceDuration = grace
		eng, err := market.NewPricingEngine(policy, clk.Now)
		if err != nil {
			t.Fatalf("NewPricingEngine hop %d: %v", hop, err)
		}

		rf := &marketRelayFixture{
			env:      r,
			tier:     tiers[hop],
			operator: opAddr,
			as:       desc.AS,
			engine:   eng,
		}
		fx.relays[hop] = rf
		fx.byPub[nodePub] = rf
		fx.dirInput.Endpoints[xPub] = market.Endpoint{Addr: r.node.Addr(), AS: desc.AS}
		peerEngines[nodePub] = eng

		fx.publishQuote(t, hop, prices[hop])
	}
	if err := mb.Refresh(context.Background(), fx.dirInput); err != nil {
		t.Fatalf("market Refresh: %v", err)
	}

	redeemer := &escrow.LocalRedeemer{Svc: svc}
	for hop := 0; hop < 3; hop++ {
		rf := fx.relays[hop]
		validator, err := NewMarketOrderValidator(MarketOrderValidatorConfig{
			SelfPub:     rf.env.rcptPub,
			SelfEngine:  rf.engine,
			PeerEngines: peerEngines,
			OfferLookup: mb,
		})
		if err != nil {
			t.Fatalf("NewMarketOrderValidator hop %d: %v", hop, err)
		}
		rf.env.node.mu.Lock()
		rf.env.node.Meter.RequireEscrowBacked = true
		rf.env.node.Meter.EscrowPub = svc.EscrowPub()
		rf.env.node.Meter.EscrowRedeemer = redeemer
		rf.env.node.Meter.PricePerByte = prices[hop]
		rf.env.node.Meter.GrantTTL = 5 * time.Minute
		rf.env.node.Meter.ValidateVoucherOrder = validator.Validate
		rf.env.node.Meter.NowFn = clk.Now
		relayFix := rf
		rf.env.node.WireDropHook = func(label string, cmd byte, raw []byte) bool {
			if fn := relayFix.dropHook.Load(); fn != nil && *fn != nil {
				return (*fn)(label, cmd, raw)
			}
			return false
		}
		rf.env.node.mu.Unlock()
	}

	return fx
}

func (fx *marketThreeHopFixture) publishQuote(t *testing.T, hop int, newPrice uint64) market.VerifiedOffer {
	t.Helper()
	fx.mu.Lock()
	defer fx.mu.Unlock()
	rf := fx.relays[hop]
	rf.nonce++
	now := fx.clock.Now()
	q := market.ServiceQuote{
		Format:        market.ServiceQuoteFormat,
		Epoch:         fx.epoch,
		NodePub:       append([]byte(nil), rf.env.rcptPub...),
		OperatorAddr:  rf.operator.Hex(),
		Tier:          rf.tier,
		PricePerByte:  newPrice,
		MinGrantBytes: 1200,
		MaxBytes:      60000,
		MaxPaths:      16,
		ValidFrom:     now.Add(-time.Minute).Unix(),
		ValidUntil:    now.Add(15 * time.Minute).Unix(),
		Nonce:         rf.nonce,
	}
	sq, err := market.SignServiceQuote(q, rf.env.rcptPriv)
	if err != nil {
		t.Fatalf("SignServiceQuote hop %d: %v", hop, err)
	}
	opView := fx.backend.AsAccount(rf.operator)
	if err := opView.UpdateQuote(context.Background(), sq); err != nil {
		t.Fatalf("UpdateQuote hop %d: %v", hop, err)
	}
	var nodePub [32]byte
	copy(nodePub[:], rf.env.rcptPub)
	rec, err := fx.backend.GetRelay(context.Background(), nodePub)
	if err != nil {
		t.Fatalf("GetRelay hop %d: %v", hop, err)
	}
	offer, err := market.VerifyOffer(sq, market.VerifyOptions{
		Epoch:  fx.epoch,
		NowFn:  fx.clock.Now,
		Record: &rec,
	}, 1000)
	if err != nil {
		t.Fatalf("VerifyOffer hop %d: %v", hop, err)
	}
	if err := rf.engine.Activate(offer); err != nil {
		t.Fatalf("PricingEngine.Activate hop %d: %v", hop, err)
	}
	fx.dirInput.Quotes[nodePub] = sq
	if err := fx.backend.Refresh(context.Background(), fx.dirInput); err != nil {
		t.Fatalf("market Refresh after hop %d quote update: %v", hop, err)
	}
	return offer
}

func (fx *marketThreeHopFixture) assignFreshBundle(t *testing.T, seed byte) *privroute.ClientRouteBundle {
	t.Helper()
	suite := threshold.NewSuite()
	now := fx.clock.Now()
	envs, _, err := privroute.AssignPrivateRoutes(
		context.Background(), suite, fx.dkg.PublicView(), fx.dir,
		[][]byte{fx.clientPub}, [32]byte{seed, seed + 1, seed + 2},
		torpath.SelectionConstraints{MinStake: 1000, ReuseCap: 4},
		now, 15*time.Minute, fx.signer,
	)
	if err != nil {
		t.Fatalf("AssignPrivateRoutes(seed=%d): %v", seed, err)
	}
	b, err := privroute.OpenRoute(fx.clientPriv, envs[0], suite, fx.dkg.PublicView(), fx.dir, now)
	if err != nil {
		t.Fatalf("OpenRoute(seed=%d): %v", seed, err)
	}
	return b
}

func (fx *marketThreeHopFixture) assignSameOrderBundle(t *testing.T, startSeed byte) *privroute.ClientRouteBundle {
	t.Helper()
	for s := int(startSeed); s < int(startSeed)+64; s++ {
		b := fx.assignFreshBundle(t, byte(s))
		if bytes.Equal(b.Hops[0].Pub, fx.relays[0].env.xPub) &&
			bytes.Equal(b.Hops[1].Pub, fx.relays[1].env.xPub) &&
			bytes.Equal(b.Hops[2].Pub, fx.relays[2].env.xPub) {
			return b
		}
	}
	t.Fatal("failed to find route bundle matching [Entry, Middle, Exit] order")
	return nil
}

func makePriceFunc(prices map[[32]byte]uint64) func([]byte) uint64 {
	return func(nodePub []byte) uint64 {
		if len(nodePub) != 32 {
			return 0
		}
		return prices[[32]byte(nodePub)]
	}
}

func TestReverseGrantPriceFloorAllPayees(t *testing.T) {
	const denom = uint64(60000)

	cases := []struct {
		name           string
		hop            int
		dir            string
		payeeHop       int // index into [Entry=0, Middle=1, Exit=2]
		validatorHop   int // relay that receives CmdVoucherFund and drops before Escrow
		badPrice       uint64
		goodPrice      uint64
		expectRejected bool // always true on first attempt
	}{
		{
			name:         "Link0_REV_PayeeEntry",
			hop:          0,
			dir:          onionmeter.DirectionReverse,
			payeeHop:     0,
			validatorHop: 0,
			badPrice:     1,
			goodPrice:    2,
		},
		{
			name:         "Link1_FWD_PayeeEntry",
			hop:          1,
			dir:          onionmeter.DirectionForward,
			payeeHop:     0,
			validatorHop: 0,
			badPrice:     1,
			goodPrice:    2,
		},
		{
			name:         "Link1_REV_PayeeMiddle",
			hop:          1,
			dir:          onionmeter.DirectionReverse,
			payeeHop:     1,
			validatorHop: 0, // Entry processes voucherSubDownLink for Middle!
			badPrice:     2,
			goodPrice:    3,
		},
		{
			name:         "Link2_FWD_PayeeMiddle",
			hop:          2,
			dir:          onionmeter.DirectionForward,
			payeeHop:     1,
			validatorHop: 1,
			badPrice:     2,
			goodPrice:    3,
		},
		{
			name:         "Link2_REV_PayeeExit",
			hop:          2,
			dir:          onionmeter.DirectionReverse,
			payeeHop:     2,
			validatorHop: 1, // Middle processes voucherSubDownLink for Exit!
			badPrice:     4,
			goodPrice:    5,
		},
		{
			name:         "Link3_FWD_PayeeExit",
			hop:          3,
			dir:          onionmeter.DirectionForward,
			payeeHop:     2,
			validatorHop: 2,
			badPrice:     4,
			goodPrice:    5,
		},
	}

	for idx, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, err := escrow.OpenService("", 2*time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			ks, err := blindvoucher.GenerateIssuerKeySet(denom, now.Add(-time.Minute), now.Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			if err := svc.RegisterKeySet(ks); err != nil {
				t.Fatal(err)
			}
			if _, err := svc.Deposit("alice", denom*2); err != nil {
				t.Fatal(err)
			}
			vouchers := mintWalletEntries(t, svc, "alice", &ks.Public, 2, now)

			fx := setupMarketThreeHopFixture(
				t,
				[3]uint64{2, 3, 5},
				[3]string{market.TierBasic, market.TierStandard, market.TierHighAssurance},
				svc,
				30*time.Second,
			)

			// Establish raw 3-hop circuit over real UDP without funding any vouchers yet.
			cc, err := DialOnionCircuit(dialUDPFrame(t, fx.bundle.Hops[0].Addr), fx.bundle, DefaultCellSize, nil)
			if err != nil {
				t.Fatalf("DialOnionCircuit: %v", err)
			}
			defer cc.Close()

			_, rcptPriv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			exitAckPub, exitAckPriv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			cc.receiptPriv = rcptPriv
			cc.receiptPub = rcptPriv.Public().(ed25519.PublicKey)
			cc.exitAckPriv = exitAckPriv
			cc.exitAckPub = exitAckPub

			priceMap := map[[32]byte]uint64{
				[32]byte(fx.relays[0].env.rcptPub): 2,
				[32]byte(fx.relays[1].env.rcptPub): 3,
				[32]byte(fx.relays[2].env.rcptPub): 5,
			}
			// Inject below-floor price for this link's payee.
			priceMap[[32]byte(fx.relays[tc.payeeHop].env.rcptPub)] = tc.badPrice

			cc.meterCfg = &MeterConfig{
				RequireEscrowBacked:  true,
				EscrowPub:            svc.EscrowPub(),
				PayExitForward:       true,
				MaxBytes:             9600,
				GrantTTL:             5 * time.Minute,
				ControlRetryInterval: 15 * time.Millisecond,
				ControlMaxRetries:    2,
				PriceForNode:         makePriceFunc(priceMap),
				NowFn:                fx.clock.Now,
			}

			valRelay := fx.relays[tc.validatorHop].env.node
			droppedBefore := valRelay.Stats.DroppedAuth.Load()

			// 1. Below-floor voucher MUST be rejected BEFORE Escrow redemption!
			v := vouchers[0]
			if _, err := cc.fundLinkOrder(tc.hop, tc.dir, v, false); err == nil {
				t.Fatalf("case %d (%s): expected below-floor rejection at price=%d (floor=%d)", idx, tc.name, tc.badPrice, tc.goodPrice)
			}
			droppedAfter := valRelay.Stats.DroppedAuth.Load()
			if droppedAfter <= droppedBefore {
				t.Fatalf("case %s: validator relay %s DroppedAuth did not increment (before=%d after=%d)",
					tc.name, valRelay.Label, droppedBefore, droppedAfter)
			}
			cons := svc.AuditConservation()
			if cons.SpentNullifiers != 0 || cons.GrantLockedTotal != 0 {
				t.Fatalf("case %s: rejected below-floor order burned voucher or locked funds: %+v", tc.name, cons)
			}

			// 2. Reconcile unspent voucher locally and resubmit the EXACT SAME voucher at valid floor price!
			v.Pending = false
			priceMap[[32]byte(fx.relays[tc.payeeHop].env.rcptPub)] = tc.goodPrice

			grant, err := cc.fundLinkOrder(tc.hop, tc.dir, v, false)
			if err != nil {
				t.Fatalf("case %s: exact same voucher should succeed at valid price %d, got err: %v", tc.name, tc.goodPrice, err)
			}
			if grant.PricePerByte != tc.goodPrice || grant.VoucherNullifier != v.Voucher.Nullifier {
				t.Fatalf("case %s: unexpected grant price=%d nullifier=%s", tc.name, grant.PricePerByte, grant.VoucherNullifier)
			}
			consAfter := svc.AuditConservation()
			if consAfter.SpentNullifiers != 1 || consAfter.GrantLockedTotal == 0 {
				t.Fatalf("case %s: expected exactly 1 spent nullifier after valid funding: %+v", tc.name, consAfter)
			}
		})
	}

	// Verify Link 0 FORWARD via voucherSubLink0 is rejected by MarketOrderValidator with 0 burned vouchers,
	// AND verify defense-in-depth handleLinkHello rejects a below-floor reverse grant on Middle!
	t.Run("Link0_FWD_RejectedAndDefenseInDepthLinkHello", func(t *testing.T) {
		svc, err := escrow.OpenService("", 2*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC().Truncate(time.Second)
		ks, err := blindvoucher.GenerateIssuerKeySet(denom, now.Add(-time.Minute), now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.RegisterKeySet(ks); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Deposit("alice", denom*4); err != nil {
			t.Fatal(err)
		}
		vouchers := mintWalletEntries(t, svc, "alice", &ks.Public, 4, now)
		fx := setupMarketThreeHopFixture(
			t,
			[3]uint64{2, 3, 5},
			[3]string{market.TierBasic, market.TierStandard, market.TierHighAssurance},
			svc,
			30*time.Second,
		)
		cc, err := DialOnionCircuit(dialUDPFrame(t, fx.bundle.Hops[0].Addr), fx.bundle, DefaultCellSize, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer cc.Close()
		_, rcptPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cc.receiptPriv = rcptPriv
		cc.receiptPub = rcptPriv.Public().(ed25519.PublicKey)
		cc.meterCfg = &MeterConfig{
			RequireEscrowBacked:  true,
			EscrowPub:            svc.EscrowPub(),
			PricePerByte:         2,
			MaxBytes:             9600,
			GrantTTL:             5 * time.Minute,
			ControlRetryInterval: 15 * time.Millisecond,
			ControlMaxRetries:    2,
			NowFn:                fx.clock.Now,
		}
		entryNode := fx.relays[0].env.node
		beforeDrop := entryNode.Stats.DroppedAuth.Load()
		if _, err := cc.fundLinkOrder(0, onionmeter.DirectionForward, vouchers[0], false); err == nil {
			t.Fatal("expected Link 0 FORWARD voucher order to be rejected by MarketOrderValidator")
		}
		if entryNode.Stats.DroppedAuth.Load() <= beforeDrop {
			t.Fatal("expected Entry DroppedAuth to increment on Link 0 FORWARD paid voucher")
		}
		if cons := svc.AuditConservation(); cons.SpentNullifiers != 0 || cons.GrantLockedTotal != 0 {
			t.Fatalf("Link 0 FORWARD rejection must burn 0 vouchers: %+v", cons)
		}

		// Defense-in-depth: send a forged/misconfigured LinkHello to Middle whose revGrant has price=2 < Middle floor=3.
		entryEnv := fx.relays[0].env
		midEnv := fx.relays[1].env
		entryNode.mu.RLock()
		entrySt := entryNode.byUp[cc.CircID]
		downCID := entrySt.downCircID
		entryNode.mu.RUnlock()

		// Mint two Escrow grants directly (fwd1 at price 2, rev1 at below-floor price 2 for Middle).
		vouchers[0].Pending = false
		priv0, _ := vouchers[0].PrivateKey()
		priv1, _ := vouchers[1].PrivateKey()
		cidHex := hex.EncodeToString(downCID[:])
		exp := fx.clock.Now().Add(5 * time.Minute)
		authFwd, err := blindvoucher.SignRedeemAuthorization(vouchers[0].Voucher, priv0, fx.epoch, onionmeter.DirectionForward, entryEnv.rcptPub, midEnv.rcptPub, 2400, 2, exp)
		if err != nil {
			t.Fatal(err)
		}
		authRevBad, err := blindvoucher.SignRedeemAuthorization(vouchers[1].Voucher, priv1, fx.epoch, onionmeter.DirectionReverse, midEnv.rcptPub, entryEnv.rcptPub, 2400, 2, exp)
		if err != nil {
			t.Fatal(err)
		}
		fwdG, err := svc.RedeemVoucherForGrant(vouchers[0].Voucher, authFwd, cidHex, fx.clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		revBadG, err := svc.RedeemVoucherForGrant(vouchers[1].Voucher, authRevBad, cidHex, fx.clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		hello, err := encodeLinkHelloWithGrants(entryEnv.rcptPriv, downCID, fwdG, revBadG)
		if err != nil {
			t.Fatal(err)
		}
		hcell, err := EncodeControlCell(CmdLinkHello, downCID, hello, 0)
		if err != nil {
			t.Fatal(err)
		}
		midDropBefore := midEnv.node.Stats.DroppedAuth.Load()
		midEnv.node.handleLinkHello(hcell)
		if midEnv.node.Stats.DroppedAuth.Load() <= midDropBefore {
			t.Fatal("defense-in-depth: Middle handleLinkHello must reject below-floor reverse grant")
		}
		midEnv.node.mu.RLock()
		midSt := midEnv.node.byUp[downCID]
		midEnv.node.mu.RUnlock()
		midSt.meterMu.RLock()
		installedRev := midSt.upRevSend
		midSt.meterMu.RUnlock()
		if installedRev != nil {
			t.Fatal("defense-in-depth: Middle must NOT install below-floor upRevSend")
		}

		// Now install a valid reverse grant (price=3) on Middle, hike Middle 3 -> 4,
		// and verify handleGrantRenew rejects a new reverse grant at stale price=3
		// while still accepting an idempotent retry of the already-active grant hash!
		priv2, _ := vouchers[2].PrivateKey()
		authRevOK, err := blindvoucher.SignRedeemAuthorization(vouchers[2].Voucher, priv2, fx.epoch, onionmeter.DirectionReverse, midEnv.rcptPub, entryEnv.rcptPub, 2400, 3, exp)
		if err != nil {
			t.Fatal(err)
		}
		revOKG, err := svc.RedeemVoucherForGrant(vouchers[2].Voucher, authRevOK, cidHex, fx.clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		helloOK, err := encodeLinkHelloWithGrants(entryEnv.rcptPriv, downCID, fwdG, revOKG)
		if err != nil {
			t.Fatal(err)
		}
		hcellOK, err := EncodeControlCell(CmdLinkHello, downCID, helloOK, 0)
		if err != nil {
			t.Fatal(err)
		}
		midEnv.node.handleLinkHello(hcellOK)
		midSt.meterMu.RLock()
		activeAfterOK := midSt.upRevSend
		midSt.meterMu.RUnlock()
		if activeAfterOK == nil || activeAfterOK.Grant().GrantHash != revOKG.GrantHash {
			t.Fatal("expected valid LinkHello to install Middle upRevSend")
		}

		// Hike Middle 3 -> 4 (still within 30s grace; renewals MUST NOT get grace!).
		fx.clock.Advance(time.Second)
		fx.publishQuote(t, 1, 4)

		priv3, _ := vouchers[3].PrivateKey()
		authRevStaleRenew, err := blindvoucher.SignRedeemAuthorization(vouchers[3].Voucher, priv3, fx.epoch, onionmeter.DirectionReverse, midEnv.rcptPub, entryEnv.rcptPub, 2400, 3, exp)
		if err != nil {
			t.Fatal(err)
		}
		revStaleG, err := svc.RedeemVoucherForGrant(vouchers[3].Voucher, authRevStaleRenew, cidHex, fx.clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		renewBadPl, err := encodeGrantRenew(entryEnv.rcptPriv, downCID, revStaleG)
		if err != nil {
			t.Fatal(err)
		}
		renewBadCell, err := EncodeControlCell(CmdGrantRenew, downCID, renewBadPl, 0)
		if err != nil {
			t.Fatal(err)
		}
		midDropBefore = midEnv.node.Stats.DroppedAuth.Load()
		midEnv.node.handleGrantRenew(renewBadCell)
		if midEnv.node.Stats.DroppedAuth.Load() <= midDropBefore {
			t.Fatal("defense-in-depth: Middle handleGrantRenew must reject below-floor reverse renewal")
		}
		if activeAfterOK.Grant().GrantHash != revOKG.GrantHash {
			t.Fatal("defense-in-depth: Middle upRevSend must remain on original grant after rejected renewal")
		}

		// Idempotent retry of already-active revOKG MUST NOT increment DroppedAuth even after price hike!
		renewDupPl, err := encodeGrantRenew(entryEnv.rcptPriv, downCID, revOKG)
		if err != nil {
			t.Fatal(err)
		}
		renewDupCell, err := EncodeControlCell(CmdGrantRenew, downCID, renewDupPl, 0)
		if err != nil {
			t.Fatal(err)
		}
		midDropBefore = midEnv.node.Stats.DroppedAuth.Load()
		midEnv.node.handleGrantRenew(renewDupCell)
		if midEnv.node.Stats.DroppedAuth.Load() != midDropBefore {
			t.Fatal("idempotent CmdGrantRenew retry of already-active grant must not be rejected after price hike")
		}
	})
}

func TestInFlightGraceAndMidCircuitPriceHike(t *testing.T) {
	const denom = uint64(60000)
	svc, err := escrow.OpenService("", 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	ks, err := blindvoucher.GenerateIssuerKeySet(denom, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterKeySet(ks); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Deposit("alice", denom*25); err != nil {
		t.Fatal(err)
	}
	vouchers := mintWalletEntries(t, svc, "alice", &ks.Public, 25, now)

	// Entry uses TierStandard so it can cleanly hike 2 -> 3 -> 4 within tier band [2, 6].
	fx := setupMarketThreeHopFixture(
		t,
		[3]uint64{2, 3, 5},
		[3]string{market.TierStandard, market.TierStandard, market.TierHighAssurance},
		svc,
		30*time.Second,
	)

	oldPrices := map[[32]byte]uint64{
		[32]byte(fx.relays[0].env.rcptPub): 2,
		[32]byte(fx.relays[1].env.rcptPub): 3,
		[32]byte(fx.relays[2].env.rcptPub): 5,
	}
	newPrices := map[[32]byte]uint64{
		[32]byte(fx.relays[0].env.rcptPub): 3,
		[32]byte(fx.relays[1].env.rcptPub): 4,
		[32]byte(fx.relays[2].env.rcptPub): 6,
	}

	// === 1. Pre-hike handshake accepted within 30s grace window ===
	// Trigger price hike AFTER CmdCreate/CmdExtend (st.createdAt = t0) but BEFORE
	// the very first CmdVoucherFund via AuthorizeVoucherSpend.
	var hikeOnce sync.Once
	cc1, err := DialOnionCircuitWithMeter(
		dialUDPFrame(t, fx.bundle.Hops[0].Addr), fx.bundle, DefaultCellSize, nil,
		&MeterConfig{
			RequireEscrowBacked:  true,
			EscrowPub:            svc.EscrowPub(),
			Vouchers:             vouchers[0:6],
			PayExitForward:       true,
			SyncRoundCap:         true,
			MaxBytes:             9600,
			GrantTTL:             5 * time.Minute,
			WindowBytes:          24000,
			AckIntervalBytes:     1200,
			ControlRetryInterval: 20 * time.Millisecond,
			ControlMaxRetries:    5,
			PriceForNode:         makePriceFunc(oldPrices),
			NowFn:                fx.clock.Now,
			AuthorizeVoucherSpend: func(VoucherSpendRequest) error {
				hikeOnce.Do(func() {
					fx.clock.Advance(time.Second)
					fx.publishQuote(t, 0, 3)
					fx.publishQuote(t, 1, 4)
					fx.publishQuote(t, 2, 6)
					fx.clock.Advance(5 * time.Second) // t0+6s: inside 30s grace!
				})
				return nil
			},
		},
	)
	if err != nil {
		t.Fatalf("pre-hike handshake should succeed within grace, got: %v", err)
	}
	if len(cc1.FundedGrants()) != 6 {
		t.Fatalf("cc1 funded grants = %d, want 6", len(cc1.FundedGrants()))
	}
	for _, fg := range cc1.FundedGrants() {
		wantPrice := oldPrices[[32]byte(fg.Grant.NodePub)]
		if fg.Grant.PricePerByte != wantPrice || fg.Grant.MaxBytes != 9600 {
			t.Fatalf("cc1 grant hop=%d dir=%s got price=%d maxB=%d, want price=%d maxB=9600",
				fg.Hop, fg.Grant.Direction, fg.Grant.PricePerByte, fg.Grant.MaxBytes, wantPrice)
		}
	}

	// Start RecvPacket on cc1 so live traffic and renewal work.
	revGot1 := make(chan []byte, 16)
	go func() {
		for {
			pkt, rerr := cc1.RecvPacket()
			if rerr != nil {
				return
			}
			revGot1 <- pkt
		}
	}()
	time.Sleep(25 * time.Millisecond)

	// === 2. Post-hike NEW handshake during grace MUST be rejected at old price ===
	spentBefore := svc.AuditConservation().SpentNullifiers
	entryDropBefore := fx.relays[0].env.node.Stats.DroppedAuth.Load()
	postHikeBundle := fx.assignSameOrderBundle(t, 90)
	if _, err := DialOnionCircuitWithMeter(
		dialUDPFrame(t, postHikeBundle.Hops[0].Addr), postHikeBundle, DefaultCellSize, nil,
		&MeterConfig{
			RequireEscrowBacked:  true,
			EscrowPub:            svc.EscrowPub(),
			Vouchers:             vouchers[6:12],
			PayExitForward:       true,
			SyncRoundCap:         true,
			MaxBytes:             9600,
			GrantTTL:             5 * time.Minute,
			ControlRetryInterval: 15 * time.Millisecond,
			ControlMaxRetries:    2,
			PriceForNode:         makePriceFunc(oldPrices),
			NowFn:                fx.clock.Now,
		},
	); err == nil {
		t.Fatal("post-hike handshake at old price during grace MUST be rejected")
	}
	if fx.relays[0].env.node.Stats.DroppedAuth.Load() <= entryDropBefore {
		t.Fatal("expected Entry DroppedAuth increment on post-hike old-price handshake")
	}
	if got := svc.AuditConservation().SpentNullifiers; got != spentBefore {
		t.Fatalf("post-hike rejection burned vouchers: spent=%d want=%d", got, spentBefore)
	}
	// Reset Pending on vouchers[6] (Escrow confirmed unspent) and verify new prices succeed.
	vouchers[6].Pending = false

	// === 3. Renewal on pre-hike circuit cc1 during grace MUST be rejected at old price ===
	entryDropBefore = fx.relays[0].env.node.Stats.DroppedAuth.Load()
	if _, err := cc1.RenewLinkGrant(0, onionmeter.DirectionReverse, vouchers[12]); err == nil {
		t.Fatal("renewal on pre-hike circuit at old price during grace MUST be rejected")
	}
	if fx.relays[0].env.node.Stats.DroppedAuth.Load() <= entryDropBefore {
		t.Fatal("expected Entry DroppedAuth increment on old-price renewal during grace")
	}
	if got := svc.AuditConservation().SpentNullifiers; got != spentBefore {
		t.Fatalf("old-price renewal rejection burned voucher: spent=%d want=%d", got, spentBefore)
	}
	vouchers[12].Pending = false

	// === 4. Already-locked grants on cc1 forward & settle at ORIGINAL locked prices (2/3/5) even AFTER grace expires ===
	fx.clock.Advance(35 * time.Second) // t0+41s: grace fully expired, current prices strictly 3/4/6!
	exitEnv := fx.relays[2].env
	var exitCirc CircID
	for i := 0; i < 2; i++ {
		if err := cc1.SendPacket([]byte(fmt.Sprintf("pre-hike-locked-%d", i))); err != nil {
			t.Fatalf("cc1 SendPacket %d: %v", i, err)
		}
		select {
		case got := <-exitEnv.exitQ:
			exitCirc = got.cid
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout waiting for cc1 forward packet %d at exit", i)
		}
	}
	if err := exitEnv.node.SendReverse(exitCirc, []byte("pre-hike-rev-reply"), DefaultCellSize); err != nil {
		t.Fatalf("SendReverse: %v", err)
	}
	select {
	case <-revGot1:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for cc1 reverse reply")
	}
	_ = cc1.Close()

	for _, rf := range fx.relays {
		for _, rcpt := range rf.env.node.Receipts() {
			if _, err := svc.SettleReceipt(rcpt, fx.clock.Now().Add(time.Second)); err != nil {
				t.Fatalf("SettleReceipt %s: %v", rf.env.label, err)
			}
		}
	}
	// 2 fwd (2400B) + 1 rev (1200B) = 3600B per relay at ORIGINAL locked prices 2/3/5!
	wantBalances := [3]uint64{3600 * 2, 3600 * 3, 3600 * 5}
	for hop := 0; hop < 3; hop++ {
		gotBal := svc.RelayBalance(fx.relays[hop].env.rcptPub)
		if gotBal != wantBalances[hop] {
			t.Fatalf("hop %d settled balance = %d, want %d (original locked price must survive price hike)",
				hop, gotBal, wantBalances[hop])
		}
	}

	// === 5. Idempotent retry succeeds AFTER a price hike + grace expiry ===
	// Drop the FIRST CmdVoucherAck sent by Entry (after Entry has already redeemed &
	// archived the Link 0 REV grant at price=3), then hike Entry 3 -> 4 and advance +35s
	// past grace. The client's retry MUST hit hasLockedGrantForOrder and succeed at price=3!
	var droppedAck atomic.Bool
	hook := func(label string, cmd byte, raw []byte) bool {
		if cmd == CmdVoucherAck && droppedAck.CompareAndSwap(false, true) {
			fx.clock.Advance(time.Second)
			fx.publishQuote(t, 0, 4) // Entry hikes 3 -> 4
			fx.clock.Advance(35 * time.Second)
			return true
		}
		return false
	}
	fx.relays[0].dropHook.Store(&hook)
	defer fx.relays[0].dropHook.Store(nil)

	// Client uses prices [3, 4, 6] for Link 0 REV (which is already locked before drop!),
	// and dynamically sees updated prices [4, 4, 6] for subsequent links.
	retryBundle := fx.assignSameOrderBundle(t, 120)
	ccRetry, err := DialOnionCircuitWithMeter(
		dialUDPFrame(t, retryBundle.Hops[0].Addr), retryBundle, DefaultCellSize, nil,
		&MeterConfig{
			RequireEscrowBacked:  true,
			EscrowPub:            svc.EscrowPub(),
			Vouchers:             vouchers[13:19],
			PayExitForward:       true,
			SyncRoundCap:         false,
			MaxBytes:             9600,
			GrantTTL:             5 * time.Minute,
			ControlRetryInterval: 20 * time.Millisecond,
			ControlMaxRetries:    6,
			PriceForNode: func(nodePub []byte) uint64 {
				if len(nodePub) != 32 {
					return 0
				}
				if offer, ok := fx.backend.LookupVerifiedOffer([32]byte(nodePub), fx.clock.Now()); ok {
					return offer.Record().PricePerByte
				}
				return newPrices[[32]byte(nodePub)]
			},
			NowFn: fx.clock.Now,
		},
	)
	if err != nil {
		t.Fatalf("idempotent CmdVoucherFund retry after price hike + grace expiry failed: %v", err)
	}
	defer ccRetry.Close()

	if !droppedAck.Load() {
		t.Fatal("expected WireDropHook to drop first CmdVoucherAck")
	}
	var link0Rev *onionmeter.LinkGrant
	for _, fg := range ccRetry.FundedGrants() {
		if fg.Hop == 0 && fg.Grant.Direction == onionmeter.DirectionReverse {
			link0Rev = fg.Grant
		}
	}
	if link0Rev == nil || link0Rev.PricePerByte != 3 {
		t.Fatalf("expected idempotently retried Link 0 REV to preserve locked price=3, got %+v", link0Rev)
	}
}

func TestSixVoucherStreamConfigRejected(t *testing.T) {
	const denom = uint64(60000)

	for _, policy := range []string{"adaptive", "static"} {
		t.Run("StreamPolicy_"+policy, func(t *testing.T) {
			svc, err := escrow.OpenService("", 2*time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			ks, err := blindvoucher.GenerateIssuerKeySet(denom, now.Add(-time.Minute), now.Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			if err := svc.RegisterKeySet(ks); err != nil {
				t.Fatal(err)
			}
			if _, err := svc.Deposit("alice", denom*8); err != nil {
				t.Fatal(err)
			}
			vouchers := mintWalletEntries(t, svc, "alice", &ks.Public, 8, now)
			wallet := &blindvoucher.Wallet{Entries: vouchers}
			walletPath := filepath.Join(t.TempDir(), "wallet.json")
			if err := blindvoucher.SaveWalletJSON(walletPath, wallet); err != nil {
				t.Fatal(err)
			}
			walletBefore, err := os.ReadFile(walletPath)
			if err != nil {
				t.Fatal(err)
			}
			journalPath := filepath.Join(t.TempDir(), "journal.json")

			fx := setupMarketThreeHopFixture(
				t,
				[3]uint64{2, 3, 5},
				[3]string{market.TierBasic, market.TierStandard, market.TierHighAssurance},
				svc,
				30*time.Second,
			)

			// Must reject fail-closed before UDP/journal/redemption with 0 panic!
			_, err = DialOnionCircuitWithMeter(
				dialUDPFrame(t, fx.bundle.Hops[0].Addr), fx.bundle, DefaultCellSize, nil,
				&MeterConfig{
					RequireEscrowBacked: true,
					EscrowPub:           svc.EscrowPub(),
					Vouchers:            vouchers,
					PayExitForward:      true,
					AutoRenew:           true,
					StreamPolicy:        policy,
					WalletPath:          walletPath,
					WalletRef:           wallet,
					JournalPath:         journalPath,
					MaxBytes:            9600,
					PricePerByte:        5,
					GrantTTL:            5 * time.Minute,
				},
			)
			if !errors.Is(err, ErrUnsupportedSixVoucherStream) {
				t.Fatalf("policy=%q got err=%v, want ErrUnsupportedSixVoucherStream", policy, err)
			}

			// Verify 0 circuits created, 0 wallet mutations, 0 journal created, 0 locked Escrow grants.
			for _, rf := range fx.relays {
				if got := rf.env.node.Stats.CircuitsCreated.Load(); got != 0 {
					t.Fatalf("relay %s created %d circuits despite config rejection", rf.env.label, got)
				}
			}
			for i, v := range vouchers {
				if v.Spent || v.Pending {
					t.Fatalf("voucher %d mutated (spent=%v pending=%v)", i, v.Spent, v.Pending)
				}
			}
			walletAfter, err := os.ReadFile(walletPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(walletBefore, walletAfter) {
				t.Fatal("wallet file on disk was mutated on rejected config")
			}
			if _, statErr := os.Stat(journalPath); !os.IsNotExist(statErr) {
				t.Fatalf("journal file should not be created on rejected config (statErr=%v)", statErr)
			}
			if cons := svc.AuditConservation(); cons.SpentNullifiers != 0 || cons.GrantLockedTotal != 0 {
				t.Fatalf("Escrow state mutated on rejected config: %+v", cons)
			}

			// Defense-in-depth: direct fundAllLinksEscrow must also fail closed.
			direct := &ClientCircuit{
				meterCfg: &MeterConfig{PayExitForward: true, StreamPolicy: policy},
			}
			if derr := direct.fundAllLinksEscrow(vouchers); !errors.Is(derr, ErrUnsupportedSixVoucherStream) {
				t.Fatalf("direct fundAllLinksEscrow got %v, want ErrUnsupportedSixVoucherStream", derr)
			}
		})
	}
}

func TestHeterogeneousSixVoucherSyncRoundCapAndBudgetGuard(t *testing.T) {
	const (
		denom          = uint64(60000)
		clientMaxBytes = uint64(9600)
	)
	svc, err := escrow.OpenService("", 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	ks, err := blindvoucher.GenerateIssuerKeySet(denom, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterKeySet(ks); err != nil {
		t.Fatal(err)
	}
	// Mint 9 vouchers: 6 initial + 1 renewal (first fails below floor, recovered, then succeeds) + 1 over-budget + 1 spare.
	if _, err := svc.Deposit("alice", denom*9); err != nil {
		t.Fatal(err)
	}
	vouchers := mintWalletEntries(t, svc, "alice", &ks.Public, 9, now)

	fx := setupMarketThreeHopFixture(
		t,
		[3]uint64{2, 3, 5},
		[3]string{market.TierBasic, market.TierStandard, market.TierHighAssurance},
		svc,
		30*time.Second,
	)

	// Cross-check market.EstimatePath agrees with SyncRoundCap == 9600 for 2/3/5 + D=60000 + ClientMaxBytes=9600.
	var offers [3]market.VerifiedOffer
	for hop := 0; hop < 3; hop++ {
		o, ok := fx.backend.LookupVerifiedOffer([32]byte(fx.relays[hop].env.rcptPub), fx.clock.Now())
		if !ok {
			t.Fatalf("missing verified offer hop %d", hop)
		}
		offers[hop] = o
	}
	est, err := market.EstimatePath(offers, market.BudgetSpec{
		TargetForwardBytes:  3600,
		TargetReverseBytes:  2400,
		VoucherDenomination: denom,
		PayExitForward:      true,
		CellSize:            DefaultCellSize,
		ClientMaxBytes:      clientMaxBytes,
		NowFn:               fx.clock.Now,
	})
	if err != nil {
		t.Fatalf("EstimatePath: %v", err)
	}
	if est.RoundBytes != clientMaxBytes {
		t.Fatalf("EstimatePath RoundBytes = %d, want %d", est.RoundBytes, clientMaxBytes)
	}

	// BudgetTracker caps total credits to 7 vouchers (6 initial + 1 renewal).
	tracker := NewBudgetTracker(7 * denom)
	var callbackMu sync.Mutex
	var callbackGrants []*ClientFundedGrant
	var useStaleBounds atomic.Bool
	staleBounds := map[[32]byte]NodeQuoteBounds{
		[32]byte(fx.relays[0].env.rcptPub): {PricePerByte: 2, MaxBytes: 60000, MinGrantBytes: 1200},
		[32]byte(fx.relays[1].env.rcptPub): {PricePerByte: 3, MaxBytes: 60000, MinGrantBytes: 1200},
		[32]byte(fx.relays[2].env.rcptPub): {PricePerByte: 5, MaxBytes: 60000, MinGrantBytes: 1200},
	}
	liveLookup := QuoteBoundsFromLookup(fx.backend, fx.clock.Now)

	cc, err := DialOnionCircuitWithMeter(
		dialUDPFrame(t, fx.bundle.Hops[0].Addr), fx.bundle, DefaultCellSize, nil,
		&MeterConfig{
			RequireEscrowBacked:  true,
			EscrowPub:            svc.EscrowPub(),
			Vouchers:             vouchers[:6],
			PayExitForward:       true,
			SyncRoundCap:         true,
			MaxBytes:             clientMaxBytes,
			GrantTTL:             5 * time.Minute,
			WindowBytes:          24000,
			AckIntervalBytes:     1200,
			ControlRetryInterval: 15 * time.Millisecond,
			ControlMaxRetries:    3,
			QuoteBoundsForNode: func(nodePub []byte) (NodeQuoteBounds, bool) {
				if useStaleBounds.Load() {
					if len(nodePub) != 32 {
						return NodeQuoteBounds{}, false
					}
					b, ok := staleBounds[[32]byte(nodePub)]
					return b, ok
				}
				return liveLookup(nodePub)
			},
			AuthorizeVoucherSpend: tracker.Authorize,
			OnFundedGrant: func(fg *ClientFundedGrant) {
				tracker.OnFundedGrant(fg)
				callbackMu.Lock()
				callbackGrants = append(callbackGrants, fg)
				callbackMu.Unlock()
				// Mutate callback copy to verify deep-clone isolation against cc.FundedGrants().
				if len(fg.RedeemPriv) > 0 {
					fg.RedeemPriv[0] ^= 0xff
				}
				fg.Grant.MaxBytes = 1
			},
			NowFn: fx.clock.Now,
		},
	)
	if err != nil {
		t.Fatalf("DialOnionCircuitWithMeter heterogeneous 6-voucher: %v", err)
	}

	// Verify all 6 paid grants + fwd0 lock MaxBytes=9600 with respective prices 2/2/3/3/5/5.
	funded := cc.FundedGrants()
	if len(funded) != 6 {
		t.Fatalf("funded grants = %d, want 6", len(funded))
	}
	callbackMu.Lock()
	cbCount := len(callbackGrants)
	callbackMu.Unlock()
	if cbCount != 6 {
		t.Fatalf("OnFundedGrant fired %d times, want 6", cbCount)
	}
	wantByLink := map[string]uint64{
		"0:" + onionmeter.DirectionReverse: 2,
		"1:" + onionmeter.DirectionForward: 2,
		"1:" + onionmeter.DirectionReverse: 3,
		"2:" + onionmeter.DirectionForward: 3,
		"2:" + onionmeter.DirectionReverse: 5,
		"3:" + onionmeter.DirectionForward: 5,
	}
	for _, fg := range funded {
		key := fmt.Sprintf("%d:%s", fg.Hop, fg.Grant.Direction)
		wantP, ok := wantByLink[key]
		if !ok {
			t.Fatalf("unexpected funded link %s", key)
		}
		if fg.Grant.PricePerByte != wantP || fg.Grant.MaxBytes != clientMaxBytes {
			t.Fatalf("link %s got price=%d maxB=%d, want price=%d maxB=%d (deep clone check)",
				key, fg.Grant.PricePerByte, fg.Grant.MaxBytes, wantP, clientMaxBytes)
		}
		delete(wantByLink, key)
	}
	if len(wantByLink) != 0 {
		t.Fatalf("missing funded links: %+v", wantByLink)
	}
	// Verify fwd0 flow-control grant also locked MaxBytes=9600 & PricePerByte=2.
	var fwd0 *onionmeter.LinkGrant
	for _, g := range cc.Grants() {
		if g.Direction == onionmeter.DirectionForward && bytes.Equal(g.NodePub, cc.receiptPub) {
			fwd0 = g
		}
	}
	if fwd0 == nil || fwd0.MaxBytes != clientMaxBytes || fwd0.PricePerByte != 2 {
		t.Fatalf("fwd0 grant = %+v, want MaxBytes=%d PricePerByte=2", fwd0, clientMaxBytes)
	}

	st := tracker.Stats()
	if st.ConfirmedCredits != 6*denom || st.ReservedCredits != 0 || st.RemainingCredits != denom || st.ConfirmedCount != 6 {
		t.Fatalf("unexpected tracker stats after initial dial: %+v", st)
	}

	// Start reverse reader and forward real bidirectional traffic: 3 fwd (3600B) + 2 rev (2400B) = 6000B per relay!
	revGot := make(chan []byte, 16)
	recvDone := make(chan struct{})
	go func() {
		defer close(recvDone)
		for {
			pkt, rerr := cc.RecvPacket()
			if rerr != nil {
				return
			}
			revGot <- pkt
		}
	}()
	time.Sleep(25 * time.Millisecond)

	exitEnv := fx.relays[2].env
	var exitCirc CircID
	for i := 0; i < 3; i++ {
		if err := cc.SendPacket([]byte(fmt.Sprintf("het-fwd-%d", i))); err != nil {
			t.Fatalf("SendPacket %d: %v", i, err)
		}
		select {
		case got := <-exitEnv.exitQ:
			exitCirc = got.cid
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout waiting for forward frame %d at exit", i)
		}
	}
	for i := 0; i < 2; i++ {
		if err := exitEnv.node.SendReverse(exitCirc, []byte(fmt.Sprintf("het-rev-%d", i)), DefaultCellSize); err != nil {
			t.Fatalf("SendReverse %d: %v", i, err)
		}
		select {
		case <-revGot:
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout waiting for reverse frame %d at client", i)
		}
	}

	// === BudgetTracker failed-renewal release + SyncRoundCap live renewal + over-budget guard ===
	// Hike Entry price 2 -> 3 while temporarily forcing client to offer stale price 2 -> renewal fails without consuming voucher!
	fx.clock.Advance(time.Second)
	fx.publishQuote(t, 0, 3)
	useStaleBounds.Store(true)

	spareRenew := vouchers[6]
	if _, err := cc.RenewLinkGrant(0, onionmeter.DirectionReverse, spareRenew); err == nil {
		t.Fatal("expected renewal at stale price 2 after hike to 3 to fail")
	}
	// Fail-closed: while pending/unreconciled, reservation MUST remain held.
	stPending := tracker.Stats()
	if stPending.ReservedCredits != denom || stPending.RemainingCredits != 0 || stPending.ReservedCount != 1 {
		t.Fatalf("pending renewal must remain reserved fail-closed: %+v", stPending)
	}
	if cons := svc.AuditConservation(); cons.SpentNullifiers != 6 {
		t.Fatalf("failed renewal must not consume voucher on Escrow: spent=%d", cons.SpentNullifiers)
	}

	// Confirm unspent on Escrow -> recover voucher & release reservation!
	spareRenew.Pending = false
	if !tracker.Release(spareRenew.Voucher.Nullifier) {
		t.Fatal("expected BudgetTracker.Release to free unconfirmed reservation")
	}
	stReleased := tracker.Stats()
	if stReleased.ReservedCredits != 0 || stReleased.RemainingCredits != denom {
		t.Fatalf("unexpected tracker stats after Release: %+v", stReleased)
	}

	// Switch back to fresh market lookup (Entry=3, Middle=3, Exit=5 -> SyncRoundCap still 9600) and renew!
	useStaleBounds.Store(false)
	renewed, err := cc.RenewLinkGrant(0, onionmeter.DirectionReverse, spareRenew)
	if err != nil {
		t.Fatalf("RenewLinkGrant with fresh market quotes failed: %v", err)
	}
	if renewed.PricePerByte != 3 || renewed.MaxBytes != clientMaxBytes {
		t.Fatalf("renewed grant got price=%d maxB=%d, want price=3 maxB=%d",
			renewed.PricePerByte, renewed.MaxBytes, clientMaxBytes)
	}
	if tracker.Release(spareRenew.Voucher.Nullifier) {
		t.Fatal("BudgetTracker.Release MUST NOT release an already-confirmed spend")
	}
	stFull := tracker.Stats()
	if stFull.ConfirmedCredits != 7*denom || stFull.RemainingCredits != 0 || stFull.ConfirmedCount != 7 {
		t.Fatalf("unexpected tracker stats after 7th confirmed voucher: %+v", stFull)
	}

	// Over-budget 8th voucher MUST be blocked BEFORE journal/UDP without burning voucher!
	spareOverBudget := vouchers[7]
	if _, err := cc.RenewLinkGrant(1, onionmeter.DirectionForward, spareOverBudget); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("expected ErrBudgetExceeded on over-budget renewal, got %v", err)
	}
	if spareOverBudget.Spent || spareOverBudget.Pending {
		t.Fatalf("over-budget voucher was mutated: spent=%v pending=%v", spareOverBudget.Spent, spareOverBudget.Pending)
	}
	if cons := svc.AuditConservation(); cons.SpentNullifiers != 7 {
		t.Fatalf("over-budget renewal must not touch Escrow: spent=%d want=7", cons.SpentNullifiers)
	}

	// Verify CancelSendOperations fences sends/renewals WITHOUT tearing down RecvPacket during drain!
	cc.CancelSendOperations()
	if err := cc.SendPacket([]byte("after-cancel")); !errors.Is(err, context.Canceled) {
		t.Fatalf("SendPacket after CancelSendOperations got %v, want context.Canceled", err)
	}
	if _, err := cc.RenewLinkGrant(1, onionmeter.DirectionForward, vouchers[8]); !errors.Is(err, context.Canceled) {
		t.Fatalf("RenewLinkGrant after CancelSendOperations got %v, want context.Canceled", err)
	}
	select {
	case <-recvDone:
		t.Fatal("CancelSendOperations must NOT tear down RecvPacket while draining")
	default:
	}

	_ = cc.Close()
	<-recvDone

	// Settle all 3 relays on Escrow and verify exact wireBytes * ownPrice payouts!
	for _, rf := range fx.relays {
		for _, rcpt := range rf.env.node.Receipts() {
			if _, err := svc.SettleReceipt(rcpt, fx.clock.Now().Add(time.Second)); err != nil {
				t.Fatalf("SettleReceipt %s (%s): %v", rf.env.label, rcpt.Direction, err)
			}
		}
	}
	// 3 fwd (3600B) + 2 rev (2400B) = 6000B per relay at initial locked prices 2/3/5!
	wantPays := [3]uint64{6000 * 2, 6000 * 3, 6000 * 5}
	for hop := 0; hop < 3; hop++ {
		if got := svc.RelayBalance(fx.relays[hop].env.rcptPub); got != wantPays[hop] {
			t.Fatalf("hop %d payout = %d, want %d", hop, got, wantPays[hop])
		}
	}

	// Claim post-expiry refunds for all 7 funded grants and assert exact Escrow conservation!
	afterGrace := fx.clock.Now().Add(5*time.Minute + 3*time.Minute)
	for _, fg := range cc.FundedGrants() {
		auth, err := blindvoucher.SignRefundAuthorization(fg.Grant.GrantHash, "alice-refund", fg.RedeemPriv)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.ClaimGrantRefund(fg.Grant.GrantHash, auth, afterGrace); err != nil {
			t.Fatalf("ClaimGrantRefund hop=%d dir=%s: %v", fg.Hop, fg.Grant.Direction, err)
		}
	}
	if cons := svc.AuditConservation(); !cons.Conserved || cons.GrantLockedTotal != 0 {
		t.Fatalf("conservation mismatch after refunds: %+v", cons)
	}

	// Concurrency smoke check for BudgetTracker under -race.
	concTracker := NewBudgetTracker(10 * denom)
	var wg sync.WaitGroup
	var confirmed atomic.Int64
	for i := 0; i < 20; i++ {
		n := fmt.Sprintf("%064x", i+1)
		wg.Add(1)
		go func(id int, nul string) {
			defer wg.Done()
			if err := concTracker.Reserve(nul, denom); err != nil {
				return
			}
			_ = concTracker.Stats()
			if id%2 == 0 {
				if err := concTracker.Confirm(nul); err == nil {
					confirmed.Add(1)
				}
			} else {
				concTracker.Release(nul)
			}
		}(i, n)
	}
	wg.Wait()
	cs := concTracker.Stats()
	if cs.ReservedCount != 0 || cs.ConfirmedCount != int(confirmed.Load()) || cs.CommittedCredits > 10*denom {
		t.Fatalf("concurrent BudgetTracker invariant broken: %+v confirmed=%d", cs, confirmed.Load())
	}
}
