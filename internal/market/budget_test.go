package market

import (
	"errors"
	"math"
	"testing"
	"time"
)

func quotedPath(t *testing.T) [3]VerifiedOffer {
	t.Helper()
	return [3]VerifiedOffer{
		makeOffer(t, 0, TierBasic, 2, 1),
		makeOffer(t, 1, TierStandard, 3, 1),
		makeOffer(t, 2, TierHighAssurance, 5, 1),
	}
}

func TestVoucherEstimates(t *testing.T) {
	path := quotedPath(t)
	for _, tc := range []struct {
		exit                                bool
		fwd, rev, links, count, fee, refund uint64
	}{
		{false, 12000, 12000, 5, 5, 180000, 120000},
		{true, 12000, 12000, 6, 6, 240000, 120000},
		{false, 12001, 0, 5, 7, 66000, 354000},
		{true, 12001, 0, 6, 9, 132000, 408000},
		{false, 0, 24001, 5, 11, 252000, 408000},
		{true, 0, 24001, 6, 12, 252000, 468000},
		{true, 1, 1, 6, 6, 24000, 336000},
		{true, 0, 0, 6, 6, 0, 360000},
	} {
		spec := BudgetSpec{TargetForwardBytes: tc.fwd, TargetReverseBytes: tc.rev, VoucherDenomination: 60000, PayExitForward: tc.exit, NowFn: testNow}
		got, err := EstimatePath(path, spec)
		mustOK(t, err)
		fwdPrice := uint64(5)
		if tc.exit {
			fwdPrice = 10
		}
		if got.ForwardPricePerByte != fwdPrice || got.ReversePricePerByte != 10 || got.PathPricePerByte != fwdPrice+10 ||
			got.RoundBytes != 12000 || got.InitialVouchers != tc.links || got.RequiredVouchers != tc.count ||
			got.EstimatedFeeCredits != tc.fee || got.RequiredVoucherCredits != tc.count*60000 ||
			got.EstimatedRefundCredits != tc.refund || got.EstimatedFeeCredits+got.EstimatedRefundCredits != got.RequiredVoucherCredits {
			t.Fatalf("%+v got %+v", tc, got)
		}
		spec.MaxTotalCredits = got.RequiredVoucherCredits
		spec.MaxPathPricePerByte = got.PathPricePerByte
		_, err = EstimatePath(path, spec)
		mustOK(t, err)
		spec.MaxTotalCredits--
		if _, err = EstimatePath(path, spec); !errors.Is(err, ErrBudget) {
			t.Fatal("face-value cap")
		}
		spec.MaxTotalCredits++
		spec.MaxPathPricePerByte--
		if _, err = EstimatePath(path, spec); !errors.Is(err, ErrBudget) {
			t.Fatal("combined price cap")
		}
	}
}

func TestBudgetAdmission(t *testing.T) {
	path := quotedPath(t)
	s := BudgetSpec{VoucherDenomination: 60000, RequiredTier: TierStandard, NowFn: testNow}
	_, err := EstimatePath(path, s)
	reject(t, err)
	path[0] = makeOffer(t, 0, TierStandard, 2, 1)
	_, err = EstimatePath(path, s)
	mustOK(t, err)
	s.RequiredTier = "unknown"
	_, err = EstimatePath(path, s)
	reject(t, err)
	s.RequiredTier = TierBasic
	for _, bad := range []func(*[3]VerifiedOffer){
		func(p *[3]VerifiedOffer) { p[1] = p[0] },
		func(p *[3]VerifiedOffer) { p[0].record.X25519Pub = p[2].record.X25519Pub },
		func(p *[3]VerifiedOffer) { p[1].epoch++ },
		func(p *[3]VerifiedOffer) { p[2].record.Status = StatusRestricted },
		func(p *[3]VerifiedOffer) { p[0].record.Online = false },
		func(p *[3]VerifiedOffer) { p[2].record.VirtualStake = 2999 },
		func(p *[3]VerifiedOffer) { p[0].record.VirtualStake = 1999 },
		func(p *[3]VerifiedOffer) { p[1].minGrant = 12001 },
		func(p *[3]VerifiedOffer) { p[0].record.MaxBytes = 1199 },
		func(p *[3]VerifiedOffer) { p[0].record.PricePerByte = 0 },
	} {
		clone := path
		bad(&clone)
		_, err = EstimatePath(clone, s)
		reject(t, err)
	}
	path[0].record.MaxBytes = 11999
	got, err := EstimatePath(path, s)
	mustOK(t, err)
	if got.RoundBytes != 10800 {
		t.Fatal("round capacity must align down")
	}
	s.NowFn = func() time.Time { return time.Unix(genesis+3601, 0) }
	_, err = EstimatePath(path, s)
	reject(t, err)
}

func TestBudgetOverflow(t *testing.T) {
	path := quotedPath(t)
	for _, s := range []BudgetSpec{
		{VoucherDenomination: 60000, TargetReverseBytes: math.MaxUint64},
		{VoucherDenomination: 60000, TargetForwardBytes: math.MaxUint64 / 2, CellSize: 1},
		{VoucherDenomination: math.MaxUint64},
	} {
		s.NowFn = testNow
		if _, err := EstimatePath(path, s); !errors.Is(err, ErrOverflow) {
			t.Fatalf("overflow: %v", err)
		}
	}
	for _, d := range []uint64{0, 5999} {
		_, err := EstimatePath(path, BudgetSpec{VoucherDenomination: d, NowFn: testNow})
		reject(t, err)
	}
	if v, err := checkedCost(math.MaxUint64-10, 5, 2); err != nil || v != math.MaxUint64 {
		t.Fatal("exact boundary")
	}
	if _, err := checkedCost(math.MaxUint64-9, 5, 2); !errors.Is(err, ErrOverflow) {
		t.Fatal("sum overflow")
	}
}

// Exercise the complete market boundary with real signed transactions.
// Funding, settlement and refund execution belong to the later circuit stage.
func TestAnvilRepriceAndEstimate(t *testing.T) {
	ctx := t.Context()
	c := startAnvil(t)
	admin := fundedKey(t, c)
	contract := deployMarket(t, c, admin)
	now := testNow()
	nowFn := func() time.Time { return now }
	b, err := NewEVMMarketBackend(ctx, c.url, contract, admin, Options{NowFn: nowFn})
	mustOK(t, err)
	defer b.Close()
	engine, err := NewPricingEngine(DefaultPricingPolicy(TierBasic, 2), nowFn)
	mustOK(t, err)
	var path [3]VerifiedOffer
	in := DirectoryInput{Epoch: 7, Endpoints: make(map[[32]byte]Endpoint), Quotes: make(map[[32]byte]SignedServiceQuote)}
	var entryOp *EVMMarketBackend
	anchor := func(i int, op *EVMMarketBackend, s SignedServiceQuote) {
		t.Helper()
		mustOK(t, op.UpdateQuote(ctx, s))
		n := [32]byte(s.Quote.NodePub)
		r, err := b.GetRelay(ctx, n)
		mustOK(t, err)
		path[i], err = VerifyOffer(s, VerifyOptions{Epoch: 7, Record: &r, NowFn: nowFn}, 1000)
		mustOK(t, err)
		in.Quotes[n] = s
	}
	for i, price := range []uint64{2, 3, 5} {
		k := fundedKey(t, c)
		op := b.WithSigner(k)
		if i == 0 {
			entryOp = op
		}
		reg, q, key := fixture(byte(i), k.Address())
		as := []string{"AS1", "AS2", "AS3"}[i]
		reg.ASIDHash = ASIDHash(as)
		reg.VirtualStake = uint64(i+1) * 1000
		reg.Tier = tierNames[i]
		q.Tier, q.PricePerByte = reg.Tier, price
		mustOK(t, op.RegisterRelay(ctx, reg))
		mustOK(t, op.SetRelayOnline(ctx, reg.NodePub, true))
		anchor(i, op, signed(t, q, key))
		in.Endpoints[reg.X25519Pub] = Endpoint{Addr: "relay-" + as, AS: as}
	}
	mustOK(t, b.Refresh(ctx, in))
	relays := b.ExportDirectoryDescriptors(now)
	if len(relays) != 3 || relays[0].Price != 2 {
		t.Fatal("unexpected initial directory")
	}
	old := path[0]
	mustOK(t, engine.Activate(old))
	start := now
	spec := BudgetSpec{TargetForwardBytes: 12000, TargetReverseBytes: 12000, VoucherDenomination: 60000,
		PayExitForward: true, MaxTotalCredits: 360000, MaxPathPricePerByte: 20, NowFn: nowFn}
	initial, err := EstimatePath(path, spec)
	mustOK(t, err)
	if initial.EstimatedFeeCredits != 240000 || initial.RequiredVoucherCredits != 360000 || initial.EstimatedRefundCredits != 120000 {
		t.Fatal("wrong initial budget")
	}
	now = now.Add(1 * time.Second)
	price, err := engine.Next(LoadSample{5, 5, 0, 60000})
	mustOK(t, err)
	if price != 3 {
		t.Fatal("low-price step lost")
	}
	_, _, key := fixture(0, old.record.Operator)
	q := in.Quotes[old.record.NodePub].Quote
	q.Nonce++
	q.PricePerByte = price
	anchor(0, entryOp, signed(t, q, key))
	mustOK(t, engine.Activate(path[0]))
	mustOK(t, b.Refresh(ctx, in))
	updated := b.ExportDirectoryDescriptors(now)
	if len(updated) != 3 || updated[0].Price != 3 || relays[0].Price != 2 || !engine.AcceptsInFlight(old.record.QuoteHash, start) {
		t.Fatal("price transition changed a snapshot or lost grace")
	}
	if _, err = EstimatePath(path, spec); !errors.Is(err, ErrBudget) {
		t.Fatal("new price must exceed previous cap")
	}
	spec.MaxPathPricePerByte = 22
	estimate, err := EstimatePath(path, spec)
	mustOK(t, err)
	if estimate.EstimatedFeeCredits != 264000 || estimate.RequiredVoucherCredits != 360000 || estimate.EstimatedRefundCredits != 96000 {
		t.Fatal("wrong repriced budget")
	}
}

func TestComputeSyncRoundCapWithClientMaxBytes(t *testing.T) {
	// R3-04 canonical case: 2/3/5 prices, D=60000, ClientMaxBytes=9600, 12000B bidirectional target.
	path := quotedPath(t)
	capBytes, err := ComputeSyncRoundCap(SyncRoundCapInput{
		VoucherDenomination: 60000,
		CellSize:            1200,
		ClientMaxBytes:      9600,
		Hops: []SyncRoundCapHop{
			{PricePerByte: 2, MaxBytes: 60000, MinGrantBytes: 1200},
			{PricePerByte: 3, MaxBytes: 60000, MinGrantBytes: 1200},
			{PricePerByte: 5, MaxBytes: 60000, MinGrantBytes: 1200},
		},
	})
	mustOK(t, err)
	if capBytes != 9600 {
		t.Fatalf("ComputeSyncRoundCap = %d, want 9600", capBytes)
	}

	// Unaligned ClientMaxBytes aligns down to a multiple of CellSize.
	capUnaligned, err := ComputeSyncRoundCap(SyncRoundCapInput{
		VoucherDenomination: 60000,
		ClientMaxBytes:      9599,
		Hops: []SyncRoundCapHop{
			{PricePerByte: 2},
			{PricePerByte: 3},
			{PricePerByte: 5},
		},
	})
	mustOK(t, err)
	if capUnaligned != 8400 {
		t.Fatalf("unaligned ClientMaxBytes = %d, want 8400", capUnaligned)
	}

	// ClientMaxBytes=0 disables client cap and falls back to bottleneck hop (60000/5=12000).
	capUnlimited, err := ComputeSyncRoundCap(SyncRoundCapInput{
		VoucherDenomination: 60000,
		ClientMaxBytes:      0,
		Hops: []SyncRoundCapHop{
			{PricePerByte: 2, MaxBytes: 0, MinGrantBytes: 1200},
			{PricePerByte: 3, MaxBytes: 0, MinGrantBytes: 1200},
			{PricePerByte: 5, MaxBytes: 0, MinGrantBytes: 1200},
		},
	})
	mustOK(t, err)
	if capUnlimited != 12000 {
		t.Fatalf("unlimited ClientMaxBytes = %d, want 12000", capUnlimited)
	}

	// Rejections: ClientMaxBytes below CellSize, below MinGrantBytes, zero denom, zero price, empty hops.
	for _, bad := range []SyncRoundCapInput{
		{VoucherDenomination: 0, Hops: []SyncRoundCapHop{{PricePerByte: 2}}},
		{VoucherDenomination: 60000, Hops: nil},
		{VoucherDenomination: 60000, Hops: []SyncRoundCapHop{{PricePerByte: 0}}},
		{VoucherDenomination: 60000, ClientMaxBytes: 1199, Hops: []SyncRoundCapHop{{PricePerByte: 2}}},
		{VoucherDenomination: 60000, ClientMaxBytes: 9600, Hops: []SyncRoundCapHop{{PricePerByte: 2, MinGrantBytes: 10800}}},
	} {
		if _, err := ComputeSyncRoundCap(bad); err == nil {
			t.Fatalf("expected error for %+v", bad)
		}
	}

	// EstimatePath must account for ClientMaxBytes=9600: 12000B each way requires 1 renewal per direction -> 12 vouchers!
	spec := BudgetSpec{
		TargetForwardBytes:  12000,
		TargetReverseBytes:  12000,
		VoucherDenomination: 60000,
		PayExitForward:      true,
		CellSize:            1200,
		ClientMaxBytes:      9600,
		NowFn:               testNow,
	}
	est, err := EstimatePath(path, spec)
	mustOK(t, err)
	if est.RoundBytes != 9600 || est.ForwardRenewals != 1 || est.ReverseRenewals != 1 ||
		est.InitialVouchers != 6 || est.RequiredVouchers != 12 ||
		est.RequiredVoucherCredits != 720000 || est.EstimatedFeeCredits != 240000 || est.EstimatedRefundCredits != 480000 {
		t.Fatalf("unexpected ClientMaxBytes estimate: %+v", est)
	}

	// Tight budget that fits 6 vouchers (360000) when ClientMaxBytes=0 must fail ErrBudget when ClientMaxBytes=9600.
	spec.MaxTotalCredits = 360000
	if _, err := EstimatePath(path, spec); !errors.Is(err, ErrBudget) {
		t.Fatalf("expected ErrBudget with ClientMaxBytes=9600, got %v", err)
	}
	spec.ClientMaxBytes = 0
	estUnlimited, err := EstimatePath(path, spec)
	mustOK(t, err)
	if estUnlimited.RoundBytes != 12000 || estUnlimited.RequiredVouchers != 6 {
		t.Fatalf("unexpected unlimited estimate: %+v", estUnlimited)
	}
}
