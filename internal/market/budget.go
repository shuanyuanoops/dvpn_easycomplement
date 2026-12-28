package market

import (
	"errors"
	"math"
	"time"

	"dvpn-sim/internal/torpath"
)

type BudgetSpec struct {
	TargetForwardBytes, TargetReverseBytes uint64
	// MaxTotalCredits caps the up-front face value of all required vouchers,
	// including refundable balances. Zero disables this cap.
	MaxTotalCredits uint64
	// Bidirectional reference price. Zero disables this cap.
	MaxPathPricePerByte uint64
	VoucherDenomination uint64
	PayExitForward      bool
	CellSize            uint64 // zero defaults to 1200
	// ClientMaxBytes optionally caps each Grant's MaxBytes (e.g. MeterConfig.MaxBytes).
	// Zero disables the client-side byte cap.
	ClientMaxBytes uint64
	RequiredTier   string
	NowFn          func() time.Time `json:"-"`
}

// SyncRoundCapHop supplies the price and byte bounds for one hop participating
// in synchronized round-cap computation.
type SyncRoundCapHop struct {
	PricePerByte  uint64
	MaxBytes      uint64 // optional per-hop upper byte cap; 0 means unlimited
	MinGrantBytes uint64 // optional per-hop lower byte floor; 0 means no floor
}

// SyncRoundCapInput parameterizes ComputeSyncRoundCap for both market budget
// estimation and live Scheme A circuit funding/renewal.
type SyncRoundCapInput struct {
	VoucherDenomination uint64
	CellSize            uint64 // zero defaults to 1200
	ClientMaxBytes      uint64 // optional client-side Grant byte cap; 0 means unlimited
	Hops                []SyncRoundCapHop
}

type QuoteEstimate struct {
	ForwardPricePerByte, ReversePricePerByte, PathPricePerByte uint64
	ForwardWireBytes, ReverseWireBytes                         uint64
	RoundBytes                                                 uint64
	ForwardRenewals, ReverseRenewals                           uint64
	InitialVouchers, RequiredVouchers                          uint64
	EstimatedFeeCredits                                        uint64
	RequiredVoucherCredits                                     uint64 // upper bound on locked credits for this estimate
	EstimatedRefundCredits                                     uint64
}

var (
	ErrBudget   = errors.New("market: path exceeds budget")
	ErrOverflow = errors.New("market: budget arithmetic overflow")
)

// checkedCost accumulates a sum of products without truncation.
func checkedCost(total, units, price uint64) (uint64, error) {
	if units != 0 && price > (math.MaxUint64-total)/units {
		return 0, ErrOverflow
	}
	return total + units*price, nil
}

func ceilDiv(n, d uint64) uint64 {
	if n == 0 {
		return 0
	}
	return 1 + (n-1)/d
}

// ComputeSyncRoundCap computes the cell-aligned synchronized byte cap shared
// across all hops for a single voucher round:
//
//	alignDown(min(floor(D/p_i), ClientMaxBytes, hopMaxBytes_i), CellSize)
//
// Unconfigured optional caps (ClientMaxBytes == 0 or hop MaxBytes == 0) are
// treated as unlimited. The resulting cap must be non-zero and at least every
// hop's MinGrantBytes floor.
func ComputeSyncRoundCap(in SyncRoundCapInput) (uint64, error) {
	if in.VoucherDenomination == 0 {
		return 0, errors.New("market: empty voucher denomination")
	}
	if len(in.Hops) == 0 {
		return 0, errors.New("market: empty sync round cap hops")
	}
	cellSize := in.CellSize
	if cellSize == 0 {
		cellSize = 1200
	}
	capBytes := in.VoucherDenomination
	if in.ClientMaxBytes > 0 {
		capBytes = min(capBytes, in.ClientMaxBytes)
	}
	var minGrant uint64
	for _, h := range in.Hops {
		if h.PricePerByte == 0 {
			return 0, errors.New("market: zero hop price")
		}
		capBytes = min(capBytes, in.VoucherDenomination/h.PricePerByte)
		if h.MaxBytes > 0 {
			capBytes = min(capBytes, h.MaxBytes)
		}
		minGrant = max(minGrant, h.MinGrantBytes)
	}
	roundBytes := capBytes - capBytes%cellSize
	if roundBytes == 0 || roundBytes < minGrant {
		return 0, errors.New("market: insufficient synchronized grant capacity")
	}
	return roundBytes, nil
}

// EstimatePath models full fixed-size cells and full-quota renewals. Initial
// funding covers both directions, even for a one-way transfer. Early renewal,
// double buffering and response-coupled exit receipts can change actual usage.
func EstimatePath(path [3]VerifiedOffer, s BudgetSpec) (QuoteEstimate, error) {
	var out QuoteEstimate
	if s.VoucherDenomination == 0 {
		return out, errors.New("market: empty voucher denomination")
	}
	if s.CellSize == 0 {
		s.CellSize = 1200
	}
	required := torpath.TierRank(s.RequiredTier)
	if required < 0 {
		return out, errors.New("market: unknown required tier")
	}
	now := clock(s.NowFn)()
	var hops [3]SyncRoundCapHop
	var err error
	for i, o := range path {
		r := o.record
		if !o.validAt(now) || o.epoch != path[0].epoch || torpath.TierRank(r.Tier) < required ||
			r.VirtualStake < o.band.MinStake || r.PricePerByte == 0 || r.PricePerByte < o.band.MinPrice || r.PricePerByte > o.band.MaxPrice ||
			r.MaxBytes == 0 {
			return QuoteEstimate{}, errors.New("market: path has an ineligible quote")
		}
		for _, other := range path[:i] {
			if r.NodePub == other.record.NodePub || r.X25519Pub == other.record.X25519Pub {
				return QuoteEstimate{}, errors.New("market: duplicate relay")
			}
		}
		hops[i] = SyncRoundCapHop{
			PricePerByte:  r.PricePerByte,
			MaxBytes:      r.MaxBytes,
			MinGrantBytes: o.minGrant,
		}
		out.ReversePricePerByte, err = checkedCost(out.ReversePricePerByte, 1, r.PricePerByte)
		if err != nil {
			return QuoteEstimate{}, err
		}
		// Link 0 FORWARD is flow control only. Exit is paid on Link 3
		// FORWARD solely when PayExitForward is enabled.
		if i < 2 || s.PayExitForward {
			out.ForwardPricePerByte = out.ReversePricePerByte
		}
	}
	out.PathPricePerByte, err = checkedCost(out.ForwardPricePerByte, 1, out.ReversePricePerByte)
	if err != nil {
		return QuoteEstimate{}, err
	}
	if s.MaxPathPricePerByte > 0 && out.PathPricePerByte > s.MaxPathPricePerByte {
		return QuoteEstimate{}, ErrBudget
	}
	out.RoundBytes, err = ComputeSyncRoundCap(SyncRoundCapInput{
		VoucherDenomination: s.VoucherDenomination,
		CellSize:            s.CellSize,
		ClientMaxBytes:      s.ClientMaxBytes,
		Hops:                hops[:],
	})
	if err != nil {
		return QuoteEstimate{}, err
	}

	forwardLinks := uint64(2)
	if s.PayExitForward {
		forwardLinks++
	}
	out.InitialVouchers = forwardLinks + 3
	out.RequiredVouchers = out.InitialVouchers
	directions := []struct {
		target, price, links uint64
		wire, renewals       *uint64
	}{
		{s.TargetForwardBytes, out.ForwardPricePerByte, forwardLinks, &out.ForwardWireBytes, &out.ForwardRenewals},
		{s.TargetReverseBytes, out.ReversePricePerByte, 3, &out.ReverseWireBytes, &out.ReverseRenewals},
	}
	for _, d := range directions {
		*d.wire, err = checkedCost(0, ceilDiv(d.target, s.CellSize), s.CellSize)
		if err != nil {
			return QuoteEstimate{}, err
		}
		*d.renewals = max(1, ceilDiv(*d.wire, out.RoundBytes)) - 1
		out.RequiredVouchers, err = checkedCost(out.RequiredVouchers, *d.renewals, d.links)
		if err != nil {
			return QuoteEstimate{}, err
		}
		out.EstimatedFeeCredits, err = checkedCost(out.EstimatedFeeCredits, *d.wire, d.price)
		if err != nil {
			return QuoteEstimate{}, err
		}
	}
	out.RequiredVoucherCredits, err = checkedCost(0, out.RequiredVouchers, s.VoucherDenomination)
	if err != nil {
		return QuoteEstimate{}, err
	}
	if s.MaxTotalCredits > 0 && out.RequiredVoucherCredits > s.MaxTotalCredits {
		return QuoteEstimate{}, ErrBudget
	}
	if out.RequiredVoucherCredits < out.EstimatedFeeCredits {
		return QuoteEstimate{}, errors.New("market: underfunded estimate")
	}
	out.EstimatedRefundCredits = out.RequiredVoucherCredits - out.EstimatedFeeCredits
	return out, nil
}
