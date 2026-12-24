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
	RequiredTier        string
	NowFn               func() time.Time `json:"-"`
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
	capBytes := s.VoucherDenomination
	var minGrant uint64
	var err error
	for i, o := range path {
		r := o.record
		if !o.validAt(now) || o.epoch != path[0].epoch || torpath.TierRank(r.Tier) < required ||
			r.VirtualStake < o.band.MinStake || r.PricePerByte == 0 || r.PricePerByte < o.band.MinPrice || r.PricePerByte > o.band.MaxPrice {
			return QuoteEstimate{}, errors.New("market: path has an ineligible quote")
		}
		for _, other := range path[:i] {
			if r.NodePub == other.record.NodePub || r.X25519Pub == other.record.X25519Pub {
				return QuoteEstimate{}, errors.New("market: duplicate relay")
			}
		}
		capBytes = min(capBytes, s.VoucherDenomination/r.PricePerByte, r.MaxBytes)
		minGrant = max(minGrant, o.minGrant)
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
	out.RoundBytes = capBytes - capBytes%s.CellSize
	if out.RoundBytes == 0 || out.RoundBytes < minGrant {
		return QuoteEstimate{}, errors.New("market: insufficient synchronized grant capacity")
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
