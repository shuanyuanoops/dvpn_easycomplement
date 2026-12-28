// Package market connects operator registrations and Ed25519 service quotes
// to the existing v1 relay directory. It never redeems or settles a voucher.
package market

import (
	"errors"
	"math"
	"time"

	"dvpn-sim/internal/escrow"
)

const (
	TierBasic         = "basic"
	TierStandard      = "standard"
	TierHighAssurance = "high_assurance"
)

type RelayStatus uint8

const (
	StatusNone RelayStatus = iota
	StatusNormal
	StatusWatch
	StatusRestricted
	StatusDeregistered
)

type TierBand struct {
	MinPrice, MaxPrice, MinStake uint64
}

// TierBands follows the contract's basic, standard, high assurance order.
// The zero array selects the defaults. Arrays keep configuration immutable
// across shared account views.
type TierBands [3]TierBand

func DefaultTierBands() TierBands {
	return TierBands{{1, 3, 1000}, {2, 6, 2000}, {4, 12, 3000}}
}

var tierNames = [3]string{TierBasic, TierStandard, TierHighAssurance}

func tierIndex(name string) int {
	for i, s := range tierNames {
		if name == s {
			return i
		}
	}
	return -1
}

func (bands TierBands) band(tier string) (TierBand, error) {
	i := tierIndex(tier)
	if i < 0 {
		return TierBand{}, errors.New("market: unknown tier")
	}
	if bands == (TierBands{}) {
		bands = DefaultTierBands()
	}
	b := bands[i]
	if b.MinPrice == 0 || b.MaxPrice < b.MinPrice || b.MinStake == 0 {
		return TierBand{}, errors.New("market: invalid tier policy")
	}
	return b, nil
}

type RelayRegistration struct {
	NodePub      [32]byte `json:"node_pub"`
	X25519Pub    [32]byte `json:"x25519_pub"`
	ASIDHash     [32]byte `json:"as_id_hash"`
	Tier         string   `json:"tier"`
	VirtualStake uint64   `json:"virtual_stake"`
	MaxPaths     uint64   `json:"max_paths"`
	MaxBytes     uint64   `json:"max_bytes"`
}

func (r RelayRegistration) validate() error {
	if r.NodePub == ([32]byte{}) || r.X25519Pub == ([32]byte{}) || r.ASIDHash == ([32]byte{}) ||
		tierIndex(r.Tier) < 0 || r.VirtualStake == 0 || r.MaxPaths == 0 || r.MaxPaths > math.MaxUint32 || r.MaxBytes == 0 {
		return errors.New("market: invalid relay identity, tier, stake or capacity")
	}
	return nil
}

type RelayRecord struct {
	RelayRegistration
	Operator        escrow.EVMAddress `json:"operator"`
	PricePerByte    uint64            `json:"price_per_byte"`
	QuoteValidUntil uint64            `json:"quote_valid_until"`
	QuoteNonce      uint64            `json:"quote_nonce"`
	QuoteHash       [32]byte          `json:"quote_hash"`
	Status          RelayStatus       `json:"status"`
	Online          bool              `json:"online"`
	RegisteredAt    uint64            `json:"registered_at"`
	UpdatedAt       uint64            `json:"updated_at"`
}

func (r RelayRecord) validate() error {
	if err := r.RelayRegistration.validate(); err != nil {
		return err
	}
	quoted := r.QuoteNonce > 0
	if r.Operator.IsZero() || r.Status < StatusNormal || r.Status > StatusDeregistered ||
		r.Status == StatusDeregistered && r.Online || r.RegisteredAt > r.UpdatedAt ||
		quoted != (r.QuoteHash != [32]byte{}) || quoted != (r.QuoteValidUntil > 0) || quoted != (r.PricePerByte > 0) {
		return errors.New("market: inconsistent relay record")
	}
	return nil
}

func clock(nowFn func() time.Time) func() time.Time {
	if nowFn == nil {
		return time.Now
	}
	return nowFn
}
