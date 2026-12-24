package onioncircuit

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/market"
	"dvpn-sim/internal/onionmeter"
	"dvpn-sim/internal/privroute"
)

var (
	// ErrUnsupportedSixVoucherStream is returned fail-closed when PayExitForward
	// (6-voucher mode) is combined with StreamPolicy (5-voucher stream controller),
	// preventing any out-of-bounds hop indexing or partial voucher redemption.
	ErrUnsupportedSixVoucherStream = errors.New("onioncircuit: PayExitForward with StreamPolicy is unsupported")

	// ErrVoucherFloorRejected indicates a relay refused a CmdVoucherFund order
	// or incoming reverse LinkGrant against its verified market offer floor.
	ErrVoucherFloorRejected = errors.New("onioncircuit: voucher order rejected by relay market floor")

	// ErrBudgetExceeded indicates a client-side voucher spend was rejected by
	// the configured budget tracker before journaling or transmitting UDP cells.
	ErrBudgetExceeded = errors.New("onioncircuit: voucher spend exceeds client budget")
)

// NodeQuoteBounds carries optional verified market bounds for one relay payee.
type NodeQuoteBounds struct {
	PricePerByte  uint64
	MaxBytes      uint64 // optional per-hop upper cap; 0 means unlimited
	MinGrantBytes uint64 // optional per-hop lower floor; 0 means no floor
}

// VoucherOrderValidationContext provides relay-local context to
// MeterConfig.ValidateVoucherOrder strictly BEFORE Escrow redemption (and
// during handleLinkHello / handleGrantRenew defense-in-depth checks).
type VoucherOrderValidationContext struct {
	SubCmd             byte // voucherSubLink0, voucherSubDownLink, voucherSubExitFwd (0 for installed-grant checks)
	Hop                uint8
	CircID             string
	Epoch              uint64
	IsRenewal          bool
	Phase              byte // 0, prepareVoucher, or activateVoucher
	HandshakeStartedAt time.Time
	Now                time.Time
	SelfPub            ed25519.PublicKey
	PeerPub            ed25519.PublicKey
	Order              *blindvoucher.FundedVoucherOrder
	InstalledGrant     *onionmeter.LinkGrant // non-nil only during handleLinkHello/handleGrantRenew defense-in-depth checks
}

// VoucherSpendRequest describes one pending client voucher spend checked by
// MeterConfig.AuthorizeVoucherSpend strictly BEFORE journal/wallet persistence
// or UDP transmission.
type VoucherSpendRequest struct {
	Hop          int
	Direction    string
	IsRenewal    bool
	Epoch        uint64
	Nullifier    string
	Denomination uint64
	PricePerByte uint64
	MaxBytes     uint64
	NodePub      ed25519.PublicKey
	PeerPub      ed25519.PublicKey
	Now          time.Time
}

// VerifiedOfferLookup provides read-only verified offer lookups by Ed25519
// receipt public key (satisfied by *market.LocalMarketBackend and
// *market.EVMMarketBackend via directoryCache).
type VerifiedOfferLookup interface {
	LookupVerifiedOffer(nodePub [32]byte, now time.Time) (market.VerifiedOffer, bool)
}

// QuoteBoundsFromLookup builds a MeterConfig.QuoteBoundsForNode callback
// backed by a VerifiedOfferLookup.
func QuoteBoundsFromLookup(lookup VerifiedOfferLookup, nowFn func() time.Time) func(nodePub []byte) (NodeQuoteBounds, bool) {
	return func(nodePub []byte) (NodeQuoteBounds, bool) {
		if lookup == nil || len(nodePub) != ed25519.PublicKeySize {
			return NodeQuoteBounds{}, false
		}
		now := time.Now().UTC()
		if nowFn != nil {
			now = nowFn().UTC()
		}
		offer, ok := lookup.LookupVerifiedOffer([32]byte(nodePub), now)
		if !ok || !offer.ValidAt(now) {
			return NodeQuoteBounds{}, false
		}
		rec := offer.Record()
		return NodeQuoteBounds{
			PricePerByte:  rec.PricePerByte,
			MaxBytes:      rec.MaxBytes,
			MinGrantBytes: offer.MinGrantBytes(),
		}, true
	}
}

// MarketOrderValidatorConfig configures a MarketOrderValidator for one relay.
type MarketOrderValidatorConfig struct {
	SelfPub     ed25519.PublicKey
	SelfEngine  *market.PricingEngine
	PeerEngines map[[32]byte]*market.PricingEngine
	OfferLookup VerifiedOfferLookup
	PeerOfferFn func(nodePub [32]byte, startedAt time.Time, allowGrace bool, now time.Time) (market.VerifiedOffer, bool)
}

// MarketOrderValidator enforces verified per-payee market price floors,
// capacity bounds, epoch, and expiry on ALL 6 paid Scheme A relay links
// before Escrow redemption, preserving isolated in-flight grace for pre-hike
// handshakes while rejecting renewals and post-hike handshakes at stale prices.
type MarketOrderValidator struct {
	selfPub     ed25519.PublicKey
	selfEngine  *market.PricingEngine
	peerEngines map[[32]byte]*market.PricingEngine
	offerLookup VerifiedOfferLookup
	peerOfferFn func(nodePub [32]byte, startedAt time.Time, allowGrace bool, now time.Time) (market.VerifiedOffer, bool)
}

// NewMarketOrderValidator creates an immutable, concurrency-safe validator for
// MeterConfig.ValidateVoucherOrder.
func NewMarketOrderValidator(cfg MarketOrderValidatorConfig) (*MarketOrderValidator, error) {
	if len(cfg.SelfPub) != ed25519.PublicKeySize {
		return nil, errors.New("onioncircuit: market order validator requires 32-byte SelfPub")
	}
	if cfg.SelfEngine == nil && len(cfg.PeerEngines) == 0 && cfg.OfferLookup == nil && cfg.PeerOfferFn == nil {
		return nil, errors.New("onioncircuit: market order validator requires at least one offer source")
	}
	var peerCopy map[[32]byte]*market.PricingEngine
	if len(cfg.PeerEngines) > 0 {
		peerCopy = make(map[[32]byte]*market.PricingEngine, len(cfg.PeerEngines))
		for k, eng := range cfg.PeerEngines {
			if eng != nil {
				peerCopy[k] = eng
			}
		}
	}
	return &MarketOrderValidator{
		selfPub:     append([]byte(nil), cfg.SelfPub...),
		selfEngine:  cfg.SelfEngine,
		peerEngines: peerCopy,
		offerLookup: cfg.OfferLookup,
		peerOfferFn: cfg.PeerOfferFn,
	}, nil
}

func (v *MarketOrderValidator) resolveOffer(payee [32]byte, startedAt time.Time, allowGrace bool, now time.Time) (market.VerifiedOffer, bool) {
	if bytes.Equal(payee[:], v.selfPub) && v.selfEngine != nil {
		return v.selfEngine.OfferForHandshake(startedAt, allowGrace)
	}
	if v.peerEngines != nil {
		if eng, ok := v.peerEngines[payee]; ok && eng != nil {
			return eng.OfferForHandshake(startedAt, allowGrace)
		}
	}
	if v.peerOfferFn != nil {
		return v.peerOfferFn(payee, startedAt, allowGrace, now)
	}
	if v.offerLookup != nil {
		return v.offerLookup.LookupVerifiedOffer(payee, now)
	}
	return market.VerifiedOffer{}, false
}

func validateAgainstOffer(offer market.VerifiedOffer, payee [32]byte, epoch, pricePerByte, maxBytes uint64, now time.Time) error {
	if !offer.ValidAt(now) {
		return fmt.Errorf("%w: governing offer expired or inactive", ErrVoucherFloorRejected)
	}
	rec := offer.Record()
	if offer.Epoch() != epoch {
		return fmt.Errorf("%w: epoch %d != offer epoch %d", ErrVoucherFloorRejected, epoch, offer.Epoch())
	}
	if rec.NodePub != payee {
		return fmt.Errorf("%w: offer payee mismatch", ErrVoucherFloorRejected)
	}
	if pricePerByte == 0 || pricePerByte < rec.PricePerByte {
		return fmt.Errorf("%w: price %d < floor %d", ErrVoucherFloorRejected, pricePerByte, rec.PricePerByte)
	}
	if band := offer.Band(); band.MinPrice > 0 && pricePerByte < band.MinPrice {
		return fmt.Errorf("%w: price %d < tier min %d", ErrVoucherFloorRejected, pricePerByte, band.MinPrice)
	}
	if minGrant := offer.MinGrantBytes(); minGrant > 0 && maxBytes < minGrant {
		return fmt.Errorf("%w: max_bytes %d < min_grant_bytes %d", ErrVoucherFloorRejected, maxBytes, minGrant)
	}
	if rec.MaxBytes > 0 && maxBytes > rec.MaxBytes {
		return fmt.Errorf("%w: max_bytes %d > offer max_bytes %d", ErrVoucherFloorRejected, maxBytes, rec.MaxBytes)
	}
	return nil
}

// Validate checks a CmdVoucherFund order (or incoming reverse LinkGrant when
// ctx.InstalledGrant != nil) against the payee's governing verified offer.
func (v *MarketOrderValidator) Validate(ctx VoucherOrderValidationContext) error {
	if v == nil || len(ctx.SelfPub) != ed25519.PublicKeySize || !bytes.Equal(v.selfPub, ctx.SelfPub) {
		return fmt.Errorf("%w: validator relay identity mismatch", ErrVoucherFloorRejected)
	}
	now := ctx.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	allowGrace := !ctx.IsRenewal

	if g := ctx.InstalledGrant; g != nil {
		if ctx.Epoch == 0 || g.Epoch != ctx.Epoch || g.Direction != onionmeter.DirectionReverse ||
			len(g.NodePub) != ed25519.PublicKeySize || !bytes.Equal(g.NodePub, ctx.SelfPub) ||
			g.MaxBytes == 0 || g.PricePerByte == 0 {
			return fmt.Errorf("%w: invalid reverse grant scope", ErrVoucherFloorRejected)
		}
		payee := [32]byte(g.NodePub)
		offer, ok := v.resolveOffer(payee, ctx.HandshakeStartedAt, allowGrace, now)
		if !ok {
			return fmt.Errorf("%w: no active verified offer for self", ErrVoucherFloorRejected)
		}
		return validateAgainstOffer(offer, payee, g.Epoch, g.PricePerByte, g.MaxBytes, now)
	}

	if ctx.Order == nil || ctx.Order.Auth == nil || ctx.Order.Voucher == nil {
		return fmt.Errorf("%w: missing voucher order", ErrVoucherFloorRejected)
	}
	auth := ctx.Order.Auth
	voucher := ctx.Order.Voucher
	if len(auth.NodePub) != ed25519.PublicKeySize || len(auth.PeerPub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: malformed voucher order pubkeys", ErrVoucherFloorRejected)
	}
	if ctx.Epoch == 0 || auth.Epoch != ctx.Epoch {
		return fmt.Errorf("%w: epoch mismatch", ErrVoucherFloorRejected)
	}
	if auth.MaxBytes == 0 || auth.PricePerByte == 0 {
		return fmt.Errorf("%w: zero max_bytes or price", ErrVoucherFloorRejected)
	}
	if auth.PricePerByte > math.MaxUint64/auth.MaxBytes || auth.MaxBytes*auth.PricePerByte > voucher.Denomination {
		return fmt.Errorf("%w: order cost exceeds voucher denomination", ErrVoucherFloorRejected)
	}
	nowUnix := now.Unix()
	if auth.ExpiresAt <= nowUnix || voucher.ExpiresAt <= nowUnix {
		return fmt.Errorf("%w: expired voucher or authorization", ErrVoucherFloorRejected)
	}

	switch ctx.SubCmd {
	case voucherSubLink0:
		// Link 0 paid direction is Entry REVERSE only; reject FORWARD on Link 0.
		if ctx.Hop != privroute.HopEntry || auth.Direction != onionmeter.DirectionReverse ||
			!bytes.Equal(auth.NodePub, ctx.SelfPub) || bytes.Equal(auth.PeerPub, ctx.SelfPub) {
			return fmt.Errorf("%w: invalid link-0 paid order", ErrVoucherFloorRejected)
		}
	case voucherSubDownLink:
		if (ctx.Hop != privroute.HopEntry && ctx.Hop != privroute.HopMiddle) || len(ctx.PeerPub) != ed25519.PublicKeySize {
			return fmt.Errorf("%w: invalid down-link validator context", ErrVoucherFloorRejected)
		}
		switch auth.Direction {
		case onionmeter.DirectionForward:
			if !bytes.Equal(auth.NodePub, ctx.SelfPub) || !bytes.Equal(auth.PeerPub, ctx.PeerPub) {
				return fmt.Errorf("%w: down-link forward endpoints mismatch", ErrVoucherFloorRejected)
			}
		case onionmeter.DirectionReverse:
			if !bytes.Equal(auth.NodePub, ctx.PeerPub) || !bytes.Equal(auth.PeerPub, ctx.SelfPub) {
				return fmt.Errorf("%w: down-link reverse endpoints mismatch", ErrVoucherFloorRejected)
			}
		default:
			return fmt.Errorf("%w: invalid down-link direction", ErrVoucherFloorRejected)
		}
	case voucherSubExitFwd:
		if ctx.Hop != privroute.HopExit || auth.Direction != onionmeter.DirectionForward ||
			!bytes.Equal(auth.NodePub, ctx.SelfPub) || bytes.Equal(auth.PeerPub, ctx.SelfPub) {
			return fmt.Errorf("%w: invalid exit-forward paid order", ErrVoucherFloorRejected)
		}
	default:
		return fmt.Errorf("%w: unsupported voucher subcommand 0x%02x", ErrVoucherFloorRejected, ctx.SubCmd)
	}

	payee := [32]byte(auth.NodePub)
	offer, ok := v.resolveOffer(payee, ctx.HandshakeStartedAt, allowGrace, now)
	if !ok {
		return fmt.Errorf("%w: no active verified offer for payee", ErrVoucherFloorRejected)
	}
	return validateAgainstOffer(offer, payee, auth.Epoch, auth.PricePerByte, auth.MaxBytes, now)
}

// BudgetStats summarizes committed, reserved, confirmed, and remaining credits
// in a BudgetTracker.
type BudgetStats struct {
	MaxCredits       uint64
	ReservedCredits  uint64
	ConfirmedCredits uint64
	CommittedCredits uint64
	RemainingCredits uint64
	ReservedCount    int
	ConfirmedCount   int
}

type budgetEntry struct {
	denom     uint64
	confirmed bool
}

// BudgetTracker enforces a fail-closed per-nullifier credit cap across initial
// circuit funding and live renewals. Pending vouchers stay reserved until
// Confirmed (spent) or Released (after Escrow confirms unspent recovery).
type BudgetTracker struct {
	mu             sync.Mutex
	maxCredits     uint64
	reserved       uint64
	confirmed      uint64
	reservedCount  int
	confirmedCount int
	entries        map[string]budgetEntry
}

// NewBudgetTracker returns a concurrency-safe per-nullifier budget tracker.
// maxCredits == 0 disables the upper cap while still tracking reservations.
func NewBudgetTracker(maxCredits uint64) *BudgetTracker {
	return &BudgetTracker{
		maxCredits: maxCredits,
		entries:    make(map[string]budgetEntry),
	}
}

func normalizeNullifier(nullifier string) string {
	return strings.ToLower(strings.TrimSpace(nullifier))
}

// Reserve fail-closed reserves denom credits for nullifier. Repeating Reserve
// with the exact same (nullifier, denom) is idempotent.
func (t *BudgetTracker) Reserve(nullifier string, denom uint64) error {
	if t == nil {
		return nil
	}
	key := normalizeNullifier(nullifier)
	if key == "" || denom == 0 {
		return errors.New("onioncircuit: invalid budget reservation nullifier or denomination")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if existing, ok := t.entries[key]; ok {
		if existing.denom != denom {
			return fmt.Errorf("onioncircuit: conflicting budget reservation denom %d != %d for nullifier", denom, existing.denom)
		}
		return nil
	}
	committed := t.reserved + t.confirmed
	if denom > math.MaxUint64-committed {
		return fmt.Errorf("%w: credit total overflow", ErrBudgetExceeded)
	}
	if t.maxCredits > 0 && committed+denom > t.maxCredits {
		return fmt.Errorf("%w: committed=%d add=%d max=%d", ErrBudgetExceeded, committed, denom, t.maxCredits)
	}
	t.entries[key] = budgetEntry{denom: denom, confirmed: false}
	t.reserved += denom
	t.reservedCount++
	return nil
}

// Confirm transitions a reserved nullifier to permanently confirmed spent.
// Repeating Confirm on an already-confirmed nullifier is idempotent.
func (t *BudgetTracker) Confirm(nullifier string) error {
	if t == nil {
		return nil
	}
	key := normalizeNullifier(nullifier)
	if key == "" {
		return errors.New("onioncircuit: empty nullifier in budget Confirm")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	existing, ok := t.entries[key]
	if !ok {
		return errors.New("onioncircuit: cannot confirm unreserved nullifier")
	}
	if existing.confirmed {
		return nil
	}
	t.reserved -= existing.denom
	t.reservedCount--
	t.confirmed += existing.denom
	t.confirmedCount++
	existing.confirmed = true
	t.entries[key] = existing
	return nil
}

// Release frees a pending (unconfirmed) reservation after Escrow confirms the
// voucher was not consumed. Confirmed spends are never released.
func (t *BudgetTracker) Release(nullifier string) bool {
	if t == nil {
		return false
	}
	key := normalizeNullifier(nullifier)
	if key == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	existing, ok := t.entries[key]
	if !ok || existing.confirmed {
		return false
	}
	t.reserved -= existing.denom
	t.reservedCount--
	delete(t.entries, key)
	return true
}

// Stats returns a point-in-time snapshot of budget usage and reservations.
func (t *BudgetTracker) Stats() BudgetStats {
	if t == nil {
		return BudgetStats{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	committed := t.reserved + t.confirmed
	var rem uint64
	if t.maxCredits > committed {
		rem = t.maxCredits - committed
	}
	return BudgetStats{
		MaxCredits:       t.maxCredits,
		ReservedCredits:  t.reserved,
		ConfirmedCredits: t.confirmed,
		CommittedCredits: committed,
		RemainingCredits: rem,
		ReservedCount:    t.reservedCount,
		ConfirmedCount:   t.confirmedCount,
	}
}

// Authorize adapts Reserve to MeterConfig.AuthorizeVoucherSpend.
func (t *BudgetTracker) Authorize(req VoucherSpendRequest) error {
	return t.Reserve(req.Nullifier, req.Denomination)
}

// OnFundedGrant adapts Confirm to MeterConfig.OnFundedGrant.
func (t *BudgetTracker) OnFundedGrant(fg *ClientFundedGrant) {
	if t == nil || fg == nil || fg.Grant == nil || fg.Grant.VoucherNullifier == "" {
		return
	}
	_ = t.Confirm(fg.Grant.VoucherNullifier)
}

func validateClientMeterConfig(mc *MeterConfig) error {
	if mc == nil {
		return nil
	}
	if mc.PayExitForward && strings.TrimSpace(mc.StreamPolicy) != "" {
		return ErrUnsupportedSixVoucherStream
	}
	return nil
}

func (mc *MeterConfig) now() time.Time {
	if mc != nil && mc.NowFn != nil {
		return mc.NowFn().UTC()
	}
	return time.Now().UTC()
}

func (r *RelayNode) meterNow() time.Time {
	if r != nil && r.Meter != nil {
		return r.Meter.now()
	}
	return time.Now().UTC()
}

func (r *RelayNode) hasLockedGrantForOrder(order *blindvoucher.FundedVoucherOrder, cidHex string) bool {
	if order == nil || order.Voucher == nil || order.Auth == nil || cidHex == "" {
		return false
	}
	r.grantsMu.Lock()
	defer r.grantsMu.Unlock()
	for _, g := range r.grants {
		if g == nil || !g.IsEscrowBacked() {
			continue
		}
		if !strings.EqualFold(g.VoucherNullifier, order.Voucher.Nullifier) {
			continue
		}
		if g.Epoch == order.Auth.Epoch &&
			strings.EqualFold(g.CircID, cidHex) &&
			g.Direction == order.Auth.Direction &&
			bytes.Equal(g.NodePub, order.Auth.NodePub) &&
			bytes.Equal(g.PeerPub, order.Auth.PeerPub) &&
			g.MaxBytes == order.Auth.MaxBytes &&
			g.PricePerByte == order.Auth.PricePerByte &&
			g.ExpiresAt == order.Auth.ExpiresAt {
			return true
		}
	}
	return false
}

// checkVoucherOrderFloor enforces relay market quote floors strictly BEFORE
// r.voucherGrant calls EscrowRedeemer.RedeemVoucherForGrant, while preserving
// idempotency for already-locked orders and standby activations.
// When phase != 0, caller must already hold st.standby[slot].mu.
func (r *RelayNode) checkVoucherOrderFloor(
	st *circuitHop,
	subCmd byte,
	cidHex string,
	slot int,
	phase byte,
	parent string,
	renew bool,
	selfPub ed25519.PublicKey,
	peerPub ed25519.PublicKey,
	order *blindvoucher.FundedVoucherOrder,
) error {
	if r.Meter == nil || (r.Meter.ValidateVoucherOrder == nil && r.Meter.MinAcceptedPrice == nil) {
		return nil
	}
	if order == nil || order.Auth == nil || order.Voucher == nil {
		return fmt.Errorf("%w: nil voucher order", ErrVoucherFloorRejected)
	}
	switch phase {
	case activateVoucher:
		// Already redeemed and locked during prepareVoucher; standbySlot verifies exact match.
		return nil
	case prepareVoucher:
		if bin, err := order.MarshalBinary(); err == nil && slot >= 0 && slot < len(st.standby) {
			s := &st.standby[slot]
			if s.grant != nil && s.grant.GrantHash != parent && s.parent == parent &&
				bytes.Equal(bin, s.order) &&
				strings.EqualFold(s.grant.VoucherNullifier, order.Voucher.Nullifier) &&
				r.meterNow().Before(time.Unix(s.grant.ExpiresAt, 0)) {
				return nil
			}
		}
	case 0:
		if r.hasLockedGrantForOrder(order, cidHex) {
			return nil
		}
	}

	now := r.meterNow()
	if r.Meter.ValidateVoucherOrder != nil {
		vctx := VoucherOrderValidationContext{
			SubCmd:             subCmd,
			Hop:                st.hop,
			CircID:             cidHex,
			Epoch:              st.epoch,
			IsRenewal:          renew,
			Phase:              phase,
			HandshakeStartedAt: st.createdAt,
			Now:                now,
			SelfPub:            append([]byte(nil), selfPub...),
			PeerPub:            append([]byte(nil), peerPub...),
			Order:              order,
		}
		if err := r.Meter.ValidateVoucherOrder(vctx); err != nil {
			return err
		}
	}
	if r.Meter.MinAcceptedPrice != nil && bytes.Equal(order.Auth.NodePub, selfPub) {
		if minPrice := r.Meter.MinAcceptedPrice(); minPrice > 0 && order.Auth.PricePerByte < minPrice {
			return fmt.Errorf("%w: price %d < min accepted %d", ErrVoucherFloorRejected, order.Auth.PricePerByte, minPrice)
		}
	}
	return nil
}

// checkInstalledGrantFloor provides defense-in-depth floor validation in
// handleLinkHello and handleGrantRenew for incoming reverse grants where this
// relay is the payee (grant.NodePub == selfPub), skipping already-active grants
// so idempotent retries succeed across price changes.
func (r *RelayNode) checkInstalledGrantFloor(st *circuitHop, grant *onionmeter.LinkGrant, isRenewal bool, activeGrantHash string) error {
	if r.Meter == nil || grant == nil || (r.Meter.ValidateVoucherOrder == nil && r.Meter.MinAcceptedPrice == nil) {
		return nil
	}
	if len(r.Meter.ReceiptPriv) != ed25519.PrivateKeySize {
		return nil
	}
	selfPub := r.Meter.ReceiptPriv.Public().(ed25519.PublicKey)
	if !bytes.Equal(grant.NodePub, selfPub) {
		return nil
	}
	if activeGrantHash != "" && strings.EqualFold(activeGrantHash, grant.GrantHash) {
		return nil
	}
	now := r.meterNow()
	if r.Meter.ValidateVoucherOrder != nil {
		syntheticOrder := &blindvoucher.FundedVoucherOrder{
			Voucher: &blindvoucher.BlindVoucher{
				Denomination: grant.FundedAmount,
				ExpiresAt:    grant.ExpiresAt,
				Nullifier:    grant.VoucherNullifier,
			},
			Auth: &blindvoucher.RedeemAuthorization{
				Nullifier:    grant.VoucherNullifier,
				Epoch:        grant.Epoch,
				Direction:    grant.Direction,
				NodePub:      append([]byte(nil), grant.NodePub...),
				PeerPub:      append([]byte(nil), grant.PeerPub...),
				MaxBytes:     grant.MaxBytes,
				PricePerByte: grant.PricePerByte,
				ExpiresAt:    grant.ExpiresAt,
			},
		}
		vctx := VoucherOrderValidationContext{
			Hop:                st.hop,
			CircID:             grant.CircID,
			Epoch:              st.epoch,
			IsRenewal:          isRenewal,
			HandshakeStartedAt: st.createdAt,
			Now:                now,
			SelfPub:            append([]byte(nil), selfPub...),
			PeerPub:            append([]byte(nil), grant.PeerPub...),
			Order:              syntheticOrder,
			InstalledGrant:     grant.Clone(),
		}
		if err := r.Meter.ValidateVoucherOrder(vctx); err != nil {
			return err
		}
	}
	if r.Meter.MinAcceptedPrice != nil {
		if minPrice := r.Meter.MinAcceptedPrice(); minPrice > 0 && grant.PricePerByte < minPrice {
			return fmt.Errorf("%w: installed reverse grant price %d < min accepted %d", ErrVoucherFloorRejected, grant.PricePerByte, minPrice)
		}
	}
	return nil
}

func (c *ClientCircuit) resolveNodeBounds(nodePub []byte) (NodeQuoteBounds, error) {
	if c.meterCfg == nil {
		return NodeQuoteBounds{PricePerByte: onionmeter.DefaultPricePerByte}, nil
	}
	if c.meterCfg.QuoteBoundsForNode != nil {
		b, ok := c.meterCfg.QuoteBoundsForNode(nodePub)
		if ok {
			if b.PricePerByte == 0 {
				return NodeQuoteBounds{}, errors.New("onioncircuit: market quote bounds returned zero price")
			}
			return b, nil
		}
		if c.meterCfg.PriceForNode == nil {
			return NodeQuoteBounds{}, errors.New("onioncircuit: missing market quote bounds for relay")
		}
	}
	if c.meterCfg.PriceForNode != nil {
		if p := c.meterCfg.PriceForNode(nodePub); p > 0 {
			return NodeQuoteBounds{PricePerByte: p}, nil
		}
	}
	return NodeQuoteBounds{PricePerByte: c.meterCfg.grantPricePerByte()}, nil
}

func (c *ClientCircuit) syncCellSize() uint64 {
	if c.FixedCellSize > 0 {
		return uint64(c.FixedCellSize)
	}
	return DefaultCellSize
}

func (c *ClientCircuit) computeSyncRoundCapForCircuit(denom uint64) (uint64, error) {
	if c.bundle == nil {
		return 0, errors.New("onioncircuit: missing route bundle for synchronized round cap")
	}
	var hops [NumHops]market.SyncRoundCapHop
	for i := 0; i < NumHops; i++ {
		b, err := c.resolveNodeBounds(c.bundle.Hops[i].ReceiptPub)
		if err != nil {
			return 0, fmt.Errorf("onioncircuit: hop %d quote bounds: %w", i, err)
		}
		hops[i] = market.SyncRoundCapHop{
			PricePerByte:  b.PricePerByte,
			MaxBytes:      b.MaxBytes,
			MinGrantBytes: b.MinGrantBytes,
		}
	}
	var clientMax uint64
	if c.meterCfg != nil {
		clientMax = c.meterCfg.MaxBytes
	}
	return market.ComputeSyncRoundCap(market.SyncRoundCapInput{
		VoucherDenomination: denom,
		CellSize:            c.syncCellSize(),
		ClientMaxBytes:      clientMax,
		Hops:                hops[:],
	})
}

func (c *ClientCircuit) prepareInitialSyncRoundCap(initialVouchers []*blindvoucher.WalletEntry) error {
	if c.meterCfg == nil || !c.meterCfg.SyncRoundCap {
		return nil
	}
	if len(initialVouchers) == 0 {
		return errors.New("onioncircuit: no vouchers available for synchronized round cap")
	}
	minDenom := uint64(0)
	for _, e := range initialVouchers {
		if e == nil || e.Voucher == nil || e.Voucher.Denomination == 0 {
			return errors.New("onioncircuit: invalid voucher denomination")
		}
		if minDenom == 0 || e.Voucher.Denomination < minDenom {
			minDenom = e.Voucher.Denomination
		}
	}
	roundCap, err := c.computeSyncRoundCapForCircuit(minDenom)
	if err != nil {
		return err
	}
	c.syncRoundCap = roundCap
	return nil
}

func (c *ClientCircuit) resolveGrantPriceAndCap(nodePub ed25519.PublicKey, denom uint64, renew bool) (price, maxBytes uint64, err error) {
	bounds, err := c.resolveNodeBounds(nodePub)
	if err != nil {
		return 0, 0, err
	}
	price = bounds.PricePerByte
	if price == 0 {
		return 0, 0, errors.New("onioncircuit: resolved zero grant price")
	}
	maxAffordable := denom / price
	if maxAffordable == 0 {
		return 0, 0, fmt.Errorf("onioncircuit: voucher denomination %d < price %d", denom, price)
	}
	if c.meterCfg != nil && c.meterCfg.SyncRoundCap {
		var roundCap uint64
		if !renew && c.syncRoundCap > 0 {
			roundCap = c.syncRoundCap
		} else {
			roundCap, err = c.computeSyncRoundCapForCircuit(denom)
			if err != nil {
				return 0, 0, err
			}
		}
		if roundCap > maxAffordable {
			return 0, 0, fmt.Errorf("onioncircuit: synchronized round cap %d exceeds voucher affordability %d", roundCap, maxAffordable)
		}
		if bounds.MaxBytes > 0 && roundCap > bounds.MaxBytes {
			return 0, 0, fmt.Errorf("onioncircuit: synchronized round cap %d exceeds relay max_bytes %d", roundCap, bounds.MaxBytes)
		}
		if bounds.MinGrantBytes > 0 && roundCap < bounds.MinGrantBytes {
			return 0, 0, fmt.Errorf("onioncircuit: synchronized round cap %d below relay min_grant_bytes %d", roundCap, bounds.MinGrantBytes)
		}
		if c.meterCfg.MaxBytes > 0 && roundCap > c.meterCfg.MaxBytes {
			return 0, 0, fmt.Errorf("onioncircuit: synchronized round cap %d exceeds client max_bytes %d", roundCap, c.meterCfg.MaxBytes)
		}
		return price, roundCap, nil
	}

	maxB := maxAffordable
	if c.meterCfg != nil && c.meterCfg.MaxBytes > 0 && c.meterCfg.MaxBytes < maxB {
		maxB = c.meterCfg.MaxBytes
	}
	if bounds.MaxBytes > 0 && bounds.MaxBytes < maxB {
		maxB = bounds.MaxBytes
	}
	if bounds.MinGrantBytes > 0 && maxB < bounds.MinGrantBytes {
		return 0, 0, fmt.Errorf("onioncircuit: grant cap %d below relay min_grant_bytes %d", maxB, bounds.MinGrantBytes)
	}
	return price, maxB, nil
}

func (c *ClientCircuit) authorizeVoucherSpend(req VoucherSpendRequest) error {
	if c.meterCfg == nil || c.meterCfg.AuthorizeVoucherSpend == nil {
		return nil
	}
	return c.meterCfg.AuthorizeVoucherSpend(req)
}
