package onioncircuit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/market"
	"dvpn-sim/internal/onionmeter"
	"dvpn-sim/internal/padding"
	"dvpn-sim/internal/privroute"
	"dvpn-sim/internal/qosroute"
	"dvpn-sim/internal/threshold"
	"dvpn-sim/internal/torpath"

	"go.dedis.ch/kyber/v4/group/edwards25519"
)

var (
	// ErrCircuitDraining indicates a circuit has entered synchronous drain
	// (BeginDrain) and refuses all new writes and voucher renewals.
	ErrCircuitDraining = errors.New("onioncircuit: circuit is draining")

	// ErrManagedCircuitClosed indicates ManagedCircuit has been closed.
	ErrManagedCircuitClosed = errors.New("onioncircuit: managed circuit is closed")

	// ErrNoActiveCircuit indicates no active data-plane circuit is currently attached.
	ErrNoActiveCircuit = errors.New("onioncircuit: no active circuit")

	// ErrRouteRevalidationFailed indicates a candidate route failed pre-dial
	// cryptographic, directory, market, key-binding, expiry, or budget checks.
	ErrRouteRevalidationFailed = errors.New("onioncircuit: pre-dial route revalidation failed")

	// ErrReceiptConflict indicates two distinct valid dual-signed LinkReceipts
	// share the same LinkKey and Seq with conflicting digests.
	ErrReceiptConflict = errors.New("onioncircuit: conflicting dual-signed receipts at same seq")

	// ErrVoucherPoolExhausted indicates the VoucherPool does not have enough
	// unspent, non-pending, unreserved vouchers for the requested allocation.
	ErrVoucherPoolExhausted = errors.New("onioncircuit: insufficient unspent unreserved vouchers")

	// ErrRetiredCircuitNotFound indicates WaitRetired was called for an unknown circuit ID.
	ErrRetiredCircuitNotFound = errors.New("onioncircuit: retired circuit not found")
)

const managedRouteIDDomain = "dvpn-sim/onioncircuit/managed-route-id/v1"

// VoucherPool serializes blind voucher allocation, per-dial journal
// reconciliation, wallet updates, and shared BudgetTracker accounting across
// active, draining, failed, and replacement dials (R3-05).
type VoucherPool struct {
	mu         sync.Mutex
	wallet     *blindvoucher.Wallet
	walletPath string
	journalDir string
	budget     *BudgetTracker
	reserved   map[string]string // normalized nullifier -> owner dialID
}

// NewVoucherPool creates a concurrency-safe VoucherPool wrapping wallet.
func NewVoucherPool(wallet *blindvoucher.Wallet, walletPath, journalDir string, budget *BudgetTracker) (*VoucherPool, error) {
	if wallet == nil {
		return nil, errors.New("onioncircuit: voucher pool requires non-nil wallet")
	}
	if strings.TrimSpace(journalDir) != "" {
		if err := os.MkdirAll(journalDir, 0o700); err != nil {
			return nil, fmt.Errorf("onioncircuit: create journal dir: %w", err)
		}
	}
	return &VoucherPool{
		wallet:     wallet,
		walletPath: strings.TrimSpace(walletPath),
		journalDir: strings.TrimSpace(journalDir),
		budget:     budget,
		reserved:   make(map[string]string),
	}, nil
}

// Budget returns the shared BudgetTracker bound to this pool (may be nil).
func (p *VoucherPool) Budget() *BudgetTracker {
	if p == nil {
		return nil
	}
	return p.budget
}

// JournalPathFor returns an independent 0600 journal file path for dialID
// inside the pool's journal directory (empty if JournalDir was not set).
func (p *VoucherPool) JournalPathFor(dialID string) string {
	if p == nil || p.journalDir == "" {
		return ""
	}
	clean := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, strings.TrimSpace(dialID))
	if clean == "" {
		clean = "dial"
	}
	return filepath.Join(p.journalDir, clean+".journal.json")
}

// AvailableCount returns the count of vouchers eligible for fresh allocation
// (!Spent && !Pending && not reserved by any dial).
func (p *VoucherPool) AvailableCount() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	count := 0
	for _, e := range p.wallet.Entries {
		if e == nil || e.Voucher == nil || e.Spent || e.Pending {
			continue
		}
		key := normalizeNullifier(e.Voucher.Nullifier)
		if key == "" || p.reserved[key] != "" {
			continue
		}
		count++
	}
	return count
}

// AvailableMinDenom returns the minimum denomination among the first need
// available vouchers along with the total available voucher count.
func (p *VoucherPool) AvailableMinDenom(need int) (minDenom uint64, availCount int) {
	if p == nil {
		return 0, 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, e := range p.wallet.Entries {
		if e == nil || e.Voucher == nil || e.Spent || e.Pending || e.Voucher.Denomination == 0 {
			continue
		}
		key := normalizeNullifier(e.Voucher.Nullifier)
		if key == "" || p.reserved[key] != "" {
			continue
		}
		availCount++
		if availCount <= need {
			if minDenom == 0 || e.Voucher.Denomination < minDenom {
				minDenom = e.Voucher.Denomination
			}
		}
	}
	return minDenom, availCount
}

// ReservedCount returns the number of nullifiers currently reserved in-flight.
func (p *VoucherPool) ReservedCount() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.reserved)
}

// IsReserved reports whether nullifier is currently reserved by any dial.
func (p *VoucherPool) IsReserved(nullifier string) bool {
	if p == nil {
		return false
	}
	key := normalizeNullifier(nullifier)
	if key == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.reserved[key] != ""
}

// Allocate atomically reserves count eligible (!Spent && !Pending && unreserved)
// vouchers for dialID and returns deep-cloned WalletEntry structs so the caller
// never races with the canonical wallet during network I/O.
func (p *VoucherPool) Allocate(dialID string, count int) ([]*blindvoucher.WalletEntry, error) {
	if p == nil {
		return nil, errors.New("onioncircuit: nil voucher pool")
	}
	dialID = strings.TrimSpace(dialID)
	if dialID == "" || count <= 0 {
		return nil, errors.New("onioncircuit: invalid voucher allocation request")
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	selected := make([]*blindvoucher.WalletEntry, 0, count)
	selectedKeys := make([]string, 0, count)
	for _, e := range p.wallet.Entries {
		if e == nil || e.Voucher == nil || e.Spent || e.Pending {
			continue
		}
		key := normalizeNullifier(e.Voucher.Nullifier)
		if key == "" || p.reserved[key] != "" {
			continue
		}
		selected = append(selected, e)
		selectedKeys = append(selectedKeys, key)
		if len(selected) == count {
			break
		}
	}
	if len(selected) < count {
		return nil, fmt.Errorf("%w: need %d, available %d", ErrVoucherPoolExhausted, count, len(selected))
	}

	out := make([]*blindvoucher.WalletEntry, count)
	for i, e := range selected {
		p.reserved[selectedKeys[i]] = dialID
		out[i] = &blindvoucher.WalletEntry{
			Voucher:    e.Voucher.Clone(),
			RedeemPriv: bytes.Clone(e.RedeemPriv),
			Pending:    false,
			Spent:      false,
		}
	}
	return out, nil
}

// MarkConfirmed marks a voucher as permanently spent in the canonical wallet,
// clears its in-flight reservation, persists WalletPath if configured, and
// confirms it in BudgetTracker.
func (p *VoucherPool) MarkConfirmed(nullifier string, denom uint64) error {
	if p == nil {
		return nil
	}
	key := normalizeNullifier(nullifier)
	if key == "" {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	changed := false
	for _, e := range p.wallet.Entries {
		if e == nil || e.Voucher == nil {
			continue
		}
		if normalizeNullifier(e.Voucher.Nullifier) == key {
			if !e.Spent || e.Pending {
				e.Spent = true
				e.Pending = false
				changed = true
			}
			if denom == 0 {
				denom = e.Voucher.Denomination
			}
			break
		}
	}
	delete(p.reserved, key)
	if p.budget != nil {
		if err := p.budget.Confirm(key); err != nil && denom > 0 {
			_ = p.budget.Reserve(key, denom)
			_ = p.budget.Confirm(key)
		}
	}
	if changed && p.walletPath != "" {
		return blindvoucher.SaveWalletJSON(p.walletPath, p.wallet)
	}
	return nil
}

// ReleaseUnused reconciles a dial's RedemptionJournal against Escrow outside
// p.mu, then atomically updates the canonical wallet, reservation map, and
// BudgetTracker:
//   - Confirmed/recovered grants -> Spent=true, Pending=false, Budget.Confirm,
//     returned with intact RedeemPriv so callers preserve them for refunds.
//   - Verified UNSPENT_RECOVERED or never-attempted vouchers -> Pending=false,
//     Spent=false, removed from reserved, Budget.Release.
//   - Still-PENDING vouchers (e.g. transient recoverer failure) -> stay
//     Pending=true, stay locked in reserved, stay reserved in BudgetTracker
//     (fail-closed, zero double-allocation).
func (p *VoucherPool) ReleaseUnused(
	ctx context.Context,
	dialID string,
	allocated []*blindvoucher.WalletEntry,
	journal *blindvoucher.RedemptionJournal,
	recoverer blindvoucher.GrantRecoverer,
) ([]*ClientFundedGrant, error) {
	if p == nil {
		return nil, nil
	}
	dialID = strings.TrimSpace(dialID)

	// Step 1: Reconcile any PENDING journal entries against Escrow WITHOUT
	// holding p.mu (network / EVM RPC safe).
	var reconcileErr error
	var recovered []*ClientFundedGrant
	pendingNulls := make(map[string]bool)
	confirmedNulls := make(map[string]bool)

	if journal != nil {
		if _, err := journal.ReconcilePending(ctx, recoverer, nil, ""); err != nil {
			reconcileErr = err
		}
		for _, pe := range journal.PendingEntries() {
			if pe != nil {
				pendingNulls[normalizeNullifier(pe.Nullifier)] = true
			}
		}
		for _, ce := range journal.ConfirmedEntries() {
			if ce == nil {
				continue
			}
			confirmedNulls[normalizeNullifier(ce.Nullifier)] = true
			if len(ce.GrantJSON) == 0 {
				continue
			}
			var g onionmeter.LinkGrant
			if err := json.Unmarshal(ce.GrantJSON, &g); err != nil {
				reconcileErr = errors.Join(reconcileErr, fmt.Errorf("onioncircuit: decode recovered grant %s: %w", ce.GrantHash, err))
				continue
			}
			recovered = append(recovered, &ClientFundedGrant{
				Hop:        ce.Hop,
				Grant:      g.Clone(),
				RedeemPriv: bytes.Clone(ce.RedeemPriv),
			})
		}
	}

	// Step 2: Synchronize canonical wallet, reservation map, and BudgetTracker
	// under p.mu without any network I/O.
	p.mu.Lock()
	defer p.mu.Unlock()

	walletDirty := false
	if journal != nil {
		if changed := journal.SyncEntries(p.wallet.Entries); changed > 0 {
			walletDirty = true
		}
	}

	byNull := make(map[string]*blindvoucher.WalletEntry, len(p.wallet.Entries))
	for _, e := range p.wallet.Entries {
		if e != nil && e.Voucher != nil {
			byNull[normalizeNullifier(e.Voucher.Nullifier)] = e
		}
	}

	for _, we := range allocated {
		if we == nil || we.Voucher == nil {
			continue
		}
		key := normalizeNullifier(we.Voucher.Nullifier)
		if key == "" {
			continue
		}
		canon := byNull[key]
		isConfirmed := confirmedNulls[key] || (canon != nil && canon.Spent) || (journal == nil && we.Spent)
		isPending := pendingNulls[key] || (journal == nil && we.Pending && !we.Spent)

		switch {
		case isConfirmed:
			if canon != nil && (!canon.Spent || canon.Pending) {
				canon.Spent = true
				canon.Pending = false
				walletDirty = true
			}
			if p.reserved[key] == dialID || dialID == "" {
				delete(p.reserved, key)
			}
			if p.budget != nil {
				if err := p.budget.Confirm(key); err != nil && we.Voucher.Denomination > 0 {
					_ = p.budget.Reserve(key, we.Voucher.Denomination)
					_ = p.budget.Confirm(key)
				}
			}
		case isPending:
			// Fail-closed: keep Pending=true, keep locked in reserved, and keep
			// reserved in BudgetTracker until a later reconcile resolves it.
			if canon != nil && (!canon.Pending || canon.Spent) {
				if !canon.Spent {
					canon.Pending = true
					walletDirty = true
				}
			}
			if dialID != "" {
				p.reserved[key] = dialID
			}
		default:
			// Verified UNSPENT_RECOVERED or never attempted.
			if canon != nil && !canon.Spent && canon.Pending {
				canon.Pending = false
				walletDirty = true
			}
			if p.reserved[key] == dialID || dialID == "" {
				delete(p.reserved, key)
			}
			if p.budget != nil {
				p.budget.Release(key)
			}
		}
	}

	var saveErr error
	if walletDirty && p.walletPath != "" {
		saveErr = blindvoucher.SaveWalletJSON(p.walletPath, p.wallet)
	}
	return recovered, errors.Join(reconcileErr, saveErr)
}

// RecoverReceiptsFromWALs opens each existing ReceiptWAL path via
// onionmeter.OpenReceiptWAL (tolerating and repairing torn tails after abrupt
// relay kills), verifies dual signatures on all WAL and extra receipts,
// deduplicates by canonical LinkKey keeping the strictly highest Seq per link,
// rejects conflicting digests at equal Seq, and returns a deterministically
// sorted slice (R3-06).
func RecoverReceiptsFromWALs(walPaths []string, extra ...*onionmeter.LinkReceipt) ([]*onionmeter.LinkReceipt, error) {
	type bestEntry struct {
		rcpt   *onionmeter.LinkReceipt
		digest []byte
	}
	best := make(map[string]bestEntry)

	ingest := func(r *onionmeter.LinkReceipt) error {
		if r == nil {
			return nil
		}
		if err := r.VerifyDualSigned(); err != nil {
			return fmt.Errorf("onioncircuit: invalid dual-signed receipt: %w", err)
		}
		dig, err := r.Digest()
		if err != nil {
			return err
		}
		key := r.LinkKey()
		prev, exists := best[key]
		if !exists {
			best[key] = bestEntry{rcpt: r.Clone(), digest: dig}
			return nil
		}
		switch {
		case r.Seq > prev.rcpt.Seq:
			best[key] = bestEntry{rcpt: r.Clone(), digest: dig}
		case r.Seq == prev.rcpt.Seq:
			if !bytes.Equal(dig, prev.digest) {
				return fmt.Errorf("%w: link=%s seq=%d", ErrReceiptConflict, key, r.Seq)
			}
		}
		return nil
	}

	for _, rawPath := range walPaths {
		p := strings.TrimSpace(rawPath)
		if p == "" {
			continue
		}
		if _, err := os.Stat(p); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("onioncircuit: stat receipt WAL %q: %w", p, err)
		}
		wal, err := onionmeter.OpenReceiptWAL(p)
		if err != nil {
			return nil, fmt.Errorf("onioncircuit: open receipt WAL %q: %w", p, err)
		}
		rs, rerr := wal.AllReceipts()
		cerr := wal.Close()
		if rerr != nil {
			return nil, fmt.Errorf("onioncircuit: read receipt WAL %q: %w", p, rerr)
		}
		if cerr != nil {
			return nil, fmt.Errorf("onioncircuit: close receipt WAL %q: %w", p, cerr)
		}
		for _, r := range rs {
			if err := ingest(r); err != nil {
				return nil, err
			}
		}
	}

	for _, r := range extra {
		if err := ingest(r); err != nil {
			return nil, err
		}
	}

	keys := make([]string, 0, len(best))
	for k := range best {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*onionmeter.LinkReceipt, 0, len(keys))
	for _, k := range keys {
		out = append(out, best[k].rcpt.Clone())
	}
	return out, nil
}

// ManagedCircuitStatus is a strictly public, JSON-serializable view of a
// ManagedCircuit. It MUST NEVER contain RedeemPriv, private keys, blinding
// factors, or raw HopTicket tokens.
type ManagedCircuitStatus struct {
	ActiveCircuitID   string                   `json:"active_circuit_id"`
	ActiveRouteID     string                   `json:"active_route_id"`
	ActiveHops        [3]string                `json:"active_hops"`
	RetiredCircuitIDs []string                 `json:"retired_circuit_ids"`
	FundedGrantHashes []string                 `json:"funded_grant_hashes"`
	Events            []qosroute.FailoverEvent `json:"events"`
}

// ManagedRecvPacket represents one decrypted reverse payload received on a
// ManagedCircuit when OnRecvPacket is not configured.
type ManagedRecvPacket struct {
	CircuitID string
	Payload   []byte
}

// ManagedCircuitConfig configures a ManagedCircuit integrating
// qosroute.FailoverController, serialized VoucherPool, BudgetTracker,
// and full pre-dial revalidation (R3-05, R3-06, R3-07).
type ManagedCircuitConfig struct {
	// Cryptographic trust root and current signed directory provider (required).
	Suite     *edwards25519.SuiteEd25519
	PubDKG    *threshold.PublicDKG
	Directory func() *privroute.RelayDirectory

	// Live market state and verified quote lookup sources.
	Market      market.MarketBackend
	OfferLookup VerifiedOfferLookup
	QuoteLookup func(nodePub [32]byte) (market.SignedServiceQuote, bool)
	TierBands   market.TierBands
	MinStake    uint64

	// Budget and Scheme A metering configuration.
	BudgetSpec      market.BudgetSpec
	BudgetTracker   *BudgetTracker
	BaseMeterConfig MeterConfig
	FixedCellSize   int
	PaddingPolicy   *padding.Policy
	SpareVouchers   int

	// Voucher wallet, crash-safe per-dial journal directory, and Escrow recoverer.
	Wallet         *blindvoucher.Wallet
	WalletPath     string
	JournalDir     string
	GrantRecoverer blindvoucher.GrantRecoverer
	VoucherPool    *VoucherPool

	// Failover controller configuration.
	FailoverPolicy qosroute.Policy
	DrainTimeout   time.Duration
	RefreshBundles func(ctx context.Context, excluded []string) ([]*privroute.ClientRouteBundle, error)

	// Transport, clock, and observation hooks.
	DialFrame    func(ctx context.Context, addr string) (FrameConn, error)
	NowFn        func() time.Time
	OnRecvPacket func(circuitID string, payload []byte)
	OnRecvError  func(circuitID string, err error)
	OnBeforeDial func(route qosroute.Route)
	OnDialed     func(circuitID string, route qosroute.Route, err error)
}

type validatedRoute struct {
	offers          [3]market.VerifiedOffer
	estimate        market.QuoteEstimate
	effectiveExpiry time.Time
}

type preservedCircuitData struct {
	mu           sync.Mutex
	fundedGrants []*ClientFundedGrant
	receipts     []*onionmeter.LinkReceipt
	grants       []*onionmeter.LinkGrant
}

// managedCircuitHandle implements qosroute.Circuit for one live or partial
// ClientCircuit, enforcing synchronous write/renewal fencing in BeginDrain()
// and loss-free grant/receipt preservation in CloseAndPreserve(ctx).
type managedCircuitHandle struct {
	id          string
	routeID     string
	dialID      string
	bundle      *privroute.ClientRouteBundle
	cc          *ClientCircuit
	allocated   []*blindvoucher.WalletEntry
	journalPath string
	reconciled  bool
	manager     *ManagedCircuit

	opMu      sync.Mutex
	draining  bool
	activeOps sync.WaitGroup

	recvDone chan struct{}

	preserved preservedCircuitData
	closeOnce sync.Once
	closeErr  error
}

var _ qosroute.Circuit = (*managedCircuitHandle)(nil)

func (h *managedCircuitHandle) ID() string {
	if h == nil {
		return ""
	}
	return h.id
}

func (h *managedCircuitHandle) isDraining() bool {
	h.opMu.Lock()
	d := h.draining
	h.opMu.Unlock()
	return d
}

func (h *managedCircuitHandle) admitSendOp() error {
	h.opMu.Lock()
	if h.draining || h.cc == nil {
		h.opMu.Unlock()
		return ErrCircuitDraining
	}
	h.activeOps.Add(1)
	h.opMu.Unlock()
	return nil
}

func (h *managedCircuitHandle) sendPacket(ipPayload []byte) error {
	if err := h.admitSendOp(); err != nil {
		return err
	}
	defer h.activeOps.Done()
	err := h.cc.SendPacket(ipPayload)
	if err != nil && h.isDraining() {
		return fmt.Errorf("%w: %w", ErrCircuitDraining, err)
	}
	return err
}

func (h *managedCircuitHandle) renewLinkGrant(hop int, dir string, entry *blindvoucher.WalletEntry) (*onionmeter.LinkGrant, error) {
	if err := h.admitSendOp(); err != nil {
		return nil, err
	}
	defer h.activeOps.Done()
	g, err := h.cc.RenewLinkGrant(hop, dir, entry)
	if err != nil && h.isDraining() {
		return nil, fmt.Errorf("%w: %w", ErrCircuitDraining, err)
	}
	return g, err
}

// BeginDrain synchronously fences all new writes and voucher renewals BEFORE a
// replacement Dial() begins, unblocking any blocked SendPacket or renewal via
// cc.CancelSendOperations() WITHOUT canceling cc.ctx or tearing down RecvPacket().
func (h *managedCircuitHandle) BeginDrain() {
	if h == nil {
		return
	}
	h.opMu.Lock()
	h.draining = true
	h.opMu.Unlock()

	if h.cc != nil {
		h.cc.CancelSendOperations()
	}
	h.activeOps.Wait()
	if h.cc != nil {
		for h.cc.revRenewing.Load() {
			time.Sleep(time.Millisecond)
		}
	}
}

func (h *managedCircuitHandle) snapshotFromCircuit() {
	if h == nil || h.cc == nil {
		return
	}
	h.mergeFundedGrants(h.cc.FundedGrants())
	h.mergeReceipts(h.cc.Receipts())
	h.mergeGrants(h.cc.Grants())
}

func (h *managedCircuitHandle) mergeFundedGrants(items []*ClientFundedGrant) {
	if len(items) == 0 {
		return
	}
	h.preserved.mu.Lock()
	defer h.preserved.mu.Unlock()
	byHash := make(map[string]*ClientFundedGrant, len(h.preserved.fundedGrants)+len(items))
	for _, fg := range h.preserved.fundedGrants {
		if fg != nil && fg.Grant != nil {
			byHash[strings.ToLower(strings.TrimSpace(fg.Grant.GrantHash))] = fg
		}
	}
	for _, fg := range items {
		if fg == nil || fg.Grant == nil {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(fg.Grant.GrantHash))
		if existing, ok := byHash[key]; !ok || (len(existing.RedeemPriv) == 0 && len(fg.RedeemPriv) > 0) {
			byHash[key] = cloneFundedGrant(fg)
		}
	}
	keys := make([]string, 0, len(byHash))
	for k := range byHash {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*ClientFundedGrant, 0, len(keys))
	for _, k := range keys {
		out = append(out, byHash[k])
	}
	h.preserved.fundedGrants = out
}

func (h *managedCircuitHandle) mergeReceipts(items []*onionmeter.LinkReceipt) {
	if len(items) == 0 {
		return
	}
	h.preserved.mu.Lock()
	defer h.preserved.mu.Unlock()
	byKey := make(map[string]*onionmeter.LinkReceipt, len(h.preserved.receipts)+len(items))
	for _, r := range h.preserved.receipts {
		if r != nil {
			byKey[r.LinkKey()] = r
		}
	}
	for _, r := range items {
		if r == nil {
			continue
		}
		key := r.LinkKey()
		if cur, ok := byKey[key]; !ok || r.Seq >= cur.Seq {
			byKey[key] = r.Clone()
		}
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*onionmeter.LinkReceipt, 0, len(keys))
	for _, k := range keys {
		out = append(out, byKey[k])
	}
	h.preserved.receipts = out
}

func (h *managedCircuitHandle) mergeGrants(items []*onionmeter.LinkGrant) {
	if len(items) == 0 {
		return
	}
	h.preserved.mu.Lock()
	defer h.preserved.mu.Unlock()
	byHash := make(map[string]*onionmeter.LinkGrant, len(h.preserved.grants)+len(items))
	for _, g := range h.preserved.grants {
		if g != nil {
			byHash[strings.ToLower(strings.TrimSpace(g.GrantHash))] = g
		}
	}
	for _, g := range items {
		if g == nil {
			continue
		}
		byHash[strings.ToLower(strings.TrimSpace(g.GrantHash))] = g.Clone()
	}
	keys := make([]string, 0, len(byHash))
	for k := range byHash {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*onionmeter.LinkGrant, 0, len(keys))
	for _, k := range keys {
		out = append(out, byHash[k])
	}
	h.preserved.grants = out
}

func (h *managedCircuitHandle) fundedGrantsSnapshot() []*ClientFundedGrant {
	if h == nil {
		return nil
	}
	h.preserved.mu.Lock()
	defer h.preserved.mu.Unlock()
	out := make([]*ClientFundedGrant, 0, len(h.preserved.fundedGrants))
	for _, fg := range h.preserved.fundedGrants {
		out = append(out, cloneFundedGrant(fg))
	}
	return out
}

func (h *managedCircuitHandle) receiptsSnapshot() []*onionmeter.LinkReceipt {
	if h == nil {
		return nil
	}
	h.preserved.mu.Lock()
	defer h.preserved.mu.Unlock()
	out := make([]*onionmeter.LinkReceipt, 0, len(h.preserved.receipts))
	for _, r := range h.preserved.receipts {
		out = append(out, r.Clone())
	}
	return out
}

func (h *managedCircuitHandle) grantsSnapshot() []*onionmeter.LinkGrant {
	if h == nil {
		return nil
	}
	h.preserved.mu.Lock()
	defer h.preserved.mu.Unlock()
	out := make([]*onionmeter.LinkGrant, 0, len(h.preserved.grants))
	for _, g := range h.preserved.grants {
		out = append(out, g.Clone())
	}
	return out
}

// CloseAndPreserve snapshots grants and receipts BEFORE closing, best-effort
// flushes receipts respecting ctx.Done(), closes the ClientCircuit, joins its
// per-circuit recvLoop, re-snapshots final state, reconciles the per-dial
// RedemptionJournal via VoucherPool.ReleaseUnused, and merges all confirmed
// grants into both h.preserved and ManagedCircuit's retired ledger.
// Preserved artifacts are NEVER dropped even on flush/close/context error.
func (h *managedCircuitHandle) CloseAndPreserve(ctx context.Context) error {
	if h == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	h.closeOnce.Do(func() {
		h.BeginDrain()
		h.snapshotFromCircuit()

		var errs []error
		if h.cc != nil {
			if h.cc.meterCfg != nil {
				h.cc.FlushReceipts()
				select {
				case <-ctx.Done():
					errs = append(errs, ctx.Err())
				case <-time.After(30 * time.Millisecond):
					h.cc.FlushReceipts()
					select {
					case <-ctx.Done():
						errs = append(errs, ctx.Err())
					case <-time.After(40 * time.Millisecond):
					}
				}
			}
			if err := h.cc.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
			if h.recvDone != nil {
				<-h.recvDone
			}
			for h.cc.revRenewing.Load() {
				time.Sleep(time.Millisecond)
			}
			h.snapshotFromCircuit()
		}

		if !h.reconciled && h.manager != nil && h.manager.vouchers != nil && len(h.allocated) > 0 {
			var j *blindvoucher.RedemptionJournal
			if h.cc != nil && h.cc.journal != nil {
				j = h.cc.journal
			} else if h.journalPath != "" {
				var jerr error
				j, jerr = blindvoucher.OpenRedemptionJournal(h.journalPath)
				if jerr != nil {
					errs = append(errs, jerr)
				}
			}
			recovered, rerr := h.manager.vouchers.ReleaseUnused(ctx, h.dialID, h.allocated, j, h.manager.cfg.GrantRecoverer)
			if len(recovered) > 0 {
				h.mergeFundedGrants(recovered)
			}
			if rerr != nil {
				errs = append(errs, rerr)
			}
			h.reconciled = true
		}

		if h.manager != nil {
			h.manager.recordPreserved(h)
		}
		h.closeErr = errors.Join(errs...)
	})
	return h.closeErr
}

// ManagedCircuit orchestrates an active 3-hop Scheme A ClientCircuit with
// pre-verified backup bundles, serialized voucher/budget management, full
// pre-dial market/ticket/directory revalidation, synchronous drain fencing,
// and independent settlement/refund preservation across failovers.
type ManagedCircuit struct {
	cfg      ManagedCircuitConfig
	suite    *edwards25519.SuiteEd25519
	nowFn    func() time.Time
	vouchers *VoucherPool
	budget   *BudgetTracker
	ctrl     *qosroute.FailoverController

	mu          sync.Mutex
	closed      bool
	dialSeq     uint64
	routeSeq    uint64
	bundles     map[string]*privroute.ClientRouteBundle
	faultedHops map[string]bool
	fundedByGH  map[string]*ClientFundedGrant
	receipts    map[string]*onionmeter.LinkReceipt
	grantsByGH  map[string]*onionmeter.LinkGrant

	recvCh     chan ManagedRecvPacket
	recvClosed chan struct{}
	closeOnce  sync.Once
}

var (
	_ qosroute.CircuitDialer = (*ManagedCircuit)(nil)
	_ qosroute.PoolRefresher = (*ManagedCircuit)(nil)
)

// NewManagedCircuit validates cfg, establishes the primary 3-hop circuit after
// full pre-dial revalidation, and initializes qosroute.FailoverController with
// backups ready for automatic failover.
func NewManagedCircuit(
	ctx context.Context,
	cfg ManagedCircuitConfig,
	primary *privroute.ClientRouteBundle,
	backups []*privroute.ClientRouteBundle,
) (*ManagedCircuit, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg.PubDKG == nil {
		return nil, errors.New("onioncircuit: ManagedCircuitConfig requires PubDKG")
	}
	if cfg.Directory == nil {
		return nil, errors.New("onioncircuit: ManagedCircuitConfig requires Directory provider")
	}
	if primary == nil {
		return nil, errors.New("onioncircuit: ManagedCircuit requires primary route bundle")
	}
	if err := validateClientMeterConfig(&cfg.BaseMeterConfig); err != nil {
		return nil, err
	}
	if cfg.Suite == nil {
		cfg.Suite = threshold.NewSuite()
	}
	if cfg.NowFn == nil {
		cfg.NowFn = func() time.Time { return time.Now().UTC() }
	}
	if cfg.FixedCellSize <= 0 {
		cfg.FixedCellSize = DefaultCellSize
	}
	if cfg.DialFrame == nil {
		cfg.DialFrame = defaultDialUDPFrame
	}
	if cfg.FailoverPolicy == (qosroute.Policy{}) {
		cfg.FailoverPolicy = qosroute.DefaultPolicy()
	}
	if cfg.DrainTimeout <= 0 {
		cfg.DrainTimeout = 3 * time.Second
	}

	budget := cfg.BudgetTracker
	if budget == nil && cfg.VoucherPool != nil {
		budget = cfg.VoucherPool.Budget()
	}
	if budget == nil {
		budget = NewBudgetTracker(cfg.BudgetSpec.MaxTotalCredits)
	}

	pool := cfg.VoucherPool
	if pool == nil {
		if cfg.Wallet == nil {
			return nil, errors.New("onioncircuit: ManagedCircuitConfig requires Wallet or VoucherPool")
		}
		if strings.TrimSpace(cfg.JournalDir) == "" {
			return nil, errors.New("onioncircuit: ManagedCircuitConfig requires JournalDir")
		}
		var err error
		pool, err = NewVoucherPool(cfg.Wallet, cfg.WalletPath, cfg.JournalDir, budget)
		if err != nil {
			return nil, err
		}
	}

	m := &ManagedCircuit{
		cfg:         cfg,
		suite:       cfg.Suite,
		nowFn:       cfg.NowFn,
		vouchers:    pool,
		budget:      budget,
		bundles:     make(map[string]*privroute.ClientRouteBundle),
		faultedHops: make(map[string]bool),
		fundedByGH:  make(map[string]*ClientFundedGrant),
		receipts:    make(map[string]*onionmeter.LinkReceipt),
		grantsByGH:  make(map[string]*onionmeter.LinkGrant),
		recvCh:      make(chan ManagedRecvPacket, 256),
		recvClosed:  make(chan struct{}),
	}

	primaryRoute, err := m.registerBundle(primary)
	if err != nil {
		return nil, err
	}
	backupRoutes := make([]qosroute.Route, 0, len(backups))
	for _, b := range backups {
		if b == nil {
			continue
		}
		r, rerr := m.registerBundle(b)
		if rerr != nil {
			return nil, rerr
		}
		backupRoutes = append(backupRoutes, r)
	}

	activeCirc, err := m.Dial(ctx, primaryRoute)
	if err != nil {
		if activeCirc != nil {
			_ = activeCirc.CloseAndPreserve(ctx)
		}
		return nil, err
	}

	fcCfg := qosroute.FailoverConfig{
		DrainTimeout: cfg.DrainTimeout,
		Policy:       cfg.FailoverPolicy,
		NowFn:        m.nowFn,
		Dialer:       m,
	}
	if cfg.RefreshBundles != nil {
		fcCfg.Refresher = m
	}
	ctrl, err := qosroute.NewFailoverController(fcCfg, activeCirc, primaryRoute, backupRoutes)
	if err != nil {
		_ = activeCirc.CloseAndPreserve(ctx)
		return nil, err
	}
	m.ctrl = ctrl
	return m, nil
}

func defaultDialUDPFrame(ctx context.Context, addr string) (FrameConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return nil, err
	}
	return &UDPFrameConn{Conn: conn}, nil
}

func (m *ManagedCircuit) fixedCellSize() int {
	if m.cfg.FixedCellSize > 0 {
		return m.cfg.FixedCellSize
	}
	return DefaultCellSize
}

func (m *ManagedCircuit) registerBundle(b *privroute.ClientRouteBundle) (qosroute.Route, error) {
	if err := b.Validate(); err != nil {
		return qosroute.Route{}, fmt.Errorf("onioncircuit: invalid route bundle: %w", err)
	}
	m.mu.Lock()
	m.routeSeq++
	seq := m.routeSeq
	m.mu.Unlock()

	// Derive a non-secret route ID strictly from public metadata + sequence
	// (NEVER incorporates raw HopTicket.Token).
	h := sha256.New()
	_, _ = h.Write([]byte(managedRouteIDDomain))
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], b.Epoch)
	_, _ = h.Write(u64[:])
	binary.BigEndian.PutUint64(u64[:], seq)
	_, _ = h.Write(u64[:])
	var hops [3]string
	for i := 0; i < 3; i++ {
		_, _ = h.Write(b.Hops[i].Pub)
		hops[i] = hex.EncodeToString(b.Hops[i].Pub)
	}
	sum := h.Sum(nil)
	routeID := fmt.Sprintf("route-%d-%s", seq, hex.EncodeToString(sum[:8]))

	minExp := b.ExpiresAt
	for i := 0; i < 3; i++ {
		if b.Tickets[i].ExpiresAt < minExp {
			minExp = b.Tickets[i].ExpiresAt
		}
	}
	// Do not shorten Route.ExpiresAt past an already-expired quote here if the
	// caller wants Dial() to run full R3-07 revalidation, EXCEPT tighten when
	// the live offer is currently valid with an earlier QuoteValidUntil so
	// FailoverController.choose() also respects unified strict expiry.
	if m.cfg.OfferLookup != nil {
		now := m.nowFn()
		for i := 0; i < 3; i++ {
			if len(b.Hops[i].ReceiptPub) == ed25519.PublicKeySize {
				var nodePub [32]byte
				copy(nodePub[:], b.Hops[i].ReceiptPub)
				if offer, ok := m.cfg.OfferLookup.LookupVerifiedOffer(nodePub, now); ok {
					qv := offer.Record().QuoteValidUntil
					if qv > 0 && qv <= math.MaxInt64 && int64(qv) < minExp {
						minExp = int64(qv)
					}
				}
			}
		}
	}

	m.mu.Lock()
	m.bundles[routeID] = b
	m.mu.Unlock()

	return qosroute.Route{
		ID:        routeID,
		Hops:      hops,
		ExpiresAt: time.Unix(minExp, 0).UTC(),
	}, nil
}

func (m *ManagedCircuit) currentExclusions() map[string]bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]bool, len(m.faultedHops))
	for k, v := range m.faultedHops {
		if v {
			out[k] = true
		}
	}
	return out
}

// ClearFaultedNode clears a previously latched faulted hop after independent
// confirmation of data-plane recovery.
func (m *ManagedCircuit) ClearFaultedNode(relayPubHex string) {
	if m == nil {
		return
	}
	norm := strings.ToLower(strings.TrimSpace(relayPubHex))
	m.mu.Lock()
	delete(m.faultedHops, norm)
	m.mu.Unlock()
	if m.ctrl != nil {
		m.ctrl.ClearFaultedNode(norm)
	}
}

// revalidateRouteBeforeDial performs full pre-dial verification (R3-07):
// excluded/faulted hops, committee-signed RelayDirectory, HopTickets,
// directory membership, latest market RelayRecord (Online, Status, X25519Pub
// key rotation check), latest SignedServiceQuote anchor via VerifyOffer,
// unified strict expiry (now.Before(min(bundle, tickets, quotes))),
// market.EstimatePath with ClientMaxBytes, and remaining BudgetTracker headroom.
func (m *ManagedCircuit) revalidateRouteBeforeDial(
	ctx context.Context,
	bundle *privroute.ClientRouteBundle,
	excluded map[string]bool,
	now time.Time,
) (validatedRoute, error) {
	var out validatedRoute
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if now.IsZero() {
		now = m.nowFn()
	}
	now = now.UTC()

	if err := bundle.Validate(); err != nil {
		return out, fmt.Errorf("%w: bundle invalid: %w", ErrRouteRevalidationFailed, err)
	}
	for i := 0; i < 3; i++ {
		hopHex := hex.EncodeToString(bundle.Hops[i].Pub)
		if excluded[hopHex] {
			return out, fmt.Errorf("%w: hop %d (%s) is excluded/faulted", ErrRouteRevalidationFailed, i, hopHex)
		}
	}

	if m.cfg.Directory == nil {
		return out, fmt.Errorf("%w: missing directory provider", ErrRouteRevalidationFailed)
	}
	dir := m.cfg.Directory()
	if dir == nil {
		return out, fmt.Errorf("%w: nil relay directory", ErrRouteRevalidationFailed)
	}
	if err := dir.Verify(m.suite, m.cfg.PubDKG, now); err != nil {
		return out, fmt.Errorf("%w: directory verify: %w", ErrRouteRevalidationFailed, err)
	}
	if dir.Epoch != bundle.Epoch {
		return out, fmt.Errorf("%w: directory epoch %d != bundle epoch %d", ErrRouteRevalidationFailed, dir.Epoch, bundle.Epoch)
	}
	if now.Unix() < bundle.IssuedAt {
		return out, fmt.Errorf("%w: bundle not yet valid", ErrRouteRevalidationFailed)
	}

	minExp := bundle.ExpiresAt
	for i := 0; i < 3; i++ {
		hop := bundle.Hops[i]
		tk := bundle.Tickets[i]
		if err := tk.Verify(m.suite, m.cfg.PubDKG, hop.Pub, now); err != nil {
			return out, fmt.Errorf("%w: hop %d ticket verify: %w", ErrRouteRevalidationFailed, i, err)
		}
		if tk.ExpiresAt < minExp {
			minExp = tk.ExpiresAt
		}

		desc, ok := dir.Lookup(hop.Pub)
		if !ok {
			return out, fmt.Errorf("%w: hop %d not present in signed directory", ErrRouteRevalidationFailed, i)
		}
		if len(hop.ReceiptPub) != ed25519.PublicKeySize || !bytes.Equal(desc.ReceiptPub, hop.ReceiptPub) {
			return out, fmt.Errorf("%w: hop %d receipt_pub mismatch with directory", ErrRouteRevalidationFailed, i)
		}
		if desc.Addr != hop.Addr || desc.AS != hop.AS || desc.Gateway != hop.Gateway {
			return out, fmt.Errorf("%w: hop %d metadata mismatch with directory", ErrRouteRevalidationFailed, i)
		}
		if !torpath.AdmitsNewSession(desc.Status) {
			return out, fmt.Errorf("%w: hop %d directory status %q not admissible", ErrRouteRevalidationFailed, i, desc.Status)
		}

		var nodePub, hopX25519 [32]byte
		copy(nodePub[:], hop.ReceiptPub)
		copy(hopX25519[:], hop.Pub)

		var offer market.VerifiedOffer
		if m.cfg.Market != nil {
			rec, err := m.cfg.Market.GetRelay(ctx, nodePub)
			if err != nil {
				return out, fmt.Errorf("%w: hop %d market lookup: %w", ErrRouteRevalidationFailed, i, err)
			}
			if !rec.Online {
				return out, fmt.Errorf("%w: hop %d offline in market", ErrRouteRevalidationFailed, i)
			}
			if rec.Status != market.StatusNormal && rec.Status != market.StatusWatch {
				return out, fmt.Errorf("%w: hop %d market status %d not admissible", ErrRouteRevalidationFailed, i, rec.Status)
			}
			if rec.X25519Pub != hopX25519 {
				return out, fmt.Errorf("%w: hop %d X25519 key rotated after route issuance", ErrRouteRevalidationFailed, i)
			}
			if rec.ASIDHash != market.ASIDHash(hop.AS) {
				return out, fmt.Errorf("%w: hop %d AS mismatch with market record", ErrRouteRevalidationFailed, i)
			}

			if m.cfg.QuoteLookup != nil {
				q, qok := m.cfg.QuoteLookup(nodePub)
				if !qok {
					return out, fmt.Errorf("%w: hop %d missing signed service quote", ErrRouteRevalidationFailed, i)
				}
				vo, verr := market.VerifyOffer(q, market.VerifyOptions{
					Epoch:  bundle.Epoch,
					NowFn:  func() time.Time { return now },
					Bands:  m.cfg.TierBands,
					Record: &rec,
				}, m.cfg.MinStake)
				if verr != nil {
					return out, fmt.Errorf("%w: hop %d verify quote against market record: %w", ErrRouteRevalidationFailed, i, verr)
				}
				offer = vo
			} else if m.cfg.OfferLookup != nil {
				if m.cfg.MinStake > 0 && rec.VirtualStake < m.cfg.MinStake {
					return out, fmt.Errorf("%w: hop %d virtual stake %d below min_stake %d", ErrRouteRevalidationFailed, i, rec.VirtualStake, m.cfg.MinStake)
				}
				vo, ook := m.cfg.OfferLookup.LookupVerifiedOffer(nodePub, now)
				if !ook || !vo.ValidAt(now) {
					return out, fmt.Errorf("%w: hop %d missing or expired verified offer", ErrRouteRevalidationFailed, i)
				}
				orec := vo.Record()
				if vo.Epoch() != bundle.Epoch ||
					orec.X25519Pub != rec.X25519Pub ||
					orec.VirtualStake != rec.VirtualStake ||
					orec.QuoteHash != rec.QuoteHash ||
					orec.QuoteNonce != rec.QuoteNonce ||
					orec.PricePerByte != rec.PricePerByte ||
					orec.QuoteValidUntil != rec.QuoteValidUntil ||
					orec.MaxBytes != rec.MaxBytes ||
					orec.Status != rec.Status ||
					!orec.Online {
					return out, fmt.Errorf("%w: hop %d cached offer diverges from live market record", ErrRouteRevalidationFailed, i)
				}
				offer = vo
			} else {
				return out, fmt.Errorf("%w: hop %d missing QuoteLookup and OfferLookup", ErrRouteRevalidationFailed, i)
			}
		} else if m.cfg.OfferLookup != nil {
			vo, ook := m.cfg.OfferLookup.LookupVerifiedOffer(nodePub, now)
			if !ook || !vo.ValidAt(now) {
				return out, fmt.Errorf("%w: hop %d missing or expired verified offer", ErrRouteRevalidationFailed, i)
			}
			rec := vo.Record()
			if vo.Epoch() != bundle.Epoch || !rec.Online ||
				(rec.Status != market.StatusNormal && rec.Status != market.StatusWatch) {
				return out, fmt.Errorf("%w: hop %d offer not admissible", ErrRouteRevalidationFailed, i)
			}
			if m.cfg.MinStake > 0 && rec.VirtualStake < m.cfg.MinStake {
				return out, fmt.Errorf("%w: hop %d virtual stake %d below min_stake %d", ErrRouteRevalidationFailed, i, rec.VirtualStake, m.cfg.MinStake)
			}
			if rec.X25519Pub != hopX25519 {
				return out, fmt.Errorf("%w: hop %d X25519 key rotated after route issuance", ErrRouteRevalidationFailed, i)
			}
			offer = vo
		} else {
			return out, fmt.Errorf("%w: missing Market and OfferLookup", ErrRouteRevalidationFailed)
		}

		qv := offer.Record().QuoteValidUntil
		if qv == 0 || qv > math.MaxInt64 {
			return out, fmt.Errorf("%w: hop %d invalid quote expiry %d", ErrRouteRevalidationFailed, i, qv)
		}
		if int64(qv) < minExp {
			minExp = int64(qv)
		}
		out.offers[i] = offer
	}

	effectiveExpiry := time.Unix(minExp, 0).UTC()
	if !now.Before(effectiveExpiry) {
		return out, fmt.Errorf("%w: unified effective expiry %s reached at %s",
			ErrRouteRevalidationFailed, effectiveExpiry.Format(time.RFC3339), now.Format(time.RFC3339))
	}
	out.effectiveExpiry = effectiveExpiry

	// EstimatePath + BudgetTracker single-round coverage check.
	spec := m.cfg.BudgetSpec
	spec.NowFn = func() time.Time { return now }
	if m.cfg.BaseMeterConfig.PayExitForward {
		spec.PayExitForward = true
	}
	if spec.CellSize == 0 {
		spec.CellSize = uint64(m.fixedCellSize())
	}
	if m.cfg.BaseMeterConfig.MaxBytes > 0 && (spec.ClientMaxBytes == 0 || m.cfg.BaseMeterConfig.MaxBytes < spec.ClientMaxBytes) {
		spec.ClientMaxBytes = m.cfg.BaseMeterConfig.MaxBytes
	}

	needVouchers := 5
	if spec.PayExitForward {
		needVouchers = 6
	}
	minDenom, availCount := m.vouchers.AvailableMinDenom(needVouchers)
	if availCount < needVouchers {
		return out, fmt.Errorf("%w: %w (need %d, available %d)", ErrRouteRevalidationFailed, ErrVoucherPoolExhausted, needVouchers, availCount)
	}
	if spec.VoucherDenomination == 0 {
		spec.VoucherDenomination = minDenom
	}
	if minDenom < spec.VoucherDenomination {
		return out, fmt.Errorf("%w: available voucher denom %d < required %d", ErrRouteRevalidationFailed, minDenom, spec.VoucherDenomination)
	}

	est, err := market.EstimatePath(out.offers, spec)
	if err != nil {
		return out, fmt.Errorf("%w: %w", ErrRouteRevalidationFailed, err)
	}
	out.estimate = est

	if spec.VoucherDenomination > math.MaxUint64/uint64(needVouchers) {
		return out, fmt.Errorf("%w: round budget overflow", ErrRouteRevalidationFailed)
	}
	roundCost := uint64(needVouchers) * spec.VoucherDenomination
	if m.budget != nil {
		stats := m.budget.Stats()
		if stats.MaxCredits > 0 && stats.RemainingCredits < roundCost {
			return out, fmt.Errorf("%w: %w (remaining=%d, round_need=%d)",
				ErrRouteRevalidationFailed, ErrBudgetExceeded, stats.RemainingCredits, roundCost)
		}
	}
	return out, nil
}

// Dial implements qosroute.CircuitDialer. It revalidates route before touching
// vouchers or UDP sockets, allocates vouchers under a unique per-dial ID and
// independent 0600 journal, closes FrameConn on error, reconciles partial
// redemptions via VoucherPool.ReleaseUnused, and returns (partialHandle, err)
// whenever >= 1 grant was confirmed before failure (R3-05).
func (m *ManagedCircuit) Dial(ctx context.Context, route qosroute.Route) (qosroute.Circuit, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	bundle := m.bundles[route.ID]
	m.mu.Unlock()
	if bundle == nil {
		return nil, fmt.Errorf("%w: unknown route id %q", ErrRouteRevalidationFailed, route.ID)
	}

	val, err := m.revalidateRouteBeforeDial(ctx, bundle, m.currentExclusions(), m.nowFn())
	if err != nil {
		if m.cfg.OnDialed != nil {
			m.cfg.OnDialed("", route, err)
		}
		return nil, err
	}

	m.mu.Lock()
	m.dialSeq++
	dialID := fmt.Sprintf("dial-%d", m.dialSeq)
	m.mu.Unlock()

	needVouchers := 5
	if m.cfg.BaseMeterConfig.PayExitForward {
		needVouchers = 6
	}
	allocCount := needVouchers
	if m.cfg.SpareVouchers > 0 {
		avail := m.vouchers.AvailableCount()
		if avail > needVouchers {
			allocCount = min(avail, needVouchers+m.cfg.SpareVouchers)
		}
	}
	allocated, err := m.vouchers.Allocate(dialID, allocCount)
	if err != nil {
		if m.cfg.OnDialed != nil {
			m.cfg.OnDialed("", route, err)
		}
		return nil, err
	}
	journalPath := m.vouchers.JournalPathFor(dialID)

	offerByPub := make(map[[32]byte]market.VerifiedOffer, 3)
	for _, o := range val.offers {
		offerByPub[o.Record().NodePub] = o
	}

	dialMeter := m.cfg.BaseMeterConfig
	dialMeter.Vouchers = allocated
	dialMeter.JournalPath = journalPath
	// Canonical wallet persistence is owned strictly by VoucherPool under its mutex.
	dialMeter.WalletRef = nil
	dialMeter.WalletPath = ""
	dialMeter.NowFn = m.nowFn
	if dialMeter.Directory == nil && m.cfg.Directory != nil {
		dialMeter.Directory = m.cfg.Directory()
	}

	var initialDialDone atomic.Bool
	dialMeter.QuoteBoundsForNode = func(nodePub []byte) (NodeQuoteBounds, bool) {
		if len(nodePub) != ed25519.PublicKeySize {
			return NodeQuoteBounds{}, false
		}
		var key [32]byte
		copy(key[:], nodePub)
		now := m.nowFn()
		// During initial dial, prefer the freshly revalidated offerByPub so initial
		// grant funding matches revalidateRouteBeforeDial exactly; after dial
		// completes, prefer live OfferLookup so runtime renewals track price hikes.
		if !initialDialDone.Load() {
			if o, ok := offerByPub[key]; ok {
				rec := o.Record()
				return NodeQuoteBounds{
					PricePerByte:  rec.PricePerByte,
					MaxBytes:      rec.MaxBytes,
					MinGrantBytes: o.MinGrantBytes(),
				}, true
			}
		}
		if m.cfg.OfferLookup != nil {
			if live, ok := m.cfg.OfferLookup.LookupVerifiedOffer(key, now); ok && live.ValidAt(now) {
				rec := live.Record()
				return NodeQuoteBounds{
					PricePerByte:  rec.PricePerByte,
					MaxBytes:      rec.MaxBytes,
					MinGrantBytes: live.MinGrantBytes(),
				}, true
			}
		}
		if o, ok := offerByPub[key]; ok {
			rec := o.Record()
			return NodeQuoteBounds{
				PricePerByte:  rec.PricePerByte,
				MaxBytes:      rec.MaxBytes,
				MinGrantBytes: o.MinGrantBytes(),
			}, true
		}
		return NodeQuoteBounds{}, false
	}

	baseAuth := m.cfg.BaseMeterConfig.AuthorizeVoucherSpend
	dialMeter.AuthorizeVoucherSpend = func(req VoucherSpendRequest) error {
		if m.budget != nil {
			if err := m.budget.Authorize(req); err != nil {
				return err
			}
		}
		if baseAuth != nil {
			if err := baseAuth(req); err != nil {
				if m.budget != nil {
					m.budget.Release(req.Nullifier)
				}
				return err
			}
		}
		return nil
	}

	var partialMu sync.Mutex
	var captured []*ClientFundedGrant
	baseOnFunded := m.cfg.BaseMeterConfig.OnFundedGrant
	dialMeter.OnFundedGrant = func(fg *ClientFundedGrant) {
		if fg == nil || fg.Grant == nil {
			return
		}
		cp := cloneFundedGrant(fg)
		partialMu.Lock()
		captured = append(captured, cp)
		partialMu.Unlock()
		_ = m.vouchers.MarkConfirmed(fg.Grant.VoucherNullifier, fg.Grant.FundedAmount)
		m.recordSingleFundedGrant(cp)
		if baseOnFunded != nil {
			baseOnFunded(cloneFundedGrant(fg))
		}
	}

	if m.cfg.OnBeforeDial != nil {
		m.cfg.OnBeforeDial(route)
	}

	conn, err := m.cfg.DialFrame(ctx, bundle.Hops[0].Addr)
	if err != nil {
		_, recErr := m.vouchers.ReleaseUnused(ctx, dialID, allocated, nil, m.cfg.GrantRecoverer)
		joined := errors.Join(err, recErr)
		if m.cfg.OnDialed != nil {
			m.cfg.OnDialed("", route, joined)
		}
		return nil, joined
	}

	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	if dlConn, ok := conn.(readDeadliner); ok {
		dl := time.Now().Add(5 * time.Second)
		if ctxDL, hasDL := ctx.Deadline(); hasDL && ctxDL.Before(dl) {
			dl = ctxDL
		}
		_ = dlConn.SetReadDeadline(dl)
	}

	cc, dialErr := DialOnionCircuitWithMeter(conn, bundle, m.fixedCellSize(), m.cfg.PaddingPolicy, &dialMeter)
	initialDialDone.Store(true)
	stopCancel()

	if dialErr != nil {
		// DialOnionCircuitWithMeter does NOT close conn on error: close it explicitly.
		_ = conn.Close()

		var j *blindvoucher.RedemptionJournal
		var jErr error
		if journalPath != "" {
			if _, statErr := os.Stat(journalPath); statErr == nil {
				j, jErr = blindvoucher.OpenRedemptionJournal(journalPath)
			}
		}
		recovered, recErr := m.vouchers.ReleaseUnused(ctx, dialID, allocated, j, m.cfg.GrantRecoverer)

		partialMu.Lock()
		merged := mergeFundedGrantSlices(captured, recovered)
		partialMu.Unlock()

		for _, fg := range merged {
			m.recordSingleFundedGrant(fg)
		}

		finalErr := errors.Join(dialErr, jErr, recErr)
		if len(merged) > 0 {
			partialHandle := &managedCircuitHandle{
				id:          "partial-" + dialID,
				routeID:     route.ID,
				dialID:      dialID,
				bundle:      bundle,
				cc:          nil,
				journalPath: journalPath,
				reconciled:  true,
				manager:     m,
				draining:    true,
			}
			partialHandle.mergeFundedGrants(merged)
			m.recordPreserved(partialHandle)
			if m.cfg.OnDialed != nil {
				m.cfg.OnDialed(partialHandle.id, route, finalErr)
			}
			return partialHandle, finalErr
		}
		if m.cfg.OnDialed != nil {
			m.cfg.OnDialed("", route, finalErr)
		}
		return nil, finalErr
	}

	if dlConn, ok := conn.(readDeadliner); ok {
		_ = dlConn.SetReadDeadline(time.Time{})
	}

	cidHex := hex.EncodeToString(cc.CircID[:])
	h := &managedCircuitHandle{
		id:          cidHex,
		routeID:     route.ID,
		dialID:      dialID,
		bundle:      bundle,
		cc:          cc,
		allocated:   allocated,
		journalPath: journalPath,
		manager:     m,
		recvDone:    make(chan struct{}),
	}
	h.snapshotFromCircuit()
	m.recordPreserved(h)

	started := make(chan struct{})
	go func() {
		defer close(h.recvDone)
		close(started)
		for {
			pkt, rerr := cc.RecvPacket()
			if rerr != nil {
				if m.cfg.OnRecvError != nil {
					m.cfg.OnRecvError(h.id, rerr)
				}
				return
			}
			if m.cfg.OnRecvPacket != nil {
				m.cfg.OnRecvPacket(h.id, pkt)
			} else {
				select {
				case m.recvCh <- ManagedRecvPacket{CircuitID: h.id, Payload: pkt}:
				case <-cc.ctx.Done():
					return
				case <-m.recvClosed:
					return
				}
			}
		}
	}()
	<-started

	if m.cfg.OnDialed != nil {
		m.cfg.OnDialed(h.id, route, nil)
	}
	return h, nil
}

// RefreshPool implements qosroute.PoolRefresher.
func (m *ManagedCircuit) RefreshPool(ctx context.Context, excluded []string) ([]qosroute.Route, error) {
	if len(excluded) > 0 {
		m.mu.Lock()
		for _, id := range excluded {
			if norm := strings.ToLower(strings.TrimSpace(id)); norm != "" {
				m.faultedHops[norm] = true
			}
		}
		m.mu.Unlock()
	}
	if m.cfg.RefreshBundles == nil {
		return nil, nil
	}
	bundles, err := m.cfg.RefreshBundles(ctx, slices.Clone(excluded))
	if err != nil {
		return nil, err
	}
	routes := make([]qosroute.Route, 0, len(bundles))
	for _, b := range bundles {
		if b == nil {
			continue
		}
		r, rerr := m.registerBundle(b)
		if rerr != nil {
			return nil, rerr
		}
		routes = append(routes, r)
	}
	return routes, nil
}

func isHardFaultObservation(obs qosroute.Observation) bool {
	if obs.Disconnected {
		return true
	}
	for _, s := range obs.Samples {
		if !s.Reachable {
			return true
		}
	}
	return false
}

// Step forwards a QoS/fault observation to qosroute.FailoverController. For
// hard-fault observations (Disconnected or unreachable probe samples), Step
// retries cleanly on qosroute.ErrBusy (respecting ctx.Done()) so hard outages
// are never silently dropped.
func (m *ManagedCircuit) Step(ctx context.Context, obs qosroute.Observation) (*qosroute.FailoverEvent, error) {
	if m == nil || m.ctrl == nil {
		return nil, ErrManagedCircuitClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if obs.Disconnected && obs.FaultNode != "" {
		active, route := m.ctrl.Active()
		if active != nil && active.ID() == obs.CircuitID && slices.Contains(route.Hops[:], obs.FaultNode) {
			m.mu.Lock()
			m.faultedHops[strings.ToLower(strings.TrimSpace(obs.FaultNode))] = true
			m.mu.Unlock()
		}
	}

	retryOnBusy := isHardFaultObservation(obs)
	for {
		ev, err := m.ctrl.Step(ctx, obs)
		if err == nil {
			if ev != nil && ev.FaultNode != "" {
				m.mu.Lock()
				m.faultedHops[strings.ToLower(strings.TrimSpace(ev.FaultNode))] = true
				m.mu.Unlock()
			}
			return ev, nil
		}
		if !retryOnBusy || !errors.Is(err, qosroute.ErrBusy) {
			return ev, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// WaitRetired waits for a specific retired circuit's asynchronous archival
// (CloseAndPreserve) to finish without closing ManagedCircuit.
func (m *ManagedCircuit) WaitRetired(ctx context.Context, circuitID string) error {
	if m == nil || m.ctrl == nil {
		return ErrManagedCircuitClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	target := strings.TrimSpace(circuitID)
	if target == "" {
		return ErrRetiredCircuitNotFound
	}
	for _, rec := range m.ctrl.RetiredRecords() {
		if rec.Circuit != nil && rec.Circuit.ID() == target {
			select {
			case <-rec.Done:
				return rec.Err()
			default:
			}
			select {
			case <-rec.Done:
				return rec.Err()
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	return fmt.Errorf("%w: %s", ErrRetiredCircuitNotFound, target)
}

func (m *ManagedCircuit) activeHandle() *managedCircuitHandle {
	if m == nil || m.ctrl == nil {
		return nil
	}
	c, _ := m.ctrl.Active()
	if c == nil {
		return nil
	}
	h, _ := c.(*managedCircuitHandle)
	return h
}

// SendPacket sends one forward payload on the currently active circuit. Returns
// ErrCircuitDraining if the circuit has entered BeginDrain, or ErrNoActiveCircuit
// if disconnected/closed.
func (m *ManagedCircuit) SendPacket(ipPayload []byte) error {
	h := m.activeHandle()
	if h == nil {
		return ErrNoActiveCircuit
	}
	return h.sendPacket(ipPayload)
}

// RecvPacket waits for the next decrypted reverse payload delivered by any
// active or draining circuit (when OnRecvPacket is nil).
func (m *ManagedCircuit) RecvPacket(ctx context.Context) (ManagedRecvPacket, error) {
	if m == nil {
		return ManagedRecvPacket{}, ErrManagedCircuitClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case pkt := <-m.recvCh:
		return pkt, nil
	case <-m.recvClosed:
		select {
		case pkt := <-m.recvCh:
			return pkt, nil
		default:
			return ManagedRecvPacket{}, ErrManagedCircuitClosed
		}
	case <-ctx.Done():
		return ManagedRecvPacket{}, ctx.Err()
	}
}

// ActiveCircuitID returns the active circuit's ID (empty if disconnected or closed).
func (m *ManagedCircuit) ActiveCircuitID() string {
	h := m.activeHandle()
	if h == nil {
		return ""
	}
	return h.ID()
}

// ActiveRoute returns the active route handle (zero value if disconnected or closed).
func (m *ManagedCircuit) ActiveRoute() qosroute.Route {
	if m == nil || m.ctrl == nil {
		return qosroute.Route{}
	}
	_, r := m.ctrl.Active()
	return r
}

// RetiredRecords returns a snapshot of all retired circuit records tracked by
// qosroute.FailoverController.
func (m *ManagedCircuit) RetiredRecords() []qosroute.RetiredCircuitRecord {
	if m == nil || m.ctrl == nil {
		return nil
	}
	return m.ctrl.RetiredRecords()
}

// Events returns a copy of all completed FailoverEvents.
func (m *ManagedCircuit) Events() []qosroute.FailoverEvent {
	if m == nil || m.ctrl == nil {
		return nil
	}
	return m.ctrl.Events()
}

// VoucherPool returns the ManagedCircuit's serialized VoucherPool.
func (m *ManagedCircuit) VoucherPool() *VoucherPool {
	if m == nil {
		return nil
	}
	return m.vouchers
}

// BudgetStats returns a snapshot of the shared BudgetTracker.
func (m *ManagedCircuit) BudgetStats() BudgetStats {
	if m == nil || m.budget == nil {
		return BudgetStats{}
	}
	return m.budget.Stats()
}

func (m *ManagedCircuit) recordSingleFundedGrant(fg *ClientFundedGrant) {
	if m == nil || fg == nil || fg.Grant == nil {
		return
	}
	key := strings.ToLower(strings.TrimSpace(fg.Grant.GrantHash))
	if key == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.fundedByGH[key]; !ok || (len(existing.RedeemPriv) == 0 && len(fg.RedeemPriv) > 0) {
		m.fundedByGH[key] = cloneFundedGrant(fg)
	}
	m.grantsByGH[key] = fg.Grant.Clone()
}

func (m *ManagedCircuit) recordPreserved(h *managedCircuitHandle) {
	if m == nil || h == nil {
		return
	}
	funded := h.fundedGrantsSnapshot()
	rcpts := h.receiptsSnapshot()
	grants := h.grantsSnapshot()

	m.mu.Lock()
	defer m.mu.Unlock()
	for _, fg := range funded {
		if fg == nil || fg.Grant == nil {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(fg.Grant.GrantHash))
		if key == "" {
			continue
		}
		if existing, ok := m.fundedByGH[key]; !ok || (len(existing.RedeemPriv) == 0 && len(fg.RedeemPriv) > 0) {
			m.fundedByGH[key] = cloneFundedGrant(fg)
		}
		m.grantsByGH[key] = fg.Grant.Clone()
	}
	for _, r := range rcpts {
		if r == nil {
			continue
		}
		key := r.LinkKey()
		if cur, ok := m.receipts[key]; !ok || r.Seq >= cur.Seq {
			m.receipts[key] = r.Clone()
		}
	}
	for _, g := range grants {
		if g == nil {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(g.GrantHash))
		if key != "" {
			m.grantsByGH[key] = g.Clone()
		}
	}
}

// PrivateFundedGrants returns all client-private funded grants (including
// RedeemPriv for post-expiry ClaimGrantRefund) across active, retired, and
// partial-dial circuits, deduplicated by GrantHash and sorted deterministically.
// NEVER serialize this result into public status, logs, or UI DTOs.
func (m *ManagedCircuit) PrivateFundedGrants() []*ClientFundedGrant {
	if m == nil {
		return nil
	}
	byHash := make(map[string]*ClientFundedGrant)
	add := func(fg *ClientFundedGrant) {
		if fg == nil || fg.Grant == nil {
			return
		}
		key := strings.ToLower(strings.TrimSpace(fg.Grant.GrantHash))
		if key == "" {
			return
		}
		if existing, ok := byHash[key]; !ok || (len(existing.RedeemPriv) == 0 && len(fg.RedeemPriv) > 0) {
			byHash[key] = cloneFundedGrant(fg)
		}
	}

	m.mu.Lock()
	for _, fg := range m.fundedByGH {
		add(fg)
	}
	m.mu.Unlock()

	if h := m.activeHandle(); h != nil {
		if h.cc != nil {
			for _, fg := range h.cc.FundedGrants() {
				add(fg)
			}
		}
		for _, fg := range h.fundedGrantsSnapshot() {
			add(fg)
		}
	}
	if m.ctrl != nil {
		for _, c := range m.ctrl.RetiredCircuits() {
			if rh, ok := c.(*managedCircuitHandle); ok && rh != nil {
				for _, fg := range rh.fundedGrantsSnapshot() {
					add(fg)
				}
			}
		}
	}

	keys := make([]string, 0, len(byHash))
	for k := range byHash {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*ClientFundedGrant, 0, len(keys))
	for _, k := range keys {
		out = append(out, byHash[k])
	}
	return out
}

// PreservedReceipts returns all client-side receipts preserved across active
// and retired circuits, deduplicated by LinkKey keeping highest Seq.
func (m *ManagedCircuit) PreservedReceipts() []*onionmeter.LinkReceipt {
	if m == nil {
		return nil
	}
	byKey := make(map[string]*onionmeter.LinkReceipt)
	add := func(r *onionmeter.LinkReceipt) {
		if r == nil {
			return
		}
		key := r.LinkKey()
		if cur, ok := byKey[key]; !ok || r.Seq >= cur.Seq {
			byKey[key] = r.Clone()
		}
	}

	m.mu.Lock()
	for _, r := range m.receipts {
		add(r)
	}
	m.mu.Unlock()

	if h := m.activeHandle(); h != nil {
		if h.cc != nil {
			for _, r := range h.cc.Receipts() {
				add(r)
			}
		}
		for _, r := range h.receiptsSnapshot() {
			add(r)
		}
	}
	if m.ctrl != nil {
		for _, c := range m.ctrl.RetiredCircuits() {
			if rh, ok := c.(*managedCircuitHandle); ok && rh != nil {
				for _, r := range rh.receiptsSnapshot() {
					add(r)
				}
			}
		}
	}

	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*onionmeter.LinkReceipt, 0, len(keys))
	for _, k := range keys {
		out = append(out, byKey[k])
	}
	return out
}

// PublicStatus returns a strictly public status snapshot containing zero
// RedeemPriv keys, zero private keys, zero blinding factors, and zero raw tickets.
func (m *ManagedCircuit) PublicStatus() ManagedCircuitStatus {
	var st ManagedCircuitStatus
	if m == nil {
		return st
	}
	if m.ctrl != nil {
		if active, route := m.ctrl.Active(); active != nil {
			st.ActiveCircuitID = active.ID()
			st.ActiveRouteID = route.ID
			st.ActiveHops = route.Hops
		}
		recs := m.ctrl.RetiredRecords()
		st.RetiredCircuitIDs = make([]string, 0, len(recs))
		for _, r := range recs {
			if r.Circuit != nil {
				st.RetiredCircuitIDs = append(st.RetiredCircuitIDs, r.Circuit.ID())
			}
		}
		st.Events = m.ctrl.Events()
	}

	hashSet := make(map[string]struct{})
	for _, fg := range m.PrivateFundedGrants() {
		if fg != nil && fg.Grant != nil {
			if gh := strings.ToLower(strings.TrimSpace(fg.Grant.GrantHash)); gh != "" {
				hashSet[gh] = struct{}{}
			}
		}
	}
	st.FundedGrantHashes = make([]string, 0, len(hashSet))
	for gh := range hashSet {
		st.FundedGrantHashes = append(st.FundedGrantHashes, gh)
	}
	sort.Strings(st.FundedGrantHashes)
	return st
}

// Close cancels in-flight failover steps, drains and preserves the active
// circuit, waits for all pending retirements, and releases internal channels.
func (m *ManagedCircuit) Close() error {
	if m == nil {
		return nil
	}
	var closeErr error
	m.closeOnce.Do(func() {
		if m.ctrl != nil {
			closeErr = m.ctrl.Close()
		}
		m.mu.Lock()
		m.closed = true
		m.mu.Unlock()
		close(m.recvClosed)
	})
	return closeErr
}

func cloneFundedGrant(fg *ClientFundedGrant) *ClientFundedGrant {
	if fg == nil {
		return nil
	}
	return &ClientFundedGrant{
		Hop:        fg.Hop,
		Grant:      fg.Grant.Clone(),
		RedeemPriv: bytes.Clone(fg.RedeemPriv),
	}
}

func mergeFundedGrantSlices(groups ...[]*ClientFundedGrant) []*ClientFundedGrant {
	byHash := make(map[string]*ClientFundedGrant)
	for _, group := range groups {
		for _, fg := range group {
			if fg == nil || fg.Grant == nil {
				continue
			}
			key := strings.ToLower(strings.TrimSpace(fg.Grant.GrantHash))
			if key == "" {
				continue
			}
			if existing, ok := byHash[key]; !ok || (len(existing.RedeemPriv) == 0 && len(fg.RedeemPriv) > 0) {
				byHash[key] = cloneFundedGrant(fg)
			}
		}
	}
	keys := make([]string, 0, len(byHash))
	for k := range byHash {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*ClientFundedGrant, 0, len(keys))
	for _, k := range keys {
		out = append(out, byHash[k])
	}
	return out
}
