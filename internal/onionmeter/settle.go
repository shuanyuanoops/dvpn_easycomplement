package onionmeter

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// MeteringScope explicitly documents the trust/measurement boundary of Stage P4 + Stage A-C.
	MeteringScope = "inter-hop-forwarding-only (exit-to-public-internet delivery is not proved; offline Grant-priced settlement, not yet on-chain escrow)"

	// LedgerVersion identifies the persistent JSON schema for SettlementLedger.
	LedgerVersion = 2

	// DefaultSettlementGrace is the default grace window after Grant.ExpiresAt
	// during which dual-signed receipts covering prior forwarding can still settle.
	DefaultSettlementGrace = 5 * time.Minute

	// Explicit non-paying dispute/hold statuses (GPT.md Stage C).
	DisputeHalfReceipt        = "DISPUTED_HALF_RECEIPT"
	DisputeUnconfirmedSent    = "HELD_UNCONFIRMED_SENT"
	DisputeTimeoutStopLoss    = "HELD_TIMEOUT_STOP_LOSS"
	DisputeConflictingReceipt = "DISPUTED_CONFLICTING_RECEIPT"
)

var (
	// ErrGrantNotRegistered is returned when settling a receipt whose GrantHash
	// has not been registered and verified in the ledger.
	ErrGrantNotRegistered = errors.New("onionmeter: authorizing grant not registered")

	// ErrOverflow is returned when byte or amount arithmetic would overflow uint64.
	ErrOverflow = errors.New("onionmeter: uint64 arithmetic overflow")
)

// SettledLinkState tracks the highest settled cumulative state for one LinkGrant.
type SettledLinkState struct {
	GrantHash    string `json:"grant_hash"`
	LinkID       string `json:"link_id"`
	Epoch        uint64 `json:"epoch"`
	CircID       string `json:"circ_id"`
	Direction    string `json:"direction"`
	ByteUnit     string `json:"byte_unit"`
	SenderPub    string `json:"sender_pub"`
	ReceiverPub  string `json:"receiver_pub"`
	MaxBytes     uint64 `json:"max_bytes"`
	PricePerByte uint64 `json:"price_per_byte"`
	LastSeq      uint64 `json:"last_seq"`
	LastDigest   string `json:"last_digest"`
	PaidBytes    uint64 `json:"paid_bytes"`
	PaidPackets  uint64 `json:"paid_packets"`
	PaidAmount   uint64 `json:"paid_amount"`
}

// DisputeRecord captures an explicit, non-paying audit record for half-signed
// receipts, unconfirmed in-flight bytes, or stop-loss timeout disputes so
// settlement rules never silently pay or silently discard unresolved claims.
type DisputeRecord struct {
	GrantHash           string `json:"grant_hash"`
	LinkID              string `json:"link_id"`
	Status              string `json:"status"`
	Reason              string `json:"reason"`
	SettledBytes        uint64 `json:"settled_bytes"`
	HalfReceiptSeq      uint64 `json:"half_receipt_seq,omitempty"`
	HalfReceiptCumBytes uint64 `json:"half_receipt_cum_bytes,omitempty"`
	UnconfirmedBytes    uint64 `json:"unconfirmed_bytes,omitempty"`
	HeldAmount          uint64 `json:"held_amount"`
	RecordedAt          int64  `json:"recorded_at"`
}

// SettlementResult is returned for each accepted (or idempotently replayed) LinkReceipt.
type SettlementResult struct {
	GrantHash    string `json:"grant_hash"`
	LinkKey      string `json:"link_key"`
	SenderPub    string `json:"sender_pub"`
	PricePerByte uint64 `json:"price_per_byte"`
	DeltaBytes   uint64 `json:"delta_bytes"`
	DeltaPackets uint64 `json:"delta_packets"`
	DeltaAmount  uint64 `json:"delta_amount"`
	TotalBytes   uint64 `json:"total_bytes"`
	TotalAmount  uint64 `json:"total_amount"`
	Idempotent   bool   `json:"idempotent"`
	Scope        string `json:"scope"`
}

// LedgerSummary is the persistent, serializable snapshot of SettlementLedger.
type LedgerSummary struct {
	Version        int                          `json:"version"`
	Scope          string                       `json:"scope"`
	Grants         map[string]*LinkGrant        `json:"grants"`
	Links          map[string]*SettledLinkState `json:"links"`
	Disputes       map[string]*DisputeRecord    `json:"disputes,omitempty"`
	PayoutBySender map[string]uint64            `json:"payout_by_sender"`
	TotalBytes     uint64                       `json:"total_bytes"`
	TotalAmount    uint64                       `json:"total_amount"`
}

// SettlementLedger is a Grant-verified, idempotent, overflow-checked, optionally
// file-persisted delta-paying settlement ledger for Stage A–C dual-signed LinkReceipts.
//
// Rules enforced:
//   - Every settlement MUST reference a registered, signature-verified LinkGrant.
//   - Price ALWAYS comes from grant.PricePerByte (never from CLI or caller override).
//   - Exact re-submission of the latest settled receipt is idempotent (Delta=0, no error).
//   - Stale lower Seq, conflicting same Seq, regressive totals, half-signed receipts,
//     and claims > grant.MaxBytes are strictly rejected.
//   - Half-signed receipts / unconfirmed / timeout claims can be recorded via
//     RecordDispute with zero payout (explicit HELD/DISPUTED state).
type SettlementLedger struct {
	mu             sync.Mutex
	statePath      string
	grants         map[string]*LinkGrant
	links          map[string]*SettledLinkState
	disputes       map[string]*DisputeRecord
	payoutBySender map[string]uint64
	totalBytes     uint64
	totalAmount    uint64
}

// NewSettlementLedger creates an in-memory Grant-bound settlement ledger.
func NewSettlementLedger() *SettlementLedger {
	return &SettlementLedger{
		grants:         make(map[string]*LinkGrant),
		links:          make(map[string]*SettledLinkState),
		disputes:       make(map[string]*DisputeRecord),
		payoutBySender: make(map[string]uint64),
	}
}

// OpenSettlementLedger loads an existing persistent ledger from statePath (if
// present) or initializes a new one bound to statePath. Every mutating operation
// atomically persists updated state to statePath before returning.
func OpenSettlementLedger(statePath string) (*SettlementLedger, error) {
	l := NewSettlementLedger()
	l.statePath = statePath
	if statePath == "" {
		return l, nil
	}
	raw, err := os.ReadFile(statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return l, nil
		}
		return nil, err
	}
	var snap LedgerSummary
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, fmt.Errorf("onionmeter: decode persistent ledger %s: %w", statePath, err)
	}
	if snap.Version != 0 && snap.Version != LedgerVersion {
		return nil, fmt.Errorf("onionmeter: unsupported ledger version %d (want %d)", snap.Version, LedgerVersion)
	}
	for k, g := range snap.Grants {
		if err := g.VerifySignature(); err != nil {
			return nil, fmt.Errorf("onionmeter: corrupt persisted grant %s: %w", k, err)
		}
		l.grants[strings.ToLower(strings.TrimSpace(g.GrantHash))] = g.Clone()
	}
	for k, st := range snap.Links {
		cp := *st
		l.links[k] = &cp
	}
	for k, d := range snap.Disputes {
		cp := *d
		l.disputes[k] = &cp
	}
	for k, v := range snap.PayoutBySender {
		l.payoutBySender[k] = v
	}
	l.totalBytes = snap.TotalBytes
	l.totalAmount = snap.TotalAmount
	return l, nil
}

// RegisterGrant verifies and registers an authorizing LinkGrant in the ledger.
// If expectedIssuer is non-empty, grant.IssuerPub must match it.
// Re-registering the exact same grant is idempotent; conflicting duplicates fail.
func (l *SettlementLedger) RegisterGrant(g *LinkGrant, expectedIssuer ed25519.PublicKey, now time.Time) error {
	return l.RegisterGrantWithGrace(g, expectedIssuer, now, DefaultSettlementGrace)
}

// RegisterGrantWithGrace verifies and registers a LinkGrant allowing grace after ExpiresAt.
func (l *SettlementLedger) RegisterGrantWithGrace(g *LinkGrant, expectedIssuer ed25519.PublicKey, now time.Time, grace time.Duration) error {
	if g == nil {
		return errors.New("onionmeter: nil grant")
	}
	if err := g.VerifyWithGrace(now, grace); err != nil {
		return err
	}
	if len(expectedIssuer) > 0 && !bytes.Equal(g.IssuerPub, expectedIssuer) {
		return errors.New("onionmeter: grant issuer_pub does not match pinned issuer")
	}
	key := strings.ToLower(strings.TrimSpace(g.GrantHash))

	l.mu.Lock()
	defer l.mu.Unlock()
	if existing, ok := l.grants[key]; ok {
		if existing.EqualImmutable(g) {
			return nil
		}
		return fmt.Errorf("onionmeter: conflicting grant already registered for %s", key)
	}
	l.grants[key] = g.Clone()
	if err := l.persistLocked(); err != nil {
		delete(l.grants, key)
		return err
	}
	return nil
}

// Settle verifies a dual-signed LinkReceipt against its registered LinkGrant and
// credits the forwarding provider (SenderPub) ONLY for incremental delta bytes,
// strictly priced at grant.PricePerByte with uint64 overflow protection.
//
// Re-submitting the exact same latest settled receipt is idempotent (returns
// DeltaBytes=0, DeltaAmount=0, Idempotent=true without double-paying).
func (l *SettlementLedger) Settle(r *LinkReceipt, now time.Time, grace time.Duration) (*SettlementResult, error) {
	if r == nil {
		return nil, errors.New("onionmeter: nil receipt")
	}
	if err := r.VerifyDualSigned(); err != nil {
		return nil, err
	}
	digestBytes, err := r.Digest()
	if err != nil {
		return nil, err
	}
	digestHex := hex.EncodeToString(digestBytes)
	grantKey := strings.ToLower(strings.TrimSpace(r.GrantHash))
	senderHex := hex.EncodeToString(r.SenderPub)
	recvHex := hex.EncodeToString(r.ReceiverPub)

	l.mu.Lock()
	defer l.mu.Unlock()

	grant, ok := l.grants[grantKey]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrGrantNotRegistered, grantKey)
	}
	if err := r.VerifyAgainstGrant(grant, now, grace); err != nil {
		return nil, err
	}

	st, exists := l.links[grantKey]
	if exists {
		// Idempotent exact replay of the latest settled receipt (GPT.md §7.3).
		if r.Seq == st.LastSeq &&
			r.CumBytes == st.PaidBytes &&
			r.CumPackets == st.PaidPackets &&
			digestHex == st.LastDigest {
			return &SettlementResult{
				GrantHash:    grantKey,
				LinkKey:      r.LinkKey(),
				SenderPub:    senderHex,
				PricePerByte: grant.PricePerByte,
				DeltaBytes:   0,
				DeltaPackets: 0,
				DeltaAmount:  0,
				TotalBytes:   st.PaidBytes,
				TotalAmount:  st.PaidAmount,
				Idempotent:   true,
				Scope:        MeteringScope,
			}, nil
		}
		if r.Seq == st.LastSeq {
			return nil, fmt.Errorf("onionmeter: conflicting receipt at seq %d for grant %s", r.Seq, grantKey[:12])
		}
		if r.Seq < st.LastSeq {
			return nil, fmt.Errorf("onionmeter: stale receipt seq %d < settled %d", r.Seq, st.LastSeq)
		}
		if r.CumBytes < st.PaidBytes || r.CumPackets < st.PaidPackets {
			return nil, errors.New("onionmeter: receipt regresses below settled totals")
		}
		if r.CumBytes == st.PaidBytes {
			return nil, errors.New("onionmeter: receipt has zero incremental bytes to settle")
		}
	}

	var prevPaidBytes, prevPaidPackets, prevPaidAmount uint64
	if exists {
		prevPaidBytes = st.PaidBytes
		prevPaidPackets = st.PaidPackets
		prevPaidAmount = st.PaidAmount
	}
	deltaBytes := r.CumBytes - prevPaidBytes
	deltaPackets := r.CumPackets - prevPaidPackets

	// Strict uint64 overflow protection on deltaAmount and all cumulative totals.
	deltaAmount, err := safeMulU64(deltaBytes, grant.PricePerByte)
	if err != nil {
		return nil, err
	}
	newLinkAmount, err := safeAddU64(prevPaidAmount, deltaAmount)
	if err != nil {
		return nil, err
	}
	newSenderPayout, err := safeAddU64(l.payoutBySender[senderHex], deltaAmount)
	if err != nil {
		return nil, err
	}
	newTotalBytes, err := safeAddU64(l.totalBytes, deltaBytes)
	if err != nil {
		return nil, err
	}
	newTotalAmount, err := safeAddU64(l.totalAmount, deltaAmount)
	if err != nil {
		return nil, err
	}

	// Snapshot prior state for clean rollback if atomic persistence fails.
	var prevStateCopy *SettledLinkState
	if exists {
		cp := *st
		prevStateCopy = &cp
	}
	prevSenderPayout := l.payoutBySender[senderHex]
	prevTotalBytes := l.totalBytes
	prevTotalAmount := l.totalAmount

	if !exists {
		st = &SettledLinkState{
			GrantHash:    grantKey,
			LinkID:       grant.LinkID,
			Epoch:        grant.Epoch,
			CircID:       grant.CircID,
			Direction:    grant.Direction,
			ByteUnit:     grant.ByteUnit,
			SenderPub:    senderHex,
			ReceiverPub:  recvHex,
			MaxBytes:     grant.MaxBytes,
			PricePerByte: grant.PricePerByte,
		}
		l.links[grantKey] = st
	}
	st.LastSeq = r.Seq
	st.LastDigest = digestHex
	st.PaidBytes = r.CumBytes
	st.PaidPackets = r.CumPackets
	st.PaidAmount = newLinkAmount

	l.payoutBySender[senderHex] = newSenderPayout
	l.totalBytes = newTotalBytes
	l.totalAmount = newTotalAmount

	if err := l.persistLocked(); err != nil {
		// Roll back in-memory state if disk commit failed.
		if prevStateCopy == nil {
			delete(l.links, grantKey)
		} else {
			l.links[grantKey] = prevStateCopy
		}
		if prevSenderPayout == 0 {
			delete(l.payoutBySender, senderHex)
		} else {
			l.payoutBySender[senderHex] = prevSenderPayout
		}
		l.totalBytes = prevTotalBytes
		l.totalAmount = prevTotalAmount
		return nil, err
	}

	return &SettlementResult{
		GrantHash:    grantKey,
		LinkKey:      r.LinkKey(),
		SenderPub:    senderHex,
		PricePerByte: grant.PricePerByte,
		DeltaBytes:   deltaBytes,
		DeltaPackets: deltaPackets,
		DeltaAmount:  deltaAmount,
		TotalBytes:   st.PaidBytes,
		TotalAmount:  st.PaidAmount,
		Idempotent:   false,
		Scope:        MeteringScope,
	}, nil
}

// RecordDispute records an explicit, non-paying dispute/hold entry for a
// half-signed receipt (ReceiverSig present, SenderSig absent), unconfirmed
// sent bytes, or stop-loss timeout event. It NEVER credits payouts.
func (l *SettlementLedger) RecordDispute(
	grantHash string,
	status string,
	reason string,
	halfReceipt *LinkReceipt,
	claimedUnconfirmedBytes uint64,
	now time.Time,
) (*DisputeRecord, error) {
	key := strings.ToLower(strings.TrimSpace(grantHash))
	if key == "" {
		return nil, errors.New("onionmeter: dispute grant_hash is required")
	}
	if status == "" {
		status = DisputeUnconfirmedSent
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	grant, ok := l.grants[key]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrGrantNotRegistered, key)
	}
	var settledBytes uint64
	if st, exists := l.links[key]; exists {
		settledBytes = st.PaidBytes
	}

	var halfSeq, halfCum uint64
	if halfReceipt != nil {
		if err := halfReceipt.VerifyReceiverSig(); err != nil {
			return nil, fmt.Errorf("onionmeter: invalid half-receipt signature: %w", err)
		}
		if err := halfReceipt.VerifyAgainstGrant(grant, now, DefaultSettlementGrace); err != nil {
			return nil, err
		}
		halfSeq = halfReceipt.Seq
		halfCum = halfReceipt.CumBytes
		if halfCum > settledBytes && claimedUnconfirmedBytes < halfCum-settledBytes {
			claimedUnconfirmedBytes = halfCum - settledBytes
		}
	}
	// Cap held bytes at remaining unsettled Grant capacity.
	maxRemaining := uint64(0)
	if grant.MaxBytes > settledBytes {
		maxRemaining = grant.MaxBytes - settledBytes
	}
	if claimedUnconfirmedBytes > maxRemaining {
		claimedUnconfirmedBytes = maxRemaining
	}
	heldAmount, err := safeMulU64(claimedUnconfirmedBytes, grant.PricePerByte)
	if err != nil {
		return nil, err
	}
	if claimedUnconfirmedBytes == 0 || heldAmount == 0 {
		return nil, errors.New("onionmeter: dispute must claim > 0 unsettled bytes")
	}

	rec := &DisputeRecord{
		GrantHash:           key,
		LinkID:              grant.LinkID,
		Status:              status,
		Reason:              strings.TrimSpace(reason),
		SettledBytes:        settledBytes,
		HalfReceiptSeq:      halfSeq,
		HalfReceiptCumBytes: halfCum,
		UnconfirmedBytes:    claimedUnconfirmedBytes,
		HeldAmount:          heldAmount,
		RecordedAt:          now.UTC().Unix(),
	}
	prev := l.disputes[key]
	l.disputes[key] = rec
	if err := l.persistLocked(); err != nil {
		if prev == nil {
			delete(l.disputes, key)
		} else {
			l.disputes[key] = prev
		}
		return nil, err
	}
	cp := *rec
	return &cp, nil
}

// Summary returns a deep-copied snapshot of the ledger.
func (l *SettlementLedger) Summary() LedgerSummary {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.summaryLocked()
}

func (l *SettlementLedger) summaryLocked() LedgerSummary {
	grants := make(map[string]*LinkGrant, len(l.grants))
	for k, g := range l.grants {
		grants[k] = g.Clone()
	}
	links := make(map[string]*SettledLinkState, len(l.links))
	for k, v := range l.links {
		cp := *v
		links[k] = &cp
	}
	var disputes map[string]*DisputeRecord
	if len(l.disputes) > 0 {
		disputes = make(map[string]*DisputeRecord, len(l.disputes))
		for k, v := range l.disputes {
			cp := *v
			disputes[k] = &cp
		}
	}
	payouts := make(map[string]uint64, len(l.payoutBySender))
	for k, v := range l.payoutBySender {
		payouts[k] = v
	}
	return LedgerSummary{
		Version:        LedgerVersion,
		Scope:          MeteringScope,
		Grants:         grants,
		Links:          links,
		Disputes:       disputes,
		PayoutBySender: payouts,
		TotalBytes:     l.totalBytes,
		TotalAmount:    l.totalAmount,
	}
}

func (l *SettlementLedger) persistLocked() error {
	if l.statePath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(l.statePath), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(l.summaryLocked(), "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(l.statePath, append(raw, '\n'), 0o644)
}

// SaveSummary atomically writes the ledger summary JSON to path.
func (l *SettlementLedger) SaveSummary(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(l.Summary(), "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(raw, '\n'), 0o644)
}

func safeMulU64(a, b uint64) (uint64, error) {
	hi, lo := bits.Mul64(a, b)
	if hi != 0 {
		return 0, fmt.Errorf("%w: %d * %d", ErrOverflow, a, b)
	}
	return lo, nil
}

func safeAddU64(a, b uint64) (uint64, error) {
	sum, carry := bits.Add64(a, b, 0)
	if carry != 0 {
		return 0, fmt.Errorf("%w: %d + %d", ErrOverflow, a, b)
	}
	return sum, nil
}
