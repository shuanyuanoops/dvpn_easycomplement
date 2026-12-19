package onionmeter

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"
)

const (
	// Layer 1 (Economic Cap): DefaultMaxBytes is the default per-grant maximum
	// billable/settleable onion_cell_wire_bytes (100 MiB).
	DefaultMaxBytes uint64 = 100 << 20

	// Layer 2 (Dynamic Credit Window): BDP defaults targeting 100 Mbps @ 50ms RTT.
	// Note: TargetRateBps is a configured target rate (not live bottleneck
	// bandwidth probing), and credit windowing is not a replacement for full
	// transport congestion control.
	DefaultTargetRateBps    uint64        = 100_000_000 // 100 Mbps configured target
	DefaultInitialRTT       time.Duration = 50 * time.Millisecond
	DefaultMinWindowBytes   uint64        = 64 << 10 // 64 KiB floor
	DefaultMaxWindowBytes   uint64        = 4 << 20  // 4 MiB hard stop-loss ceiling
	DefaultBackpressureWait time.Duration = 2 * time.Second
	DefaultTrustFactor      float64       = 1.0

	// Layer 3 (Async Cumulative ACK): default batch interval before receiver
	// emits a cumulative signature.
	DefaultAckIntervalBytes uint64 = 64 << 10

	// DefaultMaxRetiringGrants is the default safety cap on UNCONFIRMED historical
	// Grants retained by SenderMeter / ReceiverMeter (D-4B/D-9.1 two-tier retention).
	// Confirmed & archived Grants are reclaimed immediately via CmdMeterAckConfirm;
	// hitting this cap fails closed without ever silently evicting unconfirmed ACKs.
	DefaultMaxRetiringGrants = 128

	// DefaultHotDedupCacheSize is the small in-memory hot cache for fast-path
	// duplicate ACK re-confirmation on already-archived Grants. It is ONLY a
	// performance cache; authoritative historical recovery falls back to the
	// on-disk ReceiptWAL via ArchiveLookup (D-9.1).
	DefaultHotDedupCacheSize = 64
)

var (
	// ErrRetiringSlotsFull is returned by RenewGrant (fail-closed) when the number
	// of unconfirmed/unarchived historical Grants reaches MaxRetiringGrants.
	ErrRetiringSlotsFull = errors.New("onionmeter: unconfirmed retiring grant limit reached")

	// ErrQuotaExceeded is returned when a receipt or claim exceeds the grant's
	// cumulative MaxBytes economic cap.
	ErrQuotaExceeded = errors.New("onionmeter: link max_bytes economic cap exceeded")

	// ErrGrantExhausted is returned by Reserve/WaitReserve when the LinkGrant's
	// availableBytes < pktBytes. New paid data stops cleanly while in-flight
	// confirmations, ACKs, and control frames continue unobstructed.
	ErrGrantExhausted = errors.New("onionmeter: grant quota exhausted")

	// ErrGrantExpired is returned by Reserve/WaitReserve when the LinkGrant's
	// ExpiresAt wall-clock deadline has passed.
	ErrGrantExpired = errors.New("onionmeter: grant expired")

	// ErrCreditWindowExhausted is returned when the in-flight credit window
	// remains full beyond BackpressureTimeout (downstream stopped signing ACKs).
	ErrCreditWindowExhausted = errors.New("onionmeter: unconfirmed credit window exhausted (stop-loss cutoff)")

	// ErrInvalidReservation is returned when MarkSent or Release is called with
	// a nil, unknown, or already-transitioned reservation handle.
	ErrInvalidReservation = errors.New("onionmeter: invalid or already finalized reservation")

	// ErrCannotReleaseSentReservation enforces the GPT.md §6.2 invariant:
	// once a reservation has been handed to the UDP/TLS transport (MarkSent),
	// it CANNOT be blindly released on timeout, preventing double-spending if
	// the peer actually received the datagram.
	ErrCannotReleaseSentReservation = errors.New("onionmeter: cannot release reservation already handed to transport")
)

// ReservationState tracks the explicit lifecycle of a single per-packet Grant
// reservation on the sending path.
type ReservationState uint8

const (
	ResReserved  ReservationState = iota + 1 // atomically reserved, NOT YET handed to transport
	ResSent                                  // handed to UDP/TLS kernel socket via MarkSent
	ResConfirmed                             // covered by a verified cumulative LinkReceipt
	ResReleased                              // released prior to transport handoff (wrap/write error)
)

func (s ReservationState) String() string {
	switch s {
	case ResReserved:
		return "RESERVED"
	case ResSent:
		return "SENT"
	case ResConfirmed:
		return "CONFIRMED"
	case ResReleased:
		return "RELEASED"
	default:
		return "UNKNOWN"
	}
}

// Reservation is an opaque handle representing one atomic Grant reservation.
type Reservation struct {
	ID            uint64
	GrantHash     string
	Bytes         uint64
	State         ReservationState
	CreatedAt     time.Time
	SentAt        time.Time
	sentEndOffset uint64 // cumulative sentToTransportBytes right after MarkSent
}

// QuotaState is an atomic snapshot of a SenderMeter's active Grant & in-flight state.
//
// Invariants (for the active Grant):
//   - SentToTransportBytes == CommittedBytes + SentUnconfirmedBytes
//   - AvailableBytes == CapBytes - CommittedBytes - SentUnconfirmedBytes - ReservedPendingBytes
type QuotaState struct {
	GrantHash            string
	CapBytes             uint64
	CommittedBytes       uint64
	ReservedPendingBytes uint64
	SentUnconfirmedBytes uint64
	AvailableBytes       uint64
	SentToTransportBytes uint64
	SentToTransportPkts  uint64
	UnresolvedSentCount  int
	ActiveReservedCount  int
	CurrentWindowBytes   uint64
	RetiringGrantCount   int
}

// TrustFactorForStatus maps a relay's reputation/credit tier to a dynamic
// credit-window multiplier.
func TrustFactorForStatus(status string) float64 {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "HIGH", "HIGH_ASSURANCE":
		return 1.5
	case "WATCH":
		return 0.5
	case "RESTRICTED", "SUSPENDED", "SLASHED":
		return 0.25
	default:
		return 1.0
	}
}

// CreditWindowConfig configures Layer 2's BDP-driven dynamic in-flight credit
// window and backpressure stop-loss policy:
//
//	W_target = clamp((TargetRateBps / 8) * RTT * TrustFactor, MinWindowBytes, MaxWindowBytes)
type CreditWindowConfig struct {
	OnRenewalWait       func(time.Duration)                         // optional timing of quota waits on a data worker
	WaitForRenewal      bool                                        // keep a data worker parked on exhausted quota until renewal or the same bounded timeout
	TargetRateBps       uint64                                      // configured target throughput in bits/sec (not live bottleneck probing)
	InitialRTT          time.Duration                               // initial RTT estimate before transport RTT samples arrive
	TrustFactor         float64                                     // relay credit multiplier (e.g. 0.5 WATCH, 1.0 NORMAL, 1.5 HIGH)
	MinWindowBytes      uint64                                      // minimum window floor
	MaxWindowBytes      uint64                                      // hard stop-loss ceiling on unconfirmed bytes
	BackpressureTimeout time.Duration                               // max wait for async ACK before triggering stop-loss cutoff
	MaxRetiringGrants   int                                         // safety cap on unconfirmed retired Grants (0 => DefaultMaxRetiringGrants = 128)
	HotDedupCacheSize   int                                         // small hot-cache size for recently archived Grants (0 => DefaultHotDedupCacheSize = 64)
	ArchiveLookup       func(grantHash string) (*LinkReceipt, bool) // optional authoritative WAL fallback on hot-cache miss
}

func (c CreditWindowConfig) normalized() CreditWindowConfig {
	if c.TargetRateBps == 0 {
		c.TargetRateBps = DefaultTargetRateBps
	}
	if c.InitialRTT <= 0 {
		c.InitialRTT = DefaultInitialRTT
	}
	if c.TrustFactor <= 0 {
		c.TrustFactor = DefaultTrustFactor
	}
	if c.MinWindowBytes == 0 {
		c.MinWindowBytes = DefaultMinWindowBytes
	}
	if c.MaxWindowBytes == 0 {
		c.MaxWindowBytes = DefaultMaxWindowBytes
	}
	if c.MaxWindowBytes < c.MinWindowBytes {
		c.MaxWindowBytes = c.MinWindowBytes
	}
	if c.BackpressureTimeout <= 0 {
		c.BackpressureTimeout = DefaultBackpressureWait
	}
	if c.MaxRetiringGrants <= 0 {
		c.MaxRetiringGrants = DefaultMaxRetiringGrants
	}
	if c.HotDedupCacheSize <= 0 {
		c.HotDedupCacheSize = DefaultHotDedupCacheSize
	}
	return c
}

// ComputeBDPWindow returns W_target = clamp((TargetRateBps/8) * rtt * TrustFactor, min, max).
func ComputeBDPWindow(cfg CreditWindowConfig, rtt time.Duration) uint64 {
	cfg = cfg.normalized()
	if rtt <= 0 {
		rtt = cfg.InitialRTT
	}
	bytesPerSec := float64(cfg.TargetRateBps) / 8.0
	raw := bytesPerSec * rtt.Seconds() * cfg.TrustFactor
	if raw < float64(cfg.MinWindowBytes) {
		return cfg.MinWindowBytes
	}
	if raw > float64(cfg.MaxWindowBytes) {
		return cfg.MaxWindowBytes
	}
	return uint64(raw)
}

type grantSlot struct {
	grant                *LinkGrant
	pendingRes           map[uint64]*Reservation // ResReserved only (not yet handed to transport)
	sentQueue            []*Reservation          // ResSent in MarkSent order, pruned on Confirm
	reservedPendingBytes uint64
	sentToTransportBytes uint64
	sentToTransportPkts  uint64
	committedBytes       uint64
	committedPkts        uint64
	lastSeq              uint64
	lastDigest           []byte
	latest               *LinkReceipt
	archivedSeq          uint64
	archivedDigest       []byte
}

type archivedReceiptRecord struct {
	seq        uint64
	cumBytes   uint64
	cumPackets uint64
	digest     []byte
	receipt    *LinkReceipt
}

func newGrantSlot(grant *LinkGrant) *grantSlot {
	return &grantSlot{
		grant:      grant.Clone(),
		pendingRes: make(map[uint64]*Reservation),
	}
}

func (s *grantSlot) availableBytes() uint64 {
	used := s.sentToTransportBytes + s.reservedPendingBytes
	if used >= s.grant.MaxBytes {
		return 0
	}
	return s.grant.MaxBytes - used
}

func (s *grantSlot) inFlightUnconfirmed() uint64 {
	return (s.sentToTransportBytes - s.committedBytes) + s.reservedPendingBytes
}

func (s *grantSlot) isZeroTraffic() bool {
	return s.sentToTransportBytes == 0 && s.reservedPendingBytes == 0
}

func (s *grantSlot) isSafelySettled() bool {
	if s.isZeroTraffic() {
		return true
	}
	return s.inFlightUnconfirmed() == 0 && s.latest != nil &&
		s.archivedSeq == s.lastSeq && bytes.Equal(s.archivedDigest, s.lastDigest)
}

// SenderMeter enforces:
//   - Layer 1 (Grant Economic Cap): atomic per-packet Reservation lifecycle
//     (Reserve -> MarkSent -> Confirm, or Release only before MarkSent); stops
//     new paid data cleanly when Grant is exhausted or expired while leaving
//     ACKs and control frames unobstructed, and supports seamless in-flight
//     Grant renewal via RenewGrant.
//   - Layer 2 (Dynamic BDP Credit Window): bounds in-flight unconfirmed bytes
//     with async backpressure and stop-loss cutoff.
//   - Layer 3 (Async Cumulative Receipt): verifies Grant-bound receiver ACKs
//     against sentToTransportBytes (never merely reserved bytes), countersigns,
//     and retains unconfirmed/unarchived retired Grants without silent eviction
//     (D-4B fail-closed safety cap + compression of archived Grants to dedup records).
type SenderMeter struct {
	handoff sync.Mutex // serialize transport writes with the committed transport bound
	mu      sync.Mutex

	active            *grantSlot
	retiring          map[string]*grantSlot             // GrantHash -> retired slot still needing confirmation/archiving
	archivedDedup     map[string]*archivedReceiptRecord // small hot cache for recently archived Grants (fast path only)
	archivedOrder     []string
	hotDedupCap       int
	archiveLookup     func(grantHash string) (*LinkReceipt, bool) // authoritative WAL fallback on hot-cache miss
	retiredReplay     map[string]int64                            // GrantHash -> ExpiresAt; pruned ONLY after Grant expiry
	maxRetiringGrants int
	winCfg            CreditWindowConfig
	srtt              time.Duration
	curWindow         uint64
	senderPriv        ed25519.PrivateKey
	nowFn             func() time.Time
	nextResID         uint64
	notify            chan struct{} // closed and replaced on every quota/credit change
}

// NewSenderMeterForGrant constructs a SenderMeter strictly bound to a verified LinkGrant.
func NewSenderMeterForGrant(grant *LinkGrant, wcfg CreditWindowConfig, senderPriv ed25519.PrivateKey) (*SenderMeter, error) {
	if grant == nil {
		return nil, errors.New("onionmeter: nil grant")
	}
	if err := grant.VerifySignature(); err != nil {
		return nil, fmt.Errorf("onionmeter: invalid sender grant: %w", err)
	}
	if len(senderPriv) != ed25519.PrivateKeySize {
		return nil, errors.New("onionmeter: invalid sender Ed25519 private key")
	}
	if !ed25519.PublicKey(grant.NodePub).Equal(senderPriv.Public()) {
		return nil, errors.New("onionmeter: sender private key does not match grant node_pub")
	}
	wcfg = wcfg.normalized()
	initWin := ComputeBDPWindow(wcfg, wcfg.InitialRTT)
	return &SenderMeter{
		active:            newGrantSlot(grant),
		retiring:          make(map[string]*grantSlot),
		archivedDedup:     make(map[string]*archivedReceiptRecord),
		hotDedupCap:       wcfg.HotDedupCacheSize,
		archiveLookup:     wcfg.ArchiveLookup,
		retiredReplay:     make(map[string]int64),
		maxRetiringGrants: wcfg.MaxRetiringGrants,
		winCfg:            wcfg,
		srtt:              wcfg.InitialRTT,
		curWindow:         initWin,
		senderPriv:        senderPriv,
		nowFn:             func() time.Time { return time.Now().UTC() },
		notify:            make(chan struct{}),
	}, nil
}

// SetArchiveLookup attaches an authoritative external archive lookup (typically
// ReceiptWAL.LookupByGrant) used when a late duplicate ACK misses the small
// in-memory hot dedup cache (D-9.1).
func (m *SenderMeter) SetArchiveLookup(fn func(grantHash string) (*LinkReceipt, bool)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.archiveLookup = fn
}

// UnconfirmedRetiringCount returns the number of retired Grants currently
// retained with unconfirmed in-flight bytes or unarchived receipts.
func (m *SenderMeter) UnconfirmedRetiringCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.compactSettledRetiringLocked()
	return len(m.retiring)
}

// UnconfirmedRetiringGrantHashes returns the GrantHashes of retired Grants that
// still need confirmation or archiving (useful for targeted Flush recovery).
func (m *SenderMeter) UnconfirmedRetiringGrantHashes() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.compactSettledRetiringLocked()
	out := make([]string, 0, len(m.retiring))
	for gh := range m.retiring {
		out = append(out, gh)
	}
	return out
}

func (m *SenderMeter) pruneExpiredReplayLocked(nowUnix int64) {
	for gh, exp := range m.retiredReplay {
		if nowUnix > exp {
			delete(m.retiredReplay, gh)
		}
	}
}

func (m *SenderMeter) recordRetiredReplayLocked(gh string, expiresAt int64) {
	nowUnix := m.nowFn().Unix()
	m.pruneExpiredReplayLocked(nowUnix)
	if nowUnix <= expiresAt {
		m.retiredReplay[gh] = expiresAt
	}
}

func (m *SenderMeter) putHotDedupLocked(gh string, rec *archivedReceiptRecord) {
	if _, exists := m.archivedDedup[gh]; !exists {
		m.archivedOrder = append(m.archivedOrder, gh)
	}
	m.archivedDedup[gh] = rec
	for len(m.archivedOrder) > m.hotDedupCap {
		evict := m.archivedOrder[0]
		m.archivedOrder = m.archivedOrder[1:]
		delete(m.archivedDedup, evict)
	}
}

func (m *SenderMeter) compressSlotToArchivedLocked(gh string, s *grantSlot) {
	m.recordRetiredReplayLocked(gh, s.grant.ExpiresAt)
	if s.isZeroTraffic() {
		return
	}
	m.putHotDedupLocked(gh, &archivedReceiptRecord{
		seq:        s.lastSeq,
		cumBytes:   s.committedBytes,
		cumPackets: s.committedPkts,
		digest:     append([]byte(nil), s.lastDigest...),
		receipt:    s.latest.Clone(),
	})
}

func (m *SenderMeter) compactSettledRetiringLocked() {
	for gh, s := range m.retiring {
		if s.isSafelySettled() {
			m.compressSlotToArchivedLocked(gh, s)
			delete(m.retiring, gh)
		}
	}
}

// MarkReceiptArchived records that dual has been durably/safely archived by the
// sender. Only after archiving succeeds may a fully-confirmed retired Grant slot
// be compressed into a lightweight deduplication record (D-4B).
func (m *SenderMeter) MarkReceiptArchived(dual *LinkReceipt) {
	if dual == nil {
		return
	}
	digest, err := dual.Digest()
	if err != nil {
		return
	}
	key := strings.ToLower(strings.TrimSpace(dual.GrantHash))
	m.mu.Lock()
	defer m.mu.Unlock()
	if strings.EqualFold(m.active.grant.GrantHash, key) {
		if dual.Seq >= m.active.archivedSeq {
			m.active.archivedSeq = dual.Seq
			m.active.archivedDigest = digest
		}
		return
	}
	if s, ok := m.retiring[key]; ok {
		if dual.Seq >= s.archivedSeq {
			s.archivedSeq = dual.Seq
			s.archivedDigest = digest
		}
		if s.isSafelySettled() {
			m.compressSlotToArchivedLocked(key, s)
			delete(m.retiring, key)
		}
	}
}

// CanAcceptRenewal checks whether SenderMeter can accept a renewal to newGrantHash
// without exceeding MaxRetiringGrants (used before transmitting CmdGrantRenew
// so sender and receiver never diverge on capacity failure).
func (m *SenderMeter) CanAcceptRenewal(newGrantHash string) error {
	newHash := strings.ToLower(strings.TrimSpace(newGrantHash))
	m.mu.Lock()
	defer m.mu.Unlock()
	oldHash := strings.ToLower(strings.TrimSpace(m.active.grant.GrantHash))
	if newHash == oldHash {
		return nil
	}
	if _, ok := m.retiring[newHash]; ok {
		return errors.New("onionmeter: renewal grant already retired")
	}
	if _, ok := m.retiredReplay[newHash]; ok {
		return errors.New("onionmeter: renewal grant already retired")
	}
	if _, ok := m.archivedDedup[newHash]; ok {
		return errors.New("onionmeter: renewal grant already retired")
	}
	if m.archiveLookup != nil {
		if _, found := m.archiveLookup(newHash); found {
			return errors.New("onionmeter: renewal grant already retired")
		}
	}
	m.compactSettledRetiringLocked()
	if !m.active.isSafelySettled() && len(m.retiring) >= m.maxRetiringGrants {
		return fmt.Errorf("%w: %d/%d unconfirmed retiring grants", ErrRetiringSlotsFull, len(m.retiring), m.maxRetiringGrants)
	}
	return nil
}

// Grant returns a deep copy of the currently active authorizing LinkGrant.
func (m *SenderMeter) Grant() *LinkGrant {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active.grant.Clone()
}

// RenewGrant seamlessly transitions the SenderMeter to a new LinkGrant for the
// same directed link without tearing down the circuit or dropping late ACKs
// for in-flight packets sent under the previous Grant.
// If expectedEscrowPub is non-empty, newGrant MUST carry a valid Escrow backing
// attestation signed by expectedEscrowPub.
func (m *SenderMeter) RenewGrant(newGrant *LinkGrant, expectedEscrowPub ed25519.PublicKey) (*LinkReceipt, error) {
	if newGrant == nil {
		return nil, errors.New("onionmeter: nil renewal grant")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowFn()
	if err := newGrant.Verify(now); err != nil {
		return nil, fmt.Errorf("onionmeter: invalid renewal grant: %w", err)
	}
	if len(expectedEscrowPub) > 0 {
		if err := newGrant.VerifyEscrowBacking(expectedEscrowPub); err != nil {
			return nil, fmt.Errorf("onionmeter: renewal grant missing escrow backing: %w", err)
		}
	}
	cur := m.active.grant
	if newGrant.Epoch != cur.Epoch ||
		!strings.EqualFold(newGrant.CircID, cur.CircID) ||
		!strings.EqualFold(newGrant.LinkID, cur.LinkID) ||
		newGrant.Direction != cur.Direction ||
		newGrant.ByteUnit != cur.ByteUnit ||
		!bytes.Equal(newGrant.NodePub, cur.NodePub) ||
		!bytes.Equal(newGrant.PeerPub, cur.PeerPub) {
		return nil, errors.New("onionmeter: renewal grant link scope mismatch")
	}
	newHash := strings.ToLower(strings.TrimSpace(newGrant.GrantHash))
	oldHash := strings.ToLower(strings.TrimSpace(cur.GrantHash))
	if newHash == oldHash {
		// D-2 idempotency: duplicate renewal for the already-active Grant is a no-op.
		if m.active.latest != nil {
			return m.active.latest.Clone(), nil
		}
		return nil, nil
	}
	if _, already := m.retiring[newHash]; already {
		return nil, errors.New("onionmeter: renewal grant already retired")
	}
	if _, already := m.retiredReplay[newHash]; already {
		return nil, errors.New("onionmeter: renewal grant already retired")
	}
	if _, already := m.archivedDedup[newHash]; already {
		return nil, errors.New("onionmeter: renewal grant already retired")
	}
	if m.archiveLookup != nil {
		if _, found := m.archiveLookup(newHash); found {
			return nil, errors.New("onionmeter: renewal grant already retired")
		}
	}

	m.compactSettledRetiringLocked()
	if !m.active.isSafelySettled() && len(m.retiring) >= m.maxRetiringGrants {
		return nil, fmt.Errorf("%w: %d/%d unconfirmed retiring grants", ErrRetiringSlotsFull, len(m.retiring), m.maxRetiringGrants)
	}

	var retiredLatest *LinkReceipt
	if m.active.latest != nil {
		retiredLatest = m.active.latest.Clone()
	}
	if m.active.isSafelySettled() {
		m.compressSlotToArchivedLocked(oldHash, m.active)
	} else {
		m.retiring[oldHash] = m.active
	}
	m.active = newGrantSlot(newGrant)
	m.broadcastLocked()
	return retiredLatest, nil
}

func (m *SenderMeter) broadcastLocked() {
	close(m.notify)
	m.notify = make(chan struct{})
}

func (m *SenderMeter) totalInFlightUnconfirmedLocked() uint64 {
	total := m.active.inFlightUnconfirmed()
	for _, s := range m.retiring {
		total += s.inFlightUnconfirmed()
	}
	return total
}

func (m *SenderMeter) slotForGrantLocked(grantHash string) *grantSlot {
	key := strings.ToLower(strings.TrimSpace(grantHash))
	if strings.EqualFold(m.active.grant.GrantHash, key) {
		return m.active
	}
	return m.retiring[key]
}

func (m *SenderMeter) checkGrantAndReserveLocked(pktBytes uint64, now time.Time) (*Reservation, error) {
	s := m.active
	if now.Unix() > s.grant.ExpiresAt || (m.winCfg.WaitForRenewal && now.After(time.Unix(s.grant.ExpiresAt, 0))) {
		return nil, fmt.Errorf("%w: expired at %d", ErrGrantExpired, s.grant.ExpiresAt)
	}
	if pktBytes > math.MaxUint64-s.sentToTransportBytes-s.reservedPendingBytes {
		return nil, fmt.Errorf("%w: byte counter overflow", ErrGrantExhausted)
	}
	avail := s.availableBytes()
	if avail < pktBytes {
		return nil, fmt.Errorf("%w: available=%d need=%d cap=%d committed=%d in_flight=%d",
			ErrGrantExhausted, avail, pktBytes, s.grant.MaxBytes, s.committedBytes, s.inFlightUnconfirmed())
	}
	inFlight := m.totalInFlightUnconfirmedLocked()
	if inFlight+pktBytes > m.curWindow {
		return nil, fmt.Errorf("%w: unconfirmed=%d add=%d window=%d",
			ErrCreditWindowExhausted, inFlight, pktBytes, m.curWindow)
	}
	m.nextResID++
	res := &Reservation{
		ID:        m.nextResID,
		GrantHash: strings.ToLower(strings.TrimSpace(s.grant.GrantHash)),
		Bytes:     pktBytes,
		State:     ResReserved,
		CreatedAt: now,
	}
	s.pendingRes[res.ID] = res
	s.reservedPendingBytes += pktBytes
	return res, nil
}

// TryReserve performs an immediate non-blocking atomic Grant + CreditWindow reservation.
// Callers MUST pair every returned Reservation with either MarkSent (after successful
// transport write) or Release (if framing or transport write fails before handoff).
func (m *SenderMeter) TryReserve(pktBytes uint64) (*Reservation, error) {
	if pktBytes == 0 {
		return nil, errors.New("onionmeter: packet bytes must be positive")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.checkGrantAndReserveLocked(pktBytes, m.nowFn())
}

// WaitReserve reserves Grant quota + Layer-2 credit with backpressure.
func (m *SenderMeter) WaitReserve(ctx context.Context, pktBytes uint64) (*Reservation, error) {
	return m.WaitReserveWithProbe(ctx, pktBytes, nil)
}

// WaitReserveWithProbe reserves Grant quota + Layer-2 credit with backpressure
// and invokes onProbe (when non-nil) if credit stays blocked past 1/3 of
// BackpressureTimeout, allowing the caller to emit a CmdMeterFlush to recover
// a lost UDP MeterAck before triggering stop-loss cutoff.
func (m *SenderMeter) WaitReserveWithProbe(ctx context.Context, pktBytes uint64, onProbe func()) (*Reservation, error) {
	if pktBytes == 0 {
		return nil, errors.New("onionmeter: packet bytes must be positive")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var timer *time.Timer
	var timerCh <-chan time.Time
	var probeTimer *time.Timer
	var probeCh <-chan time.Time
	probed := false
	var quotaSince time.Time
	defer func() {
		if !quotaSince.IsZero() && m.winCfg.OnRenewalWait != nil {
			m.winCfg.OnRenewalWait(time.Since(quotaSince))
		}
		if timer != nil {
			timer.Stop()
		}
		if probeTimer != nil {
			probeTimer.Stop()
		}
	}()

	for {
		m.mu.Lock()
		res, err := m.checkGrantAndReserveLocked(pktBytes, m.nowFn())
		if err == nil {
			m.mu.Unlock()
			return res, nil
		}
		quota := errors.Is(err, ErrGrantExhausted) || errors.Is(err, ErrGrantExpired)
		if quota && !m.winCfg.WaitForRenewal {
			m.mu.Unlock()
			return nil, err
		}
		if quota && quotaSince.IsZero() {
			quotaSince = time.Now()
		}
		waitCh := m.notify
		inFlight := m.totalInFlightUnconfirmedLocked()
		curWin := m.curWindow
		bpTimeout := m.winCfg.BackpressureTimeout
		m.mu.Unlock()

		if timer == nil {
			timer = time.NewTimer(bpTimeout)
			timerCh = timer.C
		}
		if onProbe != nil && !probed && probeTimer == nil {
			probeWait := bpTimeout / 3
			if probeWait < 15*time.Millisecond {
				probeWait = 15 * time.Millisecond
			}
			if probeWait < bpTimeout {
				probeTimer = time.NewTimer(probeWait)
				probeCh = probeTimer.C
			}
		}
		select {
		case <-waitCh:
			// Credit or reservation state changed; retry.
		case <-probeCh:
			probed = true
			probeCh = nil
			onProbe()
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: %v", ErrCreditWindowExhausted, ctx.Err())
		case <-timerCh:
			if quota {
				return nil, fmt.Errorf("renewal timeout: %w", err)
			}
			return nil, fmt.Errorf("%w: backpressure timeout %v (unconfirmed=%d add=%d window=%d)",
				ErrCreditWindowExhausted, bpTimeout, inFlight, pktBytes, curWin)
		}
	}
}

// WriteReserved keeps a fast ACK from racing the Write -> MarkSent handoff.
// The transport callback must only perform the write. Never hold the meter's
// state lock across network I/O, nor count a reservation before write success.
func (m *SenderMeter) WriteReserved(res *Reservation, write func() error) error {
	m.handoff.Lock()
	defer m.handoff.Unlock()
	m.mu.Lock()
	valid, expired := false, false
	if res != nil && res.State == ResReserved {
		s := m.slotForGrantLocked(res.GrantHash)
		valid = s != nil && s.pendingRes[res.ID] == res
		// A stream reservation may have waited behind another write.
		// Recheck before handing any bytes to the transport. Old ACKs
		// still belong to the retiring slot, unsent bytes do not.
		expired = valid && m.winCfg.WaitForRenewal && (s != m.active || m.nowFn().After(time.Unix(s.grant.ExpiresAt, 0)))
	}
	m.mu.Unlock()
	if !valid {
		return ErrInvalidReservation
	}
	if expired {
		return errors.Join(ErrGrantExpired, m.Release(res))
	}
	if err := write(); err != nil {
		return errors.Join(err, m.Release(res))
	}
	return m.MarkSent(res)
}

// MarkSent transitions a ResReserved reservation to ResSent right after the
// local UDP/TLS write succeeded.
func (m *SenderMeter) MarkSent(res *Reservation) error {
	if res == nil {
		return ErrInvalidReservation
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.slotForGrantLocked(res.GrantHash)
	if s == nil {
		return ErrInvalidReservation
	}
	stored, ok := s.pendingRes[res.ID]
	if !ok || stored != res || res.State != ResReserved {
		return ErrInvalidReservation
	}
	delete(s.pendingRes, res.ID)
	s.reservedPendingBytes -= res.Bytes
	s.sentToTransportBytes += res.Bytes
	s.sentToTransportPkts++
	res.State = ResSent
	res.SentAt = m.nowFn()
	res.sentEndOffset = s.sentToTransportBytes
	s.sentQueue = append(s.sentQueue, res)
	return nil
}

// Release cancels a ResReserved reservation BEFORE transport handoff (e.g.
// framing error or UDP/TLS Write error) and returns its quota & credit immediately.
// Calling Release on a ResSent reservation is strictly rejected to prevent
// double-spending when UDP packets or ACKs are lost in transit.
func (m *SenderMeter) Release(res *Reservation) error {
	if res == nil {
		return ErrInvalidReservation
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if res.State == ResSent {
		return ErrCannotReleaseSentReservation
	}
	s := m.slotForGrantLocked(res.GrantHash)
	if s == nil {
		return ErrInvalidReservation
	}
	stored, ok := s.pendingRes[res.ID]
	if !ok || stored != res || res.State != ResReserved {
		return ErrInvalidReservation
	}
	delete(s.pendingRes, res.ID)
	s.reservedPendingBytes -= res.Bytes
	res.State = ResReleased
	m.broadcastLocked()
	return nil
}

// ObserveRTT updates the EWMA RTT sample from clean transport probes and
// recomputes the dynamic BDP credit window.
func (m *SenderMeter) ObserveRTT(sample time.Duration) uint64 {
	if sample <= 0 {
		return m.CurrentWindow()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.srtt = (m.srtt*7 + sample) / 8
	if m.srtt < time.Millisecond {
		m.srtt = time.Millisecond
	}
	newWin := ComputeBDPWindow(m.winCfg, m.srtt)
	increased := newWin > m.curWindow
	m.curWindow = newWin
	if increased {
		m.broadcastLocked()
	}
	return m.curWindow
}

// SetTrustFactor dynamically adjusts the relay credit multiplier (e.g. when
// reputation shifts NORMAL <-> WATCH) and recomputes the BDP window.
func (m *SenderMeter) SetTrustFactor(factor float64) uint64 {
	if factor <= 0 {
		return m.CurrentWindow()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.winCfg.TrustFactor = factor
	newWin := ComputeBDPWindow(m.winCfg, m.srtt)
	increased := newWin > m.curWindow
	m.curWindow = newWin
	if increased {
		m.broadcastLocked()
	}
	return m.curWindow
}

// ApplyBackpressure handles an explicit queue-pressure signal by
// multiplicatively reducing the active Layer-2 credit window.
func (m *SenderMeter) ApplyBackpressure(fillPercent uint8) uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	factor := 0.75
	if fillPercent >= 85 {
		factor = 0.5
	}
	reduced := uint64(float64(m.curWindow) * factor)
	if reduced < m.winCfg.MinWindowBytes {
		reduced = m.winCfg.MinWindowBytes
	}
	m.curWindow = reduced
	return m.curWindow
}

// CurrentWindow returns the active dynamic Layer-2 credit window in bytes.
func (m *SenderMeter) CurrentWindow() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.curWindow
}

// AcceptReceiverAck asynchronously verifies a Grant-bound receiver-signed
// cumulative ACK (routing to either the active Grant or a retiring Grant during
// seamless renewal), checks CumBytes <= sentToTransportBytes, handles duplicate
// identical ACKs idempotently, countersigns the dual-signed LinkReceipt, frees
// Layer-2 credit, and wakes any backpressured writers.
func (m *SenderMeter) AcceptReceiverAck(ack *LinkReceipt) (*LinkReceipt, error) {
	if ack == nil {
		return nil, errors.New("onionmeter: nil receiver ack")
	}
	if err := ack.VerifyReceiverSig(); err != nil {
		return nil, err
	}
	ackDigest, err := ack.Digest()
	if err != nil {
		return nil, err
	}

	// Wait only for a write which could be ahead of our transport counters.
	// Release mu before synchronizing and look up the slot again afterwards:
	// a renewal may have retired it. All original checks below still apply.
	m.mu.Lock()
	if s := m.slotForGrantLocked(ack.GrantHash); s != nil && len(s.pendingRes) != 0 &&
		(ack.CumBytes > s.sentToTransportBytes || ack.CumPackets > s.sentToTransportPkts) {
		m.mu.Unlock()
		m.handoff.Lock()
		m.handoff.Unlock()
		m.mu.Lock()
	}
	defer m.mu.Unlock()

	s := m.slotForGrantLocked(ack.GrantHash)
	if s == nil {
		// D-9.1 idempotent re-confirmation for already-archived Grants when
		// CmdMeterAckConfirm was lost over UDP and Receiver resends via Flush:
		//  1. Fast path: check small in-memory hot dedup cache.
		//  2. Authoritative fallback: query on-disk ReceiptWAL via archiveLookup
		//     so hot-cache eviction NEVER breaks historical ACK recovery!
		key := strings.ToLower(strings.TrimSpace(ack.GrantHash))
		if rec, ok := m.archivedDedup[key]; ok {
			if ack.Seq == rec.seq && ack.CumBytes == rec.cumBytes &&
				ack.CumPackets == rec.cumPackets && bytes.Equal(ackDigest, rec.digest) {
				return rec.receipt.Clone(), nil
			}
			return nil, fmt.Errorf("onionmeter: archived grant %s ack mismatch (got seq=%d bytes=%d, want seq=%d bytes=%d)",
				key, ack.Seq, ack.CumBytes, rec.seq, rec.cumBytes)
		}
		if m.archiveLookup != nil {
			if stored, found := m.archiveLookup(key); found && stored != nil {
				storedDigest, derr := stored.Digest()
				if derr == nil && ack.Seq == stored.Seq && ack.CumBytes == stored.CumBytes &&
					ack.CumPackets == stored.CumPackets && bytes.Equal(ackDigest, storedDigest) {
					m.putHotDedupLocked(key, &archivedReceiptRecord{
						seq:        stored.Seq,
						cumBytes:   stored.CumBytes,
						cumPackets: stored.CumPackets,
						digest:     storedDigest,
						receipt:    stored.Clone(),
					})
					return stored.Clone(), nil
				}
				return nil, fmt.Errorf("onionmeter: archived WAL grant %s ack mismatch (got seq=%d bytes=%d, want seq=%d bytes=%d)",
					key, ack.Seq, ack.CumBytes, stored.Seq, stored.CumBytes)
			}
		}
		return nil, fmt.Errorf("onionmeter: ack grant_hash %s not recognized (active=%s)", ack.GrantHash, m.active.grant.GrantHash)
	}

	if ack.Epoch != s.grant.Epoch || !strings.EqualFold(ack.CircID, s.grant.CircID) ||
		!strings.EqualFold(ack.LinkID, s.grant.LinkID) || ack.Direction != s.grant.Direction ||
		ack.ByteUnit != s.grant.ByteUnit {
		return nil, errors.New("onionmeter: ack scope mismatch")
	}
	if !bytes.Equal(ack.SenderPub, s.grant.NodePub) || !bytes.Equal(ack.ReceiverPub, s.grant.PeerPub) {
		return nil, errors.New("onionmeter: ack endpoint key mismatch")
	}
	if ack.MaxBytes != s.grant.MaxBytes {
		return nil, fmt.Errorf("onionmeter: ack max_bytes %d != %d", ack.MaxBytes, s.grant.MaxBytes)
	}
	if ack.CumBytes > s.grant.MaxBytes {
		return nil, fmt.Errorf("%w: ack cum_bytes %d > grant cap %d", ErrQuotaExceeded, ack.CumBytes, s.grant.MaxBytes)
	}

	// Idempotent handling of an exact duplicate of the latest ACK.
	if ack.Seq == s.lastSeq && s.latest != nil &&
		ack.CumBytes == s.committedBytes && ack.CumPackets == s.committedPkts &&
		bytes.Equal(ackDigest, s.lastDigest) {
		return s.latest.Clone(), nil
	}
	if ack.Seq <= s.lastSeq {
		return nil, fmt.Errorf("onionmeter: stale ack seq %d <= %d", ack.Seq, s.lastSeq)
	}
	if ack.CumBytes < s.committedBytes || ack.CumPackets < s.committedPkts {
		return nil, errors.New("onionmeter: non-monotonic cumulative ack")
	}
	// Strict GPT.md §7.2 upper bound: receiver CANNOT confirm more bytes/packets
	// than were actually handed to the transport via MarkSent!
	if ack.CumBytes > s.sentToTransportBytes || ack.CumPackets > s.sentToTransportPkts {
		return nil, fmt.Errorf("onionmeter: ack inflates counters (%d/%d > transport-sent %d/%d)",
			ack.CumBytes, ack.CumPackets, s.sentToTransportBytes, s.sentToTransportPkts)
	}

	cp := ack.Clone()
	if err := cp.CountersignSender(m.senderPriv); err != nil {
		return nil, err
	}

	// Gradually recover curWindow toward BDP target after any backpressure shrink
	// without mixing batch ACK intervals into network RTT samples.
	targetWin := ComputeBDPWindow(m.winCfg, m.srtt)
	if m.curWindow < targetWin {
		step := (targetWin - m.curWindow) / 4
		if step < 4096 {
			step = targetWin - m.curWindow
		}
		m.curWindow += step
		if m.curWindow > targetWin {
			m.curWindow = targetWin
		}
	}

	s.lastSeq = cp.Seq
	s.lastDigest = ackDigest
	s.committedBytes = cp.CumBytes
	s.committedPkts = cp.CumPackets
	s.latest = cp

	// Transition FIFO sent reservations fully covered by committedBytes to ResConfirmed.
	prune := 0
	for prune < len(s.sentQueue) && s.sentQueue[prune].sentEndOffset <= s.committedBytes {
		s.sentQueue[prune].State = ResConfirmed
		s.sentQueue[prune] = nil
		prune++
	}
	if prune > 0 {
		s.sentQueue = s.sentQueue[prune:]
	}

	m.broadcastLocked()
	return cp.Clone(), nil
}

// WaitDelivered is a cutover barrier for untagged data cells. The caller
// serializes the transport writer but leaves ACK processing independent.
// An unsent reservation can be released after the switch. Anything already
// written must be covered by the authenticated cumulative receiver ACK.
func (m *SenderMeter) WaitDelivered(ctx context.Context, probe func(string)) error {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		m.mu.Lock()
		slot, changed := m.active, m.notify
		drained := slot.sentToTransportBytes == slot.committedBytes
		hash := slot.grant.GrantHash
		m.mu.Unlock()
		if ctx.Err() != nil || drained {
			return ctx.Err()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		case <-timer.C:
			probe(hash)
			timer.Reset(20 * time.Millisecond)
		}
	}
}

// QuotaSnapshot returns an atomic view of the active Grant quota and reservation state.
func (m *SenderMeter) QuotaSnapshot() QuotaState {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.active
	sentUnconf := s.sentToTransportBytes - s.committedBytes
	return QuotaState{
		GrantHash:            s.grant.GrantHash,
		CapBytes:             s.grant.MaxBytes,
		CommittedBytes:       s.committedBytes,
		ReservedPendingBytes: s.reservedPendingBytes,
		SentUnconfirmedBytes: sentUnconf,
		AvailableBytes:       s.availableBytes(),
		SentToTransportBytes: s.sentToTransportBytes,
		SentToTransportPkts:  s.sentToTransportPkts,
		UnresolvedSentCount:  len(s.sentQueue),
		ActiveReservedCount:  len(s.pendingRes),
		CurrentWindowBytes:   m.curWindow,
		RetiringGrantCount:   len(m.retiring),
	}
}

// Snapshot returns current (sentToTransportBytes, committedBytes, unconfirmedInFlight, latestReceipt)
// for the active Grant.
func (m *SenderMeter) Snapshot() (sentBytes, confirmedBytes, unconfirmed uint64, latest *LinkReceipt) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.active
	if s.latest != nil {
		latest = s.latest.Clone()
	}
	return s.sentToTransportBytes, s.committedBytes, m.totalInFlightUnconfirmedLocked(), latest
}

// ReceiverMeter tracks AEAD-authenticated, replay-checked onion_cell_wire_bytes
// received under a verified LinkGrant, strictly enforces Grant expiry and hard
// MaxBytes cap BEFORE forwarding/billing (D-3), and caches the latest cumulative
// ACK for both the active Grant and recently retired Grants so lost UDP ACKs
// can always be resent idempotently (D-4).
type ReceiverMeter struct {
	mu sync.Mutex

	grant             *LinkGrant
	ackIntervalBytes  uint64
	receiverPriv      ed25519.PrivateKey
	nowFn             func() time.Time
	maxRetiringGrants int

	recvBytes        uint64
	recvPackets      uint64
	lastAckedBytes   uint64
	lastSeq          uint64
	latestAck        *LinkReceipt            // cached latest ACK for active Grant (D-4 resend)
	retiredAcks      map[string]*LinkReceipt // GrantHash -> unconfirmed final ACK for retired Grants (D-4B)
	retiredExpires   map[string]int64        // GrantHash -> Grant.ExpiresAt for retiredAcks
	retiredOrder     []string
	lastRetiredHash  string           // most recently retired GrantHash (for idempotent duplicate RenewGrant)
	confirmedRetired map[string]int64 // GrantHash -> ExpiresAt; pruned ONLY after Grant expiry (D-9.1)
}

// NewReceiverMeterForGrant creates a receiver-side authenticated-packet meter
// strictly bound to a verified LinkGrant.
func NewReceiverMeterForGrant(grant *LinkGrant, ackIntervalBytes uint64, receiverPriv ed25519.PrivateKey) (*ReceiverMeter, error) {
	if grant == nil {
		return nil, errors.New("onionmeter: nil grant")
	}
	if err := grant.VerifySignature(); err != nil {
		return nil, fmt.Errorf("onionmeter: invalid receiver grant: %w", err)
	}
	if len(receiverPriv) != ed25519.PrivateKeySize {
		return nil, errors.New("onionmeter: invalid receiver Ed25519 private key")
	}
	if !ed25519.PublicKey(grant.PeerPub).Equal(receiverPriv.Public()) {
		return nil, errors.New("onionmeter: receiver private key does not match grant peer_pub")
	}
	if ackIntervalBytes == 0 {
		ackIntervalBytes = DefaultAckIntervalBytes
	}
	return &ReceiverMeter{
		grant:             grant.Clone(),
		ackIntervalBytes:  ackIntervalBytes,
		receiverPriv:      receiverPriv,
		nowFn:             func() time.Time { return time.Now().UTC() },
		maxRetiringGrants: DefaultMaxRetiringGrants,
		retiredAcks:       make(map[string]*LinkReceipt),
		retiredExpires:    make(map[string]int64),
		confirmedRetired:  make(map[string]int64),
	}, nil
}

// SetMaxRetiringGrants configures the safety cap on unconfirmed retired ACKs
// retained by this ReceiverMeter (n <= 0 uses DefaultMaxRetiringGrants).
func (m *ReceiverMeter) SetMaxRetiringGrants(n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if n <= 0 {
		m.maxRetiringGrants = DefaultMaxRetiringGrants
	} else {
		m.maxRetiringGrants = n
	}
}

// RetiredAckCount returns the number of unconfirmed historical Grant ACKs
// currently retained by this ReceiverMeter.
func (m *ReceiverMeter) RetiredAckCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.retiredAcks)
}

func (m *ReceiverMeter) recordConfirmedRetiredLocked(gh string, expiresAt int64) {
	nowUnix := m.nowFn().Unix()
	for k, exp := range m.confirmedRetired {
		if nowUnix > exp {
			delete(m.confirmedRetired, k)
		}
	}
	if nowUnix <= expiresAt {
		m.confirmedRetired[gh] = expiresAt
	}
}

// ConfirmRetiredAck removes a retired Grant's cached final ACK ONLY when the
// sender's verified confirmation matches the exact stored (GrantHash, Seq, Digest).
// Duplicate confirmations or confirmations for the active Grant are idempotent no-ops;
// mismatched seq/digest (e.g. an older seq before the final closing ACK) leaves
// the stored final ACK intact (D-4B).
func (m *ReceiverMeter) ConfirmRetiredAck(grantHash string, seq uint64, ackDigest []byte) (deleted bool, err error) {
	key := strings.ToLower(strings.TrimSpace(grantHash))
	if key == "" {
		return false, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ack, ok := m.retiredAcks[key]
	if !ok || ack == nil {
		return false, nil
	}
	storedDigest, derr := ack.Digest()
	if derr != nil {
		return false, derr
	}
	if ack.Seq != seq || !bytes.Equal(storedDigest, ackDigest) {
		return false, nil
	}
	exp := m.retiredExpires[key]
	delete(m.retiredAcks, key)
	delete(m.retiredExpires, key)
	for i, gh := range m.retiredOrder {
		if gh == key {
			m.retiredOrder = append(m.retiredOrder[:i], m.retiredOrder[i+1:]...)
			break
		}
	}
	m.recordConfirmedRetiredLocked(key, exp)
	return true, nil
}

// CanAcceptRenewal checks whether ReceiverMeter can accept a renewal to
// newGrantHash without exceeding MaxRetiringGrants.
func (m *ReceiverMeter) CanAcceptRenewal(newGrantHash string) error {
	newHash := strings.ToLower(strings.TrimSpace(newGrantHash))
	m.mu.Lock()
	defer m.mu.Unlock()
	oldHash := strings.ToLower(strings.TrimSpace(m.grant.GrantHash))
	if newHash == oldHash {
		return nil
	}
	if _, ok := m.retiredAcks[newHash]; ok {
		return errors.New("onionmeter: renewal grant already retired")
	}
	if _, ok := m.confirmedRetired[newHash]; ok {
		return errors.New("onionmeter: renewal grant already retired")
	}
	if m.recvBytes > 0 && len(m.retiredAcks) >= m.maxRetiringGrants {
		return fmt.Errorf("%w: %d/%d unconfirmed retired acks", ErrRetiringSlotsFull, len(m.retiredAcks), m.maxRetiringGrants)
	}
	return nil
}

// Grant returns a deep copy of the currently active authorizing LinkGrant.
func (m *ReceiverMeter) Grant() *LinkGrant {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.grant.Clone()
}

// Progress returns the receiver's current (recvBytes, grantMaxBytes, grantHash)
// for proactive Grant renewal checks.
func (m *ReceiverMeter) Progress() (recvBytes, maxBytes uint64, grantHash string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.recvBytes, m.grant.MaxBytes, m.grant.GrantHash
}

// RenewGrant flushes and caches any final unacked bytes on the current Grant
// (preserving the old Grant's final ACK in retiredAcks for D-4 resend safety)
// and seamlessly switches the ReceiverMeter to newGrant for subsequent packets.
// Duplicate renewal for the already-active GrantHash is idempotent (D-2) and
// returns the most recently retired Grant's cached closing ACK (if any).
func (m *ReceiverMeter) RenewGrant(newGrant *LinkGrant, expectedEscrowPub ed25519.PublicKey) (*LinkReceipt, error) {
	if newGrant == nil {
		return nil, errors.New("onionmeter: nil renewal grant")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := newGrant.Verify(m.nowFn()); err != nil {
		return nil, fmt.Errorf("onionmeter: invalid renewal grant: %w", err)
	}
	if len(expectedEscrowPub) > 0 {
		if err := newGrant.VerifyEscrowBacking(expectedEscrowPub); err != nil {
			return nil, fmt.Errorf("onionmeter: renewal grant missing escrow backing: %w", err)
		}
	}
	cur := m.grant
	if newGrant.Epoch != cur.Epoch ||
		!strings.EqualFold(newGrant.CircID, cur.CircID) ||
		!strings.EqualFold(newGrant.LinkID, cur.LinkID) ||
		newGrant.Direction != cur.Direction ||
		newGrant.ByteUnit != cur.ByteUnit ||
		!bytes.Equal(newGrant.NodePub, cur.NodePub) ||
		!bytes.Equal(newGrant.PeerPub, cur.PeerPub) {
		return nil, errors.New("onionmeter: renewal grant link scope mismatch")
	}
	newHash := strings.ToLower(strings.TrimSpace(newGrant.GrantHash))
	oldHash := strings.ToLower(strings.TrimSpace(cur.GrantHash))
	if newHash == oldHash {
		// D-2 idempotency: duplicate renewal for already-installed Grant returns
		// the immediately preceding retired Grant's cached closing ACK (if unconfirmed).
		if m.lastRetiredHash != "" {
			if prevAck := m.retiredAcks[m.lastRetiredHash]; prevAck != nil {
				return prevAck.Clone(), nil
			}
		}
		return nil, nil
	}
	if _, alreadyRetired := m.retiredAcks[newHash]; alreadyRetired {
		return nil, errors.New("onionmeter: renewal grant already retired")
	}
	if _, alreadyConfirmed := m.confirmedRetired[newHash]; alreadyConfirmed {
		return nil, errors.New("onionmeter: renewal grant already retired")
	}

	// D-4B Fail-closed safety cap: NEVER silently evict an unconfirmed historical ACK!
	// Zero-traffic Grants do not occupy a retiring ACK slot.
	if m.recvBytes > 0 && len(m.retiredAcks) >= m.maxRetiringGrants {
		return nil, fmt.Errorf("%w: %d/%d unconfirmed retired acks", ErrRetiringSlotsFull, len(m.retiredAcks), m.maxRetiringGrants)
	}

	finalAck, err := m.flushAckLocked()
	if err != nil {
		return nil, err
	}
	if finalAck != nil {
		m.retiredAcks[oldHash] = finalAck.Clone()
		m.retiredExpires[oldHash] = cur.ExpiresAt
		m.retiredOrder = append(m.retiredOrder, oldHash)
	} else {
		m.recordConfirmedRetiredLocked(oldHash, cur.ExpiresAt)
	}
	m.lastRetiredHash = oldHash
	m.grant = newGrant.Clone()
	m.recvBytes = 0
	m.recvPackets = 0
	m.lastAckedBytes = 0
	m.lastSeq = 0
	m.latestAck = nil
	return finalAck, nil
}

// RecordReceived records pktBytes (in onion_cell_wire_bytes) ONLY AFTER the
// packet passed AEAD authentication and anti-replay checks.
//
// D-3 Hard Enforcement:
//   - Rejects expired Grants with ErrGrantExpired (no billing, caller MUST NOT forward).
//   - Rejects uint64 overflow or recvBytes + pktBytes > grant.MaxBytes with
//     ErrQuotaExceeded (no billing, caller MUST NOT forward).
func (m *ReceiverMeter) RecordReceived(pktBytes uint64) (*LinkReceipt, error) {
	if pktBytes == 0 {
		return nil, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.nowFn().Unix() > m.grant.ExpiresAt {
		return nil, fmt.Errorf("%w: receiver grant expired at %d", ErrGrantExpired, m.grant.ExpiresAt)
	}
	newRecv, err := safeAddU64(m.recvBytes, pktBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: receiver counter overflow", ErrOverflow)
	}
	if newRecv > m.grant.MaxBytes {
		return nil, fmt.Errorf("%w: recv=%d add=%d max=%d", ErrQuotaExceeded, m.recvBytes, pktBytes, m.grant.MaxBytes)
	}
	m.recvBytes = newRecv
	m.recvPackets++
	if m.recvBytes-m.lastAckedBytes < m.ackIntervalBytes && m.recvBytes < m.grant.MaxBytes {
		return nil, nil
	}
	return m.buildAckLocked(m.recvBytes)
}

// FlushAck signs a cumulative ACK if new authenticated bytes arrived since the
// last ACK, OR resends the cached latest ACK for the active Grant if all bytes
// were already signed (D-4 recovery from lost UDP MeterAck).
func (m *ReceiverMeter) FlushAck() (*LinkReceipt, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.flushAckLocked()
}

// FlushAllAcks returns cached final ACKs for all retained retired Grants PLUS
// the flushed/cached latest ACK for the active Grant (D-4 full recovery across
// renewals when UDP ACKs are lost).
func (m *ReceiverMeter) FlushAllAcks() ([]*LinkReceipt, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*LinkReceipt, 0, len(m.retiredOrder)+1)
	for _, gh := range m.retiredOrder {
		if ack := m.retiredAcks[gh]; ack != nil {
			out = append(out, ack.Clone())
		}
	}
	activeAck, err := m.flushAckLocked()
	if err != nil {
		return out, err
	}
	if activeAck != nil {
		out = append(out, activeAck)
	}
	return out, nil
}

// AckForGrant returns the cached or freshly flushed latest ACK for grantHash
// (matching either the active Grant or a retained retired Grant).
func (m *ReceiverMeter) AckForGrant(grantHash string) (*LinkReceipt, error) {
	key := strings.ToLower(strings.TrimSpace(grantHash))
	if key == "" {
		return m.FlushAck()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if strings.EqualFold(m.grant.GrantHash, key) {
		return m.flushAckLocked()
	}
	if ack, ok := m.retiredAcks[key]; ok && ack != nil {
		return ack.Clone(), nil
	}
	return nil, nil
}

func (m *ReceiverMeter) flushAckLocked() (*LinkReceipt, error) {
	if m.recvBytes == 0 {
		return nil, nil
	}
	if m.recvBytes > m.lastAckedBytes {
		return m.buildAckLocked(m.recvBytes)
	}
	if m.latestAck != nil {
		return m.latestAck.Clone(), nil
	}
	return nil, nil
}

func (m *ReceiverMeter) buildAckLocked(billable uint64) (*LinkReceipt, error) {
	m.lastSeq++
	ack := &LinkReceipt{
		Format:      LinkReceiptFormat,
		GrantHash:   m.grant.GrantHash,
		Epoch:       m.grant.Epoch,
		CircID:      m.grant.CircID,
		LinkID:      m.grant.LinkID,
		Direction:   m.grant.Direction,
		ByteUnit:    m.grant.ByteUnit,
		Seq:         m.lastSeq,
		CumBytes:    billable,
		CumPackets:  m.recvPackets,
		MaxBytes:    m.grant.MaxBytes,
		SenderPub:   append([]byte(nil), m.grant.NodePub...),
		ReceiverPub: append([]byte(nil), m.grant.PeerPub...),
	}
	if err := ack.SignReceiver(m.receiverPriv); err != nil {
		return nil, err
	}
	m.lastAckedBytes = billable
	m.latestAck = ack.Clone()
	return ack, nil
}
