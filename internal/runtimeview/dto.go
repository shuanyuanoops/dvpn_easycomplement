package runtimeview

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"sort"
	"strings"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/onioncircuit"
	"dvpn-sim/internal/onionmeter"
	"dvpn-sim/internal/privroute"
)

// DefaultMaxSummaryItems bounds Grant/Receipt summary arrays in snapshots and UI APIs
// so payload size stays O(1) bounded regardless of historical session length.
const DefaultMaxSummaryItems = 50

// Canonical process states (GPT.md §9.3).
const (
	ProcessStarting = "STARTING"
	ProcessRunning  = "RUNNING"
	ProcessStopping = "STOPPING"
	ProcessStopped  = "STOPPED"
	ProcessFailed   = "FAILED"
	ProcessUnknown  = "UNKNOWN"
)

// Canonical client circuit states (GPT.md §4.1).
const (
	CircuitDisconnected = "DISCONNECTED"
	CircuitConnecting   = "CONNECTING"
	CircuitEstablished  = "ESTABLISHED"
	CircuitDegraded     = "DEGRADED"
	CircuitFailed       = "FAILED"
	CircuitUnknown      = "UNKNOWN"
)

// Canonical event types (GPT.md §7.3).
const (
	EventProcessStateChanged        = "process.state_changed"
	EventClientCircuitStateChanged  = "client.circuit_state_changed"
	EventClientMeterSnapshot        = "client.meter_snapshot"
	EventClientWalletSummaryChanged = "client.wallet_summary_changed"
	EventRelayMetricsSnapshot       = "relay.metrics_snapshot"
	EventGrantStateChanged          = "grant.state_changed"
	EventReceiptBatchClosed         = "receipt.batch_closed"
	EventSettlementCompleted        = "settlement.completed"
	EventDestInboxUpdated           = "dest.inbox_updated"
	EventMarketStateChanged         = "market.state_changed"
	EventRuntimeError               = "runtime.error"
)

// Event scopes enforcing role isolation across SSE streams.
const (
	ScopeLab     = "lab"
	ScopeClient  = "client"
	ScopeDest    = "dest"
	ScopeAuditor = "auditor"
	ScopeMarket  = "market"
)

// RelayScope returns the isolated event/auth scope for a single relay ID.
func RelayScope(relayID string) string {
	return "relay:" + strings.TrimSpace(relayID)
}

// HopSummary is the sanitized view of one hop in the client's established route.
type HopSummary struct {
	Index         int    `json:"index"`
	RelayID       string `json:"relay_id,omitempty"`
	Role          string `json:"role"`
	AS            string `json:"as"`
	Addr          string `json:"addr"`
	ReceiptPubHex string `json:"receipt_pub_hex,omitempty"`
}

// GrantSummary is a sanitized economic LinkGrant view (never contains private keys).
type GrantSummary struct {
	GrantHash    string `json:"grant_hash"`
	GrantID      string `json:"grant_id"`
	Epoch        uint64 `json:"epoch"`
	CircID       string `json:"circ_id"`
	LinkID       string `json:"link_id"`
	Direction    string `json:"direction"`
	NodePubHex   string `json:"node_pub_hex"`
	PeerPubHex   string `json:"peer_pub_hex"`
	ByteUnit     string `json:"byte_unit"`
	MaxBytes     uint64 `json:"max_bytes"`
	PricePerByte uint64 `json:"price_per_byte"`
	IssuedAt     int64  `json:"issued_at"`
	ExpiresAt    int64  `json:"expires_at"`
	EscrowBacked bool   `json:"escrow_backed"`
	FundedAmount uint64 `json:"funded_amount,omitempty"`
	Expired      bool   `json:"expired"`
}

// ReceiptSummary is a sanitized dual-signed LinkReceipt view.
// EstimatedAmount is explicitly distinguished from ledger-settled income.
type ReceiptSummary struct {
	GrantHash       string `json:"grant_hash"`
	Epoch           uint64 `json:"epoch"`
	CircID          string `json:"circ_id"`
	LinkID          string `json:"link_id"`
	Direction       string `json:"direction"`
	ByteUnit        string `json:"byte_unit"`
	Seq             uint64 `json:"seq"`
	CumBytes        uint64 `json:"cum_bytes"`
	CumPackets      uint64 `json:"cum_packets"`
	MaxBytes        uint64 `json:"max_bytes"`
	SenderPubHex    string `json:"sender_pub_hex"`
	ReceiverPubHex  string `json:"receiver_pub_hex"`
	DualSigned      bool   `json:"dual_signed"`
	PricePerByte    uint64 `json:"price_per_byte,omitempty"`
	EstimatedAmount uint64 `json:"estimated_amount,omitempty"`
}

// ClientSnapshot represents live telemetry reported by onion-client / Client Agent.
type ClientSnapshot struct {
	RunID             string           `json:"run_id"`
	ClientID          string           `json:"client_id"`
	Source            string           `json:"source"`
	UpdatedAt         time.Time        `json:"updated_at"`
	ProcessState      string           `json:"process_state"`
	CircuitState      string           `json:"circuit_state"`
	Epoch             uint64           `json:"epoch,omitempty"`
	CircID            string           `json:"circ_id,omitempty"`
	HopCount          int              `json:"hop_count"`
	Hops              []HopSummary     `json:"hops,omitempty"`
	Transport         string           `json:"transport"`
	PaddingMode       string           `json:"padding_mode,omitempty"`
	TUNName           string           `json:"tun_name,omitempty"`
	TUNIP             string           `json:"tun_ip,omitempty"`
	ByteUnit          string           `json:"byte_unit"`
	ForwardFrames     uint64           `json:"forward_frames"`
	ForwardWireBytes  uint64           `json:"forward_wire_bytes"`
	ReverseFrames     uint64           `json:"reverse_frames"`
	ReverseWireBytes  uint64           `json:"reverse_wire_bytes"`
	GrantCount        int              `json:"grant_count"`
	ReceiptCount      int              `json:"receipt_count"`
	FundedGrantCount  int              `json:"funded_grant_count"`
	MeterDropped      uint64           `json:"meter_dropped"`
	GrantDropped      uint64           `json:"grant_dropped"`
	BackpressureRecv  uint64           `json:"backpressure_recv"`
	MetricsOnly       bool             `json:"metrics_only,omitempty"`
	DetailsVersion    uint64           `json:"details_version"`
	GrantsTruncated   bool             `json:"grants_truncated,omitempty"`
	ReceiptsTruncated bool             `json:"receipts_truncated,omitempty"`
	Grants            []GrantSummary   `json:"grants,omitempty"`
	Receipts          []ReceiptSummary `json:"receipts,omitempty"`
	LastError         string           `json:"last_error,omitempty"`
}

// ObservedFrameSummary mirrors onioncircuit.ObservedWireFrame in relay telemetry
// so each Relay UI can visibly prove that Entry/Middle relays observe only
// high-entropy fixed-size ciphertext (never plaintext or buyer identity).
type ObservedFrameSummary struct {
	Seq          uint64    `json:"seq"`
	Timestamp    time.Time `json:"timestamp"`
	Direction    string    `json:"direction"`
	HopRole      string    `json:"hop_role"`
	WireBytes    int       `json:"wire_bytes"`
	InCircID     string    `json:"in_circ_id,omitempty"`
	OutCircID    string    `json:"out_circ_id,omitempty"`
	InCipherHex  string    `json:"in_cipher_hex,omitempty"`
	OutCipherHex string    `json:"out_cipher_hex,omitempty"`
	ASCIIPreview     string    `json:"ascii_preview"`
	EntropyBits      float64   `json:"entropy_bits"`
	ExitBoundary     bool      `json:"exit_boundary,omitempty"`
	ExitEncrypted    bool      `json:"exit_encrypted,omitempty"`
	ExitPlainPreview string    `json:"exit_plain_preview,omitempty"`
}

// RelaySnapshot represents live telemetry reported by one isolated onion-relay process.
type RelaySnapshot struct {
	RunID                      string           `json:"run_id"`
	RelayID                    string           `json:"relay_id"`
	NodePubHex                 string           `json:"node_pub_hex,omitempty"`
	X25519PubHex               string           `json:"x25519_pub_hex,omitempty"`
	ListenAddr                 string           `json:"listen_addr,omitempty"`
	Source                     string           `json:"source"`
	UpdatedAt                  time.Time        `json:"updated_at"`
	ProcessState               string           `json:"process_state"`
	PaddingMode                string           `json:"padding_mode,omitempty"`
	ExitTUNActive              bool             `json:"exit_tun_active"`
	ExitTUNName                string           `json:"exit_tun_name,omitempty"`
	RequireEscrow              bool             `json:"require_escrow"`
	ObservedRoles              []string         `json:"observed_roles,omitempty"`
	ByteUnit                   string           `json:"byte_unit"`
	ActiveCircuits             int              `json:"active_circuits"`
	CircuitsCreated            uint64           `json:"circuits_created"`
	CircuitsReaped             uint64           `json:"circuits_reaped"`
	ForwardFrames              uint64           `json:"forward_frames"`
	ForwardWireBytes           uint64           `json:"forward_wire_bytes"`
	ReverseFrames              uint64           `json:"reverse_frames"`
	ReverseWireBytes           uint64           `json:"reverse_wire_bytes"`
	TicketsRejected            uint64           `json:"tickets_rejected"`
	DroppedAuth                uint64           `json:"dropped_auth"`
	MeterDropped               uint64           `json:"meter_dropped"`
	GrantDropped               uint64           `json:"grant_dropped"`
	ForwardQuotaWaits          uint64           `json:"forward_quota_waits,omitempty"`
	ReverseQuotaWaits          uint64           `json:"reverse_quota_waits,omitempty"`
	ForwardWaitUS              uint64           `json:"forward_wait_us,omitempty"`
	ReverseWaitUS              uint64           `json:"reverse_wait_us,omitempty"`
	QueueOverflowDropped       uint64           `json:"queue_overflow_dropped"`
	BackpressureSent           uint64           `json:"backpressure_sent"`
	BackpressureRecv           uint64           `json:"backpressure_recv"`
	ReceiptsSigned             uint64           `json:"receipts_signed"`
	GrantsRecorded             uint64           `json:"grants_recorded"`
	GrantCount                 int              `json:"grant_count"`
	ReceiptCount               int              `json:"receipt_count"`
	TotalConfirmedWireBytes    uint64           `json:"total_confirmed_wire_bytes"`
	TotalPendingEstimateAmount uint64           `json:"total_confirmed_amount"`
	MetricsOnly                bool             `json:"metrics_only,omitempty"`
	DetailsVersion             uint64           `json:"details_version"`
	GrantsTruncated            bool                   `json:"grants_truncated,omitempty"`
	ReceiptsTruncated          bool                   `json:"receipts_truncated,omitempty"`
	Grants                     []GrantSummary         `json:"grants,omitempty"`
	Receipts                   []ReceiptSummary       `json:"receipts,omitempty"`
	ObservedSeq                uint64                 `json:"observed_seq,omitempty"`
	ObservedFrames             []ObservedFrameSummary `json:"observed_frames,omitempty"`
	LastError                  string                 `json:"last_error,omitempty"`
}

// ReceiptTotals holds full, untruncated aggregate confirmed bytes and estimated
// payable amount across all unique Grant/Link streams (deduplicated per LinkKey
// by highest Seq so cumulative snapshots for the same Grant/Link are never summed twice).
type ReceiptTotals struct {
	UniqueStreams         int    `json:"unique_streams"`
	ConfirmedWireBytes    uint64 `json:"confirmed_wire_bytes"`
	PendingEstimateAmount uint64 `json:"confirmed_amount"`
}

// WalletSummary is a strictly secret-free summary of the Client's local blind-voucher wallet.
// It MUST NEVER include buyer private keys, redeemPriv, blinding factors, salts, or raw signed tx.
type WalletSummary struct {
	Account               string    `json:"account"`
	RefundDest            string    `json:"refund_dest,omitempty"`
	LedgerMode            string    `json:"ledger_mode"`
	Balance               uint64    `json:"balance"`
	BalanceStatus         string    `json:"balance_status"`
	RefundBalance         uint64    `json:"refund_balance"`
	AvailableVouchers     int       `json:"available_vouchers"`
	PendingVouchers       int       `json:"pending_vouchers"`
	SpentVouchers         int       `json:"spent_vouchers"`
	TotalVouchers         int       `json:"total_vouchers"`
	Denomination          uint64    `json:"denomination"`
	ActiveKeyID           string    `json:"active_key_id,omitempty"`
	KeySetStatus          string    `json:"key_set_status,omitempty"`
	FundedGrantsTotal     int       `json:"funded_grants_total"`
	InitialFunding        uint64    `json:"initial_funding"`
	GrantBalanceStatus    string    `json:"grant_balance_status"`
	CurrentLocked         uint64    `json:"current_locked"`
	RefundedGrantsCount   int       `json:"refunded_grants_count"`
	RefundedAmount        uint64    `json:"refunded_amount"`
	RefundableAmount      uint64    `json:"refundable_amount"`
	RefundBalanceStatus   string    `json:"refund_balance_status"`
	RefundableGrantsCount int       `json:"refundable_grants_count"`
	PendingJournalCount   int       `json:"pending_journal_count"`
	ConfirmedJournalCount int       `json:"confirmed_journal_count"`
	LastPurchaseStatus    string    `json:"last_purchase_status,omitempty"`
	LastBatchID           string    `json:"last_batch_id,omitempty"`
	LastTxHash            string    `json:"last_tx_hash,omitempty"`
	Source                string    `json:"source"`
	UpdatedAt             time.Time `json:"updated_at"`
	LastError             string    `json:"last_error,omitempty"`
}

// Event is a sanitized structured event broadcast to authorized SSE subscribers.
type Event struct {
	ID        uint64         `json:"id"`
	Timestamp time.Time      `json:"timestamp"`
	RunID     string         `json:"run_id"`
	Type      string         `json:"type"`
	Scope     string         `json:"scope"`
	Source    string         `json:"source"`
	Payload   map[string]any `json:"payload"`
}

// SummarizeRouteHops extracts non-secret hop display metadata from a ClientRouteBundle.
func SummarizeRouteHops(bundle *privroute.ClientRouteBundle) []HopSummary {
	if bundle == nil {
		return nil
	}
	roles := []string{"ENTRY", "MIDDLE", "EXIT"}
	out := make([]HopSummary, 0, len(bundle.Hops))
	for i, h := range bundle.Hops {
		role := "RELAY"
		if i < len(roles) {
			role = roles[i]
		}
		out = append(out, HopSummary{
			Index:         i,
			Role:          role,
			AS:            h.AS,
			Addr:          h.Addr,
			ReceiptPubHex: hex.EncodeToString(h.ReceiptPub),
		})
	}
	return out
}

// ComputeReceiptTotals computes full, untruncated confirmed wire bytes and
// Grant-locked estimated amount across ALL receipts regardless of UI summary
// truncation. Because LinkReceipt.CumBytes is cumulative per (GrantHash, Epoch,
// CircID, Direction) stream (LinkKey), multiple snapshots for the same LinkKey
// are deduplicated to keep only the highest-Seq (and on tie, highest-CumBytes)
// snapshot so cumulative totals are never double-counted.
func ComputeReceiptTotals(receipts []*onionmeter.LinkReceipt, grants []*onionmeter.LinkGrant) ReceiptTotals {
	if len(receipts) == 0 {
		return ReceiptTotals{}
	}
	priceByGrant := make(map[string]uint64, len(grants))
	for _, g := range grants {
		if g != nil && g.GrantHash != "" {
			priceByGrant[strings.ToLower(strings.TrimSpace(g.GrantHash))] = g.PricePerByte
		}
	}
	latestByKey := make(map[string]*onionmeter.LinkReceipt, len(receipts))
	for _, r := range receipts {
		if r == nil {
			continue
		}
		key := r.LinkKey()
		prev, exists := latestByKey[key]
		if !exists {
			latestByKey[key] = r
			continue
		}
		if r.Seq > prev.Seq {
			latestByKey[key] = r
		} else if r.Seq == prev.Seq {
			if r.CumBytes > prev.CumBytes {
				latestByKey[key] = r
			} else if r.CumBytes == prev.CumBytes {
				rDual := len(r.SenderSig) > 0 && len(r.ReceiverSig) > 0
				pDual := len(prev.SenderSig) > 0 && len(prev.ReceiverSig) > 0
				if rDual && !pDual {
					latestByKey[key] = r
				}
			}
		}
	}
	var totals ReceiptTotals
	totals.UniqueStreams = len(latestByKey)
	for _, r := range latestByKey {
		price := priceByGrant[strings.ToLower(strings.TrimSpace(r.GrantHash))]
		totals.ConfirmedWireBytes += r.CumBytes
		totals.PendingEstimateAmount += r.CumBytes * price
	}
	return totals
}

// DetailsFingerprint computes a collision-resistant SHA-256 fingerprint over all
// UI-visible Grant and Receipt fields at the current UTC time (including each
// Grant's boolean Expired state, without injecting raw wall-clock timestamps).
func DetailsFingerprint(grants []*onionmeter.LinkGrant, receipts []*onionmeter.LinkReceipt) string {
	return DetailsFingerprintAt(grants, receipts, time.Now().UTC())
}

// DetailsFingerprintAt computes a deterministic, order-independent,
// collision-resistant SHA-256 fingerprint covering every UI-displayed Grant and
// Receipt field, Grant-locked price derivation inputs, and each Grant's boolean
// Expired boundary evaluated at now. Ordinary ticks before/after expiry produce
// the exact same digest; crossing any Grant's ExpiresAt flips its Expired bit
// once and triggers a single detail refresh.
func DetailsFingerprintAt(grants []*onionmeter.LinkGrant, receipts []*onionmeter.LinkReceipt, now time.Time) string {
	nowUnix := now.UTC().Unix()
	priceByGrant := make(map[string]uint64, len(grants))

	validGrants := make([]*onionmeter.LinkGrant, 0, len(grants))
	for _, g := range grants {
		if g == nil {
			continue
		}
		validGrants = append(validGrants, g)
		if g.GrantHash != "" {
			priceByGrant[strings.ToLower(strings.TrimSpace(g.GrantHash))] = g.PricePerByte
		}
	}
	sort.Slice(validGrants, func(i, j int) bool {
		a, b := validGrants[i], validGrants[j]
		if a.GrantHash != b.GrantHash {
			return a.GrantHash < b.GrantHash
		}
		if a.GrantID != b.GrantID {
			return a.GrantID < b.GrantID
		}
		if a.IssuedAt != b.IssuedAt {
			return a.IssuedAt < b.IssuedAt
		}
		if a.Epoch != b.Epoch {
			return a.Epoch < b.Epoch
		}
		return a.LinkID < b.LinkID
	})

	validReceipts := make([]*onionmeter.LinkReceipt, 0, len(receipts))
	for _, r := range receipts {
		if r == nil {
			continue
		}
		validReceipts = append(validReceipts, r)
	}
	sort.Slice(validReceipts, func(i, j int) bool {
		a, b := validReceipts[i], validReceipts[j]
		if a.GrantHash != b.GrantHash {
			return a.GrantHash < b.GrantHash
		}
		if a.LinkID != b.LinkID {
			return a.LinkID < b.LinkID
		}
		if a.Direction != b.Direction {
			return a.Direction < b.Direction
		}
		if a.Epoch != b.Epoch {
			return a.Epoch < b.Epoch
		}
		if a.Seq != b.Seq {
			return a.Seq < b.Seq
		}
		if a.CumBytes != b.CumBytes {
			return a.CumBytes < b.CumBytes
		}
		return a.CircID < b.CircID
	})

	h := sha256.New()
	var u64 [8]byte
	writeU64 := func(v uint64) {
		binary.BigEndian.PutUint64(u64[:], v)
		_, _ = h.Write(u64[:])
	}
	writeI64 := func(v int64) {
		writeU64(uint64(v))
	}
	writeBool := func(v bool) {
		if v {
			_, _ = h.Write([]byte{1})
		} else {
			_, _ = h.Write([]byte{0})
		}
	}
	writeBytes := func(b []byte) {
		writeU64(uint64(len(b)))
		_, _ = h.Write(b)
	}
	writeStr := func(s string) {
		writeU64(uint64(len(s)))
		_, _ = h.Write([]byte(s))
	}

	writeStr("dvpn-sim/details-fingerprint/v2")
	writeU64(uint64(len(validGrants)))
	for _, g := range validGrants {
		writeStr(strings.ToLower(strings.TrimSpace(g.GrantHash)))
		writeStr(g.GrantID)
		writeU64(g.Epoch)
		writeStr(strings.ToLower(strings.TrimSpace(g.CircID)))
		writeStr(strings.ToLower(strings.TrimSpace(g.LinkID)))
		writeStr(g.Direction)
		writeBytes(g.NodePub)
		writeBytes(g.PeerPub)
		writeStr(g.ByteUnit)
		writeU64(g.MaxBytes)
		writeU64(g.PricePerByte)
		writeI64(g.IssuedAt)
		writeI64(g.ExpiresAt)
		writeBool(len(g.EscrowSig) > 0 && len(g.EscrowPub) > 0)
		writeU64(g.FundedAmount)
		writeBool(g.ExpiresAt > 0 && nowUnix >= g.ExpiresAt)
	}

	writeU64(uint64(len(validReceipts)))
	for _, r := range validReceipts {
		ghNorm := strings.ToLower(strings.TrimSpace(r.GrantHash))
		price := priceByGrant[ghNorm]
		writeStr(ghNorm)
		writeU64(r.Epoch)
		writeStr(strings.ToLower(strings.TrimSpace(r.CircID)))
		writeStr(strings.ToLower(strings.TrimSpace(r.LinkID)))
		writeStr(r.Direction)
		writeStr(r.ByteUnit)
		writeU64(r.Seq)
		writeU64(r.CumBytes)
		writeU64(r.CumPackets)
		writeU64(r.MaxBytes)
		writeBytes(r.SenderPub)
		writeBytes(r.ReceiverPub)
		writeBool(len(r.SenderSig) > 0 && len(r.ReceiverSig) > 0)
		writeU64(price)
		writeU64(r.CumBytes * price)
	}

	return hex.EncodeToString(h.Sum(nil))
}

// SummarizeGrants builds bounded sanitized GrantSummary entries (up to DefaultMaxSummaryItems).
func SummarizeGrants(grants []*onionmeter.LinkGrant, now time.Time) []GrantSummary {
	out, _ := SummarizeGrantsLimited(grants, now, DefaultMaxSummaryItems)
	return out
}

// SummarizeGrantsLimited builds deterministic sanitized GrantSummary entries,
// keeping the most recent maxItems entries when maxItems > 0.
func SummarizeGrantsLimited(grants []*onionmeter.LinkGrant, now time.Time, maxItems int) ([]GrantSummary, bool) {
	if len(grants) == 0 {
		return nil, false
	}
	nowUnix := now.UTC().Unix()
	out := make([]GrantSummary, 0, len(grants))
	for _, g := range grants {
		if g == nil {
			continue
		}
		out = append(out, GrantSummary{
			GrantHash:    g.GrantHash,
			GrantID:      g.GrantID,
			Epoch:        g.Epoch,
			CircID:       g.CircID,
			LinkID:       g.LinkID,
			Direction:    g.Direction,
			NodePubHex:   hex.EncodeToString(g.NodePub),
			PeerPubHex:   hex.EncodeToString(g.PeerPub),
			ByteUnit:     g.ByteUnit,
			MaxBytes:     g.MaxBytes,
			PricePerByte: g.PricePerByte,
			IssuedAt:     g.IssuedAt,
			ExpiresAt:    g.ExpiresAt,
			EscrowBacked: len(g.EscrowSig) > 0 && len(g.EscrowPub) > 0,
			FundedAmount: g.FundedAmount,
			Expired:      g.ExpiresAt > 0 && nowUnix >= g.ExpiresAt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IssuedAt != out[j].IssuedAt {
			return out[i].IssuedAt > out[j].IssuedAt
		}
		return out[i].GrantHash < out[j].GrantHash
	})
	truncated := false
	if maxItems > 0 && len(out) > maxItems {
		out = out[:maxItems]
		truncated = true
	}
	return out, truncated
}

// SummarizeReceipts builds bounded sanitized ReceiptSummary entries (up to DefaultMaxSummaryItems).
func SummarizeReceipts(receipts []*onionmeter.LinkReceipt, grants []*onionmeter.LinkGrant) []ReceiptSummary {
	out, _ := SummarizeReceiptsLimited(receipts, grants, DefaultMaxSummaryItems)
	return out
}

// SummarizeReceiptsLimited builds deterministic sanitized ReceiptSummary entries,
// keeping at most maxItems entries when maxItems > 0.
// EstimatedAmount uses the authorizing Grant's locked PricePerByte when available
// and is explicitly separate from settled ledger balance.
func SummarizeReceiptsLimited(receipts []*onionmeter.LinkReceipt, grants []*onionmeter.LinkGrant, maxItems int) ([]ReceiptSummary, bool) {
	if len(receipts) == 0 {
		return nil, false
	}
	priceByGrant := make(map[string]uint64, len(grants))
	for _, g := range grants {
		if g != nil && g.GrantHash != "" {
			priceByGrant[strings.ToLower(strings.TrimSpace(g.GrantHash))] = g.PricePerByte
		}
	}
	out := make([]ReceiptSummary, 0, len(receipts))
	for _, r := range receipts {
		if r == nil {
			continue
		}
		price := priceByGrant[strings.ToLower(strings.TrimSpace(r.GrantHash))]
		out = append(out, ReceiptSummary{
			GrantHash:       r.GrantHash,
			Epoch:           r.Epoch,
			CircID:          r.CircID,
			LinkID:          r.LinkID,
			Direction:       r.Direction,
			ByteUnit:        r.ByteUnit,
			Seq:             r.Seq,
			CumBytes:        r.CumBytes,
			CumPackets:      r.CumPackets,
			MaxBytes:        r.MaxBytes,
			SenderPubHex:    hex.EncodeToString(r.SenderPub),
			ReceiverPubHex:  hex.EncodeToString(r.ReceiverPub),
			DualSigned:      len(r.SenderSig) > 0 && len(r.ReceiverSig) > 0,
			PricePerByte:    price,
			EstimatedAmount: r.CumBytes * price,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Seq != out[j].Seq {
			return out[i].Seq > out[j].Seq
		}
		if out[i].Direction != out[j].Direction {
			return out[i].Direction < out[j].Direction
		}
		return out[i].GrantHash < out[j].GrantHash
	})
	truncated := false
	if maxItems > 0 && len(out) > maxItems {
		out = out[:maxItems]
		truncated = true
	}
	return out, truncated
}

// PopulateWalletCounts fills strictly non-secret counts from a client wallet,
// redemption journal, and funded grants list.
func PopulateWalletCounts(sum *WalletSummary, w *blindvoucher.Wallet, journal *blindvoucher.RedemptionJournal, funded []*onioncircuit.ClientFundedGrant, grace time.Duration, now time.Time) {
	if sum == nil {
		return
	}
	sum.AvailableVouchers = 0
	sum.PendingVouchers = 0
	sum.SpentVouchers = 0
	sum.TotalVouchers = 0
	if w != nil {
		for _, e := range w.Entries {
			if e == nil || e.Voucher == nil {
				continue
			}
			sum.TotalVouchers++
			if sum.Denomination == 0 && e.Voucher.Denomination > 0 {
				sum.Denomination = e.Voucher.Denomination
			}
			if sum.ActiveKeyID == "" && e.Voucher.KeyID != "" {
				sum.ActiveKeyID = e.Voucher.KeyID
			}
			switch {
			case e.Spent:
				sum.SpentVouchers++
			case e.Pending:
				sum.PendingVouchers++
			default:
				sum.AvailableVouchers++
			}
		}
	}
	sum.PendingJournalCount = 0
	sum.ConfirmedJournalCount = 0
	if journal != nil {
		for _, je := range journal.Entries {
			if je == nil {
				continue
			}
			switch je.Status {
			case blindvoucher.JournalPending:
				sum.PendingJournalCount++
			case blindvoucher.JournalConfirmed:
				sum.ConfirmedJournalCount++
			}
		}
	}
	sum.FundedGrantsTotal = 0
	sum.InitialFunding = 0
	sum.RefundableGrantsCount = 0
	sum.GrantBalanceStatus = "UNVERIFIED"
	for _, fg := range funded {
		if fg == nil || fg.Grant == nil {
			continue
		}
		sum.FundedGrantsTotal++
		sum.InitialFunding += fg.Grant.FundedAmount
		// Grant age alone cannot establish whether any balance remains.
	}
}
