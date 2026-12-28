package reputation

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"dvpn-sim/internal/market"
)

const QualityAuditFormat = "dvpn-sim/quality-audit/v1"

type MeterStatsSummary struct {
	Expected  uint64 `json:"expected"`
	Confirmed uint64 `json:"confirmed"`
	Refused   uint64 `json:"refused"`
	WireBytes uint64 `json:"wire_bytes"`
}

// QualityAuditEvidencePack accepts only public identifiers, commitments and
// aggregates. No arbitrary annotations, source observations or network fields.
type QualityAuditEvidencePack struct {
	Format            string            `json:"format"`
	GeneratedAt       int64             `json:"generated_at"`
	Epoch             uint64            `json:"epoch"`
	WindowSeq         uint64            `json:"window_seq,omitempty"`
	NodePubHex        string            `json:"node_pub_hex"`
	OperatorAddr      string            `json:"operator_addr"`
	Tier              Tier              `json:"tier"`
	CurrentStatus     Status            `json:"current_status"`
	ReputationScore   float64           `json:"reputation_score"`
	WindowVerdicts    []WindowVerdict   `json:"window_verdicts,omitempty"`
	ActiveQuoteHash   string            `json:"active_quote_hash"`
	RecentGrantHashes []string          `json:"recent_grant_hashes,omitempty"`
	MeterStatsSummary MeterStatsSummary `json:"meter_stats_summary"`
	PackHash          string            `json:"pack_hash"`
	AuditorSig        []byte            `json:"auditor_sig,omitempty"`

	// Local provenance only. Neither value is trusted from the wire.
	sealedBy          ed25519.PublicKey
	constructedDigest *[32]byte
}

var errPack = errors.New("reputation: invalid quality audit pack")

// QualityAuditStats carries aggregates only. Grant hashes must come from
// verified grants. Arbitrary 32-byte inputs cannot be identified as secrets
// from their shape alone.
type QualityAuditStats struct {
	GeneratedAt time.Time
	WindowSeq   uint64
	Snapshot    QoSSnapshot
	Verdicts    []WindowVerdict
	Meter       MeterStatsSummary
}

// NewQualityAuditEvidencePack binds identity and price to a signed quote
// checked against a trusted market snapshot at the audit time. Changing
// the constructed contents requires rebuilding from the source records.
func NewQualityAuditEvidencePack(record market.RelayRecord, quote market.SignedServiceQuote, stats QualityAuditStats, grantHashes [][32]byte) (QualityAuditEvidencePack, error) {
	if stats.WindowSeq == 0 || quote.Verify(market.VerifyOptions{
		Epoch: quote.Quote.Epoch, Record: &record, NowFn: func() time.Time { return stats.GeneratedAt },
	}) != nil {
		return QualityAuditEvidencePack{}, errPack
	}
	p := QualityAuditEvidencePack{
		Format: QualityAuditFormat, GeneratedAt: stats.GeneratedAt.Unix(), Epoch: quote.Quote.Epoch, WindowSeq: stats.WindowSeq,
		NodePubHex: hex.EncodeToString(record.NodePub[:]), OperatorAddr: record.Operator.Hex(), Tier: Tier(record.Tier),
		CurrentStatus: stats.Snapshot.Status, ReputationScore: stats.Snapshot.Score, WindowVerdicts: slices.Clone(stats.Verdicts),
		ActiveQuoteHash: hex.EncodeToString(record.QuoteHash[:]), MeterStatsSummary: stats.Meter,
	}
	for _, hash := range grantHashes {
		p.RecentGrantHashes = append(p.RecentGrantHashes, hex.EncodeToString(hash[:]))
	}
	d, err := p.digest()
	if err != nil {
		return QualityAuditEvidencePack{}, err
	}
	p.constructedDigest = &d
	return p, nil
}

func publicHex(s string, n int) bool {
	if len(s) != 2*n || s != strings.ToLower(s) || strings.Trim(s, "0") == "" {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// digest commits to ordered sequences, fixed-width big-endian integers,
// IEEE-754 values and length-delimited UTF-8, independently of JSON.
func (p QualityAuditEvidencePack) digest() ([32]byte, error) {
	var out [32]byte
	m := p.MeterStatsSummary
	if p.Format != QualityAuditFormat || p.GeneratedAt <= 0 || p.Epoch == 0 ||
		!publicHex(p.NodePubHex, 32) || !strings.HasPrefix(p.OperatorAddr, "0x") ||
		!publicHex(p.OperatorAddr[2:], 20) || !p.Tier.Valid() ||
		(p.CurrentStatus != Normal && p.CurrentStatus != Watch && p.CurrentStatus != Restricted) ||
		!finite(p.ReputationScore) || p.ReputationScore < 0 || p.ReputationScore > 100 ||
		!publicHex(p.ActiveQuoteHash, 32) || m.Confirmed > m.Expected || m.Refused > m.Expected-m.Confirmed {
		return out, errPack
	}
	h := sha256.New()
	h.Write([]byte("dvpn-sim/quality-audit/pack-hash/v1\x00"))
	put := func(n uint64) { h.Write(binary.BigEndian.AppendUint64(nil, n)) }
	str := func(s string) { put(uint64(len(s))); h.Write([]byte(s)) }
	str(p.Format)
	put(uint64(p.GeneratedAt))
	put(p.Epoch)
	str(p.NodePubHex)
	str(p.OperatorAddr)
	str(string(p.Tier))
	str(string(p.CurrentStatus))
	put(math.Float64bits(p.ReputationScore))
	put(uint64(len(p.WindowVerdicts)))
	for _, v := range p.WindowVerdicts {
		if v.Samples < v.Auditable || v.Auditable < v.Failures || v.Failures < 0 ||
			!fraction(v.FailureRate) || !fraction(v.Baseline) || !fraction(v.LowerBound) ||
			!fraction(v.UpperBound) || v.LowerBound > v.UpperBound || v.Anomaly != (v.Reason == reasonAnomaly) {
			return out, errPack
		}
		switch v.Reason {
		case reasonAnomaly, reasonNormal, reasonInsufficient:
		default:
			return out, errPack
		}
		put(uint64(v.Samples))
		put(uint64(v.Auditable))
		put(uint64(v.Failures))
		put(math.Float64bits(v.FailureRate))
		put(math.Float64bits(v.Baseline))
		put(math.Float64bits(v.LowerBound))
		put(math.Float64bits(v.UpperBound))
		if v.Anomaly {
			put(1)
		} else {
			put(0)
		}
		str(v.Reason)
	}
	str(p.ActiveQuoteHash)
	put(uint64(len(p.RecentGrantHashes)))
	for _, hash := range p.RecentGrantHashes {
		if !publicHex(hash, 32) {
			return out, errPack
		}
		str(hash)
	}
	put(m.Expected)
	put(m.Confirmed)
	put(m.Refused)
	put(m.WireBytes)
	// Preserve the legacy checksum for packs without an explicit sequence.
	if p.WindowSeq != 0 {
		put(p.WindowSeq)
	}
	h.Sum(out[:0])
	return out, nil
}

// Seal with nil for a checksum only. A trusted key is required for any
// signed pack, and a verifier providing a key never accepts a stripped signature.
func (p *QualityAuditEvidencePack) Seal(key ed25519.PrivateKey) error {
	d, err := p.digest()
	if err != nil || (p.constructedDigest != nil && *p.constructedDigest != d) || (key != nil && len(key) != ed25519.PrivateKeySize) {
		return errPack
	}
	// A seed has the same width as a public commitment. Reject accidental
	// substitution of the signing seed, even when it is valid hexadecimal.
	if key != nil {
		seed := hex.EncodeToString(key.Seed())
		if p.NodePubHex == seed || p.ActiveQuoteHash == seed || slices.Contains(p.RecentGrantHashes, seed) {
			return errPack
		}
	}
	p.PackHash = hex.EncodeToString(d[:])
	p.AuditorSig = nil
	p.sealedBy = nil
	if key != nil {
		p.AuditorSig = ed25519.Sign(key, d[:])
		p.sealedBy = key.Public().(ed25519.PublicKey)
	}
	return nil
}

func (p QualityAuditEvidencePack) Verify(key ed25519.PublicKey) error {
	d, err := p.digest()
	if err != nil || p.PackHash != hex.EncodeToString(d[:]) {
		return errPack
	}
	if key == nil && len(p.AuditorSig) == 0 {
		return nil
	}
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, d[:], p.AuditorSig) {
		return errPack
	}
	return nil
}

// MarshalVerified is the publication boundary for signed packs. Always
// provide an independently trusted auditor key, including after decoding.
func (p QualityAuditEvidencePack) MarshalVerified(auditorPub ed25519.PublicKey) ([]byte, error) {
	if len(auditorPub) != ed25519.PublicKeySize || p.Verify(auditorPub) != nil {
		return nil, errPack
	}
	type wire QualityAuditEvidencePack
	return json.Marshal(wire(p))
}

// MarshalJSON supports checksums and locally signed values. A decoded
// signature has no local key and must go through MarshalVerified.
func (p QualityAuditEvidencePack) MarshalJSON() ([]byte, error) {
	if len(p.AuditorSig) != 0 || p.sealedBy != nil {
		return p.MarshalVerified(p.sealedBy)
	}
	if err := p.Verify(nil); err != nil {
		return nil, err
	}
	type wire QualityAuditEvidencePack
	return json.Marshal(wire(p))
}

type governanceCursor struct {
	gate       chan struct{}
	epoch, seq uint64
	generated  int64
	hash       [32]byte
}

// GovernanceSyncer serializes administration per relay without holding a
// mutex across backend calls. Share one instance for a market's lifetime.
// Ordering is process-local, not durable or a cross-administrator CAS.
type GovernanceSyncer struct {
	cursors sync.Map // node pub -> *governanceCursor
}

var defaultGovernance sync.Map // trusted auditor pub -> *GovernanceSyncer

// SyncMarket retains a process-local stream per trusted auditor for legacy
// callers. Use a dedicated GovernanceSyncer across auditor rotations.
func (p QualityAuditEvidencePack) SyncMarket(ctx context.Context, backend market.MarketBackend, auditor ed25519.PublicKey) error {
	if len(auditor) != ed25519.PublicKeySize {
		return errPack
	}
	stream, _ := defaultGovernance.LoadOrStore([32]byte(auditor), new(GovernanceSyncer))
	return stream.(*GovernanceSyncer).SyncMarket(ctx, backend, auditor, p)
}

func (s *GovernanceSyncer) SyncMarket(ctx context.Context, backend market.MarketBackend, auditor ed25519.PublicKey, p QualityAuditEvidencePack) error {
	if backend == nil || auditor == nil || p.Verify(auditor) != nil {
		return errPack
	}
	nodeBytes, _ := hex.DecodeString(p.NodePubHex)
	hashBytes, _ := hex.DecodeString(p.PackHash)
	node, hash := [32]byte(nodeBytes), [32]byte(hashBytes)
	entry, _ := s.cursors.LoadOrStore(node, &governanceCursor{gate: make(chan struct{}, 1)})
	last := entry.(*governanceCursor)
	select {
	case last.gate <- struct{}{}:
		defer func() { <-last.gate }()
	case <-ctx.Done():
		return ctx.Err()
	}
	duplicate := last.epoch != 0 && hash == last.hash
	if !duplicate && (p.Epoch < last.epoch || p.Epoch == last.epoch &&
		(p.GeneratedAt < last.generated || p.WindowSeq < last.seq ||
			p.WindowSeq == last.seq && (last.seq != 0 || p.GeneratedAt == last.generated))) {
		return errors.New("reputation: stale or conflicting governance evidence")
	}
	record, err := backend.GetRelay(ctx, node)
	if err != nil {
		return err
	}
	if record.NodePub != node || record.Operator.Hex() != p.OperatorAddr ||
		record.Tier != string(p.Tier) || hex.EncodeToString(record.QuoteHash[:]) != p.ActiveQuoteHash ||
		record.Status < market.StatusNormal || record.Status > market.StatusRestricted {
		return errPack
	}
	if duplicate {
		return nil
	}
	status := map[Status]market.RelayStatus{Normal: market.StatusNormal, Watch: market.StatusWatch, Restricted: market.StatusRestricted}
	if err := backend.SetRelayStatus(ctx, node, status[p.CurrentStatus], hash); err != nil {
		return err
	}
	last.epoch, last.seq, last.generated, last.hash = p.Epoch, p.WindowSeq, p.GeneratedAt, hash
	return nil
}
