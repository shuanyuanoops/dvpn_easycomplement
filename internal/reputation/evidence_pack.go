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
}

var errPack = errors.New("reputation: invalid quality audit pack")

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
	h.Sum(out[:0])
	return out, nil
}

// Seal with nil for a checksum only. A trusted key is required for any
// signed pack, and a verifier providing a key never accepts a stripped signature.
func (p *QualityAuditEvidencePack) Seal(key ed25519.PrivateKey) error {
	d, err := p.digest()
	if err != nil || (key != nil && len(key) != ed25519.PrivateKeySize) {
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
	if key != nil {
		p.AuditorSig = ed25519.Sign(key, d[:])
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

// Validate even for direct json.Marshal calls on untrusted or modified values.
func (p QualityAuditEvidencePack) MarshalJSON() ([]byte, error) {
	d, err := p.digest()
	if err != nil || p.PackHash != hex.EncodeToString(d[:]) ||
		(len(p.AuditorSig) != 0 && len(p.AuditorSig) != ed25519.SignatureSize) {
		return nil, errPack
	}
	type wire QualityAuditEvidencePack
	return json.Marshal(wire(p))
}

// SyncMarket is an explicit admin action on the latest accepted window.
// The admin owns freshness and sequencing. Refresh the directory after a
// change. Never publish an unsigned pack or use the score as a payment input.
func (p QualityAuditEvidencePack) SyncMarket(ctx context.Context, backend market.MarketBackend, auditor ed25519.PublicKey) error {
	if backend == nil || auditor == nil || p.Verify(auditor) != nil {
		return errPack
	}
	node, _ := hex.DecodeString(p.NodePubHex)
	hash, _ := hex.DecodeString(p.PackHash)
	record, err := backend.GetRelay(ctx, [32]byte(node))
	if err != nil {
		return err
	}
	if record.NodePub != [32]byte(node) || record.Operator.Hex() != p.OperatorAddr ||
		record.Tier != string(p.Tier) || hex.EncodeToString(record.QuoteHash[:]) != p.ActiveQuoteHash ||
		record.Status < market.StatusNormal || record.Status > market.StatusRestricted {
		return errPack
	}
	status := map[Status]market.RelayStatus{Normal: market.StatusNormal, Watch: market.StatusWatch, Restricted: market.StatusRestricted}
	return backend.SetRelayStatus(ctx, record.NodePub, status[p.CurrentStatus], [32]byte(hash))
}
