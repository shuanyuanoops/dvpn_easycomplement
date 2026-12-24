package market

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"time"

	"dvpn-sim/internal/escrow"
)

const ServiceQuoteFormat = "dvpn-sim/service-quote/v1"
const quoteDomain = "dvpn-sim/market/service-quote/v1"

type ServiceQuote struct {
	Format        string `json:"format"`
	Epoch         uint64 `json:"epoch"`
	NodePub       []byte `json:"node_pub"`
	OperatorAddr  string `json:"operator_addr"`
	Tier          string `json:"tier"`
	PricePerByte  uint64 `json:"price_per_byte"`
	MinGrantBytes uint64 `json:"min_grant_bytes"`
	MaxBytes      uint64 `json:"max_bytes"`
	MaxPaths      int    `json:"max_paths"`
	ValidFrom     int64  `json:"valid_from"`
	ValidUntil    int64  `json:"valid_until"`
	Nonce         uint64 `json:"nonce"`
}

type SignedServiceQuote struct {
	Quote     ServiceQuote `json:"quote"`
	QuoteHash string       `json:"quote_hash"`
	Signature []byte       `json:"signature"`
}

// Digest follows RelayDirectory v1 framing. All strings and byte strings have
// uint32 length prefixes. MaxPaths is uint32 and other numbers use 64 bits.
func (q ServiceQuote) Digest() ([32]byte, error) {
	_, canonical, err := escrow.ParseCanonicalEVMAddress(q.OperatorAddr)
	if err != nil || canonical != q.OperatorAddr || q.Format != ServiceQuoteFormat || q.Epoch == 0 ||
		len(q.NodePub) != 32 || [32]byte(q.NodePub) == ([32]byte{}) || tierIndex(q.Tier) < 0 ||
		q.PricePerByte == 0 || q.MinGrantBytes == 0 || q.MinGrantBytes > q.MaxBytes ||
		q.MaxPaths <= 0 || uint64(q.MaxPaths) > math.MaxUint32 ||
		q.ValidFrom <= 0 || q.ValidUntil <= q.ValidFrom || q.Nonce == 0 {
		return [32]byte{}, errors.New("market: malformed service quote")
	}
	data := make([]byte, 0, 256)
	lp := func(v []byte) {
		data = binary.BigEndian.AppendUint32(data, uint32(len(v)))
		data = append(data, v...)
	}
	u64 := func(v uint64) { data = binary.BigEndian.AppendUint64(data, v) }
	lp([]byte(quoteDomain))
	lp([]byte(q.Format))
	u64(q.Epoch)
	lp(q.NodePub)
	lp([]byte(q.OperatorAddr))
	lp([]byte(q.Tier))
	u64(q.PricePerByte)
	u64(q.MinGrantBytes)
	u64(q.MaxBytes)
	data = binary.BigEndian.AppendUint32(data, uint32(q.MaxPaths))
	u64(uint64(q.ValidFrom))
	u64(uint64(q.ValidUntil))
	u64(q.Nonce)
	return sha256.Sum256(data), nil
}

func SignServiceQuote(q ServiceQuote, key ed25519.PrivateKey) (SignedServiceQuote, error) {
	hash, err := q.Digest()
	if err != nil {
		return SignedServiceQuote{}, err
	}
	if len(key) != ed25519.PrivateKeySize || !bytes.Equal(key[ed25519.SeedSize:], q.NodePub) {
		return SignedServiceQuote{}, errors.New("market: signer does not match relay")
	}
	q.NodePub = bytes.Clone(q.NodePub)
	return SignedServiceQuote{q, hex.EncodeToString(hash[:]), ed25519.Sign(key, hash[:])}, nil
}

type VerifyOptions struct {
	Epoch  uint64 // expected epoch, mandatory
	NowFn  func() time.Time
	Bands  TierBands
	Record *RelayRecord // if present, require the current on-chain commitment
}

func (s SignedServiceQuote) Verify(v VerifyOptions) error {
	q := s.Quote
	h, err := q.Digest()
	if err != nil {
		return err
	}
	now := clock(v.NowFn)().Unix()
	if q.Epoch != v.Epoch || now < q.ValidFrom || now > q.ValidUntil {
		return errors.New("market: quote outside epoch or validity window")
	}
	b, err := v.Bands.band(q.Tier)
	if err != nil || q.PricePerByte < b.MinPrice || q.PricePerByte > b.MaxPrice {
		return errors.New("market: price outside tier")
	}
	if s.QuoteHash != hex.EncodeToString(h[:]) || !ed25519.Verify(q.NodePub, h[:], s.Signature) {
		return errors.New("market: invalid signed digest")
	}
	if r := v.Record; r != nil {
		if r.validate() != nil || r.Status == StatusDeregistered || !q.matches(*r) ||
			r.QuoteHash != h || r.QuoteNonce != q.Nonce || r.PricePerByte != q.PricePerByte ||
			r.MaxPaths != uint64(q.MaxPaths) || r.MaxBytes != q.MaxBytes || r.QuoteValidUntil != uint64(q.ValidUntil) {
			return errors.New("market: quote does not match current relay anchor")
		}
	}
	return nil
}

func (q ServiceQuote) matches(r RelayRecord) bool {
	return bytes.Equal(q.NodePub, r.NodePub[:]) && q.OperatorAddr == r.Operator.Hex() && q.Tier == r.Tier
}

// The submission path compares against the previous nonce. Consumers instead
// verify equality against the newly committed record.
func (s SignedServiceQuote) next(r RelayRecord, actor escrow.EVMAddress, now time.Time, bands TierBands) (RelayRecord, error) {
	q := s.Quote
	if err := s.Verify(VerifyOptions{Epoch: q.Epoch, NowFn: func() time.Time { return now }, Bands: bands}); err != nil {
		return r, err
	}
	if r.Operator != actor || !q.matches(r) || r.Status == StatusDeregistered || q.Nonce <= r.QuoteNonce || now.Unix() >= q.ValidUntil {
		return r, errors.New("market: unauthorized or stale quote")
	}
	r.QuoteHash, _ = q.Digest()
	r.QuoteNonce, r.QuoteValidUntil = q.Nonce, uint64(q.ValidUntil)
	r.PricePerByte, r.MaxPaths, r.MaxBytes = q.PricePerByte, uint64(q.MaxPaths), q.MaxBytes
	return r, nil
}
