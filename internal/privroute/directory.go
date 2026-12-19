package privroute

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"sort"
	"strings"
	"time"

	"dvpn-sim/internal/threshold"
	"dvpn-sim/internal/torpath"

	"go.dedis.ch/kyber/v4/group/edwards25519"
)

const (
	// RelayDirectoryFormat identifies a committee-signed per-epoch relay directory.
	RelayDirectoryFormat = "dvpn-sim/relay-directory/v1"

	// DHTLatestDirectoryKey is the DHT key for the current signed relay directory.
	DHTLatestDirectoryKey = "dir:latest"

	directoryDigestDomain = "dvpn-sim/privroute/relay-directory-digest/v1"
)

// DHTDirectoryKey returns the versioned DHT key for an epoch's relay directory.
func DHTDirectoryKey(epoch uint64) string {
	return fmt.Sprintf("dir:epoch:%d", epoch)
}

// RelayDescriptor is one authenticated relay entry inside a RelayDirectory.
// It carries public routing metadata and keys; no client assignment appears here.
type RelayDescriptor struct {
	Pub        []byte `json:"pub"`
	ReceiptPub []byte `json:"receipt_pub,omitempty"`
	Addr       string `json:"addr"`
	Gateway    string `json:"gateway,omitempty"`
	AS         string `json:"as"`
	OperatorID string `json:"operator_id,omitempty"`
	Tier       string `json:"tier,omitempty"`
	Stake      uint64 `json:"stake"`
	MaxPaths   int    `json:"max_paths"`
	MaxBytes   uint64 `json:"max_bytes,omitempty"`
	Price      uint64 `json:"price,omitempty"`
	Status     string `json:"status"`
}

// Validate checks structural and admission invariants of a single descriptor.
func (r RelayDescriptor) Validate() error {
	if len(r.Pub) != threshold.PublicKeyLen {
		return fmt.Errorf("privroute: relay pub must be %d bytes, got %d", threshold.PublicKeyLen, len(r.Pub))
	}
	if len(r.ReceiptPub) != 0 && len(r.ReceiptPub) != 32 {
		return fmt.Errorf("privroute: relay receipt_pub must be 32 bytes, got %d", len(r.ReceiptPub))
	}
	if strings.TrimSpace(r.Addr) == "" {
		return errors.New("privroute: relay addr is empty")
	}
	if strings.TrimSpace(r.AS) == "" {
		return errors.New("privroute: relay AS is empty")
	}
	if r.Tier != "" && torpath.TierRank(r.Tier) < 0 {
		return fmt.Errorf("privroute: unknown relay tier %q", r.Tier)
	}
	if !torpath.AdmitsNewSession(r.Status) {
		return fmt.Errorf("privroute: relay %x has non-admissible status %q", r.Pub, r.Status)
	}
	if r.MaxPaths <= 0 && r.MaxBytes == 0 {
		return fmt.Errorf("privroute: relay %x advertises no capacity", r.Pub)
	}
	return nil
}

// RelayInfo converts a verified directory descriptor into torpath's selection type.
func (r RelayDescriptor) RelayInfo() torpath.RelayInfo {
	return torpath.RelayInfo{
		Pub:        append([]byte(nil), r.Pub...),
		AS:         r.AS,
		Online:     true,
		Stake:      r.Stake,
		Tier:       r.Tier,
		OperatorID: r.OperatorID,
		MaxPaths:   r.MaxPaths,
		MaxBytes:   r.MaxBytes,
		Price:      r.Price,
	}
}

// RelayDirectory is a versioned, expiring, committee-signed directory of
// eligible relays for one epoch. It replaces unsigned DHT meta:<pub> records
// and unauthenticated matrix.json relay listings.
type RelayDirectory struct {
	Format    string                  `json:"format"`
	Epoch     uint64                  `json:"epoch"`
	DKGHash   string                  `json:"dkg_hash"`
	IssuedAt  int64                   `json:"issued_at"`
	ExpiresAt int64                   `json:"expires_at"`
	Relays    []RelayDescriptor       `json:"relays"`
	Signature *threshold.CommitteeSig `json:"signature,omitempty"`
}

// Canonicalize sorts Relays deterministically by Pub and normalizes Status/Format.
func (d *RelayDirectory) Canonicalize() {
	if d == nil {
		return
	}
	if d.Format == "" {
		d.Format = RelayDirectoryFormat
	}
	d.DKGHash = strings.ToLower(strings.TrimSpace(d.DKGHash))
	for i := range d.Relays {
		if strings.TrimSpace(d.Relays[i].Status) == "" {
			d.Relays[i].Status = torpath.StatusNormal
		} else {
			d.Relays[i].Status = strings.ToUpper(strings.TrimSpace(d.Relays[i].Status))
		}
	}
	sort.Slice(d.Relays, func(i, j int) bool {
		return bytes.Compare(d.Relays[i].Pub, d.Relays[j].Pub) < 0
	})
}

// ValidateUnsigned checks directory structure and relay admission rules without
// checking the committee signature or clock freshness.
func (d *RelayDirectory) ValidateUnsigned() error {
	if d == nil {
		return errors.New("privroute: nil relay directory")
	}
	if d.Format != RelayDirectoryFormat {
		return fmt.Errorf("privroute: unsupported relay directory format %q", d.Format)
	}
	if d.Epoch == 0 {
		return errors.New("privroute: relay directory epoch must be positive")
	}
	if _, err := hex.DecodeString(strings.TrimSpace(d.DKGHash)); err != nil || len(strings.TrimSpace(d.DKGHash)) != sha256.Size*2 {
		return errors.New("privroute: relay directory dkg_hash must be 32-byte hex")
	}
	if d.IssuedAt <= 0 || d.ExpiresAt <= d.IssuedAt {
		return fmt.Errorf("privroute: invalid directory validity window [%d, %d]", d.IssuedAt, d.ExpiresAt)
	}
	if len(d.Relays) < 3 {
		return fmt.Errorf("privroute: relay directory has %d relays, need at least 3", len(d.Relays))
	}
	seenPub := make(map[string]bool, len(d.Relays))
	for i, r := range d.Relays {
		if err := r.Validate(); err != nil {
			return fmt.Errorf("relay[%d]: %w", i, err)
		}
		key := string(r.Pub)
		if seenPub[key] {
			return fmt.Errorf("privroute: duplicate relay pub %x in directory", r.Pub)
		}
		seenPub[key] = true
		if i > 0 && bytes.Compare(d.Relays[i-1].Pub, r.Pub) >= 0 {
			return errors.New("privroute: relay directory relays must be sorted by pub")
		}
	}
	return nil
}

// Digest returns the canonical 32-byte SHA-256 digest signed by the AS committee.
func (d *RelayDirectory) Digest() ([]byte, error) {
	if err := d.ValidateUnsigned(); err != nil {
		return nil, err
	}
	h := sha256.New()
	writeLP(h, []byte(directoryDigestDomain))
	writeLP(h, []byte(d.Format))
	writeU64(h, d.Epoch)
	writeLP(h, []byte(strings.ToLower(strings.TrimSpace(d.DKGHash))))
	writeI64(h, d.IssuedAt)
	writeI64(h, d.ExpiresAt)
	writeU32(h, uint32(len(d.Relays)))
	for _, r := range d.Relays {
		writeLP(h, r.Pub)
		writeLP(h, r.ReceiptPub)
		writeLP(h, []byte(r.Addr))
		writeLP(h, []byte(r.Gateway))
		writeLP(h, []byte(r.AS))
		writeLP(h, []byte(r.OperatorID))
		writeLP(h, []byte(r.Tier))
		writeU64(h, r.Stake)
		writeU32(h, uint32(r.MaxPaths))
		writeU64(h, r.MaxBytes)
		writeU64(h, r.Price)
		writeLP(h, []byte(r.Status))
	}
	return h.Sum(nil), nil
}

// Verify checks structure, DKG binding, clock freshness (when !now.IsZero()),
// and the 2-of-3 AS committee signature.
func (d *RelayDirectory) Verify(suite *edwards25519.SuiteEd25519, pubDKG *threshold.PublicDKG, now time.Time) error {
	if pubDKG == nil {
		return errors.New("privroute: nil public DKG")
	}
	digest, err := d.Digest()
	if err != nil {
		return err
	}
	wantHash, err := pubDKG.HashHex()
	if err != nil {
		return err
	}
	if !strings.EqualFold(d.DKGHash, wantHash) {
		return fmt.Errorf("privroute: directory dkg_hash %q does not match DKG %q", d.DKGHash, wantHash)
	}
	if !now.IsZero() {
		ts := now.Unix()
		if ts < d.IssuedAt || ts > d.ExpiresAt {
			return fmt.Errorf("privroute: relay directory epoch=%d is not valid at %d (window [%d,%d])",
				d.Epoch, ts, d.IssuedAt, d.ExpiresAt)
		}
	}
	if err := d.Signature.Verify(suite, pubDKG, threshold.CommitteeDomainDirectory, digest); err != nil {
		return fmt.Errorf("privroute: directory signature: %w", err)
	}
	return nil
}

// Lookup finds a relay descriptor by its 32-byte X25519 public key.
func (d *RelayDirectory) Lookup(pub []byte) (RelayDescriptor, bool) {
	if d == nil {
		return RelayDescriptor{}, false
	}
	for _, r := range d.Relays {
		if bytes.Equal(r.Pub, pub) {
			return r, true
		}
	}
	return RelayDescriptor{}, false
}

// RelayInfos returns torpath.RelayInfo entries for all relays in the directory.
func (d *RelayDirectory) RelayInfos() []torpath.RelayInfo {
	if d == nil {
		return nil
	}
	out := make([]torpath.RelayInfo, 0, len(d.Relays))
	for _, r := range d.Relays {
		out = append(out, r.RelayInfo())
	}
	return out
}

func writeLP(h hash.Hash, b []byte) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(b)))
	_, _ = h.Write(n[:])
	_, _ = h.Write(b)
}

func writeU32(h hash.Hash, v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	_, _ = h.Write(b[:])
}

func writeU64(h hash.Hash, v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	_, _ = h.Write(b[:])
}

func writeI64(h hash.Hash, v int64) {
	writeU64(h, uint64(v))
}
