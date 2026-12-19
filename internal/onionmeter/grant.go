package onionmeter

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// LinkGrantFormat identifies a Stage A/B/C/D per-link economic authorization Grant.
	LinkGrantFormat = "dvpn-sim/p4-link-grant/v2"

	// ByteUnitOnionCellWire is the single frozen metering byte unit shared by
	// Grant, SenderMeter, ReceiverMeter, LinkReceipt, and Settlement:
	// exact wire byte length of authenticated CmdData Onion Cells exchanged on
	// an adjacent link (NOT TCP payload, NOT outer IP/UDP headers).
	ByteUnitOnionCellWire = "onion_cell_wire_bytes"

	// DefaultPricePerByte is the default locked Grant price per confirmed byte.
	DefaultPricePerByte uint64 = 1

	// DefaultGrantTTL is the default economic Grant validity window.
	DefaultGrantTTL = 10 * time.Minute

	linkIDDomain         = "dvpn-sim/p4/link-id/v2"
	grantDigestDomain    = "dvpn-sim/p4/link-grant-digest/v2"
	grantEscrowSigDomain = "dvpn-sim/p4/grant-escrow-attestation/v3"
	grantBinaryVersionV2 = byte(2)
	grantBinaryVersionV3 = byte(3)
	GrantBinarySizeV2    = 1 + 16 + 8 + 16 + 1 + 8 + 8 + 8 + 8 + 32 + 32 + 32 + 64 // 234 bytes (unbacked local)
	GrantBinarySizeV3    = GrantBinarySizeV2 + 32 + 8 + 32 + 64                    // 370 bytes (Escrow-backed)
)

var (
	// ErrGrantNotEscrowBacked is returned when an Escrow-enforcing relay or
	// settlement verifier receives a local Grant without valid Escrow backing.
	ErrGrantNotEscrowBacked = errors.New("onionmeter: grant is not Escrow-backed")
)

// ComputeLinkID computes the canonical, domain-separated, hop-local LinkID
// scoped to (epoch, circID, direction, nodePub, peerPub). Because circID is a
// fresh 128-bit random hop-local identifier, LinkID is stable within the link
// yet unlinkable across hops and non-enumerable.
func ComputeLinkID(epoch uint64, circID, direction string, nodePub, peerPub []byte) (string, error) {
	if epoch == 0 {
		return "", errors.New("onionmeter: link_id epoch must be positive")
	}
	cidRaw, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(circID)))
	if err != nil || len(cidRaw) != 16 {
		return "", errors.New("onionmeter: link_id circ_id must be 16-byte hex")
	}
	if direction != DirectionForward && direction != DirectionReverse {
		return "", fmt.Errorf("onionmeter: invalid direction %q", direction)
	}
	if len(nodePub) != ed25519.PublicKeySize || len(peerPub) != ed25519.PublicKeySize {
		return "", errors.New("onionmeter: node_pub and peer_pub must be 32-byte Ed25519 keys")
	}
	h := sha256.New()
	writeLP(h, []byte(linkIDDomain))
	writeU64(h, epoch)
	writeLP(h, cidRaw)
	writeLP(h, []byte(direction))
	writeLP(h, nodePub)
	writeLP(h, peerPub)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// LinkGrant is an explicit, signed economic authorization scoped to a single
// directed adjacent link: (NodePub -> PeerPub) on (Epoch, CircID, LinkID, Direction).
//
// Separation of concerns:
//   - HopTicket authorizes routing/circuit participation (NOT economic budget).
//   - LinkGrant is the sole authoritative source for MaxBytes, PricePerByte,
//     ByteUnit, and ExpiresAt across SenderMeter, ReceiverMeter, LinkReceipt,
//     and Settlement.
//   - When Scheme A Escrow funding is active, Escrow signs (GrantHash,
//     VoucherNullifier, FundedAmount, EscrowPub) in EscrowSig after verifying
//     and burning the client's blind voucher and locking FundedAmount in custody.
type LinkGrant struct {
	Format       string `json:"format"`
	GrantID      string `json:"grant_id"` // 16-byte random hex nonce
	Epoch        uint64 `json:"epoch"`
	CircID       string `json:"circ_id"`        // 16-byte lowercase hex hop-local circuit ID
	LinkID       string `json:"link_id"`        // canonical SHA-256 hex scoped link ID
	Direction    string `json:"direction"`      // FORWARD or REVERSE
	NodePub      []byte `json:"node_pub"`       // forwarding service provider (receipt SenderPub / payee)
	PeerPub      []byte `json:"peer_pub"`       // adjacent confirming peer (receipt ReceiverPub)
	ByteUnit     string `json:"byte_unit"`      // frozen ByteUnitOnionCellWire
	MaxBytes     uint64 `json:"max_bytes"`      // authoritative cumulative economic cap
	PricePerByte uint64 `json:"price_per_byte"` // locked settlement price per confirmed byte
	IssuedAt     int64  `json:"issued_at"`      // Unix seconds
	ExpiresAt    int64  `json:"expires_at"`     // Unix seconds (> IssuedAt)
	GrantHash    string `json:"grant_hash"`     // canonical SHA-256 hex digest of immutable grant fields
	IssuerPub    []byte `json:"issuer_pub"`     // Ed25519 public key of Grant issuer
	IssuerSig    []byte `json:"issuer_sig"`     // Ed25519 signature by IssuerPub over raw GrantHash bytes

	// Scheme A Escrow backing attestation (all 4 fields set iff Escrow-backed).
	VoucherNullifier string `json:"voucher_nullifier,omitempty"` // 32-byte lowercase hex burned blind-voucher nullifier
	FundedAmount     uint64 `json:"funded_amount,omitempty"`     // funds locked in Escrow (>= MaxBytes * PricePerByte)
	EscrowPub        []byte `json:"escrow_pub,omitempty"`        // 32-byte Ed25519 public key of Escrow
	EscrowSig        []byte `json:"escrow_sig,omitempty"`        // 64-byte Ed25519 attestation by EscrowPub
}

// NewLinkGrant constructs and signs a new LinkGrant for a directed link.
func NewLinkGrant(
	epoch uint64,
	circID, direction string,
	nodePub, peerPub ed25519.PublicKey,
	maxBytes, pricePerByte uint64,
	issuedAt, expiresAt time.Time,
	issuerPriv ed25519.PrivateKey,
) (*LinkGrant, error) {
	if len(issuerPriv) != ed25519.PrivateKeySize {
		return nil, errors.New("onionmeter: invalid grant issuer Ed25519 private key")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	cidNorm := strings.ToLower(strings.TrimSpace(circID))
	linkID, err := ComputeLinkID(epoch, cidNorm, direction, nodePub, peerPub)
	if err != nil {
		return nil, err
	}
	if maxBytes == 0 {
		maxBytes = DefaultMaxBytes
	}
	if pricePerByte == 0 {
		pricePerByte = DefaultPricePerByte
	}
	g := &LinkGrant{
		Format:       LinkGrantFormat,
		GrantID:      hex.EncodeToString(nonce[:]),
		Epoch:        epoch,
		CircID:       cidNorm,
		LinkID:       linkID,
		Direction:    direction,
		NodePub:      append([]byte(nil), nodePub...),
		PeerPub:      append([]byte(nil), peerPub...),
		ByteUnit:     ByteUnitOnionCellWire,
		MaxBytes:     maxBytes,
		PricePerByte: pricePerByte,
		IssuedAt:     issuedAt.UTC().Unix(),
		ExpiresAt:    expiresAt.UTC().Unix(),
		IssuerPub:    append([]byte(nil), issuerPriv.Public().(ed25519.PublicKey)...),
	}
	d, err := g.Digest()
	if err != nil {
		return nil, err
	}
	g.GrantHash = hex.EncodeToString(d)
	g.IssuerSig = ed25519.Sign(issuerPriv, d)
	return g, nil
}

// hasAnyEscrowField reports whether any Scheme A Escrow field is populated.
func (g *LinkGrant) hasAnyEscrowField() bool {
	return g != nil && (strings.TrimSpace(g.VoucherNullifier) != "" ||
		g.FundedAmount != 0 || len(g.EscrowPub) > 0 || len(g.EscrowSig) > 0)
}

// IsEscrowBacked reports whether g carries a complete Scheme A Escrow backing attestation.
func (g *LinkGrant) IsEscrowBacked() bool {
	return g != nil &&
		strings.TrimSpace(g.VoucherNullifier) != "" &&
		g.FundedAmount > 0 &&
		len(g.EscrowPub) == ed25519.PublicKeySize &&
		len(g.EscrowSig) == ed25519.SignatureSize
}

func (g *LinkGrant) escrowDigest() ([]byte, error) {
	ghRaw, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(g.GrantHash)))
	if err != nil || len(ghRaw) != 32 {
		return nil, errors.New("onionmeter: invalid grant_hash for escrow attestation")
	}
	nullRaw, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(g.VoucherNullifier)))
	if err != nil || len(nullRaw) != 32 {
		return nil, errors.New("onionmeter: voucher_nullifier must be 32-byte hex")
	}
	if len(g.EscrowPub) != ed25519.PublicKeySize {
		return nil, errors.New("onionmeter: escrow_pub must be 32-byte Ed25519 key")
	}
	h := sha256.New()
	writeLP(h, []byte(grantEscrowSigDomain))
	writeLP(h, ghRaw)
	writeLP(h, nullRaw)
	writeU64(h, g.FundedAmount)
	writeLP(h, g.EscrowPub)
	return h.Sum(nil), nil
}

// AttachEscrowBacking signs and attaches the Escrow custody attestation proving
// that VoucherNullifier was burned and FundedAmount >= MaxBytes*PricePerByte
// was locked in Escrow exclusively for this GrantHash.
func (g *LinkGrant) AttachEscrowBacking(voucherNullifier string, fundedAmount uint64, escrowPriv ed25519.PrivateKey) error {
	if err := g.VerifyBaseSignature(); err != nil {
		return err
	}
	if len(escrowPriv) != ed25519.PrivateKeySize {
		return errors.New("onionmeter: invalid escrow Ed25519 private key")
	}
	maxCost, err := safeMulU64(g.MaxBytes, g.PricePerByte)
	if err != nil {
		return err
	}
	if fundedAmount < maxCost {
		return fmt.Errorf("onionmeter: escrow funded_amount %d < max_cost %d (%d * %d)",
			fundedAmount, maxCost, g.MaxBytes, g.PricePerByte)
	}
	g.VoucherNullifier = strings.ToLower(strings.TrimSpace(voucherNullifier))
	g.FundedAmount = fundedAmount
	g.EscrowPub = append([]byte(nil), escrowPriv.Public().(ed25519.PublicKey)...)
	ed, err := g.escrowDigest()
	if err != nil {
		return err
	}
	g.EscrowSig = ed25519.Sign(escrowPriv, ed)
	return nil
}

// VerifyEscrowBacking verifies that g is backed by Escrow custody funds
// covering MaxBytes*PricePerByte and carries a valid EscrowSig (optionally
// pinned to expectedEscrowPub).
func (g *LinkGrant) VerifyEscrowBacking(expectedEscrowPub ed25519.PublicKey) error {
	if !g.IsEscrowBacked() {
		return ErrGrantNotEscrowBacked
	}
	if len(expectedEscrowPub) > 0 && !bytes.Equal(g.EscrowPub, expectedEscrowPub) {
		return fmt.Errorf("%w: escrow_pub mismatch", ErrGrantNotEscrowBacked)
	}
	maxCost, err := safeMulU64(g.MaxBytes, g.PricePerByte)
	if err != nil {
		return err
	}
	if g.FundedAmount < maxCost {
		return fmt.Errorf("%w: funded_amount %d < max_cost %d", ErrGrantNotEscrowBacked, g.FundedAmount, maxCost)
	}
	ed, err := g.escrowDigest()
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(g.EscrowPub), ed, g.EscrowSig) {
		return fmt.Errorf("%w: invalid escrow_sig", ErrGrantNotEscrowBacked)
	}
	return nil
}

// ValidateUnsigned verifies all structural, scope, and deterministic LinkID invariants.
func (g *LinkGrant) ValidateUnsigned() error {
	if g == nil {
		return errors.New("onionmeter: nil link grant")
	}
	if g.Format != LinkGrantFormat {
		return fmt.Errorf("onionmeter: unsupported grant format %q", g.Format)
	}
	gidRaw, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(g.GrantID)))
	if err != nil || len(gidRaw) != 16 {
		return errors.New("onionmeter: grant_id must be 16-byte hex")
	}
	if g.Epoch == 0 {
		return errors.New("onionmeter: grant epoch must be positive")
	}
	cidRaw, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(g.CircID)))
	if err != nil || len(cidRaw) != 16 {
		return errors.New("onionmeter: grant circ_id must be 16-byte hex")
	}
	if g.Direction != DirectionForward && g.Direction != DirectionReverse {
		return fmt.Errorf("onionmeter: invalid grant direction %q", g.Direction)
	}
	if len(g.NodePub) != ed25519.PublicKeySize || len(g.PeerPub) != ed25519.PublicKeySize {
		return errors.New("onionmeter: grant node_pub and peer_pub must be 32-byte Ed25519 keys")
	}
	if bytes.Equal(g.NodePub, g.PeerPub) {
		return errors.New("onionmeter: grant node_pub and peer_pub must be distinct")
	}
	if g.ByteUnit != ByteUnitOnionCellWire {
		return fmt.Errorf("onionmeter: unsupported byte_unit %q (want %q)", g.ByteUnit, ByteUnitOnionCellWire)
	}
	if g.MaxBytes == 0 {
		return errors.New("onionmeter: grant max_bytes must be positive")
	}
	if g.PricePerByte == 0 {
		return errors.New("onionmeter: grant price_per_byte must be positive")
	}
	if g.IssuedAt <= 0 || g.ExpiresAt <= g.IssuedAt {
		return fmt.Errorf("onionmeter: invalid grant validity window [%d, %d]", g.IssuedAt, g.ExpiresAt)
	}
	if len(g.IssuerPub) != ed25519.PublicKeySize {
		return errors.New("onionmeter: grant issuer_pub must be 32-byte Ed25519 key")
	}
	wantLinkID, err := ComputeLinkID(g.Epoch, g.CircID, g.Direction, g.NodePub, g.PeerPub)
	if err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(g.LinkID), wantLinkID) {
		return fmt.Errorf("onionmeter: grant link_id %q does not match canonical %q", g.LinkID, wantLinkID)
	}
	return nil
}

// Digest returns the canonical 32-byte domain-separated SHA-256 digest of the grant.
func (g *LinkGrant) Digest() ([]byte, error) {
	if err := g.ValidateUnsigned(); err != nil {
		return nil, err
	}
	gidRaw, _ := hex.DecodeString(strings.ToLower(strings.TrimSpace(g.GrantID)))
	cidRaw, _ := hex.DecodeString(strings.ToLower(strings.TrimSpace(g.CircID)))
	h := sha256.New()
	writeLP(h, []byte(grantDigestDomain))
	writeLP(h, []byte(g.Format))
	writeLP(h, gidRaw)
	writeU64(h, g.Epoch)
	writeLP(h, cidRaw)
	writeLP(h, []byte(strings.ToLower(strings.TrimSpace(g.LinkID))))
	writeLP(h, []byte(g.Direction))
	writeLP(h, g.NodePub)
	writeLP(h, g.PeerPub)
	writeLP(h, []byte(g.ByteUnit))
	writeU64(h, g.MaxBytes)
	writeU64(h, g.PricePerByte)
	writeU64(h, uint64(g.IssuedAt))
	writeU64(h, uint64(g.ExpiresAt))
	writeLP(h, g.IssuerPub)
	return h.Sum(nil), nil
}

// VerifyBaseSignature checks structural invariants, GrantHash, and IssuerSig.
func (g *LinkGrant) VerifyBaseSignature() error {
	d, err := g.Digest()
	if err != nil {
		return err
	}
	wantHash := hex.EncodeToString(d)
	if !strings.EqualFold(strings.TrimSpace(g.GrantHash), wantHash) {
		return fmt.Errorf("onionmeter: grant_hash mismatch (got %q want %q)", g.GrantHash, wantHash)
	}
	if len(g.IssuerSig) != ed25519.SignatureSize {
		return errors.New("onionmeter: missing or malformed grant issuer_sig")
	}
	if !ed25519.Verify(ed25519.PublicKey(g.IssuerPub), d, g.IssuerSig) {
		return errors.New("onionmeter: invalid grant issuer_sig")
	}
	return nil
}

// VerifySignature checks structural invariants, GrantHash, IssuerSig, and
// (whenever any Escrow field is present) the full EscrowSig attestation.
func (g *LinkGrant) VerifySignature() error {
	if err := g.VerifyBaseSignature(); err != nil {
		return err
	}
	if g.hasAnyEscrowField() {
		if err := g.VerifyEscrowBacking(nil); err != nil {
			return err
		}
	}
	return nil
}

// Verify checks signature and active validity at time now (with zero grace).
func (g *LinkGrant) Verify(now time.Time) error {
	return g.VerifyWithGrace(now, 0)
}

// VerifyWithGrace checks signature and validity at time now allowing grace after ExpiresAt.
func (g *LinkGrant) VerifyWithGrace(now time.Time, grace time.Duration) error {
	if err := g.VerifySignature(); err != nil {
		return err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	deadline := time.Unix(g.ExpiresAt, 0).Add(grace)
	if now.After(deadline) {
		return fmt.Errorf("onionmeter: grant %s expired at %d (grace=%v)", g.GrantHash[:12], g.ExpiresAt, grace)
	}
	return nil
}

// EqualImmutable reports whether two grants have identical immutable content and signatures.
func (g *LinkGrant) EqualImmutable(other *LinkGrant) bool {
	if g == nil || other == nil {
		return false
	}
	return strings.EqualFold(g.GrantHash, other.GrantHash) &&
		bytes.Equal(g.IssuerPub, other.IssuerPub) &&
		bytes.Equal(g.IssuerSig, other.IssuerSig) &&
		strings.EqualFold(g.VoucherNullifier, other.VoucherNullifier) &&
		g.FundedAmount == other.FundedAmount &&
		bytes.Equal(g.EscrowPub, other.EscrowPub) &&
		bytes.Equal(g.EscrowSig, other.EscrowSig)
}

// Clone returns a deep copy of g.
func (g *LinkGrant) Clone() *LinkGrant {
	if g == nil {
		return nil
	}
	cp := *g
	cp.NodePub = append([]byte(nil), g.NodePub...)
	cp.PeerPub = append([]byte(nil), g.PeerPub...)
	cp.IssuerPub = append([]byte(nil), g.IssuerPub...)
	cp.IssuerSig = append([]byte(nil), g.IssuerSig...)
	cp.EscrowPub = append([]byte(nil), g.EscrowPub...)
	cp.EscrowSig = append([]byte(nil), g.EscrowSig...)
	return &cp
}

// MarshalBinary encodes LinkGrant into a compact binary wire format:
//   - Version 2 (234 bytes): local unbacked LinkGrant
//   - Version 3 (370 bytes): Scheme A Escrow-backed LinkGrant
//
// Two Version-3 Escrow-backed Grants + hello header = 837 bytes, fitting
// comfortably inside a single 1200-byte fixed control cell.
func (g *LinkGrant) MarshalBinary() ([]byte, error) {
	if err := g.VerifySignature(); err != nil {
		return nil, err
	}
	gidRaw, _ := hex.DecodeString(strings.ToLower(strings.TrimSpace(g.GrantID)))
	cidRaw, _ := hex.DecodeString(strings.ToLower(strings.TrimSpace(g.CircID)))
	var dirByte byte
	if g.Direction == DirectionReverse {
		dirByte = 1
	}
	escrowBacked := g.IsEscrowBacked()
	size := GrantBinarySizeV2
	ver := grantBinaryVersionV2
	if escrowBacked {
		size = GrantBinarySizeV3
		ver = grantBinaryVersionV3
	}
	out := make([]byte, size)
	off := 0
	out[off] = ver
	off++
	copy(out[off:off+16], gidRaw)
	off += 16
	binary.BigEndian.PutUint64(out[off:off+8], g.Epoch)
	off += 8
	copy(out[off:off+16], cidRaw)
	off += 16
	out[off] = dirByte
	off++
	binary.BigEndian.PutUint64(out[off:off+8], g.MaxBytes)
	off += 8
	binary.BigEndian.PutUint64(out[off:off+8], g.PricePerByte)
	off += 8
	binary.BigEndian.PutUint64(out[off:off+8], uint64(g.IssuedAt))
	off += 8
	binary.BigEndian.PutUint64(out[off:off+8], uint64(g.ExpiresAt))
	off += 8
	copy(out[off:off+32], g.NodePub)
	off += 32
	copy(out[off:off+32], g.PeerPub)
	off += 32
	copy(out[off:off+32], g.IssuerPub)
	off += 32
	copy(out[off:off+64], g.IssuerSig)
	off += 64
	if escrowBacked {
		nullRaw, _ := hex.DecodeString(strings.ToLower(strings.TrimSpace(g.VoucherNullifier)))
		copy(out[off:off+32], nullRaw)
		off += 32
		binary.BigEndian.PutUint64(out[off:off+8], g.FundedAmount)
		off += 8
		copy(out[off:off+32], g.EscrowPub)
		off += 32
		copy(out[off:off+64], g.EscrowSig)
	}
	return out, nil
}

// UnmarshalLinkGrantBinary decodes either a 234-byte (v2) or 370-byte (v3
// Escrow-backed) binary LinkGrant and verifies all signatures.
func UnmarshalLinkGrantBinary(raw []byte) (*LinkGrant, error) {
	g, consumed, err := UnmarshalLinkGrantBinaryPrefix(raw)
	if err != nil {
		return nil, err
	}
	if consumed != len(raw) {
		return nil, fmt.Errorf("onionmeter: trailing bytes after binary grant (%d != %d)", consumed, len(raw))
	}
	return g, nil
}

// UnmarshalLinkGrantBinaryPrefix decodes one binary LinkGrant from the start of
// raw and returns the decoded grant plus the exact byte count consumed.
func UnmarshalLinkGrantBinaryPrefix(raw []byte) (*LinkGrant, int, error) {
	if len(raw) < 1 {
		return nil, 0, errors.New("onionmeter: empty binary grant")
	}
	ver := raw[0]
	var wantLen int
	switch ver {
	case grantBinaryVersionV2:
		wantLen = GrantBinarySizeV2
	case grantBinaryVersionV3:
		wantLen = GrantBinarySizeV3
	default:
		return nil, 0, fmt.Errorf("onionmeter: unsupported binary grant version %d", ver)
	}
	if len(raw) < wantLen {
		return nil, 0, fmt.Errorf("onionmeter: truncated binary grant length %d (want %d)", len(raw), wantLen)
	}
	off := 1
	gidHex := hex.EncodeToString(raw[off : off+16])
	off += 16
	epoch := binary.BigEndian.Uint64(raw[off : off+8])
	off += 8
	cidHex := hex.EncodeToString(raw[off : off+16])
	off += 16
	dir := DirectionForward
	if raw[off] == 1 {
		dir = DirectionReverse
	} else if raw[off] != 0 {
		return nil, 0, fmt.Errorf("onionmeter: invalid binary grant direction %d", raw[off])
	}
	off++
	maxBytes := binary.BigEndian.Uint64(raw[off : off+8])
	off += 8
	price := binary.BigEndian.Uint64(raw[off : off+8])
	off += 8
	issuedAt := int64(binary.BigEndian.Uint64(raw[off : off+8]))
	off += 8
	expiresAt := int64(binary.BigEndian.Uint64(raw[off : off+8]))
	off += 8
	nodePub := append([]byte(nil), raw[off:off+32]...)
	off += 32
	peerPub := append([]byte(nil), raw[off:off+32]...)
	off += 32
	issuerPub := append([]byte(nil), raw[off:off+32]...)
	off += 32
	issuerSig := append([]byte(nil), raw[off:off+64]...)
	off += 64

	linkID, err := ComputeLinkID(epoch, cidHex, dir, nodePub, peerPub)
	if err != nil {
		return nil, 0, err
	}
	g := &LinkGrant{
		Format:       LinkGrantFormat,
		GrantID:      gidHex,
		Epoch:        epoch,
		CircID:       cidHex,
		LinkID:       linkID,
		Direction:    dir,
		NodePub:      nodePub,
		PeerPub:      peerPub,
		ByteUnit:     ByteUnitOnionCellWire,
		MaxBytes:     maxBytes,
		PricePerByte: price,
		IssuedAt:     issuedAt,
		ExpiresAt:    expiresAt,
		IssuerPub:    issuerPub,
		IssuerSig:    issuerSig,
	}
	if ver == grantBinaryVersionV3 {
		g.VoucherNullifier = hex.EncodeToString(raw[off : off+32])
		off += 32
		g.FundedAmount = binary.BigEndian.Uint64(raw[off : off+8])
		off += 8
		g.EscrowPub = append([]byte(nil), raw[off:off+32]...)
		off += 32
		g.EscrowSig = append([]byte(nil), raw[off:off+64]...)
		off += 64
	}
	d, err := g.Digest()
	if err != nil {
		return nil, 0, err
	}
	g.GrantHash = hex.EncodeToString(d)
	if err := g.VerifySignature(); err != nil {
		return nil, 0, err
	}
	return g, wantLen, nil
}

// SaveGrantsJSON writes a slice of LinkGrants atomically to path.
func SaveGrantsJSON(path string, grants []*LinkGrant) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(grants, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(raw, '\n'), 0o644)
}

// LoadGrantsJSON loads a JSON array of LinkGrants from path.
func LoadGrantsJSON(path string) ([]*LinkGrant, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []*LinkGrant
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, path)
}
