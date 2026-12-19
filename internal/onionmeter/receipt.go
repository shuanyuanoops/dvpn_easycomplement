package onionmeter

import (
	"bytes"
	"crypto/ed25519"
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
	// LinkReceiptFormat identifies a Stage A/B/C cumulative bilateral forwarding
	// receipt bound to a specific LinkGrant (GrantHash + canonical LinkID + ByteUnit).
	LinkReceiptFormat = "dvpn-sim/p4-link-receipt/v2"

	DirectionForward = "FORWARD"
	DirectionReverse = "REVERSE"

	receiptDigestDomain = "dvpn-sim/p4/link-receipt-digest/v2"
)

// LinkReceipt is a cumulative, dual-signed forwarding receipt for a single
// hop-local link, direction, and economic LinkGrant.
//
// Privacy & proof boundaries:
//   - Carries ONLY the hop-local CircID / LinkID and GrantHash (never a global
//     SessionID or Client X25519 public key).
//   - Confirms ONLY that ReceiverPub accepted CumBytes of AEAD+replay-verified
//     onion_cell_wire_bytes on this adjacent link; does NOT prove end-to-end
//     Internet delivery.
//   - Only the single latest receipt (highest Seq) per GrantHash is needed for
//     settlement; lost intermediate receipts cause no false conflict.
type LinkReceipt struct {
	Format      string `json:"format"`
	GrantHash   string `json:"grant_hash"` // 32-byte lowercase hex hash of authorizing LinkGrant
	Epoch       uint64 `json:"epoch"`
	CircID      string `json:"circ_id"`     // 16-byte lowercase hex hop-local circuit ID
	LinkID      string `json:"link_id"`     // canonical SHA-256 hex scoped link ID
	Direction   string `json:"direction"`   // FORWARD or REVERSE
	ByteUnit    string `json:"byte_unit"`   // frozen ByteUnitOnionCellWire
	Seq         uint64 `json:"seq"`         // strictly monotonic receipt seq >= 1 (NOT UDP packet seq)
	CumBytes    uint64 `json:"cum_bytes"`   // cumulative confirmed onion_cell_wire_bytes
	CumPackets  uint64 `json:"cum_packets"` // cumulative authenticated CmdData packets confirmed
	MaxBytes    uint64 `json:"max_bytes"`   // must equal authorizing LinkGrant.MaxBytes
	SenderPub   []byte `json:"sender_pub"`
	ReceiverPub []byte `json:"receiver_pub"`
	ReceiverSig []byte `json:"receiver_sig,omitempty"`
	SenderSig   []byte `json:"sender_sig,omitempty"`
}

// LinkKey uniquely identifies one metered Grant-bound link stream.
func (r *LinkReceipt) LinkKey() string {
	return fmt.Sprintf("%s:%d:%s:%s",
		strings.ToLower(strings.TrimSpace(r.GrantHash)),
		r.Epoch,
		strings.ToLower(strings.TrimSpace(r.CircID)),
		r.Direction,
	)
}

// ValidateUnsigned checks structural, Grant-binding, LinkID, and quota
// invariants without checking signatures.
func (r *LinkReceipt) ValidateUnsigned() error {
	if r == nil {
		return errors.New("onionmeter: nil link receipt")
	}
	if r.Format != LinkReceiptFormat {
		return fmt.Errorf("onionmeter: unsupported receipt format %q", r.Format)
	}
	ghRaw, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(r.GrantHash)))
	if err != nil || len(ghRaw) != 32 {
		return errors.New("onionmeter: grant_hash must be 32-byte hex")
	}
	if r.Epoch == 0 {
		return errors.New("onionmeter: receipt epoch must be positive")
	}
	cidRaw, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(r.CircID)))
	if err != nil || len(cidRaw) != 16 {
		return errors.New("onionmeter: circ_id must be 16-byte hex")
	}
	if r.Direction != DirectionForward && r.Direction != DirectionReverse {
		return fmt.Errorf("onionmeter: invalid direction %q", r.Direction)
	}
	if r.ByteUnit != ByteUnitOnionCellWire {
		return fmt.Errorf("onionmeter: unsupported byte_unit %q (want %q)", r.ByteUnit, ByteUnitOnionCellWire)
	}
	if r.Seq == 0 {
		return errors.New("onionmeter: seq must be >= 1")
	}
	if r.CumBytes == 0 || r.CumPackets == 0 {
		return errors.New("onionmeter: receipt must confirm > 0 bytes and packets")
	}
	if r.MaxBytes == 0 {
		return errors.New("onionmeter: max_bytes must be positive")
	}
	if r.CumBytes > r.MaxBytes {
		return fmt.Errorf("onionmeter: cum_bytes %d exceeds max_bytes %d", r.CumBytes, r.MaxBytes)
	}
	if len(r.SenderPub) != ed25519.PublicKeySize || len(r.ReceiverPub) != ed25519.PublicKeySize {
		return errors.New("onionmeter: sender_pub and receiver_pub must be 32-byte Ed25519 keys")
	}
	if bytes.Equal(r.SenderPub, r.ReceiverPub) {
		return errors.New("onionmeter: receipt sender_pub and receiver_pub must be distinct")
	}
	wantLinkID, err := ComputeLinkID(r.Epoch, r.CircID, r.Direction, r.SenderPub, r.ReceiverPub)
	if err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(r.LinkID), wantLinkID) {
		return fmt.Errorf("onionmeter: receipt link_id %q does not match canonical %q", r.LinkID, wantLinkID)
	}
	return nil
}

// VerifyAgainstGrant checks that r strictly matches the scope, endpoints,
// byte unit, and economic cap of the verified LinkGrant g.
func (r *LinkReceipt) VerifyAgainstGrant(g *LinkGrant, now time.Time, grace time.Duration) error {
	if g == nil {
		return errors.New("onionmeter: nil grant for receipt verification")
	}
	if err := g.VerifyWithGrace(now, grace); err != nil {
		return err
	}
	if err := r.ValidateUnsigned(); err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(r.GrantHash), strings.TrimSpace(g.GrantHash)) {
		return fmt.Errorf("onionmeter: receipt grant_hash %s != grant %s", r.GrantHash, g.GrantHash)
	}
	if r.Epoch != g.Epoch {
		return fmt.Errorf("onionmeter: receipt epoch %d != grant epoch %d", r.Epoch, g.Epoch)
	}
	if !strings.EqualFold(strings.TrimSpace(r.CircID), strings.TrimSpace(g.CircID)) {
		return errors.New("onionmeter: receipt circ_id does not match grant")
	}
	if !strings.EqualFold(strings.TrimSpace(r.LinkID), strings.TrimSpace(g.LinkID)) {
		return errors.New("onionmeter: receipt link_id does not match grant")
	}
	if r.Direction != g.Direction {
		return fmt.Errorf("onionmeter: receipt direction %q != grant direction %q", r.Direction, g.Direction)
	}
	if r.ByteUnit != g.ByteUnit {
		return fmt.Errorf("onionmeter: receipt byte_unit %q != grant byte_unit %q", r.ByteUnit, g.ByteUnit)
	}
	if !bytes.Equal(r.SenderPub, g.NodePub) || !bytes.Equal(r.ReceiverPub, g.PeerPub) {
		return errors.New("onionmeter: receipt sender/receiver keys do not match grant node/peer")
	}
	if r.MaxBytes != g.MaxBytes {
		return fmt.Errorf("onionmeter: receipt max_bytes %d != grant max_bytes %d", r.MaxBytes, g.MaxBytes)
	}
	if r.CumBytes > g.MaxBytes {
		return fmt.Errorf("%w: cum_bytes %d > grant max_bytes %d", ErrQuotaExceeded, r.CumBytes, g.MaxBytes)
	}
	return nil
}

// Digest returns the canonical domain-separated SHA-256 digest signed by both
// ReceiverPub and SenderPub.
func (r *LinkReceipt) Digest() ([]byte, error) {
	if err := r.ValidateUnsigned(); err != nil {
		return nil, err
	}
	ghRaw, _ := hex.DecodeString(strings.ToLower(strings.TrimSpace(r.GrantHash)))
	cidRaw, _ := hex.DecodeString(strings.ToLower(strings.TrimSpace(r.CircID)))
	h := sha256.New()
	writeLP(h, []byte(receiptDigestDomain))
	writeLP(h, []byte(r.Format))
	writeLP(h, ghRaw)
	writeU64(h, r.Epoch)
	writeLP(h, cidRaw)
	writeLP(h, []byte(strings.ToLower(strings.TrimSpace(r.LinkID))))
	writeLP(h, []byte(r.Direction))
	writeLP(h, []byte(r.ByteUnit))
	writeU64(h, r.Seq)
	writeU64(h, r.CumBytes)
	writeU64(h, r.CumPackets)
	writeU64(h, r.MaxBytes)
	writeLP(h, r.SenderPub)
	writeLP(h, r.ReceiverPub)
	return h.Sum(nil), nil
}

// SignReceiver signs the receipt as the downstream receiver (confirming actual
// AEAD-authenticated onion_cell_wire_bytes received).
func (r *LinkReceipt) SignReceiver(priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("onionmeter: invalid receiver Ed25519 private key")
	}
	if !ed25519.PublicKey(r.ReceiverPub).Equal(priv.Public()) {
		return errors.New("onionmeter: receiver private key does not match receiver_pub")
	}
	d, err := r.Digest()
	if err != nil {
		return err
	}
	r.ReceiverSig = ed25519.Sign(priv, d)
	return nil
}

// CountersignSender signs a receiver-signed receipt as the upstream sender.
func (r *LinkReceipt) CountersignSender(priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("onionmeter: invalid sender Ed25519 private key")
	}
	if !ed25519.PublicKey(r.SenderPub).Equal(priv.Public()) {
		return errors.New("onionmeter: sender private key does not match sender_pub")
	}
	if err := r.VerifyReceiverSig(); err != nil {
		return err
	}
	d, err := r.Digest()
	if err != nil {
		return err
	}
	r.SenderSig = ed25519.Sign(priv, d)
	return nil
}

// VerifyReceiverSig verifies the receiver's Ed25519 signature over Digest().
func (r *LinkReceipt) VerifyReceiverSig() error {
	d, err := r.Digest()
	if err != nil {
		return err
	}
	if len(r.ReceiverSig) != ed25519.SignatureSize {
		return errors.New("onionmeter: missing or malformed receiver_sig")
	}
	if !ed25519.Verify(ed25519.PublicKey(r.ReceiverPub), d, r.ReceiverSig) {
		return errors.New("onionmeter: invalid receiver_sig")
	}
	return nil
}

// VerifyDualSigned verifies both ReceiverSig and SenderSig over Digest().
func (r *LinkReceipt) VerifyDualSigned() error {
	d, err := r.Digest()
	if err != nil {
		return err
	}
	if len(r.ReceiverSig) != ed25519.SignatureSize {
		return errors.New("onionmeter: missing or malformed receiver_sig")
	}
	if len(r.SenderSig) != ed25519.SignatureSize {
		return errors.New("onionmeter: missing or malformed sender_sig")
	}
	if !ed25519.Verify(ed25519.PublicKey(r.ReceiverPub), d, r.ReceiverSig) {
		return errors.New("onionmeter: invalid receiver_sig")
	}
	if !ed25519.Verify(ed25519.PublicKey(r.SenderPub), d, r.SenderSig) {
		return errors.New("onionmeter: invalid sender_sig")
	}
	return nil
}

// Clone returns a deep copy of r.
func (r *LinkReceipt) Clone() *LinkReceipt {
	if r == nil {
		return nil
	}
	cp := *r
	cp.SenderPub = append([]byte(nil), r.SenderPub...)
	cp.ReceiverPub = append([]byte(nil), r.ReceiverPub...)
	cp.ReceiverSig = append([]byte(nil), r.ReceiverSig...)
	cp.SenderSig = append([]byte(nil), r.SenderSig...)
	return &cp
}

// SaveReceiptsJSON writes a slice of LinkReceipts atomically.
func SaveReceiptsJSON(path string, receipts []*LinkReceipt) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(receipts, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(raw, '\n'), 0o644)
}

// LoadReceiptsJSON loads a JSON array of LinkReceipts from path.
func LoadReceiptsJSON(path string) ([]*LinkReceipt, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []*LinkReceipt
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func writeLP(h interface{ Write([]byte) (int, error) }, b []byte) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(b)))
	_, _ = h.Write(n[:])
	_, _ = h.Write(b)
}

func writeU64(h interface{ Write([]byte) (int, error) }, v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	_, _ = h.Write(b[:])
}
