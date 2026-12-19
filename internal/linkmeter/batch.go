package linkmeter

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"time"
)

// This file defines the L1 BatchReceipt. One batch replaces a whole run of
// per-frame signed receipts: the receiver signs the accepted set (bitmap and
// WireBytes), then the sender countersigns exactly that statement. The auditor
// verifies both signatures, the batch's epoch/tag/direction/session identity,
// its sequence range and its bitmap/byte arithmetic.
//
// The sender signature is a countersignature of the receiver's accepted result,
// not a pre-send commitment: a sender cannot know which frames the receiver
// will accept (loss, reordering), so it signs after verification. Both
// signatures bind the two parties to one immutable batch record; they do not
// prove physical delivery and cannot prevent two colluding parties from
// fabricating a consistent record. See the package documentation and the
// final report for the honest limits.

const (
	// BatchVersion is the BatchReceipt schema version.
	BatchVersion uint16 = 1

	// MaxBatchFrames is the default close threshold: a batch closes as soon as
	// this many unique frames have been accepted.
	MaxBatchFrames = 256

	// DefaultMaxBatchInterval is the default low-traffic close interval.
	DefaultMaxBatchInterval = 100 * time.Millisecond

	// MaxBatchBitmapBytes bounds the accepted-bitmap so one receipt always fits
	// in the 1200-byte authenticated frame. A receiver closes and starts a new
	// batch before a sequence gap could exceed this window.
	MaxBatchBitmapBytes = 128

	batchReceiptDomain  = "dvpn-batch-receipt-v1"
	batchSenderDomain   = "dvpn-batch-countersign-v1"
	batchPayloadDomain  = "dvpn-batch-payload-v1"
	batchIDCounterLimit = uint64(1) << 32
)

// BatchConfig controls when a receiver closes an open batch. Zero values fall
// back to MaxBatchFrames / DefaultMaxBatchInterval.
type BatchConfig struct {
	MaxBatchFrames   int           `json:"max_batch_frames"`
	MaxBatchInterval time.Duration `json:"max_batch_interval"`
}

// Normalized returns a usable config. The frame cap is bounded so the bitmap
// and signatures always fit in a frame.
func (c BatchConfig) Normalized() BatchConfig {
	if c.MaxBatchFrames <= 0 {
		c.MaxBatchFrames = MaxBatchFrames
	}
	if c.MaxBatchFrames > MaxBatchFrames {
		// A larger cap could push the JSON receipt (bitmap + two signatures)
		// past the 1200-byte authenticated frame. Keep the hard ceiling at the
		// documented default; callers may configure a smaller batch.
		c.MaxBatchFrames = MaxBatchFrames
	}
	if c.MaxBatchInterval <= 0 {
		c.MaxBatchInterval = DefaultMaxBatchInterval
	}
	return c
}

// BatchReceipt is the signed receiver statement for one closed batch. The JSON
// field names are part of the on-disk ledger and audit format.
//
// Session, FlowID and LinkID are included in addition to the L1 document's
// fields: the document requires strict isolation of session/direction/tag, and
// the project already identifies a link by session/position. Tag is the
// hop-local 8-byte frame tag. Direction is explicit and never inferred from a
// counter.
type BatchReceipt struct {
	Version uint16 `json:"version"`
	Tag     []byte `json:"tag"`
	Epoch   int64  `json:"epoch"`
	BatchID uint64 `json:"batch_id"`

	Direction Direction `json:"direction"`

	Session string `json:"session"`
	FlowID  string `json:"flow_id"`
	LinkID  string `json:"link_id"`

	Sender   []byte `json:"sender"`
	Receiver []byte `json:"receiver"`

	FirstSeq uint64 `json:"first_seq"`
	LastSeq  uint64 `json:"last_seq"`

	AcceptedFrames uint64 `json:"accepted_frames"`
	AcceptedBytes  uint64 `json:"accepted_bytes"`

	AcceptedBitmap []byte `json:"accepted_bitmap"`

	PayloadHash []byte `json:"payload_hash"`

	// CreatedAt is the receiver's generation time as Unix nanoseconds
	// (time.Time.UnixNano). This has been the v1 wire value since the batch
	// receipt schema was introduced; readers must use CreatedAtTime(), never
	// time.Unix(raw, 0). Changing the unit requires a schema version bump and a
	// compatibility reader, not a silent magnitude guess.
	CreatedAt int64 `json:"created_at"`

	// Signature is the receiver's Ed25519 signature over the batch header.
	Signature []byte `json:"signature"`
	// SenderSignature is the sender's Ed25519 countersignature over the batch
	// header and the receiver signature.
	SenderSignature []byte `json:"sender_signature,omitempty"`
}

// CreatedAtTime decodes the signed CreatedAt field. BatchReceipt v1 stores Unix
// nanoseconds, so this is time.Unix(0, r.CreatedAt).UTC(). A zero/negative
// value yields the Unix epoch rather than a fabricated future time.
func (r BatchReceipt) CreatedAtTime() time.Time {
	if r.CreatedAt <= 0 {
		return time.Time{}
	}
	return time.Unix(0, r.CreatedAt).UTC()
}

// BatchIDBase is the first BatchID of an epoch. BatchIDs embed the epoch so a
// numeric id can never be reused across epochs, even if a receiver restarts.
func BatchIDBase(epoch int64) uint64 {
	if epoch <= 0 {
		return 0
	}
	return uint64(epoch) << 32
}

// MakeBatchID builds the id of the counter-th batch in an epoch.
func MakeBatchID(epoch int64, counter uint64) (uint64, error) {
	if epoch <= 0 {
		return 0, fmt.Errorf("linkmeter: batch epoch %d must be positive", epoch)
	}
	if counter == 0 || counter >= batchIDCounterLimit {
		return 0, fmt.Errorf("linkmeter: batch counter %d out of range", counter)
	}
	return BatchIDBase(epoch) | counter, nil
}

// BatchIDCounter returns the per-epoch counter embedded in id.
func BatchIDCounter(id uint64) uint64 { return id & (batchIDCounterLimit - 1) }

// Validate checks the self-contained structure of a batch. It does not check
// signatures or the sender's ledger; those are separate steps.
func (r BatchReceipt) Validate() error {
	if r.Version != BatchVersion {
		return fmt.Errorf("linkmeter: batch version %d, want %d", r.Version, BatchVersion)
	}
	if len(r.Tag) != 8 {
		return fmt.Errorf("linkmeter: batch tag is %d bytes, want 8", len(r.Tag))
	}
	if r.Epoch <= 0 {
		return fmt.Errorf("linkmeter: batch epoch %d must be positive", r.Epoch)
	}
	if r.BatchID == 0 {
		return errors.New("linkmeter: batch has no batch_id")
	}
	if r.BatchID>>32 != uint64(r.Epoch) {
		return fmt.Errorf("linkmeter: batch_id %d does not belong to epoch %d", r.BatchID, r.Epoch)
	}
	if !r.Direction.Valid() {
		return fmt.Errorf("linkmeter: batch has invalid direction %d", r.Direction)
	}
	if r.Session == "" {
		return errors.New("linkmeter: batch has no session")
	}
	if r.FlowID == "" {
		return errors.New("linkmeter: batch has no flow_id")
	}
	if r.LinkID == "" {
		return errors.New("linkmeter: batch has no link_id")
	}
	if len(r.Sender) != ed25519.PublicKeySize {
		return fmt.Errorf("linkmeter: batch sender is %d bytes, want %d",
			len(r.Sender), ed25519.PublicKeySize)
	}
	if len(r.Receiver) != ed25519.PublicKeySize {
		return fmt.Errorf("linkmeter: batch receiver is %d bytes, want %d",
			len(r.Receiver), ed25519.PublicKeySize)
	}
	if r.FirstSeq == 0 {
		return errors.New("linkmeter: batch first_seq must start at 1")
	}
	if r.LastSeq < r.FirstSeq {
		return fmt.Errorf("linkmeter: batch last_seq %d < first_seq %d", r.LastSeq, r.FirstSeq)
	}
	span := r.LastSeq - r.FirstSeq + 1
	wantBitmap := int((span + 7) / 8)
	if wantBitmap > MaxBatchBitmapBytes {
		return fmt.Errorf("linkmeter: batch spans %d seqs (%d bitmap bytes), maximum %d bytes",
			span, wantBitmap, MaxBatchBitmapBytes)
	}
	if len(r.AcceptedBitmap) != wantBitmap {
		return fmt.Errorf("linkmeter: batch bitmap is %d bytes, want %d for seqs %d..%d",
			len(r.AcceptedBitmap), wantBitmap, r.FirstSeq, r.LastSeq)
	}
	if err := validateBitmapPadding(r.AcceptedBitmap, span); err != nil {
		return err
	}
	if r.AcceptedFrames == 0 {
		return errors.New("linkmeter: batch accepted no frames")
	}
	if got := BitmapCount(r.AcceptedBitmap); got != r.AcceptedFrames {
		return fmt.Errorf("linkmeter: batch bitmap has %d set bits, accepted_frames=%d",
			got, r.AcceptedFrames)
	}
	if r.AcceptedBytes == 0 {
		return errors.New("linkmeter: batch accepted no bytes")
	}
	if r.AcceptedBytes > r.AcceptedFrames*uint64(MaxReceiptBytes) {
		return fmt.Errorf("linkmeter: batch accepted_bytes %d exceeds %d frames * %d",
			r.AcceptedBytes, r.AcceptedFrames, MaxReceiptBytes)
	}
	if len(r.PayloadHash) != sha256.Size {
		return fmt.Errorf("linkmeter: batch payload_hash is %d bytes, want %d",
			len(r.PayloadHash), sha256.Size)
	}
	if r.CreatedAt <= 0 {
		return errors.New("linkmeter: batch has no created_at")
	}
	return nil
}

// headerMessage is the exact byte string covered by the receiver signature.
func (r BatchReceipt) headerMessage() []byte {
	var b bytes.Buffer
	b.WriteString(batchReceiptDomain)
	b.WriteByte(0)
	writeUint16(&b, r.Version)
	writeBytes(&b, r.Tag)
	writeUint64(&b, uint64(r.Epoch))
	writeUint64(&b, r.BatchID)
	b.WriteByte(byte(r.Direction))
	writeBytes(&b, []byte(r.Session))
	writeBytes(&b, []byte(r.FlowID))
	writeBytes(&b, []byte(r.LinkID))
	writeBytes(&b, r.Sender)
	writeBytes(&b, r.Receiver)
	writeUint64(&b, r.FirstSeq)
	writeUint64(&b, r.LastSeq)
	writeUint64(&b, r.AcceptedFrames)
	writeUint64(&b, r.AcceptedBytes)
	writeBytes(&b, r.AcceptedBitmap)
	writeBytes(&b, r.PayloadHash)
	writeUint64(&b, uint64(r.CreatedAt))
	return b.Bytes()
}

// senderMessage binds the sender countersignature to the receiver signature as
// well as the batch header, so neither party can swap the other's result.
func (r BatchReceipt) senderMessage() []byte {
	var b bytes.Buffer
	b.WriteString(batchSenderDomain)
	b.WriteByte(0)
	b.Write(r.headerMessage())
	writeBytes(&b, r.Signature)
	return b.Bytes()
}

// SignBatchReceipt signs the batch header with the receiver's Ed25519 key. It
// must be called after every field (except signatures) is final.
func SignBatchReceipt(r *BatchReceipt, receiverPriv ed25519.PrivateKey) error {
	if r == nil {
		return errors.New("linkmeter: nil batch receipt")
	}
	if len(receiverPriv) != ed25519.PrivateKeySize {
		return fmt.Errorf("linkmeter: receiver signing key is %d bytes, want %d",
			len(receiverPriv), ed25519.PrivateKeySize)
	}
	if !bytes.Equal(receiverPriv.Public().(ed25519.PublicKey), r.Receiver) {
		return errors.New("linkmeter: receiver signing key does not match batch receiver")
	}
	if err := r.Validate(); err != nil {
		return err
	}
	r.Signature = ed25519.Sign(receiverPriv, r.headerMessage())
	return nil
}

// SignBatchSender countersigns the receiver statement with the sender's
// Ed25519 key. The sender must have verified the receiver signature first; the
// countersignature then binds this sender to exactly that accepted result.
func SignBatchSender(r *BatchReceipt, senderPriv ed25519.PrivateKey) error {
	if r == nil {
		return errors.New("linkmeter: nil batch receipt")
	}
	if len(senderPriv) != ed25519.PrivateKeySize {
		return fmt.Errorf("linkmeter: sender signing key is %d bytes, want %d",
			len(senderPriv), ed25519.PrivateKeySize)
	}
	if !bytes.Equal(senderPriv.Public().(ed25519.PublicKey), r.Sender) {
		return errors.New("linkmeter: sender signing key does not match batch sender")
	}
	if len(r.Signature) != ed25519.SignatureSize {
		return errors.New("linkmeter: cannot countersign a batch without a receiver signature")
	}
	if err := r.Validate(); err != nil {
		return err
	}
	r.SenderSignature = ed25519.Sign(senderPriv, r.senderMessage())
	return nil
}

// VerifyBatchReceipt checks the receiver signature under the receiver key
// embedded in the batch. Callers that know the expected receiver must also
// check Expected or pin the key.
func VerifyBatchReceipt(r BatchReceipt) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if len(r.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("linkmeter: batch receiver signature is %d bytes, want %d",
			len(r.Signature), ed25519.SignatureSize)
	}
	if !ed25519.Verify(ed25519.PublicKey(r.Receiver), r.headerMessage(), r.Signature) {
		return errors.New("linkmeter: batch receiver signature invalid")
	}
	return nil
}

// VerifyBatchSender checks the sender countersignature. A batch with no
// countersignature fails: the auditor requires both confirmations.
func VerifyBatchSender(r BatchReceipt) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if len(r.SenderSignature) != ed25519.SignatureSize {
		return fmt.Errorf("linkmeter: batch sender countersignature is %d bytes, want %d",
			len(r.SenderSignature), ed25519.SignatureSize)
	}
	if !ed25519.Verify(ed25519.PublicKey(r.Sender), r.senderMessage(), r.SenderSignature) {
		return errors.New("linkmeter: batch sender countersignature invalid")
	}
	return nil
}

// VerifyBatchBoth checks both signatures (receiver first, then sender).
func VerifyBatchBoth(r BatchReceipt) error {
	if err := VerifyBatchReceipt(r); err != nil {
		return err
	}
	return VerifyBatchSender(r)
}

// MarshalBatchReceipt encodes one batch for a frame payload or ledger line.
func MarshalBatchReceipt(r BatchReceipt) ([]byte, error) {
	return json.Marshal(r)
}

// UnmarshalBatchReceipt parses one batch.
func UnmarshalBatchReceipt(b []byte) (BatchReceipt, error) {
	var r BatchReceipt
	if err := json.Unmarshal(b, &r); err != nil {
		return r, fmt.Errorf("linkmeter: decode batch receipt: %w", err)
	}
	return r, nil
}

// BitmapSet marks seq as accepted in a bitmap whose bit 0 is firstSeq.
// Bits are packed least-significant-bit first.
func BitmapSet(bitmap []byte, firstSeq, seq uint64) error {
	if seq < firstSeq {
		return fmt.Errorf("linkmeter: seq %d below bitmap start %d", seq, firstSeq)
	}
	i := seq - firstSeq
	if i/8 >= uint64(len(bitmap)) {
		return fmt.Errorf("linkmeter: seq %d outside bitmap", seq)
	}
	bitmap[i/8] |= 1 << (i % 8)
	return nil
}

// BitmapHas reports whether seq is marked in the bitmap.
func BitmapHas(bitmap []byte, firstSeq, seq uint64) bool {
	if seq < firstSeq {
		return false
	}
	i := seq - firstSeq
	if i/8 >= uint64(len(bitmap)) {
		return false
	}
	return bitmap[i/8]&(1<<(i%8)) != 0
}

// BitmapCount returns the number of set bits.
func BitmapCount(bitmap []byte) uint64 {
	var n uint64
	for _, b := range bitmap {
		n += uint64(bits.OnesCount8(b))
	}
	return n
}

// BitmapForeach calls fn for every set bit in increasing seq order.
func BitmapForeach(bitmap []byte, firstSeq uint64, fn func(seq uint64) error) error {
	for i := uint64(0); i < uint64(len(bitmap))*8; i++ {
		if bitmap[i/8]&(1<<(i%8)) == 0 {
			continue
		}
		if err := fn(firstSeq + i); err != nil {
			return err
		}
	}
	return nil
}

// validateBitmapPadding rejects set bits beyond LastSeq, which would otherwise
// let a receipt claim frames that are outside its declared range.
func validateBitmapPadding(bitmap []byte, span uint64) error {
	if span == 0 {
		return errors.New("linkmeter: empty batch span")
	}
	for i := span; i < uint64(len(bitmap))*8; i++ {
		if bitmap[i/8]&(1<<(i%8)) != 0 {
			return fmt.Errorf("linkmeter: bitmap sets padding bit %d beyond span %d", i, span)
		}
	}
	return nil
}

// PayloadChain commits to the accepted payloads in increasing seq order. Each
// leaf is sha256(payload); the chain also binds the link identity, epoch,
// direction, tag and the exact accepted sequence numbers. Out-of-order arrival
// cannot change the hash because the receiver finalizes it in seq order when
// the batch closes.
func PayloadChain(r BatchReceipt, digest func(seq uint64) ([32]byte, bool)) ([]byte, error) {
	h := sha256.New()
	h.Write([]byte(batchPayloadDomain))
	h.Write([]byte{0})
	writeBytesToHash(h, []byte(r.Session))
	writeBytesToHash(h, []byte(r.FlowID))
	writeBytesToHash(h, []byte(r.LinkID))
	writeUint64ToHash(h, uint64(r.Epoch))
	h.Write([]byte{byte(r.Direction)})
	writeBytesToHash(h, r.Tag)
	writeUint64ToHash(h, r.FirstSeq)
	writeUint64ToHash(h, r.LastSeq)
	if err := BitmapForeach(r.AcceptedBitmap, r.FirstSeq, func(seq uint64) error {
		d, ok := digest(seq)
		if !ok {
			return fmt.Errorf("linkmeter: payload digest missing for accepted seq %d", seq)
		}
		writeUint64ToHash(h, seq)
		h.Write(d[:])
		return nil
	}); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

// PayloadDigest is the per-frame leaf used by PayloadChain.
func PayloadDigest(payload []byte) [32]byte { return sha256.Sum256(payload) }

type hashWriter interface {
	Write([]byte) (int, error)
}

func writeBytesToHash(h hashWriter, v []byte) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(v)))
	h.Write(n[:])
	h.Write(v)
}

func writeUint64ToHash(h hashWriter, v uint64) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], v)
	h.Write(n[:])
}
