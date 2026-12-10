// Package linkmeter implements per-link, per-hop metering receipts for the
// matrix TUN data plane.
//
// There is one independent link per hop of a run:
//
//	L0: client -> position 0   link_id = session + "/0"
//	L1: position 0 -> position 1   link_id = session + "/1"
//	L2: position 1 -> position 2   link_id = session + "/2"
//
// Each link has its own sequence counter. The sender of a data frame assigns
// seq = 1, 2, 3, ... on that link only; a relay never reuses the upstream
// sequence when it forwards the same cell on the next link. The receiver of
// the frame signs a RECEIPT with its own Ed25519 receipt key, naming the link,
// the sequence, the payload byte/packet count, and both receipt public keys.
// The sender verifies that receipt with the downstream key it learned from its
// runtime view before it counts any byte.
//
// The receipt key is deliberately separate from the X25519 payload key. It is
// published as public metadata (same matrix document) so a sender can verify
// its downstream neighbor. That releases the link between a temporary X25519
// key and an Ed25519 receipt key; see setup.Matrix for the documented leak.
package linkmeter

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
)

// receiptDomain separates receipt signatures from every other signature in the
// system (usage grants, claims, TLS, ...).
const receiptDomain = "dvpn-link-receipt-v1"

// Key is an Ed25519 receipt keypair. The seed is the 32-byte value persisted in
// participant files; the public half is published metadata.
type Key struct {
	Priv ed25519.PrivateKey
	Pub  ed25519.PublicKey
}

// GenerateKey returns a fresh receipt keypair.
func GenerateKey() (Key, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Key{}, fmt.Errorf("linkmeter: generate receipt key: %w", err)
	}
	return Key{Priv: priv, Pub: pub}, nil
}

// KeyFromSeed rebuilds a receipt keypair from a 32-byte seed. A 64-byte value
// is also accepted for convenience when reading older private files.
func KeyFromSeed(seed []byte) (Key, error) {
	switch len(seed) {
	case ed25519.SeedSize:
		priv := ed25519.NewKeyFromSeed(seed)
		return Key{Priv: priv, Pub: priv.Public().(ed25519.PublicKey)}, nil
	case ed25519.PrivateKeySize:
		priv := ed25519.PrivateKey(append([]byte(nil), seed...))
		return Key{Priv: priv, Pub: priv.Public().(ed25519.PublicKey)}, nil
	default:
		return Key{}, fmt.Errorf("linkmeter: receipt seed must be %d or %d bytes, got %d",
			ed25519.SeedSize, ed25519.PrivateKeySize, len(seed))
	}
}

// Seed returns the 32-byte private seed.
func (k Key) Seed() []byte {
	if len(k.Priv) != ed25519.PrivateKeySize {
		return nil
	}
	return append([]byte(nil), k.Priv.Seed()...)
}

// LinkID is the only link identity used by receipts. It is derived from the
// run session and the receiving position, not from a global cell hash.
func LinkID(session string, position int) string {
	return session + "/" + strconv.Itoa(position)
}

// Receipt is the signed statement produced by the receiver of one data frame.
// The JSON field names are part of the on-wire and on-disk format.
type Receipt struct {
	Session     string `json:"session"`
	LinkID      string `json:"link_id"`
	Seq         uint64 `json:"seq"`
	Bytes       int64  `json:"bytes"`
	Packets     int64  `json:"packets"`
	SenderPub   []byte `json:"sender_pub"`
	ReceiverPub []byte `json:"receiver_pub"`
	Signature   []byte `json:"signature"`
}

// message is the canonical signed byte string. Every variable-length field is
// length-prefixed, so a session or link ID containing '|' cannot make two
// different receipts have the same signed bytes.
func (r Receipt) message() []byte {
	var b bytes.Buffer
	b.WriteString(receiptDomain)
	b.WriteByte(0)
	writeBytes(&b, []byte(r.Session))
	writeBytes(&b, []byte(r.LinkID))
	writeUint64(&b, r.Seq)
	writeUint64(&b, uint64(r.Bytes))
	writeUint64(&b, uint64(r.Packets))
	writeBytes(&b, r.SenderPub)
	writeBytes(&b, r.ReceiverPub)
	return b.Bytes()
}

func writeBytes(b *bytes.Buffer, v []byte) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(v)))
	b.Write(n[:])
	b.Write(v)
}

func writeUint64(b *bytes.Buffer, v uint64) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], v)
	b.Write(n[:])
}

func (r Receipt) validate() error {
	if r.Session == "" {
		return errors.New("linkmeter: receipt has no session")
	}
	if r.LinkID == "" {
		return errors.New("linkmeter: receipt has no link_id")
	}
	if r.Seq == 0 {
		return errors.New("linkmeter: receipt seq must start at 1")
	}
	if r.Bytes < 0 || r.Packets < 0 {
		return errors.New("linkmeter: receipt has negative bytes/packets")
	}
	if len(r.SenderPub) != ed25519.PublicKeySize {
		return fmt.Errorf("linkmeter: receipt sender_pub is %d bytes, want %d",
			len(r.SenderPub), ed25519.PublicKeySize)
	}
	if len(r.ReceiverPub) != ed25519.PublicKeySize {
		return fmt.Errorf("linkmeter: receipt receiver_pub is %d bytes, want %d",
			len(r.ReceiverPub), ed25519.PublicKeySize)
	}
	return nil
}

// SignReceipt signs r with the receiver's Ed25519 receipt key and stores the
// signature in r.Signature.
func SignReceipt(r *Receipt, priv ed25519.PrivateKey) error {
	if r == nil {
		return errors.New("linkmeter: nil receipt")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("linkmeter: signing key is %d bytes, want %d",
			len(priv), ed25519.PrivateKeySize)
	}
	if err := r.validate(); err != nil {
		return err
	}
	r.Signature = ed25519.Sign(priv, r.message())
	return nil
}

// VerifyReceipt checks the signature against the receiver_pub embedded in the
// receipt. It does not prove that this is the receiver the sender expected;
// use Expected.Check for that.
func VerifyReceipt(r Receipt) error {
	if err := r.validate(); err != nil {
		return err
	}
	if len(r.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("linkmeter: receipt signature is %d bytes, want %d",
			len(r.Signature), ed25519.SignatureSize)
	}
	if !ed25519.Verify(ed25519.PublicKey(r.ReceiverPub), r.message(), r.Signature) {
		return errors.New("linkmeter: receipt signature invalid")
	}
	return nil
}

// Expected is a sender's pinned view of one link: the session and position it
// sends on, its own receipt key, and the downstream receiver's receipt key.
type Expected struct {
	Session     string
	LinkID      string
	SenderPub   []byte
	ReceiverPub []byte
}

// Validate checks that the pins are well formed.
func (e Expected) Validate() error {
	if e.Session == "" {
		return errors.New("linkmeter: expected session is empty")
	}
	if e.LinkID == "" {
		return errors.New("linkmeter: expected link_id is empty")
	}
	if len(e.SenderPub) != ed25519.PublicKeySize {
		return fmt.Errorf("linkmeter: expected sender_pub is %d bytes, want %d",
			len(e.SenderPub), ed25519.PublicKeySize)
	}
	if len(e.ReceiverPub) != ed25519.PublicKeySize {
		return fmt.Errorf("linkmeter: expected receiver_pub is %d bytes, want %d",
			len(e.ReceiverPub), ed25519.PublicKeySize)
	}
	return nil
}

// Check verifies a receipt strictly against the sender's pins:
//   - the signature must verify under the *expected* downstream receipt key;
//   - session, link_id, sender_pub and receiver_pub must match exactly;
//   - unsigned or malformed receipts are rejected.
func (e Expected) Check(r Receipt) error {
	if err := e.Validate(); err != nil {
		return err
	}
	if r.Session != e.Session {
		return fmt.Errorf("linkmeter: receipt session %q, want %q", r.Session, e.Session)
	}
	if r.LinkID != e.LinkID {
		return fmt.Errorf("linkmeter: receipt link_id %q, want %q", r.LinkID, e.LinkID)
	}
	if !bytes.Equal(r.SenderPub, e.SenderPub) {
		return fmt.Errorf("linkmeter: receipt sender_pub %x, want %x", r.SenderPub, e.SenderPub)
	}
	if !bytes.Equal(r.ReceiverPub, e.ReceiverPub) {
		return fmt.Errorf("linkmeter: receipt receiver_pub %x, want %x", r.ReceiverPub, e.ReceiverPub)
	}
	if err := r.validate(); err != nil {
		return err
	}
	if len(r.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("linkmeter: receipt signature is %d bytes, want %d",
			len(r.Signature), ed25519.SignatureSize)
	}
	if !ed25519.Verify(ed25519.PublicKey(e.ReceiverPub), r.message(), r.Signature) {
		return errors.New("linkmeter: receipt signature invalid")
	}
	return nil
}

// MarshalReceipt encodes one receipt for a frame payload or a receipt file.
func MarshalReceipt(r Receipt) ([]byte, error) {
	return json.Marshal(r)
}

// UnmarshalReceipt parses one receipt.
func UnmarshalReceipt(b []byte) (Receipt, error) {
	var r Receipt
	if err := json.Unmarshal(b, &r); err != nil {
		return r, fmt.Errorf("linkmeter: decode receipt: %w", err)
	}
	return r, nil
}

// Query asks the downstream receiver to retransmit receipts after AfterSeq.
// It is a control frame on the same link; it never carries a metered payload.
type Query struct {
	Session  string `json:"session"`
	LinkID   string `json:"link_id"`
	AfterSeq uint64 `json:"after_seq"`
}

// MarshalQuery encodes a receipt retransmission request.
func MarshalQuery(q Query) ([]byte, error) {
	return json.Marshal(q)
}

// UnmarshalQuery parses a receipt retransmission request.
func UnmarshalQuery(b []byte) (Query, error) {
	var q Query
	if err := json.Unmarshal(b, &q); err != nil {
		return q, fmt.Errorf("linkmeter: decode query: %w", err)
	}
	return q, nil
}

func receiptsEqual(a, b Receipt) bool {
	return a.Session == b.Session &&
		a.LinkID == b.LinkID &&
		a.Seq == b.Seq &&
		a.Bytes == b.Bytes &&
		a.Packets == b.Packets &&
		bytes.Equal(a.SenderPub, b.SenderPub) &&
		bytes.Equal(a.ReceiverPub, b.ReceiverPub) &&
		bytes.Equal(a.Signature, b.Signature)
}
