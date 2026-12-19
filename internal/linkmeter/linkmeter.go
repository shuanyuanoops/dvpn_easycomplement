// Package linkmeter implements the L1 metering layer of the matrix data plane.
//
// The package models one wire metric only: WireBytes, the number of received
// ciphertext bytes that a receiver actually validated and accepted on one
// adjacent, directed link. It deliberately has no combined "bytes" counter and
// no min(L1, L2) arithmetic: IPBytes (exit-decrypted payload) and interface
// counters are different measurement boundaries and cannot be added to or
// compared with WireBytes.
//
// A directed link is identified by (Session, FlowID, Position, Direction).
// FORWARD is always the business direction Client -> Destination; REVERSE is
// the historical protocol wire name for Destination -> Client (conceptually
// Backward), never the local send/receive role of one endpoint.
//
// In the legacy 3-hop layout the local positions are:
//
//	position 0 forward: client -> pos0    position 0 reverse: pos0 -> client
//	position 1 forward: pos0   -> pos1    position 1 reverse: pos1 -> pos0
//	position 2 forward: pos1   -> exit    position 2 reverse: exit -> pos1
//
// These L0/L1/L2 labels are path-local and must not be treated as global link
// numbers. Forward link ids keep the historical "session/position" spelling so
// existing audit/chain documents stay readable; reverse links use
// "session/position/reverse". The LinkID string alone does not contain endpoint
// keys or a global path id: endpoints are bound by the receipt Sender/Receiver
// keys and the manifest sender_receiver_mapping. Direction is never inferred
// from a byte counter: it is an explicit part of every link identity and of
// every BatchReceipt. Counters, batches and ledgers are kept separately per
// direction.
//
// The metered value is the received wire ciphertext size (len(inner) in the
// authenticated frame), never a sender-declared header field.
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

	"dvpn-sim/internal/frame"
)

// Direction is the explicit wire direction of a link. It is the same type the
// frame MAC is bound to, so a receipt cannot be moved to the other direction.
type Direction = frame.Direction

const (
	// Forward is the business direction Client -> Destination (via the exit).
	Forward = frame.Forward
	// Reverse is the historical wire name for the business direction
	// Destination -> Client (conceptually Backward). It is not a local
	// send/receive indicator.
	Reverse = frame.Reverse
)

// DirectionName returns the canonical FORWARD/REVERSE name.
func DirectionName(d Direction) string { return d.Name() }

// ParseDirection parses FORWARD/REVERSE (plus the lower-case log spellings).
func ParseDirection(s string) (Direction, error) { return frame.ParseDirection(s) }

// MaxReceiptBytes is the hard cap on the wire byte count attributed to one
// data frame. It stops a fabricated bitmap from claiming an absurd number of
// bytes in a single accepted frame.
const MaxReceiptBytes int64 = 64 * 1024

// LinkID is the legacy forward link identifier: session + "/" + receiving
// position. It is a session/path-local identifier for the old 3-hop layout,
// not a globally unique link id; endpoint keys and manifest mapping supply the
// missing endpoint binding.
func LinkID(session string, position int) string {
	return session + "/" + strconv.Itoa(position)
}

// ReverseLinkID is the reverse-direction link identity. It is deliberately
// different from LinkID so a forward batch can never be filed as a reverse
// batch (or vice versa), even when the session and position are the same.
func ReverseLinkID(session string, position int) string {
	return LinkID(session, position) + "/reverse"
}

// LinkSpec describes one directed adjacent link in business flow direction
// (FORWARD Client -> Destination, REVERSE Destination -> Client). Position is
// the path-local downstream index in the legacy 3-hop layout, not the owning
// participant's local send/receive role. FlowID is a logical flow identifier;
// the MVP data plane uses one flow per session, but the metering layer keeps it
// in every batch key so multiple flows cannot be merged accidentally.
type LinkSpec struct {
	Session   string    `json:"session"`
	FlowID    string    `json:"flow_id"`
	Epoch     int64     `json:"epoch"`
	Position  int       `json:"position"`
	Direction Direction `json:"direction"`
}

// LinkID returns the direction-specific link id.
func (l LinkSpec) LinkID() string {
	if l.Direction == Reverse {
		return ReverseLinkID(l.Session, l.Position)
	}
	return LinkID(l.Session, l.Position)
}

// Validate checks the link identity.
func (l LinkSpec) Validate() error {
	if l.Session == "" {
		return errors.New("linkmeter: link has no session")
	}
	if l.FlowID == "" {
		return errors.New("linkmeter: link has no flow id")
	}
	if l.Epoch <= 0 {
		return fmt.Errorf("linkmeter: link epoch %d must be positive", l.Epoch)
	}
	if l.Position < 0 || l.Position > 2 {
		return fmt.Errorf("linkmeter: link position %d out of range", l.Position)
	}
	if !l.Direction.Valid() {
		return fmt.Errorf("linkmeter: link has invalid direction %d", l.Direction)
	}
	return nil
}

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

// TagBytes encodes the 64-bit frame tag into the hop-local tag carried by a
// BatchReceipt. The tag is opaque to the auditor except that a batch can only
// contain frames with the same tag.
func TagBytes(tag uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], tag)
	return b[:]
}

// TagFromBytes decodes a batch tag.
func TagFromBytes(b []byte) (uint64, error) {
	if len(b) != 8 {
		return 0, fmt.Errorf("linkmeter: batch tag is %d bytes, want 8", len(b))
	}
	return binary.BigEndian.Uint64(b), nil
}

// DirectionCounters is the metering state of one direction only. There is
// intentionally no combined scalar: forward and reverse are separate ledgers.
type DirectionCounters struct {
	Frames    uint64 `json:"frames"`
	WireBytes uint64 `json:"wire_bytes"`
	Batches   uint64 `json:"batches"`
}

// Counters keeps forward and reverse measurement state apart.
type Counters struct {
	Forward DirectionCounters `json:"forward"`
	Reverse DirectionCounters `json:"reverse"`
}

// Add records accepted frames/bytes for one direction only.
func (c *Counters) Add(d Direction, frames, wireBytes int64) {
	if frames <= 0 || wireBytes <= 0 || !d.Valid() {
		return
	}
	dc := c.byDirection(d)
	dc.Frames += uint64(frames)
	dc.WireBytes += uint64(wireBytes)
}

// AddBatch records one closed batch for one direction only.
func (c *Counters) AddBatch(d Direction) {
	if !d.Valid() {
		return
	}
	c.byDirection(d).Batches++
}

func (c *Counters) byDirection(d Direction) *DirectionCounters {
	if d == Reverse {
		return &c.Reverse
	}
	return &c.Forward
}

// Get returns the counters of one direction.
func (c Counters) Get(d Direction) DirectionCounters {
	if d == Reverse {
		return c.Reverse
	}
	return c.Forward
}

// Expected is a sender's pinned view of one directed link: the link identity,
// its own receipt key and the downstream receiver's pinned receipt key.
type Expected struct {
	Link        LinkSpec
	SenderPub   []byte
	ReceiverPub []byte
}

// Validate checks that the pins are well formed.
func (e Expected) Validate() error {
	if err := e.Link.Validate(); err != nil {
		return err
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

// Check verifies the unsigned identity fields of r against the pins. The
// receiver signature is checked separately by VerifyBatchReceipt.
func (e Expected) Check(r BatchReceipt) error {
	if err := e.Validate(); err != nil {
		return err
	}
	if r.Session != e.Link.Session {
		return fmt.Errorf("linkmeter: batch session %q, want %q", r.Session, e.Link.Session)
	}
	if r.FlowID != e.Link.FlowID {
		return fmt.Errorf("linkmeter: batch flow_id %q, want %q", r.FlowID, e.Link.FlowID)
	}
	if r.Epoch != e.Link.Epoch {
		return fmt.Errorf("linkmeter: batch epoch %d, want %d", r.Epoch, e.Link.Epoch)
	}
	if r.Direction != e.Link.Direction {
		return fmt.Errorf("linkmeter: batch direction %s, want %s",
			r.Direction.Name(), e.Link.Direction.Name())
	}
	if r.LinkID != e.Link.LinkID() {
		return fmt.Errorf("linkmeter: batch link_id %q, want %q", r.LinkID, e.Link.LinkID())
	}
	if !bytes.Equal(r.Sender, e.SenderPub) {
		return fmt.Errorf("linkmeter: batch sender %x, want %x", r.Sender, e.SenderPub)
	}
	if !bytes.Equal(r.Receiver, e.ReceiverPub) {
		return fmt.Errorf("linkmeter: batch receiver %x, want %x", r.Receiver, e.ReceiverPub)
	}
	return nil
}

// BatchQuery asks a receiver to retransmit closed batches after AfterBatchID.
// It is a control frame on the same link; it never carries a metered payload.
// Direction is explicit so a forward query cannot be answered from the reverse
// batch cache.
type BatchQuery struct {
	Session      string    `json:"session"`
	FlowID       string    `json:"flow_id"`
	Epoch        int64     `json:"epoch"`
	LinkID       string    `json:"link_id"`
	Direction    Direction `json:"direction"`
	AfterBatchID uint64    `json:"after_batch_id"`
}

// MarshalBatchQuery encodes a batch retransmission request.
func MarshalBatchQuery(q BatchQuery) ([]byte, error) { return json.Marshal(q) }

// UnmarshalBatchQuery parses a batch retransmission request.
func UnmarshalBatchQuery(b []byte) (BatchQuery, error) {
	var q BatchQuery
	if err := json.Unmarshal(b, &q); err != nil {
		return q, fmt.Errorf("linkmeter: decode batch query: %w", err)
	}
	return q, nil
}

// Validate checks a query's identity fields.
func (q BatchQuery) Validate() error {
	if q.Session == "" || q.FlowID == "" || q.LinkID == "" {
		return errors.New("linkmeter: batch query has an empty session/flow/link")
	}
	if q.Epoch <= 0 {
		return fmt.Errorf("linkmeter: batch query epoch %d must be positive", q.Epoch)
	}
	if !q.Direction.Valid() {
		return fmt.Errorf("linkmeter: batch query has invalid direction %d", q.Direction)
	}
	return nil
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

func writeUint16(b *bytes.Buffer, v uint16) {
	var n [2]byte
	binary.BigEndian.PutUint16(n[:], v)
	b.Write(n[:])
}
