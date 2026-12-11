package linkmeter

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
)

// Sender is the upstream end of one directed link. It assigns the link's own
// sequence numbers, remembers the exact wire byte count and payload digest it
// sent for each seq, verifies the receiver's BatchReceipt field by field, then
// countersigns the accepted result and appends the dual-signed batch to its
// ledger.
//
// The countersignature is deliberately described as a countersignature, not as
// a pre-send commitment: a sender cannot know the receiver's accepted bitmap in
// advance. The batch header (including the receiver signature) is what the
// sender signs. This binds both parties to one record but cannot stop collusion
// between them; see the final report.
type Sender struct {
	exp  Expected
	key  Key
	cfg  BatchConfig
	sess *Session

	path string
	f    *os.File

	mu        sync.Mutex
	sent      uint64
	tags      map[uint64]uint64
	sizes     map[uint64]int64
	digests   map[uint64][32]byte
	accepted  map[uint64]uint64 // seq -> batch id
	batches   map[uint64]BatchReceipt
	received  map[uint64]bool
	nextBatch uint64
	count     int64
	bytes     int64
}

// NewSender builds the sender side of one directed link. local is this
// sender's receipt key; its public half must equal exp.SenderPub. outPath may
// be empty to verify without writing a ledger.
func NewSender(exp Expected, local Key, sess *Session, outPath string, cfg BatchConfig) (*Sender, error) {
	if err := exp.Validate(); err != nil {
		return nil, err
	}
	if len(local.Priv) != 64 || len(local.Pub) != 32 {
		return nil, errors.New("linkmeter: sender has an invalid receipt key")
	}
	if !bytes.Equal(local.Pub, exp.SenderPub) {
		return nil, errors.New("linkmeter: sender key does not match expected sender_pub")
	}
	s := &Sender{
		exp:       exp,
		key:       local,
		cfg:       cfg.Normalized(),
		sess:      sess,
		path:      outPath,
		tags:      make(map[uint64]uint64),
		sizes:     make(map[uint64]int64),
		digests:   make(map[uint64][32]byte),
		accepted:  make(map[uint64]uint64),
		batches:   make(map[uint64]BatchReceipt),
		received:  make(map[uint64]bool),
		nextBatch: BatchIDBase(exp.Link.Epoch) | 1,
	}
	if outPath != "" {
		f, err := os.OpenFile(outPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("linkmeter: open batch ledger %q: %w", outPath, err)
		}
		s.f = f
	}
	return s, nil
}

// LinkID is the direction-specific link this sender meters.
func (s *Sender) LinkID() string { return s.exp.Link.LinkID() }

// Direction is the direction this sender meters.
func (s *Sender) Direction() Direction { return s.exp.Link.Direction }

// NextSeq allocates the next independent sequence number on this link and
// records the exact wire byte count and payload digest that the matching batch
// must attest. Callers pass len(inner) as received on the wire, never a
// sender-declared metering field.
func (s *Sender) NextSeq(tag uint64, wireBytes int64, payload []byte) (uint64, error) {
	if wireBytes <= 0 || wireBytes > MaxReceiptBytes {
		return 0, fmt.Errorf("linkmeter: sender got %d wire bytes outside (0,%d]",
			wireBytes, MaxReceiptBytes)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent++
	s.tags[s.sent] = tag
	s.sizes[s.sent] = wireBytes
	s.digests[s.sent] = PayloadDigest(payload)
	return s.sent, nil
}

// Sent is the highest sequence number allocated on this link.
func (s *Sender) Sent() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sent
}

// QueryAfter is the last contiguous verified batch id; the next BatchQuery asks
// for everything after it.
func (s *Sender) QueryAfter() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.nextBatch - 1
}

// AcceptBatch verifies one receiver-signed batch against this sender's pins and
// sent-frame ledger, countersigns it, records it exactly once and writes it to
// the JSONL ledger.
func (s *Sender) AcceptBatch(b BatchReceipt) error {
	if err := s.exp.Check(b); err != nil {
		return err
	}
	if err := b.Validate(); err != nil {
		return err
	}
	if err := VerifyBatchReceipt(b); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if prev, ok := s.batches[b.BatchID]; ok {
		if receiptsEquivalent(prev, b) {
			return nil // exact retransmission; already counted once
		}
		return fmt.Errorf("linkmeter: conflicting retransmission of batch %d on %s",
			b.BatchID, s.exp.Link.LinkID())
	}

	if b.LastSeq > s.sent {
		return fmt.Errorf("linkmeter: batch %d claims seq %d..%d but only %d frames were sent",
			b.BatchID, b.FirstSeq, b.LastSeq, s.sent)
	}
	batchTag, err := TagFromBytes(b.Tag)
	if err != nil {
		return err
	}

	var acceptedBytes uint64
	digests := make(map[uint64][32]byte, b.AcceptedFrames)
	err = BitmapForeach(b.AcceptedBitmap, b.FirstSeq, func(seq uint64) error {
		size, ok := s.sizes[seq]
		if !ok {
			return fmt.Errorf("linkmeter: batch %d accepts unsent seq %d", b.BatchID, seq)
		}
		if tag, ok := s.tags[seq]; !ok || tag != batchTag {
			return fmt.Errorf("linkmeter: batch %d tag %d does not match seq %d tag %d",
				b.BatchID, batchTag, seq, tag)
		}
		if id, ok := s.accepted[seq]; ok {
			return fmt.Errorf("linkmeter: seq %d already accepted in batch %d (batch %d repeats it)",
				seq, id, b.BatchID)
		}
		acceptedBytes += uint64(size)
		digests[seq] = s.digests[seq]
		return nil
	})
	if err != nil {
		return err
	}
	if acceptedBytes != b.AcceptedBytes {
		return fmt.Errorf("linkmeter: batch %d accepted_bytes=%d, sender ledger says %d for its bitmap",
			b.BatchID, b.AcceptedBytes, acceptedBytes)
	}
	wantHash, err := PayloadChain(b, func(seq uint64) ([32]byte, bool) {
		d, ok := digests[seq]
		return d, ok
	})
	if err != nil {
		return err
	}
	if !bytes.Equal(wantHash, b.PayloadHash) {
		return fmt.Errorf("linkmeter: batch %d payload_hash does not match the sent payloads", b.BatchID)
	}

	// The receiver's statement is now fully verified. Countersign exactly that
	// statement before any accounting or ledger write can observe it.
	if err := SignBatchSender(&b, s.key.Priv); err != nil {
		return err
	}
	if s.f != nil {
		line, err := json.Marshal(b)
		if err != nil {
			return fmt.Errorf("linkmeter: encode batch ledger: %w", err)
		}
		line = append(line, '\n')
		if _, err := s.f.Write(line); err != nil {
			return fmt.Errorf("linkmeter: write batch ledger %q: %w", s.path, err)
		}
	}

	s.batches[b.BatchID] = b
	s.received[b.BatchID] = true
	for seq := range digests {
		s.accepted[seq] = b.BatchID
	}
	s.count += int64(b.AcceptedFrames)
	s.bytes += int64(b.AcceptedBytes)
	for s.received[s.nextBatch] {
		s.nextBatch++
	}
	return nil
}

// receiptsEquivalent compares everything except the sender countersignature.
// It is used for an idempotent retransmission check.
func receiptsEquivalent(a, b BatchReceipt) bool {
	a.SenderSignature = nil
	b.SenderSignature = nil
	ab, err1 := MarshalBatchReceipt(a)
	bb, err2 := MarshalBatchReceipt(b)
	return err1 == nil && err2 == nil && bytes.Equal(ab, bb)
}

// Status is the sender's view of one directed link.
type Status struct {
	LinkID    string
	Sent      uint64
	Confirmed uint64
	Pending   uint64
	Bytes     int64
	Packets   int64
	Batches   int
	Complete  bool
}

// Status returns a snapshot. Complete means every allocated seq is covered by a
// verified batch bitmap exactly once.
func (s *Sender) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	confirmed := uint64(len(s.accepted))
	return Status{
		LinkID:    s.exp.Link.LinkID(),
		Sent:      s.sent,
		Confirmed: confirmed,
		Pending:   s.sent - confirmed,
		Bytes:     s.bytes,
		Packets:   int64(confirmed),
		Batches:   len(s.batches),
		Complete:  confirmed == s.sent,
	}
}

// Complete reports whether every allocated seq has a verified batch receipt.
func (s *Sender) Complete() bool { return s.Status().Complete }

// Accept (legacy name) is an alias for AcceptBatch.
func (s *Sender) Accept(b BatchReceipt) error { return s.AcceptBatch(b) }

// Batches returns the verified dual-signed batches in id order.
func (s *Sender) Batches() []BatchReceipt {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]BatchReceipt, 0, len(s.batches))
	for _, b := range s.batches {
		out = append(out, b)
	}
	sortReceipts(out)
	return out
}

// Close closes the ledger. It returns an error when some allocated seq has no
// verified batch, so a caller cannot silently claim a complete link.
func (s *Sender) Close() error {
	st := s.Status()
	s.mu.Lock()
	var err error
	if s.f != nil {
		err = s.f.Close()
		s.f = nil
	}
	s.mu.Unlock()
	if !st.Complete {
		gap := fmt.Errorf("linkmeter: link %s incomplete: sent=%d confirmed=%d pending=%d bytes=%d packets=%d batches=%d",
			st.LinkID, st.Sent, st.Confirmed, st.Pending, st.Bytes, st.Packets, st.Batches)
		if err != nil {
			return fmt.Errorf("%v; close ledger: %w", gap, err)
		}
		return gap
	}
	return err
}
