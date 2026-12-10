package linkmeter

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
)

// Confirmer records only receipts that a sender pinned and verified. It streams
// them to an append-only JSONL file in strictly increasing seq order: a
// receipt that arrives early is buffered until every lower seq is present, and
// an exact retransmission is ignored. A same-seq receipt with different
// contents is rejected as a conflict.
//
// There is intentionally no Merkle tree and no batching: one accepted data
// frame is one receipt with Packets == 1. The file is therefore a simple
// per-link ledger, not a claim of an aggregate proof.
type Confirmer struct {
	exp  Expected
	path string
	f    *os.File

	mu      sync.Mutex
	next    uint64 // next seq that may be appended, starts at 1
	pending map[uint64]Receipt
	seen    map[uint64]Receipt
	count   int64
	bytes   int64
	packets int64
}

// NewConfirmer opens path for the verified ledger. An empty path keeps the
// confirmer in memory only; the sender still verifies every receipt.
func NewConfirmer(exp Expected, path string) (*Confirmer, error) {
	if err := exp.Validate(); err != nil {
		return nil, err
	}
	c := &Confirmer{
		exp:     exp,
		path:    path,
		next:    1,
		pending: make(map[uint64]Receipt),
		seen:    make(map[uint64]Receipt),
	}
	if path != "" {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("linkmeter: open receipt ledger %q: %w", path, err)
		}
		c.f = f
	}
	return c, nil
}

// Accept verifies one receipt against the pinned link and records it.
func (c *Confirmer) Accept(r Receipt) error {
	if err := c.exp.Check(r); err != nil {
		return err
	}
	// This loop is per-frame only; a receipt that claims a batch would make
	// the packet count meaningless here, so reject it rather than pretend.
	if r.Packets != 1 {
		return fmt.Errorf("linkmeter: per-frame ledger rejects packets=%d for %s seq %d",
			r.Packets, r.LinkID, r.Seq)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if r.Seq < c.next {
		prev, ok := c.seen[r.Seq]
		if ok && receiptsEqual(prev, r) {
			return nil // exact retransmission; already counted once
		}
		return fmt.Errorf("linkmeter: conflicting receipt for %s seq %d", r.LinkID, r.Seq)
	}
	if prev, ok := c.pending[r.Seq]; ok {
		if !receiptsEqual(prev, r) {
			return fmt.Errorf("linkmeter: conflicting pending receipt for %s seq %d", r.LinkID, r.Seq)
		}
		if r.Seq != c.next {
			return nil
		}
		// A previous ledger write failed and left this seq in pending. Retry
		// the commit instead of treating the duplicate as already recorded.
		if err := c.commitLocked(r); err != nil {
			return err
		}
		delete(c.pending, r.Seq)
		return c.drainLocked()
	}
	if r.Seq == c.next {
		if err := c.commitLocked(r); err != nil {
			return err
		}
		return c.drainLocked()
	}
	c.pending[r.Seq] = r
	return nil
}

// commitLocked appends r to the ledger and advances next. The file write
// happens before in-memory accounting, so a failed write leaves a gap that a
// retransmission can fill instead of silently numbering past it.
func (c *Confirmer) commitLocked(r Receipt) error {
	if c.f != nil {
		b, err := json.Marshal(r)
		if err != nil {
			return fmt.Errorf("linkmeter: encode receipt: %w", err)
		}
		b = append(b, '\n')
		if _, err := c.f.Write(b); err != nil {
			return fmt.Errorf("linkmeter: write receipt ledger %q: %w", c.path, err)
		}
	}
	c.seen[r.Seq] = r
	c.next = r.Seq + 1
	c.count++
	c.bytes += r.Bytes
	c.packets += r.Packets
	return nil
}

func (c *Confirmer) drainLocked() error {
	for {
		r, ok := c.pending[c.next]
		if !ok {
			return nil
		}
		if err := c.commitLocked(r); err != nil {
			return err
		}
		delete(c.pending, r.Seq)
	}
}

// LastContiguous is the highest seq for which the ledger has no gap.
func (c *Confirmer) LastContiguous() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.next - 1
}

// Stats is a snapshot of what was confirmed on this link.
type Stats struct {
	Confirmed uint64
	Count     int64
	Bytes     int64
	Packets   int64
	Pending   int
}

// Snapshot returns the current confirmed totals.
func (c *Confirmer) Snapshot() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Stats{
		Confirmed: c.next - 1,
		Count:     c.count,
		Bytes:     c.bytes,
		Packets:   c.packets,
		Pending:   len(c.pending),
	}
}

// Close closes the ledger file.
func (c *Confirmer) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.f == nil {
		return nil
	}
	err := c.f.Close()
	c.f = nil
	return err
}

// Sender is the upstream end of one link. It assigns the link's own sequence
// numbers, remembers the exact received-ciphertext byte count it expects for
// each seq, and accepts only a receipt signed by the pinned downstream
// receiver with exactly those contents.
type Sender struct {
	exp  Expected
	conf *Confirmer

	mu        sync.Mutex
	sent      uint64
	sentBytes map[uint64]int64
}

// NewSender builds the sender side of one link. outPath may be empty to verify
// without writing a ledger.
func NewSender(exp Expected, outPath string) (*Sender, error) {
	conf, err := NewConfirmer(exp, outPath)
	if err != nil {
		return nil, err
	}
	return &Sender{
		exp:       exp,
		conf:      conf,
		sentBytes: make(map[uint64]int64),
	}, nil
}

// LinkID is the link this sender meters.
func (s *Sender) LinkID() string { return s.exp.LinkID }

// NextSeq allocates the next independent sequence number on this link and
// records the received-ciphertext byte count that the matching receipt must
// name. Callers must pass len(inner) as received on the wire, never a
// sender-declared metering field.
func (s *Sender) NextSeq(bytes int64) (uint64, error) {
	if bytes < 0 {
		return 0, fmt.Errorf("linkmeter: negative frame bytes %d", bytes)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent++
	s.sentBytes[s.sent] = bytes
	return s.sent, nil
}

// Sent is the highest sequence number allocated on this link.
func (s *Sender) Sent() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sent
}

// QueryAfter is the seq after which the sender still needs receipts.
func (s *Sender) QueryAfter() uint64 { return s.conf.LastContiguous() }

// Accept validates a receipt against the sender's pins, the allocated seq and
// the exact metered byte count, then records it once.
func (s *Sender) Accept(r Receipt) error {
	s.mu.Lock()
	sent := s.sent
	wantBytes, ok := s.sentBytes[r.Seq]
	s.mu.Unlock()
	if r.Seq == 0 || r.Seq > sent {
		return fmt.Errorf("linkmeter: receipt seq %d for unsent frame on %s (sent=%d)",
			r.Seq, s.exp.LinkID, sent)
	}
	if !ok {
		return fmt.Errorf("linkmeter: receipt seq %d was never allocated on %s", r.Seq, s.exp.LinkID)
	}
	if r.Bytes != wantBytes {
		return fmt.Errorf("linkmeter: receipt bytes mismatch on %s seq %d: got %d want %d",
			s.exp.LinkID, r.Seq, r.Bytes, wantBytes)
	}
	return s.conf.Accept(r)
}

// Status is the sender's view of one link.
type Status struct {
	LinkID    string
	Sent      uint64
	Confirmed uint64
	Pending   int
	Bytes     int64
	Packets   int64
	Complete  bool
}

// Status returns a snapshot; Complete means every allocated seq was confirmed
// exactly once.
func (s *Sender) Status() Status {
	s.mu.Lock()
	sent := s.sent
	s.mu.Unlock()
	st := s.conf.Snapshot()
	return Status{
		LinkID:    s.exp.LinkID,
		Sent:      sent,
		Confirmed: st.Confirmed,
		Pending:   st.Pending,
		Bytes:     st.Bytes,
		Packets:   st.Packets,
		Complete:  st.Confirmed == sent && st.Pending == 0,
	}
}

// Complete reports whether every allocated seq has a recorded receipt.
func (s *Sender) Complete() bool { return s.Status().Complete }

// Close closes the ledger. It returns an error when receipts are still missing
// so a caller cannot silently claim a complete link.
func (s *Sender) Close() error {
	st := s.Status()
	err := s.conf.Close()
	if !st.Complete {
		gap := fmt.Errorf("linkmeter: link %s incomplete: sent=%d confirmed=%d pending=%d bytes=%d packets=%d",
			st.LinkID, st.Sent, st.Confirmed, st.Pending, st.Bytes, st.Packets)
		if err != nil {
			return fmt.Errorf("%v; close ledger: %w", gap, err)
		}
		return gap
	}
	return err
}
