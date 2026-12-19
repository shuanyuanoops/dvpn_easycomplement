package linkmeter

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"
	"time"
)

// Receiver is the downstream end of one directed link. It validates and
// batches accepted frames, signs one BatchReceipt when a batch closes, and
// keeps closed batches so a sender can repair a lost ACK with a BatchQuery.
//
// A batch never mixes session, flow, epoch, direction, link or tag: all of
// those are part of the receiver identity except the tag, which is part of the
// batch key. Duplicate sequence numbers are never counted twice; a duplicate is
// answered from the immutable closed-batch cache.
type Receiver struct {
	spec      LinkSpec
	key       Key
	senderPub []byte
	cfg       BatchConfig
	now       func() time.Time
	sess      *Session

	mu         sync.Mutex
	builders   map[string]*batchBuilder // tag bytes -> open batch
	openForSeq map[uint64]*batchBuilder
	closed     []BatchReceipt
	byID       map[uint64]BatchReceipt
	seen       map[uint64]uint64 // accepted seq -> closed batch id
	seenDigest map[uint64][32]byte
	counter    uint64
	counters   Counters

	// halfPath/halfFile are the optional receiver-only half-signed ledger. Every
	// closed batch is appended here as one JSONL line carrying this receiver's
	// Signature and NO sender countersignature. That is exactly what lets a
	// reader tell UNCOUNTERSIGNED (a receiver-signed half receipt exists) from
	// MISSING_RECEIVER (no receiver signature exists anywhere). halfErr keeps
	// the first best-effort write failure for HalfLedgerError, because
	// closeLocked must still return a receipt when the disk is unhappy.
	halfPath string
	halfFile *os.File
	halfErr  error
}

type batchBuilder struct {
	tag      []byte
	batchID  uint64
	openedAt time.Time
	first    uint64
	last     uint64
	bitmap   []byte
	frames   int
	bytes    int64
	digests  map[uint64][32]byte
}

// NewReceiver builds the receiver side of one directed link. senderPub is the
// upstream sender's receipt public key named inside every batch. sess is
// optional; when non-nil the receiver only accepts frames while it is ACTIVE
// and records per-direction counters into it.
func NewReceiver(spec LinkSpec, key Key, senderPub []byte, sess *Session, cfg BatchConfig) (*Receiver, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if len(key.Priv) != 64 || len(key.Pub) != 32 {
		return nil, errors.New("linkmeter: receiver has an invalid receipt key")
	}
	if len(senderPub) != 32 {
		return nil, fmt.Errorf("linkmeter: receiver sender_pub is %d bytes, want 32", len(senderPub))
	}
	return &Receiver{
		spec:       spec,
		key:        key,
		senderPub:  append([]byte(nil), senderPub...),
		cfg:        cfg.Normalized(),
		now:        time.Now,
		sess:       sess,
		builders:   make(map[string]*batchBuilder),
		openForSeq: make(map[uint64]*batchBuilder),
		byID:       make(map[uint64]BatchReceipt),
		seen:       make(map[uint64]uint64),
		seenDigest: make(map[uint64][32]byte),
	}, nil
}

// SetClock overrides the receiver clock (tests and deterministic replay).
func (r *Receiver) SetClock(now func() time.Time) {
	if now != nil {
		r.now = now
	}
}

// OpenHalfLedger starts writing every closed batch to path as one JSONL line
// and truncates any previous content. Each line is the receiver-signed
// BatchReceipt exactly as closeLocked produced it, so Signature is set and
// SenderSignature is empty. An empty path disables (and closes) the ledger.
//
// The half ledger is the receiver's own copy of what it attested. Persisting it
// is what lets settlement tell a batch the sender never countersigned
// (UNCOUNTERSIGNED) from a batch the receiver never signed at all
// (MISSING_RECEIVER), instead of treating both as one missing-evidence case.
func (r *Receiver) OpenHalfLedger(path string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.halfFile != nil {
		f, old := r.halfFile, r.halfPath
		r.halfFile, r.halfPath = nil, ""
		if err := f.Close(); err != nil {
			return fmt.Errorf("linkmeter: close previous half-signed batch ledger %q: %w", old, err)
		}
	}
	if path == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("linkmeter: open half-signed batch ledger %q: %w", path, err)
	}
	r.halfPath = path
	r.halfFile = f
	r.halfErr = nil
	return nil
}

// Close closes the half-signed ledger if one is open. It is safe to call more
// than once and when no ledger was opened. The in-memory closed-batch cache is
// left intact because it is the retransmission source, not disk state.
func (r *Receiver) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, path := r.halfFile, r.halfPath
	r.halfFile, r.halfPath = nil, ""
	if f == nil {
		return nil
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("linkmeter: close half-signed batch ledger %q: %w", path, err)
	}
	return nil
}

// HalfLedgerError returns the first best-effort half-ledger write failure, or
// nil when every closed batch reached the file. A write failure never blocks
// closeLocked: the receipt stays in the in-memory cache so a BatchQuery can
// still repair it, but that batch is absent from the half ledger.
func (r *Receiver) HalfLedgerError() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.halfErr
}

// Spec returns the directed link identity.
func (r *Receiver) Spec() LinkSpec { return r.spec }

// LinkID is the receiver's direction-specific link identity.
func (r *Receiver) LinkID() string { return r.spec.LinkID() }

// Direction is the direction this receiver meters.
func (r *Receiver) Direction() Direction { return r.spec.Direction }

// Has reports whether seq has already been accepted (open or closed).
func (r *Receiver) Has(seq uint64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.seen[seq]; ok {
		return true
	}
	_, ok := r.openForSeq[seq]
	return ok
}

// Accept validates one received frame and adds it to the open batch for its
// tag. It returns any batches closed by this call (frame threshold, interval,
// or sequence-span limit), whether the frame was fresh, and an error.
//
// wireBytes must be len(inner) from the authenticated frame, never a
// sender-declared field. payload is the exact received ciphertext used for the
// batch payload commitment.
func (r *Receiver) Accept(tag uint64, seq uint64, wireBytes int64, payload []byte) ([]BatchReceipt, bool, error) {
	if seq == 0 {
		return nil, false, errors.New("linkmeter: receiver got seq 0")
	}
	if wireBytes <= 0 || wireBytes > MaxReceiptBytes {
		return nil, false, fmt.Errorf("linkmeter: receiver got %d wire bytes outside (0,%d]",
			wireBytes, MaxReceiptBytes)
	}
	if r.sess != nil {
		if st := r.sess.State(); st != SessionActive {
			return nil, false, fmt.Errorf("linkmeter: session %s is %s; refusing to meter",
				r.sess.ID, st)
		}
	}

	digest := PayloadDigest(payload)
	now := r.now()

	r.mu.Lock()
	defer r.mu.Unlock()

	if id, ok := r.seen[seq]; ok {
		if prev, ok := r.seenDigest[seq]; ok && prev != digest {
			return nil, false, fmt.Errorf(
				"linkmeter: conflicting duplicate for %s seq %d", r.spec.LinkID(), seq)
		}
		b, ok := r.byID[id]
		if !ok {
			return nil, false, fmt.Errorf("linkmeter: closed batch %d missing for seq %d", id, seq)
		}
		return []BatchReceipt{b}, false, nil
	}
	if b, ok := r.openForSeq[seq]; ok {
		if prev, ok := b.digests[seq]; ok && prev != digest {
			return nil, false, fmt.Errorf(
				"linkmeter: conflicting open duplicate for %s seq %d", r.spec.LinkID(), seq)
		}
		return nil, false, nil
	}

	tagBytes := TagBytes(tag)
	key := string(tagBytes)
	b := r.builders[key]
	if b != nil {
		if seq < b.first || seq > b.last {
			newFirst, newLast := b.first, b.last
			if seq < newFirst {
				newFirst = seq
			}
			if seq > newLast {
				newLast = seq
			}
			if (newLast-newFirst+8)/8 > MaxBatchBitmapBytes {
				// The sequence gap would make the receipt too large. Close the
				// current batch honestly (gaps stay unset) and start a new one.
				closed := []BatchReceipt{r.closeLocked(b, now)}
				if err := r.addNewLocked(tagBytes, seq, wireBytes, digest, now); err != nil {
					return nil, false, err
				}
				if err := r.recordAcceptedLocked(wireBytes); err != nil {
					return nil, false, err
				}
				cur := r.builders[key]
				if cur != nil && (cur.frames >= r.cfg.MaxBatchFrames || now.Sub(cur.openedAt) >= r.cfg.MaxBatchInterval) {
					closed = append(closed, r.closeLocked(cur, now))
				}
				return closed, true, nil
			}
			if err := r.extendLocked(b, seq, wireBytes, digest); err != nil {
				return nil, false, err
			}
		} else {
			if BitmapHas(b.bitmap, b.first, seq) {
				// openForSeq above should have caught this; keep the check for
				// defence in depth so a bitmap bug cannot double count.
				return nil, false, nil
			}
			if err := BitmapSet(b.bitmap, b.first, seq); err != nil {
				return nil, false, err
			}
			b.frames++
			b.bytes += wireBytes
			b.digests[seq] = digest
			r.openForSeq[seq] = b
		}
	} else {
		if err := r.addNewLocked(tagBytes, seq, wireBytes, digest, now); err != nil {
			return nil, false, err
		}
	}

	if err := r.recordAcceptedLocked(wireBytes); err != nil {
		return nil, false, err
	}

	cur := r.builders[key]
	if cur == nil {
		return nil, false, errors.New("linkmeter: internal batch state lost")
	}
	// The session counts an accepted frame even while its batch is open; the
	// closed batch receipt is the auditable artifact and the batch counter is
	// incremented only on close.
	if cur.frames >= r.cfg.MaxBatchFrames || now.Sub(cur.openedAt) >= r.cfg.MaxBatchInterval {
		closed := r.closeLocked(cur, now)
		return []BatchReceipt{closed}, true, nil
	}
	return nil, true, nil
}

func (r *Receiver) addNewLocked(tagBytes []byte, seq uint64, wireBytes int64, digest [32]byte, now time.Time) error {
	r.counter++
	id, err := MakeBatchID(r.spec.Epoch, r.counter)
	if err != nil {
		r.counter--
		return err
	}
	b := &batchBuilder{
		tag:      append([]byte(nil), tagBytes...),
		batchID:  id,
		openedAt: now,
		first:    seq,
		last:     seq,
		bitmap:   make([]byte, 1),
		frames:   1,
		bytes:    wireBytes,
		digests:  map[uint64][32]byte{seq: digest},
	}
	if err := BitmapSet(b.bitmap, seq, seq); err != nil {
		return err
	}
	r.builders[string(tagBytes)] = b
	r.openForSeq[seq] = b
	if r.sess != nil {
		if err := r.sess.OpenBatch(); err != nil {
			return err
		}
	}
	return nil
}

// extendLocked rebuilds the bitmap when an out-of-order frame expands the
// batch's sequence range. Rebuilding is cheap: a batch is capped at a bounded
// bitmap.
func (r *Receiver) extendLocked(b *batchBuilder, seq uint64, wireBytes int64, digest [32]byte) error {
	newFirst, newLast := b.first, b.last
	if seq < newFirst {
		newFirst = seq
	}
	if seq > newLast {
		newLast = seq
	}
	span := newLast - newFirst + 1
	if (span+7)/8 > MaxBatchBitmapBytes {
		return fmt.Errorf("linkmeter: batch bitmap would be %d bytes, maximum %d",
			(span+7)/8, MaxBatchBitmapBytes)
	}
	nb := make([]byte, (span+7)/8)
	for i := uint64(0); i < uint64(len(b.bitmap))*8; i++ {
		if b.bitmap[i/8]&(1<<(i%8)) == 0 {
			continue
		}
		oldSeq := b.first + i
		if err := BitmapSet(nb, newFirst, oldSeq); err != nil {
			return err
		}
	}
	if err := BitmapSet(nb, newFirst, seq); err != nil {
		return err
	}
	b.bitmap = nb
	b.first = newFirst
	b.last = newLast
	b.frames++
	b.bytes += wireBytes
	b.digests[seq] = digest
	r.openForSeq[seq] = b
	return nil
}

// recordAcceptedLocked updates the receiver's own per-direction counters and
// the session counters. frames==0 is used when the frame was already added
// during a span rebuild; the caller must then have added it.
func (r *Receiver) recordAcceptedLocked(wireBytes int64) error {
	if wireBytes > 0 {
		r.counters.Add(r.spec.Direction, 1, wireBytes)
		if r.sess != nil {
			if err := r.sess.RecordAccepted(r.spec.Direction, 1, wireBytes); err != nil {
				return err
			}
		}
	}
	return nil
}

// closeLocked finalizes a builder, signs one BatchReceipt, caches it for
// retransmission and moves every accepted seq into the closed-batch dedupe map.
func (r *Receiver) closeLocked(b *batchBuilder, now time.Time) BatchReceipt {
	rec := BatchReceipt{
		Version:        BatchVersion,
		Tag:            append([]byte(nil), b.tag...),
		Epoch:          r.spec.Epoch,
		BatchID:        b.batchID,
		Direction:      r.spec.Direction,
		Session:        r.spec.Session,
		FlowID:         r.spec.FlowID,
		LinkID:         r.spec.LinkID(),
		Sender:         append([]byte(nil), r.senderPub...),
		Receiver:       append([]byte(nil), r.key.Pub...),
		FirstSeq:       b.first,
		LastSeq:        b.last,
		AcceptedFrames: uint64(b.frames),
		AcceptedBytes:  uint64(b.bytes),
		AcceptedBitmap: append([]byte(nil), b.bitmap...),
		CreatedAt:      now.UnixNano(),
	}
	rec.PayloadHash, _ = PayloadChain(rec, func(seq uint64) ([32]byte, bool) {
		d, ok := b.digests[seq]
		return d, ok
	})
	// SignBatchReceipt validates the receipt before signing. A construction bug
	// would leave Signature empty; Accept returns that receipt and the sender
	// rejects it rather than silently counting it.
	signed := true
	if err := SignBatchReceipt(&rec, r.key.Priv); err != nil {
		rec.Signature = nil
		signed = false
	}
	// Persist the receiver's half of the record before the batch is cached. A
	// line is written only for a fully signed receipt, never for a malformed or
	// unsigned one, and one line per close is the whole contract. A write error
	// is kept for HalfLedgerError instead of failing closeLocked, whose
	// signature has to stay BatchReceipt.
	if signed && r.halfFile != nil {
		r.appendHalfLocked(rec)
	}
	for i := uint64(0); i < uint64(len(b.bitmap))*8; i++ {
		if b.bitmap[i/8]&(1<<(i%8)) == 0 {
			continue
		}
		seq := b.first + i
		delete(r.openForSeq, seq)
		r.seen[seq] = b.batchID
		r.seenDigest[seq] = b.digests[seq]
	}
	delete(r.builders, string(b.tag))
	r.closed = append(r.closed, rec)
	r.byID[b.batchID] = rec
	r.counters.AddBatch(r.spec.Direction)
	if r.sess != nil {
		r.sess.ClosedBatch()
		_ = r.sess.RecordBatch(r.spec.Direction)
	}
	return rec
}

// appendHalfLocked appends the receiver-signed receipt as exactly one JSONL
// line. The caller must hold r.mu and must have verified rec.Signature. The
// stored line deliberately carries no SenderSignature: a half receipt means
// "the receiver signed this accepted set, no sender countersigned it", and
// writing anything else here would blur the UNCOUNTERSIGNED vs
// MISSING_RECEIVER distinction the ledger exists to make.
func (r *Receiver) appendHalfLocked(rec BatchReceipt) {
	rec.SenderSignature = nil
	line, err := json.Marshal(rec)
	if err == nil {
		line = append(line, '\n')
		_, err = r.halfFile.Write(line)
	}
	if err != nil && r.halfErr == nil {
		r.halfErr = fmt.Errorf("linkmeter: write half-signed batch ledger %q: %w", r.halfPath, err)
	}
}

// Flush closes every open batch whose MaxBatchInterval has elapsed. The data
// plane calls this on a short ticker so low traffic still produces receipts.
func (r *Receiver) Flush(now time.Time) []BatchReceipt {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []BatchReceipt
	for _, b := range r.snapshotBuildersLocked() {
		if now.Sub(b.openedAt) >= r.cfg.MaxBatchInterval {
			out = append(out, r.closeLocked(b, now))
		}
	}
	sortReceipts(out)
	return out
}

// FlushAll closes every open batch immediately. It is used when a sender
// explicitly asks for pending batches and at a clean shutdown.
func (r *Receiver) FlushAll() []BatchReceipt {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []BatchReceipt
	for _, b := range r.snapshotBuildersLocked() {
		out = append(out, r.closeLocked(b, r.now()))
	}
	sortReceipts(out)
	return out
}

func (r *Receiver) snapshotBuildersLocked() []*batchBuilder {
	out := make([]*batchBuilder, 0, len(r.builders))
	for _, b := range r.builders {
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].batchID < out[j].batchID })
	return out
}

// CachedAfter returns closed batches with BatchID > after, in numeric id order.
func (r *Receiver) CachedAfter(after uint64) []BatchReceipt {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]BatchReceipt, 0, len(r.closed))
	for _, b := range r.closed {
		if b.BatchID > after {
			out = append(out, b)
		}
	}
	sortReceipts(out)
	return out
}

// FlushAndCachedAfter closes open batches and returns every cached batch after
// after. A query is the sender's signal that it is still missing something, so
// flushing a small low-traffic batch here is correct and bounded.
func (r *Receiver) FlushAndCachedAfter(after uint64) []BatchReceipt {
	r.FlushAll()
	return r.CachedAfter(after)
}

// Cached returns every closed batch.
func (r *Receiver) Cached() []BatchReceipt { return r.CachedAfter(0) }

// Counters returns the receiver's own per-direction snapshot.
func (r *Receiver) Counters() Counters {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.counters
}

// OpenBatches returns the number of currently open batches.
func (r *Receiver) OpenBatches() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.builders)
}

// Matches checks that q names this receiver.
func (r *Receiver) Matches(q BatchQuery) error {
	if q.Session != r.spec.Session {
		return fmt.Errorf("linkmeter: query session %q, want %q", q.Session, r.spec.Session)
	}
	if q.FlowID != r.spec.FlowID {
		return fmt.Errorf("linkmeter: query flow %q, want %q", q.FlowID, r.spec.FlowID)
	}
	if q.Epoch != r.spec.Epoch {
		return fmt.Errorf("linkmeter: query epoch %d, want %d", q.Epoch, r.spec.Epoch)
	}
	if q.LinkID != r.spec.LinkID() {
		return fmt.Errorf("linkmeter: query link %q, want %q", q.LinkID, r.spec.LinkID())
	}
	if q.Direction != r.spec.Direction {
		return fmt.Errorf("linkmeter: query direction %s, want %s",
			q.Direction.Name(), r.spec.Direction.Name())
	}
	return nil
}

func sortReceipts(rs []BatchReceipt) {
	sort.Slice(rs, func(i, j int) bool { return rs[i].BatchID < rs[j].BatchID })
}

// batchesEqual reports whether two receipts are byte-identical, used by tests
// and retransmission checks.
func batchesEqual(a, b BatchReceipt) bool {
	ab, _ := MarshalBatchReceipt(a)
	bb, _ := MarshalBatchReceipt(b)
	return bytes.Equal(ab, bb)
}
