package linkmeter

import (
	"fmt"
	"sort"
	"sync"
)

// Receiver is the downstream end of one link. It signs exactly one receipt per
// data frame it accepts and keeps the signed receipts so a sender can repair a
// lost ACK with a Query.
type Receiver struct {
	session   string
	epoch     int64
	position  int
	linkID    string
	key       Key
	senderPub []byte

	mu    sync.Mutex
	cache map[uint64]Receipt
	order []uint64
}

// NewReceiver builds the receiver side of link session/position for a
// settlement epoch. senderPub is the upstream sender's receipt public key,
// which is named inside each receipt. The epoch is signed into every receipt,
// so a ledger cannot be replayed under a different settlement epoch.
func NewReceiver(session string, epoch int64, position int, key Key, senderPub []byte) (*Receiver, error) {
	if session == "" {
		return nil, fmt.Errorf("linkmeter: receiver needs a session")
	}
	if epoch <= 0 {
		return nil, fmt.Errorf("linkmeter: receiver epoch %d must be positive", epoch)
	}
	if position < 0 || position > 2 {
		return nil, fmt.Errorf("linkmeter: receiver position %d out of range", position)
	}
	if len(key.Priv) != 64 || len(key.Pub) != 32 {
		return nil, fmt.Errorf("linkmeter: receiver has an invalid receipt key")
	}
	if len(senderPub) != 32 {
		return nil, fmt.Errorf("linkmeter: receiver sender_pub is %d bytes, want 32", len(senderPub))
	}
	return &Receiver{
		session:   session,
		epoch:     epoch,
		position:  position,
		linkID:    LinkID(session, position),
		key:       key,
		senderPub: append([]byte(nil), senderPub...),
		cache:     make(map[uint64]Receipt),
	}, nil
}

// LinkID is the receiver's link identity (session + "/" + position).
func (r *Receiver) LinkID() string { return r.linkID }

// Receipt returns a signed receipt for one delivered data frame. The caller
// must pass the exact number of ciphertext bytes it received for this frame
// (len(inner) from the frame's length prefix), so the signature attests the
// bytes that actually arrived rather than a value copied from the sender's
// header. Re-delivery of the same seq with the same byte count returns the
// previously signed receipt instead of signing a second, conflicting one. A
// same-seq frame with a different byte count is rejected.
func (r *Receiver) Receipt(seq uint64, bytes, packets int64) (Receipt, error) {
	if seq == 0 {
		return Receipt{}, fmt.Errorf("linkmeter: receiver got seq 0")
	}
	if bytes < 0 || packets < 0 {
		return Receipt{}, fmt.Errorf("linkmeter: receiver got negative bytes/packets")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if prev, ok := r.cache[seq]; ok {
		if prev.Bytes != bytes || prev.Packets != packets {
			return Receipt{}, fmt.Errorf(
				"linkmeter: conflicting delivery for %s seq %d: have bytes=%d packets=%d, got bytes=%d packets=%d",
				r.linkID, seq, prev.Bytes, prev.Packets, bytes, packets)
		}
		return prev, nil
	}
	rec := Receipt{
		Session:     r.session,
		Epoch:       r.epoch,
		LinkID:      r.linkID,
		Seq:         seq,
		Bytes:       bytes,
		Packets:     packets,
		SenderPub:   append([]byte(nil), r.senderPub...),
		ReceiverPub: append([]byte(nil), r.key.Pub...),
	}
	if err := SignReceipt(&rec, r.key.Priv); err != nil {
		return Receipt{}, err
	}
	r.cache[seq] = rec
	r.order = append(r.order, seq)
	return rec, nil
}

// CachedAfter returns up to limit signed receipts with seq > after, in
// increasing seq order. It is used to answer a sender's Query.
func (r *Receiver) CachedAfter(after uint64, limit int) []Receipt {
	r.mu.Lock()
	seqs := make([]uint64, 0, len(r.order))
	for _, seq := range r.order {
		if seq > after {
			seqs = append(seqs, seq)
		}
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	if limit > 0 && len(seqs) > limit {
		seqs = seqs[:limit]
	}
	out := make([]Receipt, 0, len(seqs))
	for _, seq := range seqs {
		out = append(out, r.cache[seq])
	}
	r.mu.Unlock()
	return out
}

// Has reports whether the receiver already signed a receipt for seq.
func (r *Receiver) Has(seq uint64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.cache[seq]
	return ok
}

// Receipts returns a copy of every cached receipt, in seq order. It is a test
// and diagnostics helper; the data plane uses CachedAfter.
func (r *Receiver) Receipts() []Receipt {
	return r.CachedAfter(0, 0)
}
