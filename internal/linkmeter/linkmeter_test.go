package linkmeter

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- helpers -------------------------------------------------------------

func testKey(t *testing.T) Key {
	t.Helper()
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

type linkPair struct {
	spec        LinkSpec
	sender      *Sender
	receiver    *Receiver
	senderKey   Key
	receiverKey Key
}

func newLinkPair(t *testing.T, spec LinkSpec, senderKey, receiverKey Key, cfg BatchConfig, ledger string) *linkPair {
	t.Helper()
	r, err := NewReceiver(spec, receiverKey, senderKey.Pub, nil, cfg)
	if err != nil {
		t.Fatalf("NewReceiver: %v", err)
	}
	s, err := NewSender(Expected{Link: spec, SenderPub: senderKey.Pub, ReceiverPub: receiverKey.Pub},
		senderKey, nil, ledger, cfg)
	if err != nil {
		t.Fatalf("NewSender: %v", err)
	}
	return &linkPair{spec: spec, sender: s, receiver: r, senderKey: senderKey, receiverKey: receiverKey}
}

func (p *linkPair) alloc(t *testing.T, tag uint64, payload []byte) uint64 {
	t.Helper()
	seq, err := p.sender.NextSeq(tag, int64(len(payload)), payload)
	if err != nil {
		t.Fatalf("NextSeq: %v", err)
	}
	return seq
}

func (p *linkPair) deliver(t *testing.T, tag, seq uint64, payload []byte) ([]BatchReceipt, bool) {
	t.Helper()
	batches, fresh, err := p.receiver.Accept(tag, seq, int64(len(payload)), payload)
	if err != nil {
		t.Fatalf("Accept seq %d: %v", seq, err)
	}
	return batches, fresh
}

func (p *linkPair) send(t *testing.T, tag uint64, payload []byte) ([]BatchReceipt, bool) {
	t.Helper()
	seq := p.alloc(t, tag, payload)
	return p.deliver(t, tag, seq, payload)
}

func acceptAll(t *testing.T, p *linkPair, batches []BatchReceipt) {
	t.Helper()
	for _, b := range batches {
		if err := p.sender.AcceptBatch(b); err != nil {
			t.Fatalf("AcceptBatch: %v", err)
		}
	}
}

func (p *linkPair) flushAndAccept(t *testing.T) []BatchReceipt {
	t.Helper()
	batches := p.receiver.FlushAll()
	acceptAll(t, p, batches)
	return batches
}

func (p *linkPair) flushOnly(t *testing.T) []BatchReceipt {
	t.Helper()
	return p.receiver.FlushAll()
}

func newSession(t *testing.T, id string, epoch int64) *Session {
	t.Helper()
	f, err := NewFlow("flow-"+id, "198.51.100.1:443")
	if err != nil {
		t.Fatal(err)
	}
	s, err := f.NewSession(id, epoch)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Activate(); err != nil {
		t.Fatal(err)
	}
	return s
}

func spec(session, flow string, epoch int64, position int, dir Direction) LinkSpec {
	return LinkSpec{Session: session, FlowID: flow, Epoch: epoch, Position: position, Direction: dir}
}

func resignReceiver(t *testing.T, b *BatchReceipt, k Key) {
	t.Helper()
	// Raw signing deliberately skips Validate so a test can build a receipt
	// whose arithmetic is wrong but whose signature is still valid; that is
	// exactly the adversarial case the sender/auditor must reject.
	b.Signature = ed25519.Sign(k.Priv, b.headerMessage())
	b.SenderSignature = nil
}

func rawSignReceiver(t *testing.T, b *BatchReceipt, k Key) {
	t.Helper()
	b.Signature = ed25519.Sign(k.Priv, b.headerMessage())
}

func rawSignSender(t *testing.T, b *BatchReceipt, k Key) {
	t.Helper()
	b.SenderSignature = ed25519.Sign(k.Priv, b.senderMessage())
}

func resignSender(t *testing.T, b *BatchReceipt, k Key) {
	t.Helper()
	if len(b.Signature) == 0 {
		t.Fatal("sender countersignature needs a receiver signature first")
	}
	b.SenderSignature = ed25519.Sign(k.Priv, b.senderMessage())
}

// ---- stage 1/2: directions and session/flow isolation ---------------------

func TestCountersKeepDirectionsSeparate(t *testing.T) {
	var c Counters
	c.Add(Forward, 2, 200)
	c.Add(Reverse, 3, 90)
	c.AddBatch(Forward)
	c.AddBatch(Forward)
	if c.Forward.Frames != 2 || c.Forward.WireBytes != 200 || c.Forward.Batches != 2 {
		t.Fatalf("forward counters = %+v", c.Forward)
	}
	if c.Reverse.Frames != 3 || c.Reverse.WireBytes != 90 || c.Reverse.Batches != 0 {
		t.Fatalf("reverse counters = %+v", c.Reverse)
	}
	// There is deliberately no combined scalar to compare with the sum.
	if c.Get(Forward).WireBytes == c.Get(Reverse).WireBytes {
		t.Fatal("test setup must keep directions distinct")
	}
}

func TestSessionLifecycleRejectsMeteringAfterClose(t *testing.T) {
	s := newSession(t, "sess-1", 7)
	if err := s.RecordAccepted(Forward, 1, 100); err != nil {
		t.Fatalf("active meter: %v", err)
	}
	if err := s.BeginClose(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close("done"); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordAccepted(Forward, 1, 100); err == nil {
		t.Fatal("closed session accepted new metered bytes")
	}
	snap := s.Snapshot()
	if snap.State != SessionClosed || snap.Counters.Forward.WireBytes != 100 {
		t.Fatalf("snapshot = %+v", snap)
	}
	if snap.Counters.Reverse.WireBytes != 0 {
		t.Fatalf("forward bytes leaked into reverse: %+v", snap.Counters)
	}
}

func TestFlowIsolatesSessionsAndDirections(t *testing.T) {
	f, err := NewFlow("flow-a", "203.0.113.7:80")
	if err != nil {
		t.Fatal(err)
	}
	s1, err := f.NewSession("s1", 1)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := f.NewSession("s2", 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []*Session{s1, s2} {
		if err := s.Activate(); err != nil {
			t.Fatal(err)
		}
	}
	if err := s1.RecordAccepted(Forward, 1, 111); err != nil {
		t.Fatal(err)
	}
	if err := s2.RecordAccepted(Reverse, 1, 222); err != nil {
		t.Fatal(err)
	}
	c := f.Counters()
	if c.Forward.WireBytes != 111 || c.Reverse.WireBytes != 222 {
		t.Fatalf("flow counters mixed sessions/directions: %+v", c)
	}
}

// ---- stage 3: batch receipt happy paths -----------------------------------

func TestForwardBatchRoundTrip(t *testing.T) {
	session := "matrix"
	sk, rk := testKey(t), testKey(t)
	dir := filepath.Join(t.TempDir(), "l1.jsonl")
	p := newLinkPair(t, spec(session, "flow", 1, 1, Forward), sk, rk, BatchConfig{}, dir)
	payloads := [][]byte{[]byte("one"), []byte("second"), bytes.Repeat([]byte{0xab}, 100)}
	var wantBytes int64
	for _, pkt := range payloads {
		wantBytes += int64(len(pkt))
		p.send(t, 1, pkt)
	}
	batches := p.flushAndAccept(t)
	if len(batches) != 1 {
		t.Fatalf("got %d batches, want 1", len(batches))
	}
	b := batches[0]
	if b.Direction != Forward || b.LinkID != "matrix/1" || b.FirstSeq != 1 || b.LastSeq != 3 {
		t.Fatalf("batch identity = %+v", b)
	}
	if b.AcceptedFrames != 3 || int64(b.AcceptedBytes) != wantBytes {
		t.Fatalf("batch totals frames=%d bytes=%d want %d", b.AcceptedFrames, b.AcceptedBytes, wantBytes)
	}
	stored := p.sender.Batches()
	if len(stored) != 1 {
		t.Fatalf("sender stored %d batches", len(stored))
	}
	if err := VerifyBatchBoth(stored[0]); err != nil {
		t.Fatalf("dual signature: %v", err)
	}
	st := p.sender.Status()
	if !st.Complete || st.Confirmed != 3 || st.Bytes != wantBytes || st.Batches != 1 {
		t.Fatalf("sender status = %+v", st)
	}

	// The ledger line must be independently verifiable by the auditor path.
	stats, err := VerifyBatchFile(dir, FileExpect{
		Session: session, FlowID: "flow", Epoch: 1, Position: 1, Direction: Forward,
		SenderPub: sk.Pub, ReceiverPub: rk.Pub,
	})
	if err != nil {
		t.Fatalf("VerifyBatchFile: %v", err)
	}
	if stats.Batches != 1 || stats.Packets != 3 || stats.Bytes != wantBytes {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestReverseBatchRoundTrip(t *testing.T) {
	session := "matrix"
	sk, rk := testKey(t), testKey(t)
	p := newLinkPair(t, spec(session, "flow", 1, 2, Reverse), sk, rk, BatchConfig{}, "")
	p.send(t, 1, []byte("reply-1"))
	p.send(t, 1, []byte("reply-2"))
	b := p.flushAndAccept(t)[0]
	if b.Direction != Reverse || b.LinkID != "matrix/2/reverse" {
		t.Fatalf("reverse batch identity = %+v", b)
	}
	if b.Epoch != 1 || b.BatchID>>32 != 1 {
		t.Fatalf("batch id/epoch = %d/%d", b.BatchID, b.Epoch)
	}
}

// ---- close thresholds -----------------------------------------------------

func TestBatchClosesAtMaxFrames(t *testing.T) {
	sk, rk := testKey(t), testKey(t)
	cfg := BatchConfig{MaxBatchFrames: 4, MaxBatchInterval: time.Hour}
	p := newLinkPair(t, spec("matrix", "flow", 1, 0, Forward), sk, rk, cfg, "")
	var got []BatchReceipt
	for i := 0; i < 6; i++ {
		closed, _ := p.send(t, 1, []byte{byte(i), byte(i + 1)})
		got = append(got, closed...)
	}
	got = append(got, p.receiver.FlushAll()...)
	if len(got) != 2 {
		t.Fatalf("got %d batches, want 2", len(got))
	}
	if got[0].AcceptedFrames != 4 || got[1].AcceptedFrames != 2 {
		t.Fatalf("frame split = %d/%d", got[0].AcceptedFrames, got[1].AcceptedFrames)
	}
	if got[0].BatchID == got[1].BatchID {
		t.Fatal("batch ids reused")
	}
	acceptAll(t, p, got)
	if !p.sender.Complete() {
		t.Fatalf("sender incomplete: %+v", p.sender.Status())
	}
}

func TestBatchClosesOnInterval(t *testing.T) {
	var mu sync.Mutex
	now := time.Unix(1700000000, 0)
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	sk, rk := testKey(t), testKey(t)
	cfg := BatchConfig{MaxBatchFrames: 1000, MaxBatchInterval: 100 * time.Millisecond}
	p := newLinkPair(t, spec("matrix", "flow", 1, 0, Forward), sk, rk, cfg, "")
	p.receiver.SetClock(clock)
	p.send(t, 1, []byte("small"))
	if got := p.receiver.Flush(clock()); len(got) != 0 {
		t.Fatalf("flushed before interval: %d batches", len(got))
	}
	mu.Lock()
	now = now.Add(101 * time.Millisecond)
	mu.Unlock()
	got := p.receiver.Flush(clock())
	if len(got) != 1 || got[0].AcceptedFrames != 1 {
		t.Fatalf("interval flush = %+v", got)
	}
	acceptAll(t, p, got)
	if !p.sender.Complete() {
		t.Fatal("interval-closed batch was not confirmed")
	}
}

// ---- duplicates, reordering, loss ----------------------------------------

func TestDuplicateFrameCountedOnce(t *testing.T) {
	sk, rk := testKey(t), testKey(t)
	p := newLinkPair(t, spec("matrix", "flow", 1, 0, Forward), sk, rk, BatchConfig{}, "")
	seq := p.alloc(t, 1, []byte("payload"))
	if _, fresh := p.deliver(t, 1, seq, []byte("payload")); !fresh {
		t.Fatal("first delivery was not fresh")
	}
	if _, fresh := p.deliver(t, 1, seq, []byte("payload")); fresh {
		t.Fatal("duplicate delivery was counted as fresh")
	}
	b := p.flushAndAccept(t)[0]
	if b.AcceptedFrames != 1 || b.AcceptedBytes != 7 {
		t.Fatalf("duplicate was double counted: %+v", b)
	}
	if b := p.sender.Batches(); len(b) != 1 || b[0].AcceptedFrames != 1 {
		t.Fatalf("sender batches = %+v", b)
	}
}

func TestConflictingDuplicatePayloadRejected(t *testing.T) {
	sk, rk := testKey(t), testKey(t)
	p := newLinkPair(t, spec("matrix", "flow", 1, 0, Forward), sk, rk, BatchConfig{}, "")
	seq := p.alloc(t, 1, []byte("payload"))
	p.deliver(t, 1, seq, []byte("payload"))
	if _, _, err := p.receiver.Accept(1, seq, int64(len("other!!")), []byte("other!!")); err == nil {
		t.Fatal("same seq with a different payload was accepted")
	}
}

func TestOutOfOrderBitmapRecordsEveryAcceptedSeq(t *testing.T) {
	sk, rk := testKey(t), testKey(t)
	p := newLinkPair(t, spec("matrix", "flow", 1, 0, Forward), sk, rk, BatchConfig{}, "")
	payloads := map[uint64][]byte{}
	seqs := []uint64{}
	for i := 0; i < 3; i++ {
		payload := []byte{byte('a' + i)}
		seq := p.alloc(t, 1, payload)
		payloads[seq] = payload
		seqs = append(seqs, seq)
	}
	// Deliver seq 3, then 1, then 2.
	for _, idx := range []int{2, 0, 1} {
		seq := seqs[idx]
		if _, fresh := p.deliver(t, 1, seq, payloads[seq]); !fresh {
			t.Fatalf("seq %d not fresh", seq)
		}
	}
	b := p.flushAndAccept(t)[0]
	if b.FirstSeq != 1 || b.LastSeq != 3 || b.AcceptedFrames != 3 {
		t.Fatalf("out-of-order batch = %+v", b)
	}
	for seq := uint64(1); seq <= 3; seq++ {
		if !BitmapHas(b.AcceptedBitmap, b.FirstSeq, seq) {
			t.Fatalf("bitmap lost accepted seq %d: %08b", seq, b.AcceptedBitmap)
		}
	}
}

func TestLostFrameIsNotAssumedAccepted(t *testing.T) {
	sk, rk := testKey(t), testKey(t)
	p := newLinkPair(t, spec("matrix", "flow", 1, 0, Forward), sk, rk, BatchConfig{}, "")
	one := []byte("first")
	three := []byte("third")
	s1 := p.alloc(t, 1, one)
	s2 := p.alloc(t, 1, []byte("second"))
	s3 := p.alloc(t, 1, three)
	_ = s2 // seq 2 is never delivered
	p.deliver(t, 1, s1, one)
	p.deliver(t, 1, s3, three)
	b := p.flushAndAccept(t)[0]
	if b.FirstSeq != 1 || b.LastSeq != 3 || b.AcceptedFrames != 2 {
		t.Fatalf("lost-frame batch = %+v", b)
	}
	if BitmapHas(b.AcceptedBitmap, b.FirstSeq, 2) {
		t.Fatal("missing seq 2 was marked accepted")
	}
	if b.AcceptedBytes != uint64(len(one)+len(three)) {
		t.Fatalf("accepted bytes = %d", b.AcceptedBytes)
	}
	st := p.sender.Status()
	if st.Complete || st.Pending != 1 || st.Confirmed != 2 {
		t.Fatalf("sender should report one missing frame: %+v", st)
	}
}

func TestSameSeqDifferentBatchRejectedBySender(t *testing.T) {
	sk, rk := testKey(t), testKey(t)
	p := newLinkPair(t, spec("matrix", "flow", 1, 0, Forward), sk, rk, BatchConfig{}, "")
	p.send(t, 1, []byte("one"))
	first := p.flushAndAccept(t)[0]
	// Fabricate a second batch with a different id that re-claims seq 1. It is
	// receiver-signed by the same key, so only the sender's duplicate-seq check
	// can catch it.
	forged := first
	forged.BatchID = first.BatchID + 100
	resignReceiver(t, &forged, rk)
	if err := p.sender.AcceptBatch(forged); err == nil {
		t.Fatal("sender accepted a seq already counted by another batch")
	}
}

// ---- identity isolation and tampering ------------------------------------

func TestWrongDirectionEpochSessionFlowLinkRejected(t *testing.T) {
	sk, rk := testKey(t), testKey(t)
	p := newLinkPair(t, spec("matrix", "flow", 1, 0, Forward), sk, rk, BatchConfig{}, "")
	p.send(t, 1, []byte("payload"))
	base := p.flushOnly(t)[0]

	cases := map[string]func(*BatchReceipt){
		"direction": func(b *BatchReceipt) { b.Direction = Reverse },
		"epoch": func(b *BatchReceipt) {
			b.Epoch = 2
			b.BatchID = BatchIDBase(2) | BatchIDCounter(b.BatchID)
		},
		"session": func(b *BatchReceipt) { b.Session = "other" },
		"flow":    func(b *BatchReceipt) { b.FlowID = "other-flow" },
		"link":    func(b *BatchReceipt) { b.LinkID = LinkID("matrix", 1) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			b := base
			b.AcceptedBitmap = append([]byte(nil), base.AcceptedBitmap...)
			b.Tag = append([]byte(nil), base.Tag...)
			mutate(&b)
			resignReceiver(t, &b, rk)
			if err := p.sender.AcceptBatch(b); err == nil {
				t.Fatalf("sender accepted a batch with the wrong %s", name)
			}
		})
	}
}

func TestWrongTagRejected(t *testing.T) {
	sk, rk := testKey(t), testKey(t)
	p := newLinkPair(t, spec("matrix", "flow", 1, 0, Forward), sk, rk, BatchConfig{}, "")
	p.send(t, 7, []byte("payload"))
	b := p.flushOnly(t)[0]
	b.Tag = TagBytes(8)
	resignReceiver(t, &b, rk)
	if err := p.sender.AcceptBatch(b); err == nil {
		t.Fatal("sender accepted a batch whose tag differs from the sent frames")
	}
}

func TestBitmapAndByteMismatchRejected(t *testing.T) {
	sk, rk := testKey(t), testKey(t)
	p := newLinkPair(t, spec("matrix", "flow", 1, 0, Forward), sk, rk, BatchConfig{}, "")
	p.send(t, 1, []byte("one"))
	p.send(t, 1, []byte("two"))
	base := p.flushOnly(t)[0]

	t.Run("bitmap popcount", func(t *testing.T) {
		b := base
		b.AcceptedBitmap = append([]byte(nil), base.AcceptedBitmap...)
		b.AcceptedBitmap[0] &^= 0x02 // clear seq 2 but keep accepted_frames=2
		resignReceiver(t, &b, rk)
		if err := p.sender.AcceptBatch(b); err == nil {
			t.Fatal("sender accepted a bitmap whose popcount disagrees with accepted_frames")
		}
	})
	t.Run("accepted bytes", func(t *testing.T) {
		b := base
		b.AcceptedBytes += 1
		resignReceiver(t, &b, rk)
		if err := p.sender.AcceptBatch(b); err == nil {
			t.Fatal("sender accepted a byte total that does not match its sent frames")
		}
	})
	t.Run("payload hash", func(t *testing.T) {
		b := base
		b.PayloadHash = append([]byte(nil), base.PayloadHash...)
		b.PayloadHash[0] ^= 0xff
		resignReceiver(t, &b, rk)
		if err := p.sender.AcceptBatch(b); err == nil {
			t.Fatal("sender accepted a mutated payload commitment")
		}
	})
}

func TestBadSignaturesRejected(t *testing.T) {
	sk, rk := testKey(t), testKey(t)
	p := newLinkPair(t, spec("matrix", "flow", 1, 0, Forward), sk, rk, BatchConfig{}, "")
	p.send(t, 1, []byte("payload"))
	base := p.flushOnly(t)[0]
	if err := p.sender.AcceptBatch(base); err != nil {
		t.Fatal(err)
	}
	signed := p.sender.Batches()[0]

	badReceiver := signed
	badReceiver.Signature = append([]byte(nil), signed.Signature...)
	badReceiver.Signature[0] ^= 0xff
	if err := VerifyBatchReceipt(badReceiver); err == nil {
		t.Fatal("mutated receiver signature verified")
	}
	if err := p.sender.AcceptBatch(badReceiver); err == nil {
		t.Fatal("sender accepted a mutated receiver signature")
	}

	badSender := signed
	badSender.SenderSignature = append([]byte(nil), signed.SenderSignature...)
	badSender.SenderSignature[0] ^= 0xff
	if err := VerifyBatchSender(badSender); err == nil {
		t.Fatal("mutated sender countersignature verified")
	}
	unsigned := signed
	unsigned.SenderSignature = nil
	if err := VerifyBatchSender(unsigned); err == nil {
		t.Fatal("unsigned batch verified as dual-signed")
	}
}

func TestDuplicateBatchIsIdempotentAndConflictsRejected(t *testing.T) {
	sk, rk := testKey(t), testKey(t)
	p := newLinkPair(t, spec("matrix", "flow", 1, 0, Forward), sk, rk, BatchConfig{}, "")
	p.send(t, 1, []byte("payload"))
	b := p.flushAndAccept(t)[0]
	if err := p.sender.AcceptBatch(b); err != nil {
		t.Fatalf("exact retransmission rejected: %v", err)
	}
	if st := p.sender.Status(); st.Confirmed != 1 || st.Bytes != 7 {
		t.Fatalf("duplicate batch double counted: %+v", st)
	}
	conflict := b
	conflict.CreatedAt++
	resignReceiver(t, &conflict, rk)
	if err := p.sender.AcceptBatch(conflict); err == nil {
		t.Fatal("conflicting retransmission of the same batch id accepted")
	}
}

// ---- multiple flows / sessions -------------------------------------------

func TestFlowAndSessionIsolationInMeter(t *testing.T) {
	sk, rk := testKey(t), testKey(t)
	cfg := BatchConfig{MaxBatchFrames: 10, MaxBatchInterval: time.Hour}
	pA := newLinkPair(t, spec("sess-a", "flow-a", 1, 0, Forward), sk, rk, cfg, "")
	pB := newLinkPair(t, spec("sess-b", "flow-b", 1, 0, Forward), sk, rk, cfg, "")
	var batchesA, batchesB []BatchReceipt
	for i := 0; i < 20; i++ {
		ca, _ := pA.send(t, 1, []byte("flow-a-frame"))
		cb, _ := pB.send(t, 1, []byte("flow-b-frame"))
		batchesA = append(batchesA, ca...)
		batchesB = append(batchesB, cb...)
	}
	batchesA = append(batchesA, pA.receiver.FlushAll()...)
	batchesB = append(batchesB, pB.receiver.FlushAll()...)
	for _, b := range batchesA {
		if b.Session != "sess-a" || b.FlowID != "flow-a" {
			t.Fatalf("flow-a batch mixed: %+v", b)
		}
	}
	for _, b := range batchesB {
		if b.Session != "sess-b" || b.FlowID != "flow-b" {
			t.Fatalf("flow-b batch mixed: %+v", b)
		}
	}
	// Cross-delivering a flow-a batch to the flow-b sender must fail.
	if len(batchesA) == 0 || len(batchesB) == 0 {
		t.Fatal("no batches produced")
	}
	if err := pB.sender.AcceptBatch(batchesA[0]); err == nil {
		t.Fatal("flow-b sender accepted a flow-a batch")
	}
}

// ---- ledger verification --------------------------------------------------

func TestVerifyBatchFileDetectsDuplicatesAndTampering(t *testing.T) {
	sk, rk := testKey(t), testKey(t)
	dir := filepath.Join(t.TempDir(), "ledger.jsonl")
	p := newLinkPair(t, spec("matrix", "flow", 1, 0, Forward), sk, rk, BatchConfig{MaxBatchFrames: 2}, dir)
	for i := 0; i < 4; i++ {
		closed, _ := p.send(t, 1, []byte{byte(i)})
		acceptAll(t, p, closed)
	}
	p.flushAndAccept(t)
	fe := FileExpect{Session: "matrix", FlowID: "flow", Epoch: 1, Position: 0, Direction: Forward,
		SenderPub: sk.Pub, ReceiverPub: rk.Pub}
	if _, err := VerifyBatchFile(dir, fe); err != nil {
		t.Fatalf("valid ledger rejected: %v", err)
	}

	good := p.sender.Batches()
	line, _ := json.Marshal(good[0])
	line = append(line, '\n')

	t.Run("duplicate batch line", func(t *testing.T) {
		bad := filepath.Join(t.TempDir(), "bad.jsonl")
		b, _ := os.ReadFile(dir)
		os.WriteFile(bad, append(b, line...), 0o600)
		if _, err := VerifyBatchFile(bad, fe); err == nil {
			t.Fatal("duplicate batch id accepted")
		}
	})
	t.Run("duplicate seq across batches", func(t *testing.T) {
		bad := filepath.Join(t.TempDir(), "bad.jsonl")
		second := good[0] // same seq range, different batch id
		second.BatchID = good[0].BatchID + 50
		resignReceiver(t, &second, rk)
		resignSender(t, &second, sk)
		l2, _ := json.Marshal(second)
		l2 = append(l2, '\n')
		os.WriteFile(bad, append(line, l2...), 0o600)
		if _, err := VerifyBatchFile(bad, fe); err == nil {
			t.Fatal("duplicate seq across batches accepted")
		}
	})
	t.Run("missing sender countersignature", func(t *testing.T) {
		bad := filepath.Join(t.TempDir(), "bad.jsonl")
		b := good[0]
		b.SenderSignature = nil
		l, _ := json.Marshal(b)
		l = append(l, '\n')
		os.WriteFile(bad, l, 0o600)
		if _, err := VerifyBatchFile(bad, fe); err == nil {
			t.Fatal("batch without sender countersignature accepted")
		}
	})
	t.Run("wrong pinned receiver", func(t *testing.T) {
		bad := fe
		other := testKey(t)
		bad.ReceiverPub = other.Pub
		if _, err := VerifyBatchFile(dir, bad); err == nil {
			t.Fatal("ledger verified under the wrong receiver pin")
		}
	})
	t.Run("wrong direction", func(t *testing.T) {
		bad := fe
		bad.Direction = Reverse
		if _, err := VerifyBatchFile(dir, bad); err == nil {
			t.Fatal("ledger verified as the wrong direction")
		}
	})
}

func TestBatchIDIsEpochBound(t *testing.T) {
	id1, err := MakeBatchID(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	id2, err := MakeBatchID(2, 1)
	if err != nil {
		t.Fatal(err)
	}
	if id1 == id2 {
		t.Fatal("batch id reused across epochs")
	}
	if id1>>32 != 1 || id2>>32 != 2 {
		t.Fatalf("batch id epoch bits: %d %d", id1, id2)
	}
	if BatchIDCounter(id1) != 1 {
		t.Fatalf("counter = %d", BatchIDCounter(id1))
	}
	bad := BatchReceipt{Version: BatchVersion, Tag: TagBytes(1), Epoch: 2, BatchID: id1,
		Direction: Forward, Session: "s", FlowID: "f", LinkID: "s/0",
		Sender: make([]byte, 32), Receiver: make([]byte, 32),
		FirstSeq: 1, LastSeq: 1, AcceptedFrames: 1, AcceptedBytes: 1,
		AcceptedBitmap: []byte{1}, PayloadHash: sha256.New().Sum(nil), CreatedAt: 1}
	if err := bad.Validate(); err == nil {
		t.Fatal("batch id from another epoch validated")
	}
}

func TestBatchReceiptFitsFrameBudget(t *testing.T) {
	// 256 accepted frames with the maximum bitmap we allow must still fit in
	// the 1200-byte frame (51 bytes of authenticated header => 1149 inner).
	b := BatchReceipt{
		Version: BatchVersion, Tag: TagBytes(1), Epoch: 1, BatchID: BatchIDBase(1) | 1,
		Direction: Forward, Session: "matrix", FlowID: "matrix", LinkID: "matrix/0",
		Sender: bytes.Repeat([]byte{1}, 32), Receiver: bytes.Repeat([]byte{2}, 32),
		FirstSeq: 1, LastSeq: 256, AcceptedFrames: 256, AcceptedBytes: 256 * 100,
		AcceptedBitmap: bytes.Repeat([]byte{0xff}, 32),
		PayloadHash:    make([]byte, sha256.Size), CreatedAt: 1,
		Signature: bytes.Repeat([]byte{3}, 64), SenderSignature: bytes.Repeat([]byte{4}, 64),
	}
	raw, err := MarshalBatchReceipt(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 1149 {
		t.Fatalf("batch receipt is %d bytes, does not fit a 1200-byte frame", len(raw))
	}
}

func TestQueryAfterContiguousBatch(t *testing.T) {
	sk, rk := testKey(t), testKey(t)
	cfg := BatchConfig{MaxBatchFrames: 2, MaxBatchInterval: time.Hour}
	p := newLinkPair(t, spec("matrix", "flow", 1, 0, Forward), sk, rk, cfg, "")
	var batches []BatchReceipt
	for i := 0; i < 6; i++ {
		closed, _ := p.send(t, 1, []byte("x"))
		batches = append(batches, closed...)
	}
	batches = append(batches, p.receiver.FlushAll()...)
	if len(batches) != 3 {
		t.Fatalf("batches=%d", len(batches))
	}
	// Deliver batches 1 and 3, leave 2 missing.
	acceptAll(t, p, []BatchReceipt{batches[0], batches[2]})
	if got := p.sender.QueryAfter(); got != batches[0].BatchID {
		t.Fatalf("QueryAfter=%d want %d", got, batches[0].BatchID)
	}
	cached := p.receiver.CachedAfter(p.sender.QueryAfter())
	if len(cached) != 2 {
		t.Fatalf("cached after gap = %d, want 2", len(cached))
	}
	acceptAll(t, p, cached)
	if !p.sender.Complete() {
		t.Fatalf("sender incomplete after repair: %+v", p.sender.Status())
	}
}

// ---- auditor forward/reverse ---------------------------------------------

func writeLinkLedgers(t *testing.T, session, flow string, epoch int64, dir Direction, keys [4]Key,
	frames int, payloadSize int) [3]string {
	t.Helper()
	var paths [3]string
	for i := 0; i < 3; i++ {
		path := filepath.Join(t.TempDir(), "link-"+string(rune('0'+i))+".jsonl")
		sk, rk := keys[i], keys[i+1]
		if dir == Reverse {
			sk, rk = keys[i+1], keys[i]
		}
		p := newLinkPair(t, spec(session, flow, epoch, i, dir), sk, rk,
			BatchConfig{MaxBatchFrames: 2, MaxBatchInterval: time.Hour}, path)
		for f := 0; f < frames; f++ {
			closed, _ := p.send(t, 1, bytes.Repeat([]byte{byte(f)}, payloadSize))
			acceptAll(t, p, closed)
		}
		p.flushAndAccept(t)
		paths[i] = path
	}
	return paths
}

func TestAuditorVerifiesForwardAndReverseSeparately(t *testing.T) {
	session, flow := "matrix", "flow-1"
	var keys [4]Key
	for i := range keys {
		keys[i] = testKey(t)
	}
	fwd := writeLinkLedgers(t, session, flow, 1, Forward, keys, 4, 25)
	rev := writeLinkLedgers(t, session, flow, 1, Reverse, keys, 3, 11)

	anchors := AuditAnchors{
		Session: session, FlowID: flow, Client: "client", Node: "exit", Epoch: 1,
		GrantHash: strings.Repeat("a", 64), ClaimHash: strings.Repeat("b", 64),
		GrantReceiptPub: keys[0].Pub, ClaimReceiptPub: keys[3].Pub,
		PaidBytes: int64(4 * 25), PaidPackets: 4,
	}
	rep := VerifyLedgers(anchors, LedgerPaths{Forward: fwd, Reverse: rev, RequireReverse: true}, time.Unix(1700000000, 0))
	if rep.Status != AuditPass {
		t.Fatalf("audit failed: %s %s links=%+v reverse=%+v", rep.Status, rep.Error, rep.Links, rep.ReverseLinks)
	}
	if len(rep.Links) != 3 || len(rep.ReverseLinks) != 3 {
		t.Fatalf("links=%d reverse=%d", len(rep.Links), len(rep.ReverseLinks))
	}
	if rep.Totals.Bytes != int64(4*25) || rep.Totals.Packets != 4 || !rep.Totals.Match {
		t.Fatalf("forward totals = %+v", rep.Totals)
	}
	if rep.ReverseTotals == nil || rep.ReverseTotals.Bytes != int64(3*11) ||
		rep.ReverseTotals.Packets != 3 || !rep.ReverseTotals.Match {
		t.Fatalf("reverse totals = %+v", rep.ReverseTotals)
	}
	for _, l := range rep.Links {
		if l.Direction != "FORWARD" || l.Batches == 0 || l.Count != 4 {
			t.Fatalf("forward link = %+v", l)
		}
	}
	for _, l := range rep.ReverseLinks {
		if l.Direction != "REVERSE" || l.Batches == 0 || l.Count != 3 ||
			!strings.HasSuffix(l.LinkID, "/reverse") {
			t.Fatalf("reverse link = %+v", l)
		}
	}

	// Signed report passes its own structural checks; the forward-only payment
	// fields stay the settled forward totals.
	auditor := testKey(t)
	if err := rep.Sign(auditor.Priv); err != nil {
		t.Fatal(err)
	}
	if err := rep.Verify(auditor.Pub); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := rep.CheckConsistency(); err != nil {
		t.Fatalf("consistency: %v", err)
	}
	if rep.PaidBytes != rep.Totals.Bytes || rep.PaidPackets != rep.Totals.Packets {
		t.Fatal("paid totals no longer match forward totals")
	}
	h, err := rep.Hash()
	if err != nil || !IsAuditHash(h) {
		t.Fatalf("hash=%q err=%v", h, err)
	}
}

func TestAuditorRejectsWrongDirectionAnchors(t *testing.T) {
	session, flow := "matrix", "flow-1"
	var keys [4]Key
	for i := range keys {
		keys[i] = testKey(t)
	}
	fwd := writeLinkLedgers(t, session, flow, 1, Forward, keys, 2, 10)
	rev := writeLinkLedgers(t, session, flow, 1, Reverse, keys, 2, 10)
	base := AuditAnchors{
		Session: session, FlowID: flow, Client: "client", Node: "exit", Epoch: 1,
		GrantHash: strings.Repeat("a", 64), ClaimHash: strings.Repeat("b", 64),
		GrantReceiptPub: keys[0].Pub, ClaimReceiptPub: keys[3].Pub,
		PaidBytes: 20, PaidPackets: 2,
	}

	t.Run("forward treated as reverse", func(t *testing.T) {
		rep := VerifyLedgers(base, LedgerPaths{Forward: rev, Reverse: fwd, RequireReverse: true}, time.Now())
		if rep.Status == AuditPass {
			t.Fatal("mixed-direction ledgers passed")
		}
	})
	t.Run("reverse anchor wrong", func(t *testing.T) {
		bad := base
		other := testKey(t)
		bad.ClaimReceiptPub = other.Pub
		rep := VerifyLedgers(bad, LedgerPaths{Forward: fwd, Reverse: rev, RequireReverse: true}, time.Now())
		if rep.Status == AuditPass {
			t.Fatal("reverse ledger passed with a wrong exit anchor")
		}
	})
	t.Run("reverse required but missing", func(t *testing.T) {
		rep := VerifyLedgers(base, LedgerPaths{Forward: fwd, RequireReverse: true}, time.Now())
		if rep.Status == AuditPass {
			t.Fatal("missing reverse ledgers passed a -reverse audit")
		}
	})
}

func TestLegacyAuditReportStillConsistent(t *testing.T) {
	// The chain/chainclient tests construct per-frame-style reports
	// (Batches == 0). CheckConsistency must keep accepting that shape while
	// batch reports set Batches > 0.
	var keys [4]Key
	for i := range keys {
		keys[i] = testKey(t)
	}
	links := make([]AuditLink, 3)
	for i := 0; i < 3; i++ {
		links[i] = AuditLink{
			Position: i, LinkID: LinkID("matrix", i), Status: AuditPass,
			Count: 5, FirstSeq: 1, LastSeq: 5, Bytes: 500, Packets: 5,
			SenderPub: keys[i].Pub, ReceiverPub: keys[i+1].Pub,
		}
	}
	rep := AuditReport{
		Version: AuditVersion, Session: "matrix", Client: "c", Node: "n", Epoch: 1,
		GrantHash: strings.Repeat("a", 64), ClaimHash: strings.Repeat("b", 64),
		Timestamp: time.Now().UTC().Format(time.RFC3339), Status: AuditPass,
		Links: links, Totals: AuditTotals{Bytes: 500, Packets: 5, Count: 5, Match: true},
		PaidBytes: 500, PaidPackets: 5,
	}
	auditor := testKey(t)
	if err := rep.Sign(auditor.Priv); err != nil {
		t.Fatal(err)
	}
	if err := rep.CheckConsistency(); err != nil {
		t.Fatalf("legacy report rejected: %v", err)
	}
}

// TestBatchPrefixNotAcceptedByAudit confirms a truncated batch ledger (one
// batch missing) cannot equal the anchored paid totals.
func TestBatchPrefixNotAcceptedByAudit(t *testing.T) {
	session, flow := "matrix", "flow-1"
	var keys [4]Key
	for i := range keys {
		keys[i] = testKey(t)
	}
	fwd := writeLinkLedgers(t, session, flow, 1, Forward, keys, 4, 10)
	// Truncate L1 to the first batch only.
	raw, err := os.ReadFile(fwd[1])
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) < 2 {
		t.Fatalf("expected multiple batches, got %d", len(lines))
	}
	os.WriteFile(fwd[1], []byte(lines[0]+"\n"), 0o600)
	anchors := AuditAnchors{
		Session: session, FlowID: flow, Client: "client", Node: "exit", Epoch: 1,
		GrantHash: strings.Repeat("a", 64), ClaimHash: strings.Repeat("b", 64),
		GrantReceiptPub: keys[0].Pub, ClaimReceiptPub: keys[3].Pub,
		PaidBytes: 40, PaidPackets: 4,
	}
	rep := VerifyLedgers(anchors, LedgerPaths{Forward: fwd}, time.Now())
	if rep.Status == AuditPass {
		t.Fatal("truncated batch ledger passed the paid-total audit")
	}
}
