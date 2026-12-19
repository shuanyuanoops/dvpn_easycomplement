package linkmeter

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// ---- helpers -------------------------------------------------------------

// readHalfLines reads the receiver half ledger as non-empty JSONL lines. Every
// closed batch must contribute exactly one line, so blank or partial lines are
// a failure, not something to skip.
func readHalfLines(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read half ledger %q: %v", path, err)
	}
	text := strings.TrimSuffix(string(raw), "\n")
	if text == "" {
		return nil
	}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			t.Fatalf("half ledger %q has a blank line %d; every line must be one batch", path, i+1)
		}
	}
	return lines
}

// readHalfLedger decodes the half ledger the way settlement would: one signed
// BatchReceipt per line.
func readHalfLedger(t *testing.T, path string) []BatchReceipt {
	t.Helper()
	lines := readHalfLines(t, path)
	out := make([]BatchReceipt, 0, len(lines))
	for i, line := range lines {
		rec, err := UnmarshalBatchReceipt([]byte(line))
		if err != nil {
			t.Fatalf("half ledger %q line %d: %v", path, i+1, err)
		}
		out = append(out, rec)
	}
	return out
}

// halfReceiver builds a Receiver whose batches close on the frame cap only; the
// interval is long so Flush is the only other close path under test.
func halfReceiver(t *testing.T, link LinkSpec, senderKey, receiverKey Key, frames int) *Receiver {
	t.Helper()
	cfg := BatchConfig{MaxBatchFrames: frames, MaxBatchInterval: time.Hour}
	r, err := NewReceiver(link, receiverKey, senderKey.Pub, nil, cfg)
	if err != nil {
		t.Fatalf("NewReceiver: %v", err)
	}
	clock := time.Unix(1700000000, 0)
	r.SetClock(func() time.Time { return clock })
	t.Cleanup(func() { _ = r.Close() })
	return r
}

// ---- tests ---------------------------------------------------------------

func TestReceiverHalfLedgerPersistsSignedReceipt(t *testing.T) {
	senderKey := testKey(t)
	receiverKey := testKey(t)
	link := spec("sess-half", "flow-half", 7, 1, Forward)
	r := halfReceiver(t, link, senderKey, receiverKey, 3)
	path := filepath.Join(t.TempDir(), "half.jsonl")
	if err := r.OpenHalfLedger(path); err != nil {
		t.Fatalf("OpenHalfLedger: %v", err)
	}

	payloads := [][]byte{[]byte("alpha"), []byte("bravo"), []byte("charlie")}
	tag := uint64(0x1122334455667788)
	var closed []BatchReceipt
	for i, payload := range payloads {
		batches, fresh, err := r.Accept(tag, uint64(i+1), int64(len(payload)), payload)
		if err != nil {
			t.Fatalf("Accept seq %d: %v", i+1, err)
		}
		if !fresh {
			t.Fatalf("Accept seq %d was not fresh", i+1)
		}
		closed = append(closed, batches...)
	}
	if len(closed) != 1 {
		t.Fatalf("frame threshold closed %d batches, want 1", len(closed))
	}
	// Reading before Close also proves the line is written at close time, not
	// only at shutdown.
	if got := len(readHalfLines(t, path)); got != 1 {
		t.Fatalf("half ledger has %d lines before Close, want 1", got)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := r.HalfLedgerError(); err != nil {
		t.Fatalf("HalfLedgerError: %v", err)
	}

	recs := readHalfLedger(t, path)
	if len(recs) != 1 {
		t.Fatalf("half ledger has %d receipts, want 1", len(recs))
	}
	got := recs[0]

	if got.Version != BatchVersion {
		t.Errorf("version = %d, want %d", got.Version, BatchVersion)
	}
	if got.Session != link.Session {
		t.Errorf("session = %q, want %q", got.Session, link.Session)
	}
	if got.FlowID != link.FlowID {
		t.Errorf("flow_id = %q, want %q", got.FlowID, link.FlowID)
	}
	if got.LinkID != link.LinkID() {
		t.Errorf("link_id = %q, want %q", got.LinkID, link.LinkID())
	}
	if got.Direction != link.Direction {
		t.Errorf("direction = %v, want %v", got.Direction, link.Direction)
	}
	if got.Epoch != link.Epoch {
		t.Errorf("epoch = %d, want %d", got.Epoch, link.Epoch)
	}
	wantID, err := MakeBatchID(link.Epoch, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got.BatchID != wantID {
		t.Errorf("batch_id = %d, want %d", got.BatchID, wantID)
	}
	if !bytes.Equal(got.Tag, TagBytes(tag)) {
		t.Errorf("tag = %x, want %x", got.Tag, TagBytes(tag))
	}
	if !bytes.Equal(got.Sender, senderKey.Pub) {
		t.Errorf("sender = %x, want %x", got.Sender, senderKey.Pub)
	}
	if !bytes.Equal(got.Receiver, receiverKey.Pub) {
		t.Errorf("receiver = %x, want %x", got.Receiver, receiverKey.Pub)
	}
	if got.FirstSeq != 1 || got.LastSeq != 3 {
		t.Errorf("seq range = %d..%d, want 1..3", got.FirstSeq, got.LastSeq)
	}
	if got.AcceptedFrames != 3 {
		t.Errorf("accepted_frames = %d, want 3", got.AcceptedFrames)
	}
	var wantBytes uint64
	for _, payload := range payloads {
		wantBytes += uint64(len(payload))
	}
	if got.AcceptedBytes != wantBytes {
		t.Errorf("accepted_bytes = %d, want %d", got.AcceptedBytes, wantBytes)
	}
	// Three consecutive seqs starting at 1: bits 0,1,2 set, LSB first.
	if want := []byte{0x07}; !bytes.Equal(got.AcceptedBitmap, want) {
		t.Errorf("accepted_bitmap = %x, want %x", got.AcceptedBitmap, want)
	}
	if got.CreatedAt != time.Unix(1700000000, 0).UnixNano() {
		t.Errorf("created_at = %d, want %d", got.CreatedAt, time.Unix(1700000000, 0).UnixNano())
	}
	if got.Signature == nil {
		t.Fatal("half receipt has no receiver signature; the ledger must never hold an unsigned receipt")
	}
	if len(got.SenderSignature) != 0 {
		t.Errorf("half receipt has a %d-byte sender signature, want none",
			len(got.SenderSignature))
	}
	if err := VerifyBatchReceipt(got); err != nil {
		t.Fatalf("VerifyBatchReceipt on half receipt: %v", err)
	}

	// The payload commitment must bind exactly the accepted payloads.
	digests := make(map[uint64][32]byte, len(payloads))
	for i, payload := range payloads {
		digests[uint64(i+1)] = PayloadDigest(payload)
	}
	wantHash, err := PayloadChain(got, func(seq uint64) ([32]byte, bool) {
		d, ok := digests[seq]
		return d, ok
	})
	if err != nil {
		t.Fatalf("PayloadChain: %v", err)
	}
	if !bytes.Equal(got.PayloadHash, wantHash) {
		t.Errorf("payload_hash = %x, want %x", got.PayloadHash, wantHash)
	}

	// The on-disk line and the retransmission cache must be the same receipt.
	cached := r.Cached()
	if len(cached) != 1 {
		t.Fatalf("cached batches = %d, want 1", len(cached))
	}
	if !reflect.DeepEqual(got, cached[0]) {
		t.Errorf("half ledger receipt differs from the cached receipt:\nledger=%+v\ncache =%+v",
			got, cached[0])
	}
}

func TestReceiverHalfLedgerOneLinePerClosedBatch(t *testing.T) {
	senderKey := testKey(t)
	receiverKey := testKey(t)
	link := spec("sess-count", "flow-count", 3, 0, Reverse)
	r := halfReceiver(t, link, senderKey, receiverKey, 2)
	path := filepath.Join(t.TempDir(), "half.jsonl")
	if err := r.OpenHalfLedger(path); err != nil {
		t.Fatalf("OpenHalfLedger: %v", err)
	}

	tag := uint64(0xdeadbeef)
	send := func(seq uint64) []BatchReceipt {
		t.Helper()
		batches, _, err := r.Accept(tag, seq, 16, []byte{byte(seq)})
		if err != nil {
			t.Fatalf("Accept seq %d: %v", seq, err)
		}
		return batches
	}

	// Four frames at a two-frame cap close two batches during Accept.
	var threshold []BatchReceipt
	for seq := uint64(1); seq <= 4; seq++ {
		threshold = append(threshold, send(seq)...)
	}
	if len(threshold) != 2 {
		t.Fatalf("frame threshold closed %d batches, want 2", len(threshold))
	}
	recs := readHalfLedger(t, path)
	if len(recs) != 2 {
		t.Fatalf("half ledger has %d lines, want 2", len(recs))
	}
	if recs[0].BatchID >= recs[1].BatchID {
		t.Errorf("half ledger batch ids not increasing: %d then %d", recs[0].BatchID, recs[1].BatchID)
	}
	if recs[0].LastSeq != 2 || recs[1].LastSeq != 4 {
		t.Errorf("half ledger seq ranges = ..%d, ..%d, want ..2, ..4",
			recs[0].LastSeq, recs[1].LastSeq)
	}

	// A flush with nothing open must not fabricate or duplicate a line.
	if flushed := r.Flush(time.Unix(1700000000, 0).Add(time.Hour)); len(flushed) != 0 {
		t.Fatalf("Flush on no open batch returned %d receipts", len(flushed))
	}
	if got := len(readHalfLedger(t, path)); got != 2 {
		t.Fatalf("half ledger has %d lines after empty Flush, want 2", got)
	}

	// Flush closes the fifth frame's open batch exactly once.
	if batches := send(5); len(batches) != 0 {
		t.Fatalf("Accept seq 5 closed %d batches, want 0", len(batches))
	}
	flushed := r.Flush(time.Unix(1700000000, 0).Add(time.Hour))
	if len(flushed) != 1 {
		t.Fatalf("Flush closed %d batches, want 1", len(flushed))
	}
	if got := len(readHalfLedger(t, path)); got != 3 {
		t.Fatalf("half ledger has %d lines after Flush, want 3", got)
	}

	// FlushAndCachedAfter only flushes and reads the cache; it must not append a
	// second line for an already closed batch.
	cached := r.FlushAndCachedAfter(0)
	if len(cached) != 3 {
		t.Fatalf("FlushAndCachedAfter returned %d batches, want 3", len(cached))
	}
	lines := readHalfLines(t, path)
	if len(lines) != 3 {
		t.Fatalf("half ledger has %d lines after FlushAndCachedAfter, want 3", len(lines))
	}
	seen := make(map[uint64]int, len(lines))
	for _, line := range lines {
		rec, err := UnmarshalBatchReceipt([]byte(line))
		if err != nil {
			t.Fatalf("decode half line: %v", err)
		}
		seen[rec.BatchID]++
	}
	for id, n := range seen {
		if n != 1 {
			t.Errorf("batch %d appears %d times in the half ledger, want once", id, n)
		}
	}
	if len(seen) != 3 {
		t.Errorf("half ledger covers %d distinct batches, want 3", len(seen))
	}
}

func TestReceiverCloseStopsHalfLedgerWrites(t *testing.T) {
	senderKey := testKey(t)
	receiverKey := testKey(t)
	link := spec("sess-close", "flow-close", 5, 2, Forward)
	r := halfReceiver(t, link, senderKey, receiverKey, 1)
	path := filepath.Join(t.TempDir(), "half.jsonl")
	if err := r.OpenHalfLedger(path); err != nil {
		t.Fatalf("OpenHalfLedger: %v", err)
	}

	send := func(seq uint64) {
		t.Helper()
		batches, _, err := r.Accept(0x99, seq, 8, []byte{byte(seq)})
		if err != nil {
			t.Fatalf("Accept seq %d: %v", seq, err)
		}
		if len(batches) != 1 {
			t.Fatalf("Accept seq %d closed %d batches, want 1", seq, len(batches))
		}
	}

	send(1)
	if got := len(readHalfLines(t, path)); got != 1 {
		t.Fatalf("half ledger has %d lines, want 1", got)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Close is idempotent and a no-op once the file is gone.
	if err := r.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	// The receiver still closes batches after Close; they stay in the cache so a
	// BatchQuery can repair them, but they no longer reach this file.
	send(2)
	if got := len(readHalfLines(t, path)); got != 1 {
		t.Fatalf("half ledger has %d lines after post-Close close, want 1", got)
	}
	if got := len(r.Cached()); got != 2 {
		t.Fatalf("cached batches = %d, want 2", got)
	}

	// Re-opening a path truncates it and records only batches closed afterwards.
	path2 := filepath.Join(t.TempDir(), "half-2.jsonl")
	if err := r.OpenHalfLedger(path2); err != nil {
		t.Fatalf("reopen half ledger: %v", err)
	}
	send(3)
	recs := readHalfLedger(t, path2)
	if len(recs) != 1 {
		t.Fatalf("reopened half ledger has %d lines, want 1", len(recs))
	}
	if recs[0].LastSeq != 3 {
		t.Errorf("reopened half ledger last_seq = %d, want 3", recs[0].LastSeq)
	}
	if got := len(readHalfLines(t, path)); got != 1 {
		t.Errorf("original half ledger changed to %d lines, want 1", got)
	}

	// An empty path clears the ledger; later closes are cache-only.
	if err := r.OpenHalfLedger(""); err != nil {
		t.Fatalf("clear half ledger: %v", err)
	}
	send(4)
	if got := len(readHalfLines(t, path2)); got != 1 {
		t.Errorf("cleared half ledger still grew to %d lines", got)
	}
	if got := len(r.Cached()); got != 4 {
		t.Errorf("cached batches = %d, want 4", got)
	}
}

func TestReceiverCloseWithoutHalfLedgerIsNoOp(t *testing.T) {
	senderKey := testKey(t)
	receiverKey := testKey(t)
	link := spec("sess-nohalf", "flow-nohalf", 1, 0, Forward)
	r, err := NewReceiver(link, receiverKey, senderKey.Pub, nil, BatchConfig{})
	if err != nil {
		t.Fatalf("NewReceiver: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("Close without a ledger: %v", err)
	}
	if err := r.HalfLedgerError(); err != nil {
		t.Fatalf("HalfLedgerError without a ledger: %v", err)
	}
}

func TestReceiverOpenHalfLedgerErrorIsDescriptive(t *testing.T) {
	senderKey := testKey(t)
	receiverKey := testKey(t)
	link := spec("sess-badpath", "flow-badpath", 1, 0, Forward)
	r := halfReceiver(t, link, senderKey, receiverKey, 1)
	bad := filepath.Join(t.TempDir(), "missing-dir", "half.jsonl")
	err := r.OpenHalfLedger(bad)
	if err == nil {
		t.Fatal("OpenHalfLedger on a missing directory returned nil")
	}
	if !strings.Contains(err.Error(), "half-signed batch ledger") || !strings.Contains(err.Error(), bad) {
		t.Fatalf("error %q does not name the half ledger construction/path", err)
	}
	// A failed open must not leave a ledger attached.
	if got, _, aerr := r.Accept(0x77, 1, 4, []byte("x")); aerr != nil || len(got) != 1 {
		t.Fatalf("Accept after failed open: batches=%d err=%v", len(got), aerr)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("Close after failed open: %v", err)
	}
	if err := r.HalfLedgerError(); err != nil {
		t.Fatalf("HalfLedgerError after failed open: %v", err)
	}
}

func TestHalfReceiptIsNotAcceptedAsDualSigned(t *testing.T) {
	senderKey := testKey(t)
	receiverKey := testKey(t)
	link := spec("sess-half-only", "flow-half-only", 2, 1, Forward)
	r := halfReceiver(t, link, senderKey, receiverKey, 1)
	path := filepath.Join(t.TempDir(), "half.jsonl")
	if err := r.OpenHalfLedger(path); err != nil {
		t.Fatalf("OpenHalfLedger: %v", err)
	}
	batches, _, err := r.Accept(0x1234, 1, 11, []byte("half-only"))
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if len(batches) != 1 {
		t.Fatalf("Accept closed %d batches, want 1", len(batches))
	}
	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	recs := readHalfLedger(t, path)
	if len(recs) != 1 {
		t.Fatalf("half ledger has %d receipts, want 1", len(recs))
	}
	half := recs[0]

	// The receiver half is a valid single-signature statement.
	if err := VerifyBatchReceipt(half); err != nil {
		t.Fatalf("half receipt must verify as receiver-signed: %v", err)
	}
	if len(half.Signature) != ed25519.SignatureSize {
		t.Errorf("receiver signature is %d bytes, want %d",
			len(half.Signature), ed25519.SignatureSize)
	}
	if len(half.SenderSignature) != 0 {
		t.Fatalf("half receipt unexpectedly has a sender countersignature")
	}

	// It is not a dual-signed record: settlement must classify this batch as
	// UNCOUNTERSIGNED, never as fully settled.
	if err := VerifyBatchSender(half); err == nil {
		t.Fatal("VerifyBatchSender accepted a half receipt with no countersignature")
	} else if !strings.Contains(err.Error(), "countersignature") {
		t.Errorf("VerifyBatchSender error %q does not mention the missing countersignature", err)
	}
	if err := VerifyBatchBoth(half); err == nil {
		t.Fatal("VerifyBatchBoth accepted a receiver-only half receipt as dual signed")
	}
}
