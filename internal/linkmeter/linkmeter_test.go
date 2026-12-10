package linkmeter

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testKeys(t *testing.T) (Key, Key) {
	t.Helper()
	sender, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return sender, receiver
}

func testExpected(t *testing.T, session string, position int, sender, receiver Key) Expected {
	t.Helper()
	return Expected{
		Session:     session,
		Epoch:       1,
		LinkID:      LinkID(session, position),
		SenderPub:   sender.Pub,
		ReceiverPub: receiver.Pub,
	}
}

func mustReceipt(t *testing.T, recv *Receiver, seq uint64, bytes int64) Receipt {
	t.Helper()
	rec, err := recv.Receipt(seq, bytes, 1)
	if err != nil {
		t.Fatalf("Receiver.Receipt(%d): %v", seq, err)
	}
	return rec
}

func TestReceiptSignVerify(t *testing.T) {
	sender, receiver := testKeys(t)
	recv, err := NewReceiver("matrix", 1, 1, receiver, sender.Pub)
	if err != nil {
		t.Fatal(err)
	}
	rec := mustReceipt(t, recv, 1, 398)
	if rec.LinkID != "matrix/1" || rec.Seq != 1 || rec.Bytes != 398 || rec.Packets != 1 {
		t.Fatalf("unexpected receipt: %+v", rec)
	}
	if len(rec.Signature) != ed25519.SignatureSize {
		t.Fatalf("signature len=%d", len(rec.Signature))
	}
	if err := VerifyReceipt(rec); err != nil {
		t.Fatalf("VerifyReceipt: %v", err)
	}
	if err := testExpected(t, "matrix", 1, sender, receiver).Check(rec); err != nil {
		t.Fatalf("Expected.Check: %v", err)
	}

	tampered := rec
	tampered.Bytes++
	if err := VerifyReceipt(tampered); err == nil {
		t.Fatal("tampered bytes still verified")
	}

	unsigned := rec
	unsigned.Signature = nil
	if err := VerifyReceipt(unsigned); err == nil {
		t.Fatal("unsigned receipt verified")
	}
	if err := testExpected(t, "matrix", 1, sender, receiver).Check(unsigned); err == nil {
		t.Fatal("Expected.Check accepted an unsigned receipt")
	}
}

func TestWrongSigner(t *testing.T) {
	sender, receiver := testKeys(t)
	attacker, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	exp := testExpected(t, "matrix", 1, sender, receiver)

	// The receipt claims the correct receiver_pub but is signed by another key.
	forged := Receipt{
		Session:     "matrix",
		Epoch:       1,
		LinkID:      "matrix/1",
		Seq:         1,
		Bytes:       398,
		Packets:     1,
		SenderPub:   sender.Pub,
		ReceiverPub: receiver.Pub,
	}
	// SignReceipt validates the embedded receiver key, but Ed25519 does not
	// care that the key pairs with the named public key; this is exactly the
	// wrong-signer case the sender must reject.
	if err := SignReceipt(&forged, attacker.Priv); err != nil {
		t.Fatal(err)
	}
	if err := VerifyReceipt(forged); err == nil {
		t.Fatal("receipt signed by the wrong key verified")
	}
	if err := exp.Check(forged); err == nil {
		t.Fatal("Expected.Check accepted a receipt signed by the wrong key")
	}

	// A valid signature under the attacker's own key still fails because the
	// receiver_pub does not match the sender's pinned downstream key.
	wrongReceiver := Receipt{
		Session:     "matrix",
		Epoch:       1,
		LinkID:      "matrix/1",
		Seq:         1,
		Bytes:       398,
		Packets:     1,
		SenderPub:   sender.Pub,
		ReceiverPub: attacker.Pub,
	}
	if err := SignReceipt(&wrongReceiver, attacker.Priv); err != nil {
		t.Fatal(err)
	}
	if err := VerifyReceipt(wrongReceiver); err != nil {
		t.Fatalf("self-consistent attacker receipt should verify under its own key: %v", err)
	}
	if err := exp.Check(wrongReceiver); err == nil {
		t.Fatal("Expected.Check accepted a receipt from the wrong receiver")
	}
}

func TestWrongLink(t *testing.T) {
	sender, receiver := testKeys(t)
	recv, err := NewReceiver("matrix", 1, 1, receiver, sender.Pub)
	if err != nil {
		t.Fatal(err)
	}
	rec := mustReceipt(t, recv, 1, 398)

	// Correct keys, wrong expected link (the receipt is L1, the sender asks
	// for L0).
	expL0 := testExpected(t, "matrix", 0, sender, receiver)
	if err := expL0.Check(rec); err == nil {
		t.Fatal("Expected.Check accepted an L1 receipt as L0")
	}
	// Wrong session is also a wrong link identity.
	expOther := testExpected(t, "other", 1, sender, receiver)
	if err := expOther.Check(rec); err == nil {
		t.Fatal("Expected.Check accepted a receipt from another session")
	}

	path := filepath.Join(t.TempDir(), "l1.jsonl")
	if err := os.WriteFile(path, mustJSONLine(t, rec), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyReceiptFile(path, FileExpect{Session: "matrix", Epoch: 1, Position: 0}); err == nil {
		t.Fatal("VerifyReceiptFile accepted an L1 receipt in the L0 ledger")
	}
}

func TestDuplicateSeq(t *testing.T) {
	sender, receiver := testKeys(t)
	recv, err := NewReceiver("matrix", 1, 1, receiver, sender.Pub)
	if err != nil {
		t.Fatal(err)
	}
	exp := testExpected(t, "matrix", 1, sender, receiver)
	first := mustReceipt(t, recv, 1, 398)

	dir := t.TempDir()
	path := filepath.Join(dir, "ledger.jsonl")
	conf, err := NewConfirmer(exp, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := conf.Accept(first); err != nil {
		t.Fatalf("accept seq 1: %v", err)
	}
	// Exact retransmission is ignored, not counted twice.
	if err := conf.Accept(first); err != nil {
		t.Fatalf("exact retransmission should be ignored: %v", err)
	}
	if got := conf.Snapshot(); got.Count != 1 || got.Confirmed != 1 || got.Bytes != 398 {
		t.Fatalf("duplicate changed accounting: %+v", got)
	}
	// A different receipt for the same seq is a conflict. The receiver itself
	// refuses to re-sign different bytes for the same seq.
	if _, err := recv.Receipt(1, 999, 1); err == nil {
		t.Fatal("receiver re-signed a conflicting byte count for seq 1")
	}
	conflict := first
	conflict.Bytes = 999
	if err := conf.Accept(conflict); err == nil {
		t.Fatal("conflicting receipt for an accepted seq was accepted")
	}
	if err := conf.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// File-level duplicate detection used by cmd/metercheck.
	line := mustJSONLine(t, first)
	dup := filepath.Join(dir, "dup.jsonl")
	if err := os.WriteFile(dup, append(append([]byte(nil), line...), line...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyReceiptFile(dup, FileExpect{Session: "matrix", Epoch: 1, Position: 1}); err == nil {
		t.Fatal("VerifyReceiptFile accepted a duplicate seq")
	}

	// File-level sequence gap is a mismatch, not silently compacted.
	third, err := recv.Receipt(3, 300, 1)
	if err != nil {
		t.Fatal(err)
	}
	gap := filepath.Join(dir, "gap.jsonl")
	body := append([]byte(nil), line...)
	body = append(body, mustJSONLine(t, third)...)
	if err := os.WriteFile(gap, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyReceiptFile(gap, FileExpect{Session: "matrix", Epoch: 1, Position: 1}); err == nil {
		t.Fatal("VerifyReceiptFile accepted a sequence gap")
	}
}

func TestSenderPinsBytesAndBuffersOutOfOrder(t *testing.T) {
	senderKey, receiverKey := testKeys(t)
	recv, err := NewReceiver("matrix", 1, 2, receiverKey, senderKey.Pub)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	snd, err := NewSender(testExpected(t, "matrix", 2, senderKey, receiverKey), path)
	if err != nil {
		t.Fatal(err)
	}
	if seq, err := snd.NextSeq(100); err != nil || seq != 1 {
		t.Fatalf("NextSeq(100)=%d,%v", seq, err)
	}
	if seq, err := snd.NextSeq(250); err != nil || seq != 2 {
		t.Fatalf("NextSeq(250)=%d,%v", seq, err)
	}
	rec2 := mustReceipt(t, recv, 2, 250)
	rec1 := mustReceipt(t, recv, 1, 100)
	// seq 2 arrives first: it must be buffered, not counted out of order.
	if err := snd.Accept(rec2); err != nil {
		t.Fatalf("accept seq 2: %v", err)
	}
	if st := snd.Status(); st.Confirmed != 0 || st.Pending != 1 {
		t.Fatalf("out-of-order receipt counted early: %+v", st)
	}
	if err := snd.Accept(rec1); err != nil {
		t.Fatalf("accept seq 1: %v", err)
	}
	if st := snd.Status(); !st.Complete || st.Confirmed != 2 || st.Bytes != 350 || st.Packets != 2 || st.Pending != 0 {
		t.Fatalf("status after filling gap: %+v", st)
	}
	if err := snd.Close(); err != nil {
		t.Fatalf("close complete sender: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 {
		t.Fatalf("ledger has %d lines: %q", len(lines), b)
	}
	var first, second Receipt
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatal(err)
	}
	if first.Seq != 1 || second.Seq != 2 {
		t.Fatalf("ledger order: %d then %d", first.Seq, second.Seq)
	}

	// A receipt naming the wrong byte count is not accepted.
	other := mustReceipt(t, recv, 1, 100)
	other.Bytes = 999
	if err := snd.Accept(other); err == nil {
		t.Fatal("sender accepted a receipt with the wrong byte count")
	}
}

func mustJSONLine(t *testing.T, rec Receipt) []byte {
	t.Helper()
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

func TestIndependentLinkSequences(t *testing.T) {
	senderKey, receiverKey := testKeys(t)
	// Two links in one run share keys here only to isolate the counters; in a
	// real run each position has a different receipt key.
	link0, err := NewSender(Expected{
		Session: "matrix", Epoch: 1, LinkID: LinkID("matrix", 0),
		SenderPub: senderKey.Pub, ReceiverPub: receiverKey.Pub,
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	link1, err := NewSender(Expected{
		Session: "matrix", Epoch: 1, LinkID: LinkID("matrix", 1),
		SenderPub: senderKey.Pub, ReceiverPub: receiverKey.Pub,
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	seq, err := link0.NextSeq(10)
	if err != nil || seq != 1 {
		t.Fatalf("L0 first seq = %d, %v", seq, err)
	}
	seq, err = link1.NextSeq(20)
	if err != nil || seq != 1 {
		t.Fatalf("L1 first seq = %d, %v (must not continue L0's counter)", seq, err)
	}
	seq, err = link0.NextSeq(11)
	if err != nil || seq != 2 {
		t.Fatalf("L0 second seq = %d, %v", seq, err)
	}
	seq, err = link1.NextSeq(21)
	if err != nil || seq != 2 {
		t.Fatalf("L1 second seq = %d, %v", seq, err)
	}
	if link0.LinkID() == link1.LinkID() {
		t.Fatalf("two links share link_id %q", link0.LinkID())
	}
}

// A receiver cannot under-report the bytes it received: the sender allocated a
// specific wire byte count for each seq and rejects any receipt that names a
// different (smaller or larger) value. There is no sender-declared metered
// header for the receiver to echo.
func TestUnderreportedReceiptBytesRejected(t *testing.T) {
	senderKey, receiverKey := testKeys(t)
	recv, err := NewReceiver("matrix", 1, 0, receiverKey, senderKey.Pub)
	if err != nil {
		t.Fatal(err)
	}
	snd, err := NewSender(testExpected(t, "matrix", 0, senderKey, receiverKey), "")
	if err != nil {
		t.Fatal(err)
	}
	const actual = int64(1100)
	if _, err := snd.NextSeq(actual); err != nil {
		t.Fatal(err)
	}
	under, err := recv.Receipt(1, 100, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := snd.Accept(under); err == nil {
		t.Fatal("sender accepted an underreported receipt")
	}
	if st := snd.Status(); st.Bytes != 0 || st.Confirmed != 0 {
		t.Fatalf("underreported receipt was counted: %+v", st)
	}
	// Exact received bytes are accepted. (A fresh receiver is needed because
	// the first receiver cached the conflicting underreported value.)
	recvOK, err := NewReceiver("matrix", 1, 0, receiverKey, senderKey.Pub)
	if err != nil {
		t.Fatal(err)
	}
	exact, err := recvOK.Receipt(1, actual, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := snd.Accept(exact); err != nil {
		t.Fatalf("exact receipt rejected: %v", err)
	}
	if st := snd.Status(); st.Bytes != actual || !st.Complete {
		t.Fatalf("exact receipt not counted: %+v", st)
	}
}

// A single receipt may not name an absurd byte count.
func TestReceiptByteCap(t *testing.T) {
	senderKey, receiverKey := testKeys(t)
	recv, err := NewReceiver("matrix", 1, 0, receiverKey, senderKey.Pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recv.Receipt(1, MaxReceiptBytes+1, 1); err == nil {
		t.Fatal("receiver signed a receipt above the per-receipt cap")
	}
	if _, err := recv.Receipt(1, 0, 1); err == nil {
		t.Fatal("receiver signed a zero-byte data receipt")
	}
}

// A complete epoch-1 ledger cannot be re-verified as an epoch-2 ledger. This
// is what stops the same delivered bytes from being settled again under a new
// epoch.
func TestReceiptEpochBindsLedger(t *testing.T) {
	senderKey, receiverKey := testKeys(t)
	recv, err := NewReceiver("matrix", 1, 0, receiverKey, senderKey.Pub)
	if err != nil {
		t.Fatal(err)
	}
	rec := mustReceipt(t, recv, 1, 500)
	if rec.Epoch != 1 {
		t.Fatalf("receipt epoch = %d, want 1", rec.Epoch)
	}
	path := filepath.Join(t.TempDir(), "l0.jsonl")
	if err := os.WriteFile(path, mustJSONLine(t, rec), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyReceiptFile(path, FileExpect{Session: "matrix", Epoch: 1, Position: 0}); err != nil {
		t.Fatalf("epoch-1 ledger rejected: %v", err)
	}
	if _, err := VerifyReceiptFile(path, FileExpect{Session: "matrix", Epoch: 2, Position: 0}); err == nil {
		t.Fatal("epoch-1 ledger accepted as epoch 2")
	}
	// Signing cannot move a receipt to another epoch without the receiver key.
	moved := rec
	moved.Epoch = 2
	if err := VerifyReceipt(moved); err == nil {
		t.Fatal("receipt with a tampered epoch verified")
	}
}

func TestNewReceiverRejectsBadEpoch(t *testing.T) {
	_, receiverKey := testKeys(t)
	senderKey, _ := testKeys(t)
	if _, err := NewReceiver("matrix", 0, 0, receiverKey, senderKey.Pub); err == nil {
		t.Fatal("receiver accepted epoch 0")
	}
}
