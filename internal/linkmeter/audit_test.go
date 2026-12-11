package linkmeter

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// These tests exercise the auditor's file-level checks on top of the receiver
// and sender tests in linkmeter_test.go.

func writeOneLink(t *testing.T, session, flow string, epoch int64, position int, dir Direction,
	frames int, keySender, keyReceiver Key) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	p := newLinkPair(t, spec(session, flow, epoch, position, dir), keySender, keyReceiver,
		BatchConfig{MaxBatchFrames: 2, MaxBatchInterval: time.Hour}, path)
	for i := 0; i < frames; i++ {
		closed, _ := p.send(t, 1, []byte("framebytes"))
		acceptAll(t, p, closed)
	}
	p.flushAndAccept(t)
	return path
}

func TestAuditRejectsUnauthorizedFlow(t *testing.T) {
	sk, rk := testKey(t), testKey(t)
	path := writeOneLink(t, "matrix", "flow-a", 1, 0, Forward, 3, sk, rk)
	fe := FileExpect{Session: "matrix", FlowID: "flow-b", Epoch: 1, Position: 0,
		Direction: Forward, SenderPub: sk.Pub, ReceiverPub: rk.Pub}
	if _, err := VerifyBatchFile(path, fe); err == nil {
		t.Fatal("ledger for flow-a verified under flow-b")
	}
}

func TestAuditRejectsTamperedBatchSignature(t *testing.T) {
	sk, rk := testKey(t), testKey(t)
	path := writeOneLink(t, "matrix", "flow", 1, 0, Forward, 2, sk, rk)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 1 {
		t.Fatalf("lines=%d", len(lines))
	}
	var b BatchReceipt
	if err := json.Unmarshal([]byte(lines[0]), &b); err != nil {
		t.Fatal(err)
	}
	b.SenderSignature[0] ^= 0xff
	tampered, _ := json.Marshal(b)
	tampered = append(tampered, '\n')
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	fe := FileExpect{Session: "matrix", FlowID: "flow", Epoch: 1, Position: 0,
		Direction: Forward, SenderPub: sk.Pub, ReceiverPub: rk.Pub}
	if _, err := VerifyBatchFile(path, fe); err == nil {
		t.Fatal("tampered sender countersignature accepted")
	}
}

func TestAuditRejectsDuplicateBatchID(t *testing.T) {
	sk, rk := testKey(t), testKey(t)
	path := writeOneLink(t, "matrix", "flow", 1, 0, Forward, 2, sk, rk)
	raw, _ := os.ReadFile(path)
	line := strings.TrimSpace(string(raw))
	if err := os.WriteFile(path, []byte(line+"\n"+line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fe := FileExpect{Session: "matrix", FlowID: "flow", Epoch: 1, Position: 0,
		Direction: Forward, SenderPub: sk.Pub, ReceiverPub: rk.Pub}
	if _, err := VerifyBatchFile(path, fe); err == nil {
		t.Fatal("duplicate batch id accepted")
	}
}

func TestAuditRejectsWrongEpoch(t *testing.T) {
	sk, rk := testKey(t), testKey(t)
	path := writeOneLink(t, "matrix", "flow", 1, 0, Forward, 2, sk, rk)
	fe := FileExpect{Session: "matrix", FlowID: "flow", Epoch: 2, Position: 0,
		Direction: Forward, SenderPub: sk.Pub, ReceiverPub: rk.Pub}
	if _, err := VerifyBatchFile(path, fe); err == nil {
		t.Fatal("batch from epoch 1 verified as epoch 2")
	}
}

func TestAuditRejectsBitmapMismatch(t *testing.T) {
	sk, rk := testKey(t), testKey(t)
	path := writeOneLink(t, "matrix", "flow", 1, 0, Forward, 3, sk, rk)
	raw, _ := os.ReadFile(path)
	first := strings.SplitN(strings.TrimSpace(string(raw)), "\n", 2)[0]
	var b BatchReceipt
	if err := json.Unmarshal([]byte(first), &b); err != nil {
		t.Fatal(err)
	}
	b.AcceptedBitmap[0] &^= 0x02 // clear seq 2, keep accepted_frames=3
	rawSignReceiver(t, &b, rk)
	rawSignSender(t, &b, sk)
	line, _ := json.Marshal(b)
	if err := os.WriteFile(path, append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	fe := FileExpect{Session: "matrix", FlowID: "flow", Epoch: 1, Position: 0,
		Direction: Forward, SenderPub: sk.Pub, ReceiverPub: rk.Pub}
	if _, err := VerifyBatchFile(path, fe); err == nil {
		t.Fatal("bitmap/popcount mismatch accepted")
	}
}
