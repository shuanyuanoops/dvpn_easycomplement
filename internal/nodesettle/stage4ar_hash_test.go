package nodesettle_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/nodesettle"
)

func TestSharedReceiptHashMatchesNodesettle(t *testing.T) {
	r := linkmeter.BatchReceipt{
		Version:         linkmeter.BatchVersion,
		Tag:             []byte{1, 2, 3, 4, 5, 6, 7, 8},
		Epoch:           1,
		BatchID:         1<<32 | 1,
		Direction:       linkmeter.Forward,
		Session:         "matrix",
		FlowID:          "matrix",
		LinkID:          "matrix/0",
		Sender:          []byte(strings.Repeat("a", 32)),
		Receiver:        []byte(strings.Repeat("b", 32)),
		FirstSeq:        1,
		LastSeq:         1,
		AcceptedFrames:  1,
		AcceptedBytes:   100,
		AcceptedBitmap:  []byte{1},
		PayloadHash:     []byte(strings.Repeat("c", 32)),
		CreatedAt:       1765000000000000000,
		Signature:       []byte(strings.Repeat("d", 64)),
		SenderSignature: []byte(strings.Repeat("e", 64)),
	}
	shared, err := linkmeter.ReceiptHash(r)
	if err != nil {
		t.Fatal(err)
	}
	ns, err := nodesettle.ReceiptHash(r)
	if err != nil {
		t.Fatal(err)
	}
	if shared != ns || shared != strings.ToLower(shared) || len(shared) != 64 {
		t.Fatalf("shared=%q nodesettle=%q", shared, ns)
	}
	// The compatibility wrapper must preserve the historical domain-separated
	// value exactly, not evidence's raw body hash.
	b, _ := json.Marshal(r)
	sum := sha256.Sum256(append(append([]byte(nodesettle.ReceiptDomain), 0), b...))
	if shared != hex.EncodeToString(sum[:]) {
		t.Fatalf("hash=%s want historical domain hash=%s", shared, hex.EncodeToString(sum[:]))
	}
	raw := sha256.Sum256(b)
	if shared == hex.EncodeToString(raw[:]) {
		t.Fatal("receipt hash must be domain separated from raw body hash")
	}
}
