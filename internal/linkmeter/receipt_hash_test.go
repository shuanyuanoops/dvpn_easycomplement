package linkmeter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestReceiptHashCanonicalizationAndDomain(t *testing.T) {
	r := BatchReceipt{
		Version:         BatchVersion,
		Tag:             []byte{1, 2, 3, 4, 5, 6, 7, 8},
		Epoch:           1,
		BatchID:         1<<32 | 1,
		Direction:       Forward,
		Session:         "matrix",
		FlowID:          "matrix",
		LinkID:          "matrix/0",
		Sender:          []byte(strings.Repeat("a", 32)),
		Receiver:        []byte(strings.Repeat("b", 32)),
		FirstSeq:        1,
		LastSeq:         2,
		AcceptedFrames:  2,
		AcceptedBytes:   200,
		AcceptedBitmap:  []byte{0x03},
		PayloadHash:     []byte(strings.Repeat("c", 32)),
		CreatedAt:       1765000000000000000,
		Signature:       []byte(strings.Repeat("d", 64)),
		SenderSignature: []byte(strings.Repeat("e", 64)),
	}
	h, err := ReceiptHash(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(h) != 64 {
		t.Fatalf("hash length=%d", len(h))
	}
	// Manual domain-separated calculation must match exactly.
	b, _ := json.Marshal(r)
	sum := sha256.Sum256(append(append([]byte(ReceiptHashDomain), 0), b...))
	if h != hex.EncodeToString(sum[:]) {
		t.Fatalf("hash=%s want domain-separated %s", h, hex.EncodeToString(sum[:]))
	}

	// Standard JSON base64 uses different letters for repeated bytes; use the
	// actual marshaled receipt with field order reversed/whitespace changed via
	// a generic map roundtrip to assert canonicality regardless of key order.
	var generic map[string]any
	if err := json.Unmarshal(b, &generic); err != nil {
		t.Fatal(err)
	}
	generic["unknown_field"] = "ignored"
	genericBytes, err := json.Marshal(generic)
	if err != nil {
		t.Fatal(err)
	}
	var parsed BatchReceipt
	if err := json.Unmarshal(genericBytes, &parsed); err != nil {
		t.Fatal(err)
	}
	h2, err := ReceiptHash(parsed)
	if err != nil {
		t.Fatal(err)
	}
	if h2 != h {
		t.Fatalf("canonical hash changed after reorder/unknown field: %s != %s", h2, h)
	}

	// Any signed field or signature change must change the hash.
	mutations := []func(*BatchReceipt){
		func(x *BatchReceipt) { x.AcceptedBytes++ },
		func(x *BatchReceipt) { x.AcceptedBitmap[0] = 0x01 },
		func(x *BatchReceipt) { x.CreatedAt++ },
		func(x *BatchReceipt) { x.Sender[0] ^= 0xff },
		func(x *BatchReceipt) { x.Signature[0] ^= 0xff },
		func(x *BatchReceipt) { x.SenderSignature[0] ^= 0xff },
	}
	for i, mutate := range mutations {
		mutated := r
		mutated.Signature = append([]byte(nil), r.Signature...)
		mutated.SenderSignature = append([]byte(nil), r.SenderSignature...)
		mutated.Sender = append([]byte(nil), r.Sender...)
		mutated.AcceptedBitmap = append([]byte(nil), r.AcceptedBitmap...)
		mutate(&mutated)
		hm, err := ReceiptHash(mutated)
		if err != nil {
			t.Fatal(err)
		}
		if hm == h {
			t.Fatalf("mutation %d did not change receipt hash", i)
		}
	}

	// A half receipt (no sender countersignature) has a different hash from
	// the dual-signed receipt and is not a valid dual-signed provenance item.
	half := r
	half.SenderSignature = nil
	hh, err := ReceiptHash(half)
	if err != nil {
		t.Fatal(err)
	}
	if hh == h {
		t.Fatal("half receipt has same hash as dual-signed receipt")
	}
	// The canonical hash must not equal the raw/domainless body hash.
	rawSum := sha256.Sum256(b)
	if h == hex.EncodeToString(rawSum[:]) {
		t.Fatal("domain-separated hash equals raw body hash")
	}
}
