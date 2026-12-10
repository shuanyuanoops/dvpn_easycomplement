package matrix

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"
)

func keyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func relayFile(t *testing.T) RelayFile {
	t.Helper()
	pub, priv := keyPair(t)
	prev, _ := keyPair(t)
	next, _ := keyPair(t)
	return RelayFile{
		Position:       0,
		Listen:         "127.0.0.1:18101",
		Next:           "127.0.0.1:18102",
		Prev:           "10.99.0.2",
		ReceiptPriv:    priv.Seed(),
		ReceiptPub:     pub,
		PrevReceiptPub: prev,
		NextReceiptPub: next,
	}
}

func TestReadRelayAcceptsConsistentReceiptKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.json")
	if err := WriteJSON(path, relayFile(t)); err != nil {
		t.Fatal(err)
	}
	r, err := ReadRelay(path)
	if err != nil {
		t.Fatalf("ReadRelay: %v", err)
	}
	if len(r.ReceiptPub) != ed25519.PublicKeySize {
		t.Fatalf("receipt_pub len=%d", len(r.ReceiptPub))
	}
}

// A relay file whose published receipt_pub does not match its local seed must
// be rejected: otherwise it would sign L2 receipts under one key while naming
// a different key in the exit claim, and the audit binding would fail later
// (or, worse, a hand-edited file could mis-anchor the run).
func TestReadRelayRejectsMismatchedReceiptKey(t *testing.T) {
	rf := relayFile(t)
	other, _ := keyPair(t)
	rf.ReceiptPub = other
	path := filepath.Join(t.TempDir(), "relay.json")
	if err := WriteJSON(path, rf); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRelay(path); err == nil {
		t.Fatal("ReadRelay accepted receipt_priv/receipt_pub mismatch")
	}
}

func TestReadRelayRejectsMalformedReceiptSeed(t *testing.T) {
	rf := relayFile(t)
	rf.ReceiptPriv = make([]byte, ed25519.SeedSize-1)
	path := filepath.Join(t.TempDir(), "relay.json")
	if err := WriteJSON(path, rf); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRelay(path); err == nil {
		t.Fatal("ReadRelay accepted a malformed receipt seed")
	}
}
