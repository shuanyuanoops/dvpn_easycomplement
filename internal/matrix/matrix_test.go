package matrix

import (
	"crypto/ecdh"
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

func x25519KeyPair(t *testing.T) ([]byte, []byte) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().Bytes(), k.Bytes()
}

func relayFile(t *testing.T) RelayFile {
	t.Helper()
	pub, priv := keyPair(t)
	prev, _ := keyPair(t)
	next, _ := keyPair(t)
	linkPub, linkPriv := x25519KeyPair(t)
	prevPub, _ := x25519KeyPair(t)
	nextPub, _ := x25519KeyPair(t)
	return RelayFile{
		Position:       0,
		Listen:         "127.0.0.1:18101",
		Next:           "127.0.0.1:18102",
		Prev:           "10.99.0.2",
		LinkPriv:       linkPriv,
		LinkPub:        linkPub,
		PrevPub:        prevPub,
		NextPub:        nextPub,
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

// A relay file whose link_pub does not match link_priv would derive one MAC key
// locally while both neighbors derive a different one, so every frame would be
// dropped. Reject the file instead of failing at runtime.
func TestReadRelayRejectsMismatchedLinkKey(t *testing.T) {
	rf := relayFile(t)
	otherPub, _ := x25519KeyPair(t)
	rf.LinkPub = otherPub
	path := filepath.Join(t.TempDir(), "relay.json")
	if err := WriteJSON(path, rf); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRelay(path); err == nil {
		t.Fatal("ReadRelay accepted link_priv/link_pub mismatch")
	}
}

// A forwarding relay without a downstream link public key cannot derive the
// per-link MAC key for its next hop, so it must not start.
func TestReadRelayRejectsMissingNextLinkPub(t *testing.T) {
	rf := relayFile(t)
	rf.NextPub = nil
	path := filepath.Join(t.TempDir(), "relay.json")
	if err := WriteJSON(path, rf); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRelay(path); err == nil {
		t.Fatal("ReadRelay accepted a forwarding relay without next_pub")
	}
}

// The exit uses the same X25519 keypair for LinkPriv and ExitPriv: the client
// derives the L2 MAC key from the exit public key it pinned for the payload.
func TestReadRelayExitRequiresMatchingPayloadAndLinkKeys(t *testing.T) {
	rf := relayFile(t)
	rf.Position = 2
	rf.Next = ""
	rf.NextPub = nil
	rf.Prev = "127.0.0.1:18102"
	exitPub, exitPriv := x25519KeyPair(t)
	rf.LinkPub, rf.LinkPriv = exitPub, exitPriv
	rf.ExitPriv = exitPriv
	rf.NextReceiptPub = nil
	path := filepath.Join(t.TempDir(), "relay.json")
	if err := WriteJSON(path, rf); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRelay(path); err != nil {
		t.Fatalf("ReadRelay rejected a consistent exit file: %v", err)
	}

	// A different payload key would decrypt one key's payload while MACing
	// with another; reject it.
	_, otherPriv := x25519KeyPair(t)
	rf.ExitPriv = otherPriv
	if err := WriteJSON(path, rf); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRelay(path); err == nil {
		t.Fatal("ReadRelay accepted an exit with a different exit_priv")
	}
}
