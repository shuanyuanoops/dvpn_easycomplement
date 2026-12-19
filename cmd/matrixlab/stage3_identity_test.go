package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"testing"

	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/matrix"
)

// The canonical chain NodeID for the exit (and every relay) is the Ed25519
// receipt public key, never the X25519 payload encryption key.
func TestRelayChainNodeIDUsesReceiptKeyForExit(t *testing.T) {
	xpriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	xpub := xpriv.PublicKey().Bytes()
	rk, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	exit := matrix.RelayFile{Position: 2, ExitPriv: xpriv.Bytes(), ReceiptPub: rk.Pub}
	got, err := relayChainNodeID(exit)
	if err != nil {
		t.Fatal(err)
	}
	if got != hex.EncodeToString(rk.Pub) {
		t.Fatalf("exit chain node id=%s, want receipt pub %x", got, rk.Pub)
	}
	if got == hex.EncodeToString(xpub) {
		t.Fatal("exit chain node id used the X25519 payload key")
	}
	if bytes.Equal(rk.Pub, xpub) {
		t.Fatal("test keys unexpectedly equal")
	}
	entry := matrix.RelayFile{Position: 0, ReceiptPub: rk.Pub}
	if got, err := relayChainNodeID(entry); err != nil || got != hex.EncodeToString(rk.Pub) {
		t.Fatalf("relay chain node id=%q err=%v, want receipt pub", got, err)
	}
}
