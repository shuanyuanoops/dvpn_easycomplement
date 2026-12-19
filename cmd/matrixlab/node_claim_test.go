package main

import (
	"encoding/hex"
	"testing"

	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/usage"
)

func TestSignNodeClaimUsesRelayReceiptKey(t *testing.T) {
	relay, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	claim := signNodeClaim("matrix", 1, relay.Pub, relay, "matrix/1", usage.DirectionForward, "", 600, 6)
	if claim.Node != hex.EncodeToString(relay.Pub) {
		t.Fatalf("node=%q want %x", claim.Node, relay.Pub)
	}
	if claim.Link != "matrix/1" || claim.Direction != usage.DirectionForward {
		t.Fatalf("link/direction=%s/%s", claim.Link, claim.Direction)
	}
	if hex.EncodeToString(claim.ReceiptPub) != claim.Node {
		t.Fatalf("receipt_pub=%x does not match node %s", claim.ReceiptPub, claim.Node)
	}
	if hex.EncodeToString(claim.Pub) != claim.Node {
		t.Fatalf("claim signer=%x is not the relay receipt key", claim.Pub)
	}
	if !usage.VerifyClaim(claim) {
		t.Fatal("relay-signed claim does not verify")
	}
	// The signature covers the byte count; a changed claim is rejected.
	claim.Bytes = 601
	if usage.VerifyClaim(claim) {
		t.Fatal("tampered claim verified")
	}
}
