package main

import (
	"strings"
	"testing"

	"dvpn-sim/internal/usage"
)

func TestValidateSettlementCapsRejectsWholeClaim(t *testing.T) {
	g := usage.Grant{MaxBytes: 100, MaxPackets: 10}
	base := usage.Claim{Bytes: 60, Packets: 6}
	if err := validateSettlementCaps(g, base, 60, 6); err != nil {
		t.Fatalf("valid caps rejected: %v", err)
	}
	// Exact grant cap is okay when claim matches.
	if err := validateSettlementCaps(g, usage.Claim{Bytes: 100, Packets: 10}, 100, 10); err != nil {
		t.Fatalf("exact cap rejected: %v", err)
	}
	if err := validateSettlementCaps(g, usage.Claim{Bytes: 101, Packets: 6}, 60, 6); err == nil || !strings.Contains(err.Error(), "exceeds client grant cap") {
		t.Fatalf("claim bytes over cap err=%v", err)
	}
	if err := validateSettlementCaps(g, usage.Claim{Bytes: 60, Packets: 11}, 60, 6); err == nil || !strings.Contains(err.Error(), "exceeds client grant cap") {
		t.Fatalf("claim packets over cap err=%v", err)
	}
	if err := validateSettlementCaps(g, base, 101, 6); err == nil {
		t.Fatal("verified bytes over grant cap accepted")
	}
	if err := validateSettlementCaps(g, usage.Claim{Bytes: 59, Packets: 6}, 60, 6); err == nil {
		t.Fatal("claim below verified accepted")
	}
}
