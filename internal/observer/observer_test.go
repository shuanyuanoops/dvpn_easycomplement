package observer_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"reflect"
	"testing"

	"dvpn-sim/internal/observer"
)

func TestObserverReportIsAdvisoryOnly(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := observer.Report{
		Version:       observer.Version,
		ObserverID:    "obs-1",
		Session:       "s1",
		FlowID:        "f1",
		Epoch:         1,
		BatchID:       7,
		Direction:     observer.Forward,
		ObservedBytes: 1000,
		SampleCount:   4,
	}
	if err := r.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if err := r.Verify(pub); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if r.SettlementEligible() {
		t.Fatal("observer report claims settlement eligibility")
	}
	if !observer.AdvisoryOnly {
		t.Fatal("observer package no longer marks itself advisory-only")
	}
	// There is deliberately no amount/price/eligible field that settlement
	// code could read. This guards the interface shape as much as the behavior.
	typ := reflect.TypeOf(observer.Report{})
	for i := 0; i < typ.NumField(); i++ {
		switch typ.Field(i).Name {
		case "Amount", "Price", "Eligible", "Settlement", "Credits":
			t.Fatalf("observer report grew settlement field %q", typ.Field(i).Name)
		}
	}
	// Tampering is detected.
	r.ObservedBytes++
	if err := r.Verify(pub); err == nil {
		t.Fatal("tampered observer report verified")
	}
}
