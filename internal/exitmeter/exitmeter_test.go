package exitmeter_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"

	"dvpn-sim/internal/exitmeter"
)

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func newMeter(t *testing.T, session, flow string, authorized uint64) *exitmeter.Meter {
	t.Helper()
	m, err := exitmeter.NewMeter(session, flow, 1, authorized)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func mustAdd(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestForwardAndReverseCountersAreIndependent(t *testing.T) {
	m := newMeter(t, "s1", "flow-a", 1000)
	mustAdd(t, m.AddAcceptedIPForward(400))
	mustAdd(t, m.AddAcceptedIPForward(100))
	mustAdd(t, m.RecordEgress(400, nil))
	mustAdd(t, m.RecordEgress(100, errors.New("tun write failed")))
	mustAdd(t, m.RecordEgress(0, nil))
	mustAdd(t, m.RecordIngress(250, nil))
	mustAdd(t, m.AddAcceptedIPReverse(250))

	c := m.Counters()
	if c.AcceptedIPForward != 500 {
		t.Fatalf("AcceptedIPForward=%d, want 500", c.AcceptedIPForward)
	}
	if c.EgressBytes != 400 {
		t.Fatalf("EgressBytes=%d, want 400: a failed TUN write must not be counted", c.EgressBytes)
	}
	if c.IngressBytes != 250 || c.AcceptedIPReverse != 250 {
		t.Fatalf("reverse counters ingress=%d accepted=%d, want 250/250",
			c.IngressBytes, c.AcceptedIPReverse)
	}
	if c.AuthorizedBytes != 1000 {
		t.Fatalf("AuthorizedBytes=%d, want 1000", c.AuthorizedBytes)
	}
}

func TestFailedTUNWriteNeverCountsEgress(t *testing.T) {
	m := newMeter(t, "s", "f", 0)
	if err := m.RecordEgress(1500, errors.New("write: no buffer space")); err != nil {
		t.Fatal(err)
	}
	if err := m.RecordEgress(1500, nil); err != nil {
		t.Fatal(err)
	}
	if got := m.Counters().EgressBytes; got != 1500 {
		t.Fatalf("EgressBytes=%d, want 1500 (one successful write only)", got)
	}
}

func TestFlowsAndSessionsAreIsolated(t *testing.T) {
	r := exitmeter.NewRegistry()
	a, err := r.Get("session-1", "flow-a", 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.Get("session-1", "flow-b", 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	c, err := r.Get("session-2", "flow-a", 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	mustAdd(t, a.AddAcceptedIPForward(10))
	mustAdd(t, b.AddAcceptedIPForward(20))
	mustAdd(t, c.AddAcceptedIPForward(30))
	if got := a.Counters().AcceptedIPForward; got != 10 {
		t.Fatalf("flow-a=%d, want 10", got)
	}
	if got := b.Counters().AcceptedIPForward; got != 20 {
		t.Fatalf("flow-b=%d, want 20", got)
	}
	if got := c.Counters().AcceptedIPForward; got != 30 {
		t.Fatalf("session-2=%d, want 30", got)
	}
	records := r.Records()
	if len(records) != 3 || records[0].FlowID != "flow-a" || records[1].FlowID != "flow-b" {
		t.Fatalf("registry records not isolated/deterministic: %+v", records)
	}
}

func TestClosedMeterRejectsLateCounters(t *testing.T) {
	m := newMeter(t, "s", "f", 0)
	mustAdd(t, m.AddAcceptedIPForward(5))
	if err := m.Close("session closed"); err != nil {
		t.Fatal(err)
	}
	if err := m.AddAcceptedIPForward(5); !errors.Is(err, exitmeter.ErrClosed) {
		t.Fatalf("late add error=%v, want ErrClosed", err)
	}
	if got := m.Counters().AcceptedIPForward; got != 5 {
		t.Fatalf("closed meter changed to %d", got)
	}
}

func TestSignedRecordRoundTripAndTamper(t *testing.T) {
	pub, priv := newKey(t)
	m := newMeter(t, "session-1", "flow-a", 0)
	mustAdd(t, m.AddAcceptedIPForward(600))
	mustAdd(t, m.RecordEgress(600, nil))
	mustAdd(t, m.RecordIngress(900, nil))
	mustAdd(t, m.AddAcceptedIPReverse(900))

	rec := m.Record()
	if err := rec.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if len(rec.MeterPub) != ed25519.PublicKeySize {
		t.Fatalf("MeterPub not filled by Sign")
	}
	if rec.Units.AcceptedIP != exitmeter.UnitIPBytes || rec.Units.Egress != exitmeter.UnitEgress {
		t.Fatalf("units not explicit: %+v", rec.Units)
	}
	if rec.Boundary == "" || rec.Directions[0] != "FORWARD" || rec.Directions[1] != "REVERSE" {
		t.Fatalf("record lacks directions/boundary: %+v", rec)
	}
	if err := rec.Verify(pub); err != nil {
		t.Fatalf("verify: %v", err)
	}
	hash, err := rec.Hash()
	if err != nil || len(hash) != 64 {
		t.Fatalf("hash=%q err=%v", hash, err)
	}

	b, err := exitmeter.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := exitmeter.Unmarshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := parsed.Verify(pub); err != nil {
		t.Fatalf("round-trip verify: %v", err)
	}

	// A tampered counter invalidates the signature, not just the hash.
	parsed.Counters.AcceptedIPForward++
	if err := parsed.Verify(pub); err == nil {
		t.Fatal("tampered record verified")
	}
	// A different key cannot claim the record.
	otherPub, _ := newKey(t)
	if err := rec.Verify(otherPub); err == nil {
		t.Fatal("record verified under the wrong exit key")
	}
}

func TestCreditsAndAuthorizedBytes(t *testing.T) {
	m := newMeter(t, "s", "f", 0)
	if err := m.SetGrantedCredits(1000); err != nil {
		t.Fatal(err)
	}
	if err := m.AddConsumedCredits(300); err != nil {
		t.Fatal(err)
	}
	rec := m.Record()
	if rec.Units.Authorized != exitmeter.UnitCredits {
		t.Fatalf("authorized unit=%q, want %q", rec.Units.Authorized, exitmeter.UnitCredits)
	}
	if rec.Counters.GrantedCredits != 1000 || rec.Counters.ConsumedCredits != 300 {
		t.Fatalf("credits=%+v", rec.Counters)
	}
	if err := m.SetGrantedCredits(200); err == nil {
		t.Fatal("granted credits lowered below consumed")
	}
}

func TestEgressAboveAcceptedIPIsRejected(t *testing.T) {
	_, priv := newKey(t)
	m := newMeter(t, "s", "f", 0)
	// AddEgress deliberately permits this low-level mutation surface, but a
	// signed record must reject the impossible boundary.
	mustAdd(t, m.AddEgress(10))
	rec := m.Record()
	if err := rec.Sign(priv); err == nil {
		t.Fatal("record with egress > accepted IP signed")
	}
}

func TestRecordJSONHasUnitsAndBoundary(t *testing.T) {
	_, priv := newKey(t)
	m := newMeter(t, "s", "f", 0)
	mustAdd(t, m.AddAcceptedIPForward(7))
	rec := m.Record()
	if err := rec.Sign(priv); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"units"`, `"accepted_ip"`, `"egress_bytes"`, `"ingress_bytes"`, `"boundary"`, `"directions"`} {
		if !bytes.Contains(b, []byte(want)) {
			t.Fatalf("JSON missing %s: %s", want, b)
		}
	}
}
