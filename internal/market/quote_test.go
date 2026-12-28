package market

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"math"
	"testing"
	"time"

	"dvpn-sim/internal/escrow"
)

const genesis int64 = 1700000000

func testNow() time.Time { return time.Unix(genesis+1, 0) }

func account(i byte) escrow.EVMAddress { return escrow.EVMAddress{19: i} }

func fixture(i byte, owner escrow.EVMAddress) (RelayRegistration, ServiceQuote, ed25519.PrivateKey) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{i}, 32))
	pub := priv.Public().(ed25519.PublicKey)
	reg := RelayRegistration{[32]byte(pub), word(100 + uint64(i)), ASIDHash("AS1"), TierStandard, 2000, 2, 20000}
	q := ServiceQuote{ServiceQuoteFormat, 7, pub, owner.Hex(), TierStandard, 3, 1200, 60000, 5, genesis, genesis + 3600, 1}
	return reg, q, priv
}

func signed(t *testing.T, q ServiceQuote, key ed25519.PrivateKey) SignedServiceQuote {
	t.Helper()
	s, err := SignServiceQuote(q, key)
	mustOK(t, err)
	return s
}

func reject(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected rejection")
	}
}

func TestQuoteDigestAndMutation(t *testing.T) {
	_, q, k := fixture(0, account(1))
	s := signed(t, q, k)
	// Independently encoded with uint32 prefix lengths and >QQQIqqQ suffix.
	if s.QuoteHash != "33c82fa2eba141d49bcc109e1620b27bdd158ec575132c9028148ebe811d2d7c" {
		t.Fatal("v1 digest changed")
	}
	v := VerifyOptions{Epoch: 7, NowFn: testNow}
	mustOK(t, s.Verify(v))
	raw, err := json.Marshal(s)
	mustOK(t, err)
	if bytes.Contains(raw, []byte("private")) {
		t.Fatal("unexpected private field")
	}
	var roundTrip SignedServiceQuote
	mustOK(t, json.Unmarshal(raw, &roundTrip))
	mustOK(t, roundTrip.Verify(v))
	for i, mutate := range []func(*ServiceQuote){
		func(q *ServiceQuote) { q.Format += "!" },
		func(q *ServiceQuote) { q.Epoch++ },
		func(q *ServiceQuote) { q.NodePub[0] ^= 1 },
		func(q *ServiceQuote) { q.OperatorAddr = account(2).Hex() },
		func(q *ServiceQuote) { q.Tier = TierBasic },
		func(q *ServiceQuote) { q.PricePerByte++ },
		func(q *ServiceQuote) { q.MinGrantBytes++ },
		func(q *ServiceQuote) { q.MaxBytes++ },
		func(q *ServiceQuote) { q.MaxPaths++ },
		func(q *ServiceQuote) { q.ValidFrom-- },
		func(q *ServiceQuote) { q.ValidUntil++ },
		func(q *ServiceQuote) { q.Nonce++ },
	} {
		bad := s
		bad.Quote.NodePub = bytes.Clone(q.NodePub)
		mutate(&bad.Quote)
		if bad.Verify(v) == nil {
			t.Fatalf("mutation %d accepted", i)
		}
	}
	bad := s
	bad.QuoteHash = ""
	reject(t, bad.Verify(v))
	bad = s
	bad.Signature = nil
	reject(t, bad.Verify(v))
	_, err = SignServiceQuote(q, nil)
	reject(t, err)
	_, _, wrong := fixture(2, account(1))
	_, err = SignServiceQuote(q, wrong)
	reject(t, err)
	v.Epoch++
	reject(t, s.Verify(v))
}

func TestQuotePolicyTimeAndAnchor(t *testing.T) {
	a := account(1)
	reg, q, key := fixture(0, a)
	s := signed(t, q, key)
	r, err := s.next(RelayRecord{RelayRegistration: reg, Operator: a, Status: StatusNormal, Online: true}, a, testNow(), TierBands{})
	mustOK(t, err)
	for _, ts := range []int64{q.ValidFrom - 1, q.ValidFrom, q.ValidUntil, q.ValidUntil + 1} {
		v := VerifyOptions{Epoch: 7, NowFn: func() time.Time { return time.Unix(ts, 0) }, Record: &r}
		if (s.Verify(v) == nil) != (ts >= q.ValidFrom && ts <= q.ValidUntil) {
			t.Fatalf("time %d", ts)
		}
	}
	for _, change := range []func(*RelayRecord){
		func(r *RelayRecord) { r.QuoteHash[0]++ },
		func(r *RelayRecord) { r.QuoteNonce++ },
		func(r *RelayRecord) { r.Operator = account(3) },
		func(r *RelayRecord) { r.NodePub[0]++ },
		func(r *RelayRecord) { r.PricePerByte++ },
		func(r *RelayRecord) { r.Tier = TierBasic },
		func(r *RelayRecord) { r.MaxPaths++ },
		func(r *RelayRecord) { r.MaxBytes++ },
		func(r *RelayRecord) { r.QuoteValidUntil++ },
	} {
		bad := r
		change(&bad)
		reject(t, s.Verify(VerifyOptions{Epoch: 7, NowFn: testNow, Record: &bad}))
	}
	for _, price := range []uint64{1, 7} {
		q.PricePerByte = price
		custom := signed(t, q, key)
		reject(t, custom.Verify(VerifyOptions{Epoch: 7, NowFn: testNow}))
		bands := DefaultTierBands()
		bands[1] = TierBand{1, 7, 2000}
		mustOK(t, custom.Verify(VerifyOptions{Epoch: 7, NowFn: testNow, Bands: bands}))
	}
	oversized := uint64(math.MaxUint32) + 1
	for _, change := range []func(*ServiceQuote){
		func(q *ServiceQuote) { q.NodePub = nil },
		func(q *ServiceQuote) { q.OperatorAddr = "0x1" },
		func(q *ServiceQuote) { q.Tier = "high" },
		func(q *ServiceQuote) { q.MaxPaths = int(oversized) },
		func(q *ServiceQuote) { q.MaxPaths = -1 },
		func(q *ServiceQuote) { q.PricePerByte = 0 },
		func(q *ServiceQuote) { q.MinGrantBytes = q.MaxBytes + 1 },
		func(q *ServiceQuote) { q.ValidUntil = q.ValidFrom },
		func(q *ServiceQuote) { q.Nonce = 0 },
	} {
		bad := s.Quote
		change(&bad)
		_, err := bad.Digest()
		reject(t, err)
	}
}
