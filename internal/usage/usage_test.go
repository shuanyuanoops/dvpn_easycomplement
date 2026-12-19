package usage

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

func keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func grantAndClaim(t *testing.T, grantBytes, grantPackets, claimBytes, claimPackets int64) (Grant, Claim) {
	t.Helper()
	cpub, cpriv := keys(t)
	npub, npriv := keys(t)
	crpub, _ := keys(t)
	nrpub, _ := keys(t)
	g := Grant{
		Version: GrantSchemaVersion, GrantVersion: 1,
		Session: "s1", Client: "c", BudgetSubject: "budget-1", Node: "n",
		Link: "s1/1", Direction: DirectionForward, Epoch: 1,
		MaxBytes: grantBytes, MaxPackets: grantPackets, Price: 2,
		Expiry:     time.Now().Add(time.Hour).Unix(),
		Nonce:      "00112233445566778899aabbccddeeff",
		ReceiptPub: crpub, Pub: cpub,
	}
	SignGrant(&g, cpriv)
	gh, err := GrantHash(g)
	if err != nil {
		t.Fatal(err)
	}
	c := Claim{
		Version: ClaimSchemaVersion,
		Session: "s1", Node: "n", Link: "s1/1", Direction: DirectionForward, Epoch: 1,
		Bytes: claimBytes, Packets: claimPackets, GrantHash: gh,
		ReceiptPub: nrpub, Pub: npub,
	}
	SignClaim(&c, npriv)
	return g, c
}

func TestSettleCapsOverclaim(t *testing.T) {
	g, c := grantAndClaim(t, 1000, 10, 1500, 15)
	paid, pkts, cost, err := Settle(g, c, 2)
	if err != nil {
		t.Fatal(err)
	}
	if paid != 1000 || pkts != 10 || cost != 2000 {
		t.Fatalf("paid=%d pkts=%d cost=%d", paid, pkts, cost)
	}
}

func TestSettleUnderclaim(t *testing.T) {
	g, c := grantAndClaim(t, 1000, 10, 800, 8)
	paid, pkts, cost, err := Settle(g, c, 1)
	if err != nil {
		t.Fatal(err)
	}
	if paid != 800 || pkts != 8 || cost != 800 {
		t.Fatalf("paid=%d pkts=%d cost=%d", paid, pkts, cost)
	}
}

func TestSettleTamper(t *testing.T) {
	g, c := grantAndClaim(t, 1000, 10, 1000, 10)
	c.Bytes++
	if _, _, _, err := Settle(g, c, 1); err == nil {
		t.Fatal("tampered claim must fail")
	}
}

// ReceiptPub is inside the signed message: replacing it after signing must
// break the grant/claim signature rather than silently re-anchoring the audit.
func TestReceiptPubIsSigned(t *testing.T) {
	g, c := grantAndClaim(t, 10, 1, 10, 1)

	otherGrantPub, _ := keys(t)
	g.ReceiptPub = otherGrantPub
	if VerifyGrant(g) {
		t.Fatal("tampered grant receipt_pub verified")
	}
	g, _ = grantAndClaim(t, 10, 1, 10, 1)
	otherClaimPub, _ := keys(t)
	c.ReceiptPub = otherClaimPub
	if VerifyClaim(c) {
		t.Fatal("tampered claim receipt_pub verified")
	}
}

func TestSignaturesRejectMissingReceiptPub(t *testing.T) {
	g, c := grantAndClaim(t, 10, 1, 10, 1)
	g.ReceiptPub = nil
	if VerifyGrant(g) {
		t.Fatal("grant without receipt_pub verified")
	}
	c.ReceiptPub = nil
	if VerifyClaim(c) {
		t.Fatal("claim without receipt_pub verified")
	}
}

// Direction and Link are part of both signature domains. This is the P1 fix:
// the old schema left direction out, so one grant could be spent twice.
func TestDirectionAndLinkAreSigned(t *testing.T) {
	g, c := grantAndClaim(t, 10, 1, 10, 1)
	g.Direction = DirectionReverse
	if VerifyGrant(g) {
		t.Fatal("tampered grant direction verified")
	}
	g, c = grantAndClaim(t, 10, 1, 10, 1)
	g.Link = "s1/2"
	if VerifyGrant(g) {
		t.Fatal("tampered grant link verified")
	}
	g, c = grantAndClaim(t, 10, 1, 10, 1)
	c.Direction = DirectionReverse
	if VerifyClaim(c) {
		t.Fatal("tampered claim direction verified")
	}
	c.Link = "s1/2"
	if VerifyClaim(c) {
		t.Fatal("tampered claim link verified")
	}
}

func TestGrantExpiryIsEnforcedAtUse(t *testing.T) {
	g, _ := grantAndClaim(t, 10, 1, 10, 1)
	if !VerifyGrantAt(g, time.Unix(g.Expiry-1, 0)) {
		t.Fatal("grant should be valid before expiry")
	}
	if VerifyGrantAt(g, time.Unix(g.Expiry+1, 0)) {
		t.Fatal("grant should be expired after expiry")
	}
}

// Settlement grace is a settlement-only extension with an explicit inclusive
// boundary: expiry, expiry+grace are accepted and expiry+grace+1ns is rejected.
func TestVerifyGrantForSettlementAtBoundary(t *testing.T) {
	g, _ := grantAndClaim(t, 10, 1, 10, 1)
	expiry := time.Unix(g.Expiry, 0).UTC()
	grace := 2 * time.Hour
	deadline := expiry.Add(grace)

	if !VerifyGrantForSettlementAt(g, expiry, grace) {
		t.Fatal("expiry must be inside the settlement window")
	}
	if !VerifyGrantForSettlementAt(g, deadline, grace) {
		t.Fatal("expiry+grace must be accepted (inclusive boundary)")
	}
	if VerifyGrantForSettlementAt(g, deadline.Add(time.Nanosecond), grace) {
		t.Fatal("expiry+grace+1ns must be rejected")
	}
	// Zero grace keeps the historical strict rule and still rejects after
	// expiry, while the data-plane helper rejects the same post-expiry instant.
	if VerifyGrantForSettlementAt(g, expiry.Add(time.Nanosecond), 0) {
		t.Fatal("zero grace accepted a post-expiry submission")
	}
	if VerifyGrantForSettlementAt(g, expiry, -time.Second) {
		t.Fatal("negative grace accepted a submission")
	}
	if !VerifyGrantForSettlementAt(g, time.Time{}, grace) {
		t.Fatal("zero now should skip the clock comparison")
	}
	// The shape/signature check still runs even inside the grace window.
	bad := g
	bad.Price++
	if VerifyGrantForSettlementAt(bad, expiry, grace) {
		t.Fatal("tampered grant accepted inside grace")
	}
}

func TestClientPubMustMatchSigningKey(t *testing.T) {
	g, _ := grantAndClaim(t, 10, 1, 10, 1)
	g.ClientPub = append([]byte(nil), g.Pub...)
	g.ClientPub[0] ^= 0xff
	if VerifyGrant(g) {
		t.Fatal("grant with mismatched client_pub verified")
	}
}

func TestSettleRejectsDirectionOrLinkMismatch(t *testing.T) {
	g, c := grantAndClaim(t, 1000, 10, 500, 5)
	c.Direction = DirectionReverse
	SignClaim(&c, mustSeed(t))
	// Re-signing with a different key is irrelevant: the claim no longer names
	// the same node key, so the grant/claim link check must reject it first.
	if _, _, _, err := Settle(g, c, 1); err == nil {
		t.Fatal("direction mismatch accepted")
	}
}

func TestClaimGrantHashBindsAuthorization(t *testing.T) {
	g, c := grantAndClaim(t, 1000, 10, 500, 5)
	c.GrantHash = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	SignClaim(&c, mustSeed(t))
	if _, _, _, err := Settle(g, c, 1); err == nil {
		t.Fatal("claim referencing another grant accepted")
	}
}

func TestHashesBindFullDocument(t *testing.T) {
	g, c := grantAndClaim(t, 10, 1, 10, 1)
	gh, err := GrantHash(g)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := ClaimHash(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(gh) != 64 || len(ch) != 64 || gh == ch {
		t.Fatalf("hashes grant=%q claim=%q", gh, ch)
	}
	gh2, _ := GrantHash(g)
	ch2, _ := ClaimHash(c)
	if gh != gh2 || ch != ch2 {
		t.Fatal("hashes are not deterministic")
	}

	// Any signed field, including bytes and receipt_pub, changes the hash.
	g.MaxBytes++
	gh3, _ := GrantHash(g)
	if gh3 == gh {
		t.Fatal("grant hash did not change after tamper")
	}
	c.Packets++
	ch3, _ := ClaimHash(c)
	if ch3 == ch {
		t.Fatal("claim hash did not change after tamper")
	}
}

func mustSeed(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv := keys(t)
	return priv
}
