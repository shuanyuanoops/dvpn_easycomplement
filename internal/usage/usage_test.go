package usage

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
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
		Session: "s1", Client: "c", Node: "n", Epoch: 1,
		Bytes: grantBytes, Packets: grantPackets,
		ReceiptPub: crpub, Pub: cpub,
	}
	SignGrant(&g, cpriv)
	c := Claim{
		Session: "s1", Node: "n", Epoch: 1,
		Bytes: claimBytes, Packets: claimPackets,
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
	g.Bytes++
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
