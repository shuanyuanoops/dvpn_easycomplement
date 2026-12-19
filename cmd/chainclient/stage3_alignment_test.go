package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/chainstore"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/nodesettle"
	"dvpn-sim/internal/usage"
)

func TestValidateNodeReportAlignment(t *testing.T) {
	key, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	node := hex.EncodeToString(key.Pub)
	g := usage.Grant{Link: "matrix/2"}
	c := usage.Claim{
		Version: usage.ClaimSchemaVersion,
		Session: "matrix", Node: node, Link: "matrix/2",
		Direction: usage.DirectionForward, Epoch: 1,
		Bytes: 650, Packets: 7,
		ReceiptPub: append([]byte(nil), key.Pub...),
		Pub:        append([]byte(nil), key.Pub...),
	}
	report := nodesettle.Report{
		Session: "matrix", Client: "client", Node: node, Epoch: 1,
		Direction: nodesettle.DirectionForward, Role: nodesettle.RoleSender,
		VerifiedBytes: 600, VerifiedPackets: 6,
		HeldBytes: 50, HeldPackets: 1, HeldReason: "UNCONFIRMED_RECEIPTS",
		LinkIDs: []string{"matrix/2"},
		Links:   []nodesettle.Link{{LinkID: "matrix/2"}},
	}
	if err := validateNodeReportAlignment(g, c, report, 600, 6); err != nil {
		t.Fatalf("valid alignment rejected: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*usage.Claim, *nodesettle.Report)
		want   string
	}{
		{"claim signer != receipt_pub", func(c *usage.Claim, _ *nodesettle.Report) {
			other, _ := linkmeter.GenerateKey()
			c.Pub = append([]byte(nil), other.Pub...)
		}, "signer"},
		{"claim receipt_pub != report node", func(c *usage.Claim, _ *nodesettle.Report) {
			other, _ := linkmeter.GenerateKey()
			c.Pub = append([]byte(nil), other.Pub...)
			c.ReceiptPub = append([]byte(nil), other.Pub...)
		}, "signer"},
		{"report link != grant link", func(_ *usage.Claim, r *nodesettle.Report) {
			r.LinkIDs = []string{"matrix/1"}
			r.Links = []nodesettle.Link{{LinkID: "matrix/1"}}
		}, "exactly grant link"},
		{"report has multiple links", func(_ *usage.Claim, r *nodesettle.Report) {
			r.LinkIDs = []string{"matrix/2", "matrix/1"}
			r.Links = []nodesettle.Link{{LinkID: "matrix/2"}, {LinkID: "matrix/1"}}
		}, "exactly grant link"},
		{"claim below verified", func(c *usage.Claim, _ *nodesettle.Report) { c.Bytes = 599 }, "below the verified service volume"},
		{"held mismatch", func(_ *usage.Claim, r *nodesettle.Report) { r.HeldBytes = 49 }, "held"},
		{"unexpected held reason", func(_ *usage.Claim, r *nodesettle.Report) { r.HeldReason = "SOMETHING_ELSE" }, "held_reason"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			badC := c
			badRep := report
			badRep.Links = append([]nodesettle.Link(nil), report.Links...)
			tc.mutate(&badC, &badRep)
			err := validateNodeReportAlignment(g, badC, badRep, 600, 6)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err=%v, want containing %q", err, tc.want)
			}
		})
	}
}

type legacyFix struct {
	g          usage.Grant
	c          usage.Claim
	report     linkmeter.AuditReport
	auditorPub ed25519.PublicKey
	auditorPrv ed25519.PrivateKey
	clientPrv  ed25519.PrivateKey
	exitKey    linkmeter.Key
	keys       [4]linkmeter.Key
}

func newLegacyFix(t *testing.T, claimBytes, grantCap int64) *legacyFix {
	t.Helper()
	auditorPub, auditorPrv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &legacyFix{auditorPub: auditorPub, auditorPrv: auditorPrv}
	for i := range f.keys {
		k, err := linkmeter.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		f.keys[i] = k
	}
	clientPub, clientPrv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.clientPrv = clientPrv
	f.exitKey = f.keys[3]
	nodeID := hex.EncodeToString(f.exitKey.Pub)
	f.g = usage.Grant{
		Version: usage.GrantSchemaVersion, GrantVersion: 1,
		Session: "matrix", Client: "client-1", BudgetSubject: "budget", Node: nodeID,
		Link: "matrix/2", Direction: usage.DirectionForward, Epoch: 1,
		MaxBytes: grantCap, MaxPackets: 16, Price: 1,
		Expiry: time.Now().Add(time.Hour).Unix(), Nonce: "nonce",
		ReceiptPub: f.keys[0].Pub, Pub: clientPub,
	}
	usage.SignGrant(&f.g, clientPrv)
	gh, err := usage.GrantHash(f.g)
	if err != nil {
		t.Fatal(err)
	}
	f.c = usage.Claim{
		Version: usage.ClaimSchemaVersion,
		Session: "matrix", Node: nodeID, Link: "matrix/2", Direction: usage.DirectionForward,
		Epoch: 1, Bytes: claimBytes, Packets: 16, GrantHash: gh,
		ReceiptPub: append([]byte(nil), f.exitKey.Pub...), Pub: append([]byte(nil), f.exitKey.Pub...),
	}
	usage.SignClaim(&f.c, f.exitKey.Priv)
	ch, err := usage.ClaimHash(f.c)
	if err != nil {
		t.Fatal(err)
	}
	links := make([]linkmeter.AuditLink, 3)
	for i := range links {
		links[i] = linkmeter.AuditLink{
			Position: i, LinkID: linkmeter.LinkID("matrix", i), Status: linkmeter.AuditPass,
			Count: 16, FirstSeq: 1, LastSeq: 16, Bytes: 2048, Packets: 16,
			SenderPub: f.keys[i].Pub, ReceiverPub: f.keys[i+1].Pub,
		}
	}
	f.report = linkmeter.AuditReport{
		Version: linkmeter.AuditVersion, Session: "matrix", Client: "client-1",
		Node: nodeID, Epoch: 1, GrantHash: gh, ClaimHash: ch,
		Timestamp: time.Now().UTC().Format(time.RFC3339), Status: linkmeter.AuditPass,
		Links:     links,
		Totals:    linkmeter.AuditTotals{Bytes: 2048, Packets: 16, Count: 16, Match: true},
		PaidBytes: 2048, PaidPackets: 16,
	}
	if err := f.report.Sign(auditorPrv); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *legacyFix) resignReport(t *testing.T, c usage.Claim) linkmeter.AuditReport {
	t.Helper()
	rep := f.report
	rep.ClaimHash, _ = usage.ClaimHash(c)
	rep.AuditorSig = nil
	rep.AuditorPub = nil
	if err := rep.Sign(f.auditorPrv); err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestLegacySettlementRejectsClaimIdentityAndCapMismatch(t *testing.T) {
	t.Run("claim signer != receipt_pub", func(t *testing.T) {
		f := newLegacyFix(t, 2048, 2048)
		other, err := linkmeter.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		bad := f.c
		bad.Pub = append([]byte(nil), other.Pub...)
		usage.SignClaim(&bad, other.Priv)
		rep := f.resignReport(t, bad)
		if _, _, _, err := verifyAuditForSettlementDirection(rep, f.g, bad, f.auditorPub, "FORWARD", nil); err == nil || !strings.Contains(err.Error(), "claim signer") {
			t.Fatalf("err=%v, want claim signer mismatch", err)
		}
	})
	t.Run("claim receipt_pub != grant node", func(t *testing.T) {
		f := newLegacyFix(t, 2048, 2048)
		other, err := linkmeter.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		bad := f.c
		bad.Pub = append([]byte(nil), other.Pub...)
		bad.ReceiptPub = append([]byte(nil), other.Pub...)
		usage.SignClaim(&bad, other.Priv)
		rep := f.resignReport(t, bad)
		if _, _, _, err := verifyAuditForSettlementDirection(rep, f.g, bad, f.auditorPub, "FORWARD", nil); err == nil || !strings.Contains(err.Error(), "grant node") {
			t.Fatalf("err=%v, want grant node mismatch", err)
		}
	})
	t.Run("claim over grant cap", func(t *testing.T) {
		f := newLegacyFix(t, 2049, 2048)
		// Keep report paid/totals at ledger 2048 so only cap check fires.
		if _, _, _, err := verifyAuditForSettlementDirection(f.report, f.g, f.c, f.auditorPub, "FORWARD", nil); err == nil || !strings.Contains(err.Error(), "exceeds grant cap") {
			t.Fatalf("err=%v, want claim over grant cap", err)
		}
	})
	t.Run("claim grant_hash empty", func(t *testing.T) {
		f := newLegacyFix(t, 2048, 2048)
		bad := f.c
		bad.GrantHash = ""
		usage.SignClaim(&bad, f.exitKey.Priv)
		rep := f.resignReport(t, bad)
		if _, _, _, err := verifyAuditForSettlementDirection(rep, f.g, bad, f.auditorPub, "FORWARD", nil); err == nil || !strings.Contains(err.Error(), "grant_hash") {
			t.Fatalf("err=%v, want grant_hash rejection", err)
		}
	})
	t.Run("claim scope mismatch", func(t *testing.T) {
		f := newLegacyFix(t, 2048, 2048)
		bad := f.c
		bad.Link = "matrix/1"
		usage.SignClaim(&bad, f.exitKey.Priv)
		rep := f.resignReport(t, bad)
		if _, _, _, err := verifyAuditForSettlementDirection(rep, f.g, bad, f.auditorPub, "FORWARD", nil); err == nil {
			t.Fatal("claim link mismatch accepted")
		}
	})
	t.Run("expired grant", func(t *testing.T) {
		f := newLegacyFix(t, 2048, 2048)
		f.g.Expiry = time.Now().Add(-48 * time.Hour).Unix()
		usage.SignGrant(&f.g, f.clientPrv)
		gh, _ := usage.GrantHash(f.g)
		f.c.GrantHash = gh
		usage.SignClaim(&f.c, f.exitKey.Priv)
		rep := f.resignReport(t, f.c)
		if err := validateSettlementGrant(f.g, time.Now(), usage.DefaultSettlementGrace); err == nil {
			t.Fatal("expired grant accepted by settlement validation")
		}
		_ = rep
	})
}

func TestLegacyReverseRequiresReverseTotalsWithinClaimAndCaps(t *testing.T) {
	f := newLegacyFix(t, 2048, 2048)
	revLinks := make([]linkmeter.AuditLink, 3)
	for i := range revLinks {
		revLinks[i] = linkmeter.AuditLink{
			Position: i, LinkID: linkmeter.ReverseLinkID("matrix", i), Status: linkmeter.AuditPass,
			Count: 16, FirstSeq: 1, LastSeq: 16, Bytes: 2048, Packets: 16,
			SenderPub: f.keys[i+1].Pub, ReceiverPub: f.keys[i].Pub,
		}
	}
	rep := f.report
	rep.ReverseLinks = revLinks
	rep.ReverseTotals = &linkmeter.AuditTotals{Bytes: 2048, Packets: 16, Count: 16, Match: true}
	if err := rep.Sign(f.auditorPrv); err != nil {
		t.Fatal(err)
	}
	rg := chainstore.ReverseGrant{
		Session: "matrix", Client: "client-1", Node: f.g.Node, Epoch: 1,
		Bytes: 2048, Packets: 16,
	}
	chainstore.SignReverseGrant(&rg, f.clientPrv)
	hash, bytes, packets, err := verifyAuditForSettlementDirection(rep, f.g, f.c, f.auditorPub, chainstore.DirectionReverse, &rg)
	if err != nil {
		t.Fatalf("valid legacy reverse rejected: %v", err)
	}
	if hash == "" || bytes != 2048 || packets != 16 {
		t.Fatalf("hash=%q bytes=%d packets=%d", hash, bytes, packets)
	}
	// ReverseTotals above Claim must reject (Verified <= Claim).
	bad := f.c
	bad.Bytes = 1000
	usage.SignClaim(&bad, f.exitKey.Priv)
	rep2 := rep
	rep2.ClaimHash, _ = usage.ClaimHash(bad)
	rep2.AuditorSig = nil
	rep2.AuditorPub = nil
	if err := rep2.Sign(f.auditorPrv); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := verifyAuditForSettlementDirection(rep2, f.g, bad, f.auditorPub, chainstore.DirectionReverse, &rg); err == nil || !strings.Contains(err.Error(), "exceed claim") {
		t.Fatalf("reverse totals over claim err=%v", err)
	}
}
