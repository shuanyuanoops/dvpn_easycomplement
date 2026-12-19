package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/usage"
)

type clientFixture struct {
	grant     usage.Grant
	claim     usage.Claim
	report    linkmeter.AuditReport
	hash      string
	auditorPK ed25519.PublicKey
	auditorSK ed25519.PrivateKey
}

func newClientFixture(t *testing.T, bytes, packets int64) *clientFixture {
	t.Helper()
	auditorPub, auditorPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var keys [4]linkmeter.Key
	for i := range keys {
		key, err := linkmeter.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = key
	}
	clientPub, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodeID := hex.EncodeToString(keys[3].Pub)
	g := usage.Grant{
		Version: usage.GrantSchemaVersion, GrantVersion: 1,
		Session: "matrix", Client: "client-1", BudgetSubject: "budget", Node: nodeID,
		Link: "matrix/2", Direction: usage.DirectionForward, Epoch: 1,
		MaxBytes: bytes, MaxPackets: packets, Price: 1,
		Expiry: time.Now().Add(time.Hour).Unix(), Nonce: "nonce",
		ReceiptPub: keys[0].Pub, Pub: clientPub,
	}
	usage.SignGrant(&g, clientPriv)
	grantHash, err := usage.GrantHash(g)
	if err != nil {
		t.Fatal(err)
	}
	c := usage.Claim{
		Version: usage.ClaimSchemaVersion,
		Session: "matrix", Node: nodeID, Link: "matrix/2", Direction: usage.DirectionForward,
		Epoch: 1, Bytes: bytes, Packets: packets, GrantHash: grantHash,
		ReceiptPub: keys[3].Pub, Pub: keys[3].Pub,
	}
	usage.SignClaim(&c, keys[3].Priv)
	claimHash, err := usage.ClaimHash(c)
	if err != nil {
		t.Fatal(err)
	}

	links := make([]linkmeter.AuditLink, 3)
	for i := 0; i < 3; i++ {
		links[i] = linkmeter.AuditLink{
			Position:    i,
			LinkID:      linkmeter.LinkID("matrix", i),
			Status:      linkmeter.AuditPass,
			Count:       int(packets),
			FirstSeq:    1,
			LastSeq:     uint64(packets),
			Bytes:       bytes,
			Packets:     packets,
			SenderPub:   keys[i].Pub,
			ReceiverPub: keys[i+1].Pub,
		}
	}
	report := linkmeter.AuditReport{
		Version:     linkmeter.AuditVersion,
		Session:     "matrix",
		Client:      "client-1",
		Node:        nodeID,
		Epoch:       1,
		GrantHash:   grantHash,
		ClaimHash:   claimHash,
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
		Status:      linkmeter.AuditPass,
		Links:       links,
		Totals:      linkmeter.AuditTotals{Bytes: bytes, Packets: packets, Count: packets, Match: true},
		PaidBytes:   bytes,
		PaidPackets: packets,
	}
	if err := report.Sign(auditorPriv); err != nil {
		t.Fatalf("sign audit report: %v", err)
	}
	hash, err := report.Hash()
	if err != nil {
		t.Fatal(err)
	}
	if err := report.CheckConsistency(); err != nil {
		t.Fatalf("test report inconsistent: %v", err)
	}
	return &clientFixture{
		grant: g, claim: c, report: report, hash: hash,
		auditorPK: auditorPub, auditorSK: auditorPriv,
	}
}

func TestVerifyAuditForSettlementAcceptsGoodReport(t *testing.T) {
	f := newClientFixture(t, 2048, 16)
	hash, err := verifyAuditForSettlement(f.report, f.grant, f.claim, f.auditorPK)
	if err != nil {
		t.Fatalf("verify good report: %v", err)
	}
	if hash != f.hash || !linkmeter.IsAuditHash(hash) {
		t.Fatalf("hash=%q, want %q", hash, f.hash)
	}
}

// The client must never fall back to the report's embedded auditor key.
func TestVerifyAuditForSettlementRequiresPin(t *testing.T) {
	f := newClientFixture(t, 2048, 16)
	if _, err := verifyAuditForSettlement(f.report, f.grant, f.claim, nil); err == nil {
		t.Fatal("nil auditor pin accepted")
	}
	if _, _, err := loadSettlementAudit("audit.json", "", f.grant, f.claim); err == nil {
		t.Fatal("loadSettlementAudit accepted an empty pin path")
	}
}

func TestVerifyAuditForSettlementRejectsBadReports(t *testing.T) {
	f := newClientFixture(t, 2048, 16)
	good := f.report
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("bad signature", func(t *testing.T) {
		bad := good
		bad.AuditorSig = append([]byte(nil), good.AuditorSig...)
		bad.AuditorSig[0] ^= 0xff
		if _, err := verifyAuditForSettlement(bad, f.grant, f.claim, f.auditorPK); err == nil {
			t.Fatal("tampered signature accepted")
		}
	})
	t.Run("wrong pin", func(t *testing.T) {
		if _, err := verifyAuditForSettlement(good, f.grant, f.claim, otherPriv.Public().(ed25519.PublicKey)); err == nil {
			t.Fatal("report accepted under the wrong auditor pin")
		}
	})
	t.Run("session mismatch", func(t *testing.T) {
		other := f.grant
		other.Session = "another-session"
		if _, err := verifyAuditForSettlement(good, other, f.claim, f.auditorPK); err == nil {
			t.Fatal("report from another session accepted")
		}
	})
	t.Run("client mismatch", func(t *testing.T) {
		other := f.grant
		other.Client = "other-client"
		if _, err := verifyAuditForSettlement(good, other, f.claim, f.auditorPK); err == nil {
			t.Fatal("report for another client accepted")
		}
	})
	t.Run("node mismatch", func(t *testing.T) {
		other := f.grant
		other.Node = "other-node"
		if _, err := verifyAuditForSettlement(good, other, f.claim, f.auditorPK); err == nil {
			t.Fatal("report for another node accepted")
		}
	})
	t.Run("epoch mismatch", func(t *testing.T) {
		other := f.grant
		other.Epoch = 2
		if _, err := verifyAuditForSettlement(good, other, f.claim, f.auditorPK); err == nil {
			t.Fatal("report for another epoch accepted")
		}
	})
	t.Run("grant hash mismatch", func(t *testing.T) {
		other := f.grant
		other.MaxBytes++
		if _, err := verifyAuditForSettlement(good, other, f.claim, f.auditorPK); err == nil {
			t.Fatal("report with the wrong grant hash accepted")
		}
	})
	t.Run("link mismatch", func(t *testing.T) {
		bad := good
		bad.Links = append([]linkmeter.AuditLink(nil), good.Links...)
		bad.Links[1].LinkID = linkmeter.LinkID("matrix", 2)
		if err := bad.Sign(f.auditorSK); err != nil {
			t.Fatal(err)
		}
		if _, err := verifyAuditForSettlement(bad, f.grant, f.claim, f.auditorPK); err == nil {
			t.Fatal("report with a swapped link id accepted")
		}
	})
	t.Run("disconnected grant anchor", func(t *testing.T) {
		fresh, err := linkmeter.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		bad := good
		bad.Links = append([]linkmeter.AuditLink(nil), good.Links...)
		bad.Links[0].SenderPub = fresh.Pub
		if err := bad.Sign(f.auditorSK); err != nil {
			t.Fatal(err)
		}
		if _, err := verifyAuditForSettlement(bad, f.grant, f.claim, f.auditorPK); err == nil {
			t.Fatal("report whose L0 sender is not grant.receipt_pub accepted")
		}
	})
	t.Run("disconnected claim anchor", func(t *testing.T) {
		fresh, err := linkmeter.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		bad := good
		bad.Links = append([]linkmeter.AuditLink(nil), good.Links...)
		bad.Links[2].ReceiverPub = fresh.Pub
		if err := bad.Sign(f.auditorSK); err != nil {
			t.Fatal(err)
		}
		if _, err := verifyAuditForSettlement(bad, f.grant, f.claim, f.auditorPK); err == nil {
			t.Fatal("report whose L2 receiver is not claim.receipt_pub accepted")
		}
	})
	t.Run("broken sender continuity", func(t *testing.T) {
		fresh, err := linkmeter.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		bad := good
		bad.Links = append([]linkmeter.AuditLink(nil), good.Links...)
		bad.Links[1].SenderPub = fresh.Pub
		if err := bad.Sign(f.auditorSK); err != nil {
			t.Fatal(err)
		}
		if _, err := verifyAuditForSettlement(bad, f.grant, f.claim, f.auditorPK); err == nil {
			t.Fatal("report with a discontinuous sender accepted")
		}
	})
	t.Run("totals mismatch", func(t *testing.T) {
		bad := good
		bad.Totals.Bytes--
		bad.PaidBytes--
		if err := bad.Sign(f.auditorSK); err != nil {
			t.Fatal(err)
		}
		if _, err := verifyAuditForSettlement(bad, f.grant, f.claim, f.auditorPK); err == nil {
			t.Fatal("report with mismatched bytes accepted")
		}
	})
	t.Run("grant/claim prefix mismatch", func(t *testing.T) {
		truncated := f.claim
		truncated.Bytes -= 1
		if _, err := verifyAuditForSettlement(good, f.grant, truncated, f.auditorPK); err == nil {
			t.Fatal("report accepted for a claim that is a truncated prefix")
		}
	})
	t.Run("failed report", func(t *testing.T) {
		bad := good
		bad.Status = linkmeter.AuditFail
		if err := bad.Sign(f.auditorSK); err != nil {
			t.Fatal(err)
		}
		if _, err := verifyAuditForSettlement(bad, f.grant, f.claim, f.auditorPK); err == nil {
			t.Fatal("FAIL report accepted")
		}
	})
}

func TestLoadSettlementAuditFromFileAndPin(t *testing.T) {
	f := newClientFixture(t, 2048, 16)
	dir := t.TempDir()

	reportPath := filepath.Join(dir, "audit.json")
	b, err := json.MarshalIndent(f.report, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(reportPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	pinPath := filepath.Join(dir, "auditor.pub")
	if err := os.WriteFile(pinPath, []byte(hex.EncodeToString(f.auditorPK)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	loaded, hash, err := loadSettlementAudit(reportPath, pinPath, f.grant, f.claim)
	if err != nil {
		t.Fatalf("load audit: %v", err)
	}
	if hash != f.hash || loaded.Status != linkmeter.AuditPass {
		t.Fatalf("loaded hash=%q status=%q", hash, loaded.Status)
	}

	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPinPath := filepath.Join(dir, "other.pub")
	if err := os.WriteFile(otherPinPath, []byte(hex.EncodeToString(otherPriv.Public().(ed25519.PublicKey))+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadSettlementAudit(reportPath, otherPinPath, f.grant, f.claim); err == nil {
		t.Fatal("report accepted under a mismatched pin file")
	}
	if _, _, err := loadSettlementAudit(filepath.Join(dir, "missing.json"), pinPath, f.grant, f.claim); err == nil {
		t.Fatal("missing report accepted")
	}
	truncated := f.claim
	truncated.Bytes--
	if _, _, err := loadSettlementAudit(reportPath, pinPath, f.grant, truncated); err == nil {
		t.Fatal("report accepted for a truncated claim")
	}
}

func TestLoadAuditorPinRejectsMalformed(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"short.hex": "aabb",
		"not.hex":   "zzzz",
	} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadAuditorPin(path); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

// TestValidateSettlementGrantGraceBoundary pins the CLI layer to the shared
// Builder/chainstore boundary: expiry and expiry+grace pass, +1ns fails, and a
// tampered or negative-grace input never passes.
func TestValidateSettlementGrantGraceBoundary(t *testing.T) {
	clientPub, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	receiptKey, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	expiry := time.Unix(1900000000, 0).UTC().Unix()
	g := usage.Grant{
		Version: usage.GrantSchemaVersion, GrantVersion: 1,
		Session: "matrix", Client: "client-1", BudgetSubject: "budget", Node: "node-1",
		Link: "matrix/2", Direction: usage.DirectionForward, Epoch: 1,
		MaxBytes: 100, MaxPackets: 10, Price: 1,
		Expiry: expiry, Nonce: "nonce",
		ReceiptPub: receiptKey.Pub, Pub: clientPub,
	}
	usage.SignGrant(&g, clientPriv)
	grace := 2 * time.Hour
	expiryAt := time.Unix(expiry, 0).UTC()
	deadline := expiryAt.Add(grace)

	if err := validateSettlementGrant(g, expiryAt, grace); err != nil {
		t.Fatalf("expiry: %v", err)
	}
	if err := validateSettlementGrant(g, deadline, grace); err != nil {
		t.Fatalf("expiry+grace: %v", err)
	}
	if err := validateSettlementGrant(g, deadline.Add(time.Nanosecond), grace); err == nil {
		t.Fatal("expiry+grace+1ns accepted")
	}
	if err := validateSettlementGrant(g, expiryAt.Add(time.Nanosecond), 0); err == nil {
		t.Fatal("post-expiry zero grace accepted")
	}
	if err := validateSettlementGrant(g, deadline, -time.Second); err == nil {
		t.Fatal("negative grace accepted")
	}
	bad := g
	bad.Price++
	if err := validateSettlementGrant(bad, expiryAt, grace); err == nil {
		t.Fatal("tampered grant accepted")
	}
}
