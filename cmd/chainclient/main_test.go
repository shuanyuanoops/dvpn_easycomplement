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
)

func clientAuditReport(t *testing.T, session string, auditor ed25519.PrivateKey, bytes, packets int64) (linkmeter.AuditReport, string) {
	t.Helper()
	var keys [4]linkmeter.Key
	for i := range keys {
		key, err := linkmeter.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = key
	}
	links := make([]linkmeter.AuditLink, 3)
	for i := 0; i < 3; i++ {
		links[i] = linkmeter.AuditLink{
			Position:    i,
			LinkID:      linkmeter.LinkID(session, i),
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
		Version:   linkmeter.AuditVersion,
		Session:   session,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Status:    linkmeter.AuditPass,
		Links:     links,
		Totals: linkmeter.AuditTotals{
			Bytes: bytes, Packets: packets, Count: packets, Match: true,
		},
	}
	if err := report.Sign(auditor); err != nil {
		t.Fatalf("sign audit report: %v", err)
	}
	hash, err := report.Hash()
	if err != nil {
		t.Fatal(err)
	}
	if err := report.CheckConsistency(); err != nil {
		t.Fatalf("test report inconsistent: %v", err)
	}
	return report, hash
}

func newClientAuditor(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestVerifyAuditForSettlementAcceptsGoodReport(t *testing.T) {
	auditorPub, auditorPriv := newClientAuditor(t)
	report, wantHash := clientAuditReport(t, "matrix", auditorPriv, 2048, 16)

	for _, pin := range []ed25519.PublicKey{auditorPub, nil} {
		hash, err := verifyAuditForSettlement(report, "matrix", 2048, 16, pin)
		if err != nil {
			t.Fatalf("pin=%x: %v", pin, err)
		}
		if hash != wantHash || !linkmeter.IsAuditHash(hash) {
			t.Fatalf("hash=%q, want %q", hash, wantHash)
		}
	}
}

func TestVerifyAuditForSettlementRejectsBadReports(t *testing.T) {
	auditorPub, auditorPriv := newClientAuditor(t)
	good, _ := clientAuditReport(t, "matrix", auditorPriv, 2048, 16)
	_, otherPriv := newClientAuditor(t)

	t.Run("bad signature", func(t *testing.T) {
		bad := good
		bad.AuditorSig = append([]byte(nil), good.AuditorSig...)
		bad.AuditorSig[0] ^= 0xff
		if _, err := verifyAuditForSettlement(bad, "matrix", 2048, 16, auditorPub); err == nil {
			t.Fatal("tampered signature accepted")
		}
	})
	t.Run("wrong pin", func(t *testing.T) {
		if _, err := verifyAuditForSettlement(good, "matrix", 2048, 16, otherPriv.Public().(ed25519.PublicKey)); err == nil {
			t.Fatal("report accepted under the wrong auditor pin")
		}
	})
	t.Run("session mismatch", func(t *testing.T) {
		other, _ := clientAuditReport(t, "another-session", auditorPriv, 2048, 16)
		if _, err := verifyAuditForSettlement(other, "matrix", 2048, 16, auditorPub); err == nil {
			t.Fatal("report from another session accepted")
		}
	})
	t.Run("link mismatch", func(t *testing.T) {
		bad := good
		bad.Links = append([]linkmeter.AuditLink(nil), good.Links...)
		bad.Links[1].LinkID = linkmeter.LinkID("matrix", 2)
		if err := bad.Sign(auditorPriv); err != nil {
			t.Fatal(err)
		}
		if _, err := verifyAuditForSettlement(bad, "matrix", 2048, 16, auditorPub); err == nil {
			t.Fatal("report with a swapped link id accepted")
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
		if err := bad.Sign(auditorPriv); err != nil {
			t.Fatal(err)
		}
		if _, err := verifyAuditForSettlement(bad, "matrix", 2048, 16, auditorPub); err == nil {
			t.Fatal("report with a discontinuous sender accepted")
		}
	})
	t.Run("totals mismatch", func(t *testing.T) {
		if _, err := verifyAuditForSettlement(good, "matrix", 2047, 16, auditorPub); err == nil {
			t.Fatal("report with mismatched bytes accepted")
		}
		if _, err := verifyAuditForSettlement(good, "matrix", 2048, 15, auditorPub); err == nil {
			t.Fatal("report with mismatched packets accepted")
		}
	})
	t.Run("failed report", func(t *testing.T) {
		bad := good
		bad.Status = linkmeter.AuditFail
		if err := bad.Sign(auditorPriv); err != nil {
			t.Fatal(err)
		}
		if _, err := verifyAuditForSettlement(bad, "matrix", 2048, 16, auditorPub); err == nil {
			t.Fatal("FAIL report accepted")
		}
	})
}

func TestLoadSettlementAuditFromFileAndPin(t *testing.T) {
	auditorPub, auditorPriv := newClientAuditor(t)
	report, wantHash := clientAuditReport(t, "matrix", auditorPriv, 2048, 16)
	dir := t.TempDir()

	reportPath := filepath.Join(dir, "audit.json")
	b, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(reportPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	pinPath := filepath.Join(dir, "auditor.pub")
	if err := os.WriteFile(pinPath, []byte(hex.EncodeToString(auditorPub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	loaded, hash, err := loadSettlementAudit(reportPath, pinPath, "matrix", 2048, 16)
	if err != nil {
		t.Fatalf("load audit: %v", err)
	}
	if hash != wantHash || loaded.Status != linkmeter.AuditPass {
		t.Fatalf("loaded hash=%q status=%q", hash, loaded.Status)
	}

	_, otherPriv := newClientAuditor(t)
	otherPinPath := filepath.Join(dir, "other.pub")
	if err := os.WriteFile(otherPinPath, []byte(hex.EncodeToString(otherPriv.Public().(ed25519.PublicKey))+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadSettlementAudit(reportPath, otherPinPath, "matrix", 2048, 16); err == nil {
		t.Fatal("report accepted under a mismatched pin file")
	}
	if _, _, err := loadSettlementAudit(filepath.Join(dir, "missing.json"), "", "matrix", 2048, 16); err == nil {
		t.Fatal("missing report accepted")
	}
	if _, _, err := loadSettlementAudit(reportPath, "", "matrix", 1, 1); err == nil {
		t.Fatal("mismatched totals accepted")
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
