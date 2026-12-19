package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/linkmeter"
)

func TestAuditorRunClaimSignerMismatchWritesSignedFail(t *testing.T) {
	f := newAuditorFixture(t, 3, 100)
	_, freshPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.claim.Pub = append([]byte(nil), freshPriv.Public().(ed25519.PublicKey)...)
	f.claimPriv = freshPriv
	f.writeUsage(t)

	auditor, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := writeAuditorKey(t, f.dir, auditor)
	out := filepath.Join(f.dir, "audit.json")
	var stdout, stderr bytes.Buffer
	if code := run(f.args("-key", keyPath, "-out", out), &stdout, &stderr); code != 1 {
		t.Fatalf("exit=%d, want 1; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	body, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("signed FAIL report missing: %v", err)
	}
	var report linkmeter.AuditReport
	if err := json.Unmarshal(body, &report); err != nil {
		t.Fatal(err)
	}
	if report.Status != linkmeter.AuditFail || !strings.Contains(report.Error, "claim signer") {
		t.Fatalf("report status=%s error=%q, want FAIL with claim signer error", report.Status, report.Error)
	}
	if err := report.Verify(auditor.Pub); err != nil {
		t.Fatalf("identity failure report signature: %v", err)
	}
}

func TestAuditorRunRejectsExpiredGrantAndOverCapClaim(t *testing.T) {
	t.Run("expired grant", func(t *testing.T) {
		f := newAuditorFixture(t, 3, 100)
		f.grant.Expiry = time.Now().Add(-48 * time.Hour).Unix()
		f.writeUsage(t)
		auditor, err := linkmeter.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		keyPath := writeAuditorKey(t, f.dir, auditor)
		out := filepath.Join(f.dir, "expired.json")
		var stdout, stderr bytes.Buffer
		if code := run(f.args("-key", keyPath, "-out", out), &stdout, &stderr); code != 1 {
			t.Fatalf("expired grant exit=%d, want 1; stderr=%s", code, stderr.String())
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatalf("auditor wrote report for expired grant: %v", err)
		}
	})
	t.Run("claim over grant cap", func(t *testing.T) {
		f := newAuditorFixture(t, 3, 100)
		f.grant.MaxBytes = f.claim.Bytes - 1
		f.writeUsage(t)
		auditor, err := linkmeter.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		keyPath := writeAuditorKey(t, f.dir, auditor)
		out := filepath.Join(f.dir, "overcap.json")
		var stdout, stderr bytes.Buffer
		if code := run(f.args("-key", keyPath, "-out", out), &stdout, &stderr); code != 1 {
			t.Fatalf("over-cap claim exit=%d, want 1; stderr=%s", code, stderr.String())
		}
		if !bytes.Contains(stderr.Bytes(), []byte("exceeds grant cap")) {
			t.Fatalf("stderr=%q, want over-cap rejection", stderr.String())
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatalf("auditor wrote report for over-cap claim: %v", err)
		}
	})
}
