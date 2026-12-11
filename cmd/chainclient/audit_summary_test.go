package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dvpn-sim/internal/chainstore"
)

func TestResolveAuditSummaryHash(t *testing.T) {
	const hash = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

	got, err := resolveAuditSummaryHash(hash, "")
	if err != nil {
		t.Fatalf("direct hash: %v", err)
	}
	if got != hash {
		t.Fatalf("direct hash=%q, want %q", got, hash)
	}

	if got, err := resolveAuditSummaryHash("", ""); err != nil || got != "" {
		t.Fatalf("optional empty summary = %q, %v; want empty and no error", got, err)
	}

	for name, bad := range map[string]string{
		"uppercase": strings.ToUpper(hash),
		"short":     hash[:62],
		"non-hex":   "zz" + hash[2:],
	} {
		if _, err := resolveAuditSummaryHash(bad, ""); err == nil {
			t.Fatalf("%s audit summary accepted", name)
		}
	}

	dir := t.TempDir()
	filePath := filepath.Join(dir, "audit-summary.txt")
	evidence := []byte("raw key-audit summary evidence; never submit this\n")
	if err := os.WriteFile(filePath, evidence, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(evidence)
	want := hex.EncodeToString(sum[:])
	got, err = resolveAuditSummaryHash("", filePath)
	if err != nil {
		t.Fatalf("summary file: %v", err)
	}
	if got != want {
		t.Fatalf("summary file hash=%q, want SHA256 %q", got, want)
	}
	if got == string(evidence) || strings.Contains(got, "raw") {
		t.Fatalf("summary file returned raw evidence %q", got)
	}

	if _, err := resolveAuditSummaryHash(hash, filePath); err == nil {
		t.Fatal("-audit-summary and -audit-summary-file together accepted")
	}
	if _, err := resolveAuditSummaryHash("", filepath.Join(dir, "missing.txt")); err == nil {
		t.Fatal("missing summary file accepted")
	}
}

// The audit summary hash must be covered by the client's settlement signature
// exactly like the audit hash, and removing or swapping it must invalidate the
// signature.
func TestSettleMessageBindsAuditSummaryHash(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const (
		auditHash   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		summaryHash = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
		otherHash   = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	)
	req := chainstore.SettleRequest{
		Session: "session-1", Client: "client-1", Node: "node-1", Epoch: 1,
		Bytes: 2048, Packets: 16, Amount: 4096,
		GrantHash:        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
		ClaimHash:        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		AuditHash:        auditHash,
		AuditSummaryHash: summaryHash,
	}
	chainstore.SignSettle(&req, priv)

	msg := string(chainstore.SettleMessage(req))
	if !strings.Contains(msg, "|audit_summary="+summaryHash) {
		t.Fatalf("canonical message does not bind audit summary hash: %s", msg)
	}
	if !strings.Contains(msg, "|"+auditHash+"|") {
		t.Fatalf("canonical message lost the audit hash: %s", msg)
	}
	if !ed25519.Verify(pub, chainstore.SettleMessage(req), req.Sig) {
		t.Fatal("valid signature does not verify")
	}

	tampered := req
	tampered.AuditSummaryHash = otherHash
	if ed25519.Verify(pub, chainstore.SettleMessage(tampered), req.Sig) {
		t.Fatal("signature still verifies after swapping the audit summary hash")
	}

	removed := req
	removed.AuditSummaryHash = ""
	if ed25519.Verify(pub, chainstore.SettleMessage(removed), req.Sig) {
		t.Fatal("signature still verifies after removing the audit summary hash")
	}

	// The summary is an addition, not a replacement: a request with only the
	// summary and no audit hash produces a different message.
	noAudit := req
	noAudit.AuditHash = ""
	if string(chainstore.SettleMessage(noAudit)) == msg {
		t.Fatal("audit summary hash replaced the audit hash in the canonical message")
	}
}
