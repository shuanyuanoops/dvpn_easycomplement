package vca

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInitIssueRootVerifiesLeaf(t *testing.T) {
	dir := t.TempDir()
	root, err := InitRoot(dir)
	if err != nil {
		t.Fatalf("InitRoot: %v", err)
	}
	if !root.Cert.IsCA {
		t.Fatal("root certificate is not a CA")
	}
	if root.Cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Fatalf("root key usage %v lacks KeyUsageCertSign", root.Cert.KeyUsage)
	}
	if root.Cert.Subject.CommonName == "" {
		t.Fatal("root has empty subject")
	}
	if _, err := os.Stat(filepath.Join(dir, RootCertFile)); err != nil {
		t.Fatalf("root cert file: %v", err)
	}
	keyInfo, err := os.Stat(filepath.Join(dir, RootKeyFile))
	if err != nil {
		t.Fatalf("root key file: %v", err)
	}
	if keyInfo.Mode().Perm()&0o077 != 0 {
		t.Fatalf("root key mode = %v, want no group/other access", keyInfo.Mode().Perm())
	}

	// Loading the PEM files must reproduce the same root and key.
	loaded, err := LoadRoot(dir)
	if err != nil {
		t.Fatalf("LoadRoot: %v", err)
	}
	if loaded.Fingerprint() != root.Fingerprint() {
		t.Fatalf("loaded root fingerprint %s != %s", loaded.FingerprintHex(), root.FingerprintHex())
	}

	leafDir := filepath.Join(dir, "leaf")
	leaf, err := IssueTo(loaded, leafDir, "dvpn.local")
	if err != nil {
		t.Fatalf("IssueTo: %v", err)
	}
	if leaf.Cert.IsCA {
		t.Fatal("leaf is marked as a CA")
	}
	if len(leaf.Cert.DNSNames) != 1 || leaf.Cert.DNSNames[0] != "dvpn.local" {
		t.Fatalf("leaf DNS SANs = %v, want [dvpn.local]", leaf.Cert.DNSNames)
	}

	// The root must verify the leaf for server auth on the requested name.
	pool := x509.NewCertPool()
	pool.AddCert(root.Cert)
	if _, err := leaf.Cert.Verify(x509.VerifyOptions{
		Roots:     pool,
		DNSName:   "dvpn.local",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("root does not verify leaf: %v", err)
	}
	// A different name must not verify.
	if _, err := leaf.Cert.Verify(x509.VerifyOptions{
		Roots:     pool,
		DNSName:   "evil.local",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err == nil {
		t.Fatal("leaf verified for a name outside its SAN")
	}
	if err := leaf.Cert.CheckSignatureFrom(root.Cert); err != nil {
		t.Fatalf("leaf signature: %v", err)
	}

	// Fingerprints are exactly SHA-256 over the DER, in raw and hex form.
	sum := sha256.Sum256(leaf.Cert.Raw)
	if leaf.Fingerprint() != sum {
		t.Fatalf("Fingerprint() = %x, want %x", leaf.Fingerprint(), sum)
	}
	if got, want := leaf.FingerprintHex(), hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("FingerprintHex() = %s, want %s", got, want)
	}

	// The PEM pair loads through crypto/tls and carries the parsed leaf.
	tlsCert, err := tls.LoadX509KeyPair(
		filepath.Join(leafDir, LeafCertFile),
		filepath.Join(leafDir, LeafKeyFile),
	)
	if err != nil {
		t.Fatalf("tls.LoadX509KeyPair: %v", err)
	}
	if len(tlsCert.Certificate) != 1 {
		t.Fatalf("tls chain has %d certs, want 1", len(tlsCert.Certificate))
	}
	fromPEM := tlsCert.Leaf
	if fromPEM == nil {
		var parseErr error
		fromPEM, parseErr = x509.ParseCertificate(tlsCert.Certificate[0])
		if parseErr != nil {
			t.Fatalf("parse leaf: %v", parseErr)
		}
	}
	if fromPEM.Subject.CommonName != "dvpn.local" {
		t.Fatalf("loaded leaf subject = %v", fromPEM.Subject)
	}

	tlsPair, err := leaf.TLSCertificate()
	if err != nil {
		t.Fatalf("TLSCertificate: %v", err)
	}
	if tlsPair.Leaf == nil || !tlsPair.Leaf.Equal(leaf.Cert) {
		t.Fatal("TLSCertificate did not retain the parsed leaf")
	}
}

func TestIssueRejectsNonCA(t *testing.T) {
	dir := t.TempDir()
	root, err := InitRoot(dir)
	if err != nil {
		t.Fatalf("InitRoot: %v", err)
	}
	leaf, err := Issue(root, "dvpn.local")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if _, err := Issue(leaf, "other.local"); err == nil {
		t.Fatal("Issue accepted a non-CA signer")
	}
	if _, err := Issue(root, "  "); err == nil {
		t.Fatal("Issue accepted an empty name")
	}
}

func TestReadPairRejectsMismatchedKey(t *testing.T) {
	dir := t.TempDir()
	root, err := InitRoot(dir)
	if err != nil {
		t.Fatalf("InitRoot: %v", err)
	}
	otherDir := t.TempDir()
	other, err := InitRoot(otherDir)
	if err != nil {
		t.Fatalf("InitRoot other: %v", err)
	}
	if _, err := ReadPair(
		filepath.Join(dir, RootCertFile),
		filepath.Join(otherDir, RootKeyFile),
	); err == nil {
		t.Fatalf("ReadPair accepted a mismatched key (other root %s, current %s)",
			other.FingerprintHex(), root.FingerprintHex())
	}
}

func TestLeafValidityWindow(t *testing.T) {
	root, err := InitRoot(t.TempDir())
	if err != nil {
		t.Fatalf("InitRoot: %v", err)
	}
	leaf, err := Issue(root, "dvpn.local")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	now := time.Now()
	if now.Before(leaf.Cert.NotBefore) || now.After(leaf.Cert.NotAfter) {
		t.Fatalf("leaf not currently valid: %v..%v", leaf.Cert.NotBefore, leaf.Cert.NotAfter)
	}
	if !leaf.Cert.NotAfter.Before(root.Cert.NotAfter) {
		t.Fatal("leaf outlives its root")
	}
}
