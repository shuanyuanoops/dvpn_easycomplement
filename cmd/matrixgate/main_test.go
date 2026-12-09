package main

import (
	"path/filepath"
	"testing"

	"dvpn-sim/internal/vca"
)

// TestLoadServerCertVCA verifies the gateway accepts a VCA-issued leaf with
// its SAN intact and a parsed Leaf attached.
func TestLoadServerCertVCA(t *testing.T) {
	dir := t.TempDir()
	root, err := vca.InitRoot(dir)
	if err != nil {
		t.Fatalf("vca.InitRoot: %v", err)
	}
	leaf, err := vca.IssueTo(root, dir, "dvpn.local")
	if err != nil {
		t.Fatalf("vca.IssueTo: %v", err)
	}

	cert, err := loadServerCert(
		filepath.Join(dir, vca.LeafCertFile),
		filepath.Join(dir, vca.LeafKeyFile),
		"",
	)
	if err != nil {
		t.Fatalf("loadServerCert: %v", err)
	}
	if cert.Leaf == nil {
		t.Fatal("loadServerCert did not populate Leaf")
	}
	if !cert.Leaf.Equal(leaf.Cert) {
		t.Fatal("loaded leaf differs from the issued leaf")
	}
	if len(cert.Leaf.DNSNames) != 1 || cert.Leaf.DNSNames[0] != "dvpn.local" {
		t.Fatalf("leaf DNS SANs = %v, want [dvpn.local]", cert.Leaf.DNSNames)
	}
}

func TestLoadServerCertRequiresBothFlags(t *testing.T) {
	if _, err := loadServerCert("leaf.pem", "", "dvpn.local"); err == nil {
		t.Fatal("loadServerCert accepted -cert without -key")
	}
	if _, err := loadServerCert("", "leaf-key.pem", "dvpn.local"); err == nil {
		t.Fatal("loadServerCert accepted -key without -cert")
	}
}

func TestLoadServerCertSelfSignedFallback(t *testing.T) {
	cert, err := loadServerCert("", "", "dvpn.local")
	if err != nil {
		t.Fatalf("loadServerCert fallback: %v", err)
	}
	if len(cert.Certificate) != 1 {
		t.Fatalf("self-signed chain has %d certs, want 1", len(cert.Certificate))
	}
}
