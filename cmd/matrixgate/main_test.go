package main

import (
	"bytes"
	"io"
	"net"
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

func TestStreamFramingLengthRoundTrip(t *testing.T) {
	f, err := newStreamFraming("length", 1200, 1200)
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	done := make(chan error, 1)
	go func() {
		buf := make([]byte, f.bufferSize())
		for i := 0; i < 4; i++ {
			got, err := f.readFrame(b, buf)
			if err != nil {
				done <- err
				return
			}
			// Copy before the next read so the echoed frame is independent.
			msg := append([]byte(nil), got...)
			if err := f.writeFrame(b, msg); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()

	for _, n := range []int{256, 512, 1200, 92} {
		msg := bytes.Repeat([]byte{byte(n)}, n)
		if err := f.writeFrame(a, msg); err != nil {
			t.Fatal(err)
		}
		got, err := f.readFrame(a, make([]byte, f.bufferSize()))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("length-framed round trip size=%d mismatch", n)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestStreamFramingFixedBackwardCompatible(t *testing.T) {
	f, err := newStreamFraming("fixed", 1200, 1200)
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	msg := bytes.Repeat([]byte{0xab}, 1200)
	go func() {
		buf := make([]byte, 1200)
		if _, err := io.ReadFull(b, buf); err != nil {
			return
		}
		b.Write(buf)
	}()
	if err := f.writeFrame(a, msg); err != nil {
		t.Fatal(err)
	}
	got, err := f.readFrame(a, make([]byte, 1200))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("fixed framing round trip mismatch")
	}
	// Fixed framing must not accept a variable frame: a short write would
	// desynchronise the stream for the old reader.
	if err := f.writeFrame(a, msg[:256]); err == nil {
		t.Fatal("fixed framing accepted a short frame")
	}
}

func TestStreamFramingLengthRejectsBadPrefix(t *testing.T) {
	f, err := newStreamFraming("length", 1200, 1200)
	if err != nil {
		t.Fatal(err)
	}
	// Zero length.
	if _, err := f.readFrame(bytes.NewReader([]byte{0, 0}), make([]byte, 1200)); err == nil {
		t.Fatal("accepted zero-length prefix")
	}
	// Length above -max-frame.
	if _, err := f.readFrame(bytes.NewReader([]byte{0x07, 0xd0}), make([]byte, 1200)); err == nil {
		t.Fatal("accepted an oversized prefix")
	}
	// Prefix promises more bytes than the stream carries.
	if _, err := f.readFrame(bytes.NewReader([]byte{0x01, 0x00}), make([]byte, 1200)); err == nil {
		t.Fatal("accepted a truncated frame body")
	}
	// writer rejects oversize application frames.
	if err := f.writeFrame(io.Discard, make([]byte, 1201)); err == nil {
		t.Fatal("writer accepted an oversize frame")
	}
}

func TestNewStreamFramingRejectsBadConfig(t *testing.T) {
	if _, err := newStreamFraming("length", 1200, 0); err == nil {
		t.Fatal("accepted zero max-frame")
	}
	if _, err := newStreamFraming("fixed", 0, 1200); err == nil {
		t.Fatal("accepted zero fixed frame")
	}
	if _, err := newStreamFraming("bogus", 1200, 1200); err == nil {
		t.Fatal("accepted unknown framing mode")
	}
}
