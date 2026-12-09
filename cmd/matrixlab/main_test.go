package main

import (
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"testing"

	"dvpn-sim/internal/vca"
)

func startEchoTLS(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 64)
				if _, err := io.ReadFull(c, buf); err != nil {
					return
				}
				_, _ = c.Write(buf)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// TestDialGatewayPinPrecedence verifies -tls-pin authenticates the leaf and
// that a wrong pin fails even when -tls-insecure was requested.
func TestDialGatewayPinPrecedence(t *testing.T) {
	root, err := vca.InitRoot(t.TempDir())
	if err != nil {
		t.Fatalf("vca.InitRoot: %v", err)
	}
	leaf, err := vca.Issue(root, "dvpn.local")
	if err != nil {
		t.Fatalf("vca.Issue: %v", err)
	}
	tlsCert, err := leaf.TLSCertificate()
	if err != nil {
		t.Fatalf("leaf.TLSCertificate: %v", err)
	}
	addr := startEchoTLS(t, tlsCert)

	fp := leaf.Fingerprint()
	good := hex.EncodeToString(fp[:])
	c, err := dialGateway(addr, "dvpn.local", false, good, 64, nil)
	if err != nil {
		t.Fatalf("dialGateway with correct pin: %v", err)
	}
	c.Close()

	bad := fp
	bad[0] ^= 0xff
	// insecure=true is deliberately passed: the pin must still win.
	if _, err := dialGateway(addr, "dvpn.local", true, hex.EncodeToString(bad[:]), 64, nil); err == nil {
		t.Fatal("dialGateway accepted a wrong pin with -tls-insecure")
	}

	if _, err := dialGateway(addr, "dvpn.local", true, "not-a-pin", 64, nil); err == nil {
		t.Fatal("dialGateway accepted a malformed pin")
	}
}
