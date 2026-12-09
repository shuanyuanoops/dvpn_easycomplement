package transport

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"dvpn-sim/internal/ech"
	"dvpn-sim/internal/vca"
)

func selfSigned(t *testing.T) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "dvpn.local"},
		DNSNames:     []string{"dvpn.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestTLSFrames(t *testing.T) {
	cert := selfSigned(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		buf := make([]byte, 64)
		if _, err := c.Read(buf); err != nil {
			done <- err
			return
		}
		_, err = c.Write(buf)
		done <- err
	}()

	c, err := DialTLS(ln.Addr().String(), "dvpn.local", true, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	msg := make([]byte, 64)
	copy(msg, "hello")
	if err := c.WriteFrame(msg); err != nil {
		t.Fatal(err)
	}
	got, err := c.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("got %x", got)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// vcaLeaf creates a VCA root and leaf, returning the TLS certificate and leaf
// pair (whose Fingerprint is the pin a client would be configured with).
func vcaLeaf(t *testing.T, name string) (tls.Certificate, *vca.Pair) {
	t.Helper()
	root, err := vca.InitRoot(t.TempDir())
	if err != nil {
		t.Fatalf("vca.InitRoot: %v", err)
	}
	leaf, err := vca.Issue(root, name)
	if err != nil {
		t.Fatalf("vca.Issue: %v", err)
	}
	cert, err := leaf.TLSCertificate()
	if err != nil {
		t.Fatalf("leaf.TLSCertificate: %v", err)
	}
	return cert, leaf
}

// serveEchoTLS starts a TLS 1.3 listener that reads one fixed frame and echoes
// it. It returns the listen address and stops with the test.
func serveEchoTLS(t *testing.T, cert tls.Certificate) string {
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

func TestTLSECHPinAccepts(t *testing.T) {
	cert, leaf := vcaLeaf(t, "dvpn.local")
	addr := serveEchoTLS(t, cert)
	pin := leaf.Fingerprint()

	// No InsecureSkipVerify: pin mode alone must authenticate the VCA leaf.
	c, err := DialTLSECHOpts(addr, TLSOptions{
		ServerName: "dvpn.local",
		FrameSize:  64,
		PinSHA256:  pin[:],
	})
	if err != nil {
		t.Fatalf("DialTLSECHOpts with correct pin: %v", err)
	}
	defer c.Close()

	msg := make([]byte, 64)
	copy(msg, "pinned")
	if err := c.WriteFrame(msg); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	got, err := c.ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo = %x, want %x", got, msg)
	}

	// DialTLSECHPin is the same operation with a flat signature.
	c2, err := DialTLSECHPin(addr, "dvpn.local", pin[:], 64, nil)
	if err != nil {
		t.Fatalf("DialTLSECHPin with correct pin: %v", err)
	}
	c2.Close()
}

func TestTLSECHPinRejectsMismatch(t *testing.T) {
	cert, leaf := vcaLeaf(t, "dvpn.local")
	addr := serveEchoTLS(t, cert)
	good := leaf.Fingerprint()
	bad := good
	bad[0] ^= 0xff

	for _, insecure := range []bool{false, true} {
		name := "insecure=false"
		if insecure {
			name = "insecure=true"
		}
		t.Run(name, func(t *testing.T) {
			_, err := DialTLSECHOpts(addr, TLSOptions{
				ServerName:         "dvpn.local",
				FrameSize:          64,
				InsecureSkipVerify: insecure,
				PinSHA256:          bad[:],
			})
			if err == nil {
				t.Fatal("dial succeeded with a wrong pin")
			}
			if !errors.Is(err, ErrPinMismatch) {
				t.Fatalf("error = %v, want ErrPinMismatch", err)
			}
			if !bytes.Contains([]byte(err.Error()), []byte(hex.EncodeToString(good[:]))) {
				t.Fatalf("mismatch error %q does not report the observed fingerprint", err)
			}
		})
	}
}

func TestTLSECHPinRejectsBadLength(t *testing.T) {
	_, err := DialTLSECHOpts("127.0.0.1:1", TLSOptions{
		ServerName: "dvpn.local",
		FrameSize:  64,
		PinSHA256:  []byte{1, 2, 3},
	})
	if err == nil || errors.Is(err, ErrPinMismatch) {
		t.Fatalf("short pin error = %v, want a local validation error", err)
	}
}

func TestParsePin(t *testing.T) {
	sum := sha256.Sum256([]byte("pin"))
	wantHex := hex.EncodeToString(sum[:])
	cases := []string{
		wantHex,
		"sha256:" + wantHex,
		"0x" + wantHex,
		"  " + wantHex + "  ",
	}
	for _, in := range cases {
		got, err := ParsePin(in)
		if err != nil {
			t.Fatalf("ParsePin(%q): %v", in, err)
		}
		if got != sum {
			t.Fatalf("ParsePin(%q) = %x, want %x", in, got, sum)
		}
	}
	if _, err := ParsePin(wantHex[:10]); err == nil {
		t.Fatal("ParsePin accepted a short pin")
	}
	if _, err := ParsePin("not-hex"); err == nil {
		t.Fatal("ParsePin accepted non-hex input")
	}
}

func TestTLSECHPinWithECH(t *testing.T) {
	cert, leaf := vcaLeaf(t, "dvpn.local")
	ec, err := ech.Generate("dvpn.local")
	if err != nil {
		t.Fatalf("ech.Generate: %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{
			{Config: ec.Server, PrivateKey: ec.Private},
		},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()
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

	pin := leaf.Fingerprint()
	c, err := DialTLSECHOpts(ln.Addr().String(), TLSOptions{
		ServerName: "dvpn.local",
		FrameSize:  64,
		ECHConfig:  ec.List,
		PinSHA256:  pin[:],
	})
	if err != nil {
		t.Fatalf("DialTLSECHOpts with ECH+pin: %v", err)
	}
	defer c.Close()
	if st := c.c.ConnectionState(); !st.ECHAccepted {
		t.Fatal("ECH was not accepted by the server")
	}
	msg := make([]byte, 64)
	copy(msg, "ech+pin")
	if err := c.WriteFrame(msg); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	got, err := c.ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo = %x, want %x", got, msg)
	}
}
