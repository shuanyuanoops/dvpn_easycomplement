package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"dvpn-sim/internal/frame"
	"dvpn-sim/internal/padding"
	"dvpn-sim/internal/transport"
)

func selfSignedTLSCert(t *testing.T) tls.Certificate {
	t.Helper()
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

// echoTLSLengthServer accepts TLS connections and echoes each 2-byte
// length-prefixed application frame. It also proves the server side of the
// variable frame contract independently of the client dialer.
func echoTLSLengthServer(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatal(err)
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
				for {
					var hdr [2]byte
					if _, err := io.ReadFull(c, hdr[:]); err != nil {
						return
					}
					n := int(binary.BigEndian.Uint16(hdr[:]))
					if n < 1 || n > 0xffff {
						return
					}
					b := make([]byte, n)
					if _, err := io.ReadFull(c, b); err != nil {
						return
					}
					binary.BigEndian.PutUint16(hdr[:], uint16(n))
					if _, err := c.Write(append(hdr[:], b...)); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func testX25519(t *testing.T) ([]byte, []byte) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.Bytes(), peer.PublicKey().Bytes()
}

// Variable frames over TLS keep the inner length exact, verify under the same
// MAC, and report the actual frame size. A truncated frame reaches the receiver
// but must fail authentication (the MAC binds the total frame length).
func TestTLSLengthFramedVariableRoundTripAndMAC(t *testing.T) {
	cert := selfSignedTLSCert(t)
	addr := echoTLSLengthServer(t, cert)
	c, err := dialTLSLengthFramed(addr, "dvpn.local", true, "", 1200, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	priv, peerPub := testX25519(t)
	ctx := macContext("matrix", 1, 0, frame.Forward)
	key, err := frame.DeriveKey(priv, peerPub, ctx)
	if err != nil {
		t.Fatal(err)
	}

	for _, size := range []int{256, 512, 768, 1024, 1200} {
		inner := bytes.Repeat([]byte{byte(size)}, 92)
		raw, err := frame.EncodeAuth(inner, size, frame.TypeSingle, 1, 7, key, ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.WriteFrame(raw); err != nil {
			t.Fatal(err)
		}
		got, err := c.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != size {
			t.Fatalf("size=%d: echoed frame len=%d", size, len(got))
		}
		af, err := frame.VerifyAuth(got, key, ctx)
		if err != nil {
			t.Fatalf("size=%d: echoed frame failed MAC: %v", size, err)
		}
		if af.FrameSize != size || !bytes.Equal(af.Inner, inner) {
			t.Fatalf("size=%d: FrameSize=%d inner=%d", size, af.FrameSize, len(af.Inner))
		}
	}

	// Trim trailing padding while keeping the inner cell: the receiver still
	// gets a syntactically valid frame, but the MAC must reject it.
	inner := bytes.Repeat([]byte{0x5a}, 92)
	raw, err := frame.EncodeAuth(inner, 1200, frame.TypeSingle, 1, 8, key, ctx)
	if err != nil {
		t.Fatal(err)
	}
	trimmed := append([]byte(nil), raw[:frame.MinFrameSize(len(inner))+10]...)
	if err := c.WriteFrame(trimmed); err != nil {
		t.Fatal(err)
	}
	got, err := c.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := frame.DecodeAuth(got); err != nil {
		t.Fatalf("trimmed frame should parse (zero padding): %v", err)
	}
	if _, err := frame.VerifyAuth(got, key, ctx); err == nil {
		t.Fatal("trimmed-padding frame passed MAC")
	}
}

func TestTLSLengthFramedPin(t *testing.T) {
	cert := selfSignedTLSCert(t)
	addr := echoTLSLengthServer(t, cert)
	sum := sha256.Sum256(cert.Certificate[0])
	good := hex.EncodeToString(sum[:])

	c, err := dialTLSLengthFramed(addr, "dvpn.local", true, good, 1200, nil)
	if err != nil {
		t.Fatalf("correct pin rejected: %v", err)
	}
	c.Close()

	bad := append([]byte(nil), sum[:]...)
	bad[0] ^= 0xff
	_, err = dialTLSLengthFramed(addr, "dvpn.local", true, hex.EncodeToString(bad), 1200, nil)
	if err == nil {
		t.Fatal("dial succeeded with a wrong pin")
	}
	if !errors.Is(err, transport.ErrPinMismatch) {
		t.Fatalf("error = %v, want ErrPinMismatch", err)
	}
}

func echoUDPServer(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if _, err := pc.WriteTo(buf[:n], addr); err != nil {
				return
			}
		}
	}()
	return pc.LocalAddr().String()
}

// UDP preserves datagram boundaries, so the received datagram length is the
// frame length. Variable sizes must survive the round trip and MAC the actual
// bytes; truncation and padding tampering must be rejected.
func TestUDPVariableFrameRoundTripAndMAC(t *testing.T) {
	addr := echoUDPServer(t)
	c, err := transport.DialUDP(addr, 65535)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	priv, peerPub := testX25519(t)
	ctx := macContext("matrix", 1, 1, frame.Forward)
	key, err := frame.DeriveKey(priv, peerPub, ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{256, 512, 768, 1024, 1200} {
		inner := bytes.Repeat([]byte{0x33}, 92)
		raw, err := frame.EncodeAuth(inner, size, frame.TypeForward, 1, 9, key, ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.WriteFrame(raw); err != nil {
			t.Fatal(err)
		}
		got, err := c.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != size {
			t.Fatalf("size=%d: datagram len=%d", size, len(got))
		}
		af, err := frame.VerifyAuth(got, key, ctx)
		if err != nil {
			t.Fatalf("size=%d: %v", size, err)
		}
		if af.FrameSize != size || !bytes.Equal(af.Inner, inner) {
			t.Fatalf("size=%d: FrameSize=%d inner=%d", size, af.FrameSize, len(af.Inner))
		}
	}

	inner := bytes.Repeat([]byte{0x44}, 92)
	raw, err := frame.EncodeAuth(inner, 1200, frame.TypeForward, 1, 10, key, ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Truncation.
	if err := c.WriteFrame(raw[:1000]); err != nil {
		t.Fatal(err)
	}
	got, err := c.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := frame.VerifyAuth(got, key, ctx); err == nil {
		t.Fatal("truncated UDP frame passed MAC")
	}
	// Padding tamper.
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-1] = 0xff
	if err := c.WriteFrame(tampered); err != nil {
		t.Fatal(err)
	}
	got, err = c.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := frame.DecodeAuth(got); err == nil {
		t.Fatal("nonzero padding accepted")
	}
}

// The policy and the frame codec compose: every chosen target is legal, the
// inner length is unchanged, and the MAC verifies for fixed and probabilistic
// modes.
func TestPolicyFrameComposition(t *testing.T) {
	priv, peerPub := testX25519(t)
	ctx := macContext("matrix", 1, 2, frame.Reverse)
	key, err := frame.DeriveKey(priv, peerPub, ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []padding.Mode{padding.Fixed, padding.Probabilistic} {
		pol, err := padding.New(padding.Config{
			Mode:       mode,
			Candidates: padding.DefaultCandidates(),
			Initial:    padding.DefaultInitialFor(5),
			FixedSize:  1200,
			Rand:       bytes.NewReader(bytes.Repeat([]byte{0x11}, 1<<16)),
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, innerLen := range []int{64, 92, 400, 900} {
			inner := bytes.Repeat([]byte{0x77}, innerLen)
			raw, err := encodePaddedFrame(pol, inner, frame.TypeReply, 1, 2, key, ctx)
			if err != nil {
				t.Fatalf("mode=%s inner=%d: %v", mode, innerLen, err)
			}
			if len(raw) < frame.MinFrameSize(innerLen) {
				t.Fatalf("mode=%s inner=%d: frame %d below minimum %d", mode, innerLen, len(raw), frame.MinFrameSize(innerLen))
			}
			if frame.PaddingSize(innerLen, len(raw)) < 0 {
				t.Fatalf("mode=%s inner=%d: negative padding", mode, innerLen)
			}
			af, err := frame.VerifyAuth(raw, key, ctx)
			if err != nil {
				t.Fatalf("mode=%s inner=%d: %v", mode, innerLen, err)
			}
			if !bytes.Equal(af.Inner, inner) {
				t.Fatalf("mode=%s inner=%d: inner changed", mode, innerLen)
			}
			if mode == padding.Fixed && af.FrameSize != 1200 {
				t.Fatalf("fixed mode produced frame %d", af.FrameSize)
			}
		}
	}
}
