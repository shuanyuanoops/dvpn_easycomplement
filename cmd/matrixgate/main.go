package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"sync"
	"time"

	"dvpn-sim/internal/ech"
)

// matrixgate terminates TLS 1.3 (optionally with ECH) in front of matrix
// relay position 0. It accepts TCP TLS, reads one application frame at a time,
// forwards each frame as one UDP datagram to the entry relay, and writes UDP
// replies back to the same TLS connection. One TLS connection maps to one
// client and one UDP socket, so position 0 replies are never mixed.
//
// Two TLS stream framings are supported:
//
//	fixed  : the legacy 1200-byte io.ReadFull/Write behaviour (backward
//	         compatible; chosen by default);
//	length : a 2-byte big-endian application frame length before every
//	         frame, required for variable-size probabilistic padding.
//
// UDP already preserves datagram boundaries, so only the TLS side needs a
// length prefix.
func main() {
	listen := flag.String("listen", "127.0.0.1:17443", "TLS listen address")
	entry := flag.String("entry", "127.0.0.1:18101", "matrix position-0 UDP address")
	frameSize := flag.Int("frame", 1200, "fixed TLS frame size (fixed framing)")
	framingMode := flag.String("framing", "fixed", "TLS stream framing: fixed|length")
	maxFrame := flag.Int("max-frame", 1200, "maximum application frame length (length framing)")
	certFile := flag.String("cert", "", "TLS certificate (PEM)")
	keyFile := flag.String("key", "", "TLS private key (PEM)")
	tlsName := flag.String("tls-name", "dvpn.local", "self-signed certificate SAN / ECH public name")
	echMode := flag.Bool("ech", false, "generate an ECH key/config and require ECH")
	echOut := flag.String("ech-out", "", "write the ECHConfigList here for clients")
	handshakeTimeout := flag.Duration("handshake-timeout", 10*time.Second, "TLS handshake timeout")
	idleTimeout := flag.Duration("idle-timeout", 5*time.Minute, "per-connection idle read/write timeout (0 disables)")
	flag.Parse()

	if *frameSize <= 0 {
		log.Fatalf("bad -frame %d", *frameSize)
	}
	framing, err := newStreamFraming(*framingMode, *frameSize, *maxFrame)
	if err != nil {
		log.Fatal(err)
	}

	cert, err := loadServerCert(*certFile, *keyFile, *tlsName)
	if err != nil {
		log.Fatal(err)
	}
	if cert.Leaf != nil {
		fp := sha256.Sum256(cert.Leaf.Raw)
		fmt.Printf("matrixgate leaf sha256=%x subject=%q dns=%v\n",
			fp, cert.Leaf.Subject.CommonName, cert.Leaf.DNSNames)
	}

	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}
	if *echMode {
		ec, err := ech.Generate(*tlsName)
		if err != nil {
			log.Fatal(err)
		}
		cfg.EncryptedClientHelloKeys = []tls.EncryptedClientHelloKey{
			{Config: ec.Server, PrivateKey: ec.Private},
		}
		if *echOut != "" {
			if err := os.WriteFile(*echOut, ec.List, 0o600); err != nil {
				log.Fatal(err)
			}
		}
		fmt.Printf("matrixgate ech enabled public_name=%s config=%d bytes out=%q\n", *tlsName, len(ec.List), *echOut)
	}

	ln, err := tls.Listen("tcp", *listen, cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()
	fmt.Printf("matrixgate listening on %s -> udp %s frame=%d framing=%s max_frame=%d tls=1.3\n",
		*listen, *entry, *frameSize, framing.mode, framing.max)

	gcfg := gateConfig{
		entry:            *entry,
		framing:          framing,
		requireECH:       *echMode,
		handshakeTimeout: *handshakeTimeout,
		idleTimeout:      *idleTimeout,
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			continue
		}
		go handle(c, gcfg)
	}
}

// loadServerCert loads a VCA-issued leaf when -cert/-key are given and falls
// back to a throwaway self-signed certificate otherwise. Both flags must be
// supplied together. The parsed leaf is retained for fingerprint logging.
func loadServerCert(certFile, keyFile, name string) (tls.Certificate, error) {
	var cert tls.Certificate
	var err error
	switch {
	case certFile == "" && keyFile == "":
		cert, err = selfSigned(name)
	case certFile == "" || keyFile == "":
		return tls.Certificate{}, fmt.Errorf("matrixgate: -cert and -key must be set together")
	default:
		cert, err = tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("matrixgate: load cert/key: %w", err)
		}
	}
	if err != nil {
		return tls.Certificate{}, err
	}
	if cert.Leaf == nil && len(cert.Certificate) > 0 {
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("matrixgate: parse leaf: %w", err)
		}
		cert.Leaf = leaf
	}
	return cert, nil
}

func selfSigned(name string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// streamFraming is the TLS-side frame codec. fixed keeps the legacy 1200-byte
// read/write contract; length prefixes each application frame with its 2-byte
// big-endian length so variable-size frames survive a byte stream.
type streamFraming struct {
	mode  string
	fixed int
	max   int
}

func newStreamFraming(mode string, fixed, max int) (streamFraming, error) {
	switch mode {
	case "", "fixed":
		if fixed <= 0 || fixed > 0xffff {
			return streamFraming{}, fmt.Errorf("matrixgate: bad -frame %d", fixed)
		}
		return streamFraming{mode: "fixed", fixed: fixed, max: fixed}, nil
	case "length", "len", "prefix":
		if max <= 0 || max > 0xffff {
			return streamFraming{}, fmt.Errorf("matrixgate: bad -max-frame %d", max)
		}
		if fixed <= 0 {
			fixed = 1200
		}
		return streamFraming{mode: "length", fixed: fixed, max: max}, nil
	default:
		return streamFraming{}, fmt.Errorf("matrixgate: unknown -framing %q (want fixed or length)", mode)
	}
}

func (f streamFraming) bufferSize() int {
	if f.mode == "length" {
		return f.max
	}
	return f.fixed
}

// readFrame reads one application frame from the TLS stream. The returned
// slice points into buf.
func (f streamFraming) readFrame(r io.Reader, buf []byte) ([]byte, error) {
	if f.mode != "length" {
		if len(buf) < f.fixed {
			return nil, fmt.Errorf("matrixgate: fixed receive buffer too small")
		}
		if _, err := io.ReadFull(r, buf[:f.fixed]); err != nil {
			return nil, err
		}
		return buf[:f.fixed], nil
	}
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n < 1 {
		return nil, fmt.Errorf("matrixgate: length-framed message is empty")
	}
	if n > f.max {
		return nil, fmt.Errorf("matrixgate: length-framed message %d exceeds -max-frame %d", n, f.max)
	}
	if len(buf) < n {
		return nil, fmt.Errorf("matrixgate: receive buffer %d smaller than message %d", len(buf), n)
	}
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// writeFrame writes one application frame to the TLS stream. Only one
// goroutine writes to the connection, so frames cannot interleave.
func (f streamFraming) writeFrame(w io.Writer, b []byte) error {
	if f.mode != "length" {
		if len(b) != f.fixed {
			return fmt.Errorf("matrixgate: fixed framing got %d bytes, want %d", len(b), f.fixed)
		}
		return writeFull(w, b)
	}
	if len(b) == 0 || len(b) > f.max || len(b) > 0xffff {
		return fmt.Errorf("matrixgate: frame length %d outside (0,%d]", len(b), f.max)
	}
	// Coalesce the 2-byte length prefix and payload into one contiguous buffer
	// so TLS emits a single record instead of splitting framing and payload.
	pkt := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(pkt[:2], uint16(len(b)))
	copy(pkt[2:], b)
	return writeFull(w, pkt)
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

type gateConfig struct {
	entry            string
	framing          streamFraming
	requireECH       bool
	handshakeTimeout time.Duration
	idleTimeout      time.Duration
}

func handle(c net.Conn, cfg gateConfig) {
	defer c.Close()

	if tc, ok := c.(*tls.Conn); ok {
		if cfg.handshakeTimeout > 0 {
			_ = c.SetDeadline(time.Now().Add(cfg.handshakeTimeout))
		}
		if err := tc.Handshake(); err != nil {
			log.Printf("tls handshake from %s: %v", c.RemoteAddr(), err)
			return
		}
		if cfg.handshakeTimeout > 0 {
			_ = c.SetDeadline(time.Time{})
		}
		st := tc.ConnectionState()
		log.Printf("matrixgate tls_version=%s version=0x%04x ech_accepted=%v cipher=%s sni=%q client=%s",
			tls.VersionName(st.Version), st.Version, st.ECHAccepted,
			tls.CipherSuiteName(st.CipherSuite), st.ServerName, c.RemoteAddr())
		if cfg.requireECH && !st.ECHAccepted {
			log.Printf("matrixgate reject client=%s: ECH required but not accepted", c.RemoteAddr())
			return
		}
	}

	addr, err := net.ResolveUDPAddr("udp", cfg.entry)
	if err != nil {
		log.Printf("resolve entry %q: %v", cfg.entry, err)
		return
	}
	u, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		log.Printf("dial entry %q: %v", cfg.entry, err)
		return
	}
	defer u.Close()

	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			c.Close()
			u.Close()
		})
	}

	// TLS stream -> one UDP datagram per application frame.
	go func() {
		buf := make([]byte, cfg.framing.bufferSize())
		for {
			if cfg.idleTimeout > 0 {
				_ = c.SetReadDeadline(time.Now().Add(cfg.idleTimeout))
			}
			frame, err := cfg.framing.readFrame(c, buf)
			if err != nil {
				if err != io.EOF {
					log.Printf("matrixgate tls read closed client=%s: %v", c.RemoteAddr(), err)
				}
				closeBoth()
				return
			}
			if cfg.idleTimeout > 0 {
				_ = u.SetWriteDeadline(time.Now().Add(cfg.idleTimeout))
			}
			if _, err := u.Write(frame); err != nil {
				log.Printf("matrixgate udp write closed client=%s: %v", c.RemoteAddr(), err)
				closeBoth()
				return
			}
		}
	}()

	// UDP replies -> one application frame per datagram on the TLS stream.
	buf := make([]byte, 65535)
	for {
		if cfg.idleTimeout > 0 {
			_ = u.SetReadDeadline(time.Now().Add(cfg.idleTimeout))
		}
		n, err := u.Read(buf)
		if err != nil {
			log.Printf("matrixgate udp read closed client=%s: %v", c.RemoteAddr(), err)
			closeBoth()
			return
		}
		if cfg.idleTimeout > 0 {
			_ = c.SetWriteDeadline(time.Now().Add(cfg.idleTimeout))
		}
		if err := cfg.framing.writeFrame(c, buf[:n]); err != nil {
			closeBoth()
			return
		}
	}
}
