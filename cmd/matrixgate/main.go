package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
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
// relay position 0. It accepts TCP TLS, reads fixed-size frames with
// io.ReadFull, forwards each frame as one UDP datagram to the entry relay,
// and writes UDP replies back to the same TLS connection as fixed frames.
// One TLS connection maps to one client and one UDP socket, so position 0
// replies are never mixed between clients.
func main() {
	listen := flag.String("listen", "127.0.0.1:17443", "TLS listen address")
	entry := flag.String("entry", "127.0.0.1:18101", "matrix position-0 UDP address")
	frameSize := flag.Int("frame", 1200, "fixed frame size")
	certFile := flag.String("cert", "", "TLS certificate (PEM)")
	keyFile := flag.String("key", "", "TLS private key (PEM)")
	tlsName := flag.String("tls-name", "dvpn.local", "self-signed certificate SAN / ECH public name")
	echMode := flag.Bool("ech", false, "generate an ECH key/config and require ECH")
	echOut := flag.String("ech-out", "", "write the ECHConfigList here for clients")
	flag.Parse()

	if *frameSize <= 0 {
		log.Fatalf("bad -frame %d", *frameSize)
	}

	var cert tls.Certificate
	var err error
	cert, err = loadServerCert(*certFile, *keyFile, *tlsName)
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
	fmt.Printf("matrixgate listening on %s -> udp %s frame=%d tls=1.3\n", *listen, *entry, *frameSize)

	for {
		c, err := ln.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			continue
		}
		go handle(c, *entry, *frameSize)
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

func handle(c net.Conn, entry string, frameSize int) {
	defer c.Close()

	if tc, ok := c.(*tls.Conn); ok {
		if err := tc.Handshake(); err != nil {
			log.Printf("tls handshake from %s: %v", c.RemoteAddr(), err)
			return
		}
		st := tc.ConnectionState()
		log.Printf("matrixgate tls_version=%s version=0x%04x ech_accepted=%v cipher=%s sni=%q client=%s",
			tls.VersionName(st.Version), st.Version, st.ECHAccepted,
			tls.CipherSuiteName(st.CipherSuite), st.ServerName, c.RemoteAddr())
	}

	addr, err := net.ResolveUDPAddr("udp", entry)
	if err != nil {
		log.Printf("resolve entry %q: %v", entry, err)
		return
	}
	u, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		log.Printf("dial entry %q: %v", entry, err)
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

	// TLS stream -> one UDP datagram per fixed frame.
	go func() {
		buf := make([]byte, frameSize)
		for {
			if _, err := io.ReadFull(c, buf); err != nil {
				closeBoth()
				return
			}
			if _, err := u.Write(buf); err != nil {
				closeBoth()
				return
			}
		}
	}()

	// UDP replies -> fixed frames on the TLS stream. Only this goroutine
	// writes to c, so writes are not interleaved.
	buf := make([]byte, frameSize)
	for {
		n, err := u.Read(buf)
		if err != nil {
			closeBoth()
			return
		}
		for off := 0; off < n; {
			w, err := c.Write(buf[off:n])
			if err != nil {
				closeBoth()
				return
			}
			off += w
		}
	}
}
