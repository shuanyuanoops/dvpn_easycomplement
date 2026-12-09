// Package vca implements a small virtual certificate authority used by the
// matrix TLS gateway demo.
//
// It is intentionally NOT production PKI: it creates one local P-256 root and
// signs short-lived leaf certificates for gateway names such as dvpn.local.
// Clients are expected to authenticate the gateway by pinning the SHA-256 of
// the leaf certificate DER (see internal/transport) rather than by distributing
// the root into the system trust store.
package vca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// File names written by InitRoot and IssueTo.
const (
	RootCertFile = "root.pem"
	RootKeyFile  = "root-key.pem"
	LeafCertFile = "leaf.pem"
	LeafKeyFile  = "leaf-key.pem"
)

// Pair is a certificate together with its private key and PEM encodings.
// Cert.Raw is the DER that fingerprints are computed over.
type Pair struct {
	Cert    *x509.Certificate
	Key     *ecdsa.PrivateKey
	CertPEM []byte
	KeyPEM  []byte
}

// Fingerprint returns the SHA-256 over the certificate DER.
func (p *Pair) Fingerprint() [sha256.Size]byte {
	return sha256.Sum256(p.Cert.Raw)
}

// FingerprintHex returns the lowercase hex SHA-256 over the certificate DER.
func (p *Pair) FingerprintHex() string {
	fp := p.Fingerprint()
	return hex.EncodeToString(fp[:])
}

// TLSCertificate returns a tls.Certificate carrying the leaf and its key. The
// Leaf field is populated so callers can inspect the parsed certificate.
func (p *Pair) TLSCertificate() (tls.Certificate, error) {
	c, err := tls.X509KeyPair(p.CertPEM, p.KeyPEM)
	if err != nil {
		return tls.Certificate{}, err
	}
	c.Leaf = p.Cert
	return c, nil
}

// InitRoot creates a fresh self-signed P-256 root CA and writes root.pem and
// root-key.pem in dir. It always overwrites; callers that want to preserve an
// existing pin should check for the files before calling.
func InitRoot(dir string) (*Pair, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("vca: generate root key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "dvpn-sim Virtual CA",
			Organization: []string{"dvpn-sim"},
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
		SubjectKeyId:          subjectKeyID(&key.PublicKey),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("vca: create root certificate: %w", err)
	}
	p, err := newPair(der, key)
	if err != nil {
		return nil, err
	}
	if err := WritePair(dir, RootCertFile, RootKeyFile, p); err != nil {
		return nil, err
	}
	return p, nil
}

// LoadRoot loads root.pem and root-key.pem from dir.
func LoadRoot(dir string) (*Pair, error) {
	return ReadPair(filepath.Join(dir, RootCertFile), filepath.Join(dir, RootKeyFile))
}

// Issue creates a leaf certificate for name signed by root without writing it.
// name is placed in the DNS SAN, or in the IP SAN when it parses as an IP.
func Issue(root *Pair, name string) (*Pair, error) {
	if root == nil || root.Cert == nil || root.Key == nil {
		return nil, fmt.Errorf("vca: issue: nil root")
	}
	if !root.Cert.IsCA {
		return nil, fmt.Errorf("vca: issue: root certificate is not a CA")
	}
	if root.Cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, fmt.Errorf("vca: issue: root key usage lacks certificate signing")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("vca: issue: empty certificate name")
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("vca: generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          subjectKeyID(&key.PublicKey),
		AuthorityKeyId:        root.Cert.SubjectKeyId,
	}
	if ip := net.ParseIP(name); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root.Cert, &key.PublicKey, root.Key)
	if err != nil {
		return nil, fmt.Errorf("vca: create leaf certificate: %w", err)
	}
	return newPair(der, key)
}

// IssueTo issues a leaf for name and writes leaf.pem and leaf-key.pem in dir.
func IssueTo(root *Pair, dir, name string) (*Pair, error) {
	p, err := Issue(root, name)
	if err != nil {
		return nil, err
	}
	if err := WritePair(dir, LeafCertFile, LeafKeyFile, p); err != nil {
		return nil, err
	}
	return p, nil
}

// WritePair writes p as PEM into dir under certFile and keyFile. The key is
// written 0600 and the certificate 0644.
func WritePair(dir, certFile, keyFile string, p *Pair) error {
	if p == nil || p.CertPEM == nil || p.KeyPEM == nil {
		return fmt.Errorf("vca: write pair: incomplete pair")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("vca: create %s: %w", dir, err)
	}
	if err := os.WriteFile(filepath.Join(dir, certFile), p.CertPEM, 0o644); err != nil {
		return fmt.Errorf("vca: write certificate: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, keyFile), p.KeyPEM, 0o600); err != nil {
		return fmt.Errorf("vca: write private key: %w", err)
	}
	return nil
}

// ReadPair loads a PEM certificate and private key and checks that they match.
func ReadPair(certPath, keyPath string) (*Pair, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("vca: read certificate: %w", err)
	}
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("vca: %s: no CERTIFICATE PEM block", certPath)
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("vca: parse certificate: %w", err)
	}

	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("vca: read private key: %w", err)
	}
	key, err := parsePrivateKey(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("vca: parse private key: %w", err)
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, fmt.Errorf("vca: certificate and private key do not match")
	}
	return &Pair{Cert: cert, Key: key, CertPEM: certPEM, KeyPEM: keyPEM}, nil
}

func newPair(der []byte, key *ecdsa.PrivateKey) (*Pair, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("vca: parse created certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("vca: marshal private key: %w", err)
	}
	return &Pair{
		Cert:    cert,
		Key:     key,
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}, nil
}

func parsePrivateKey(data []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no private key PEM block")
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("not an ECDSA private key")
	}
	return key, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("vca: random serial: %w", err)
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	return serial, nil
}

func subjectKeyID(pub *ecdsa.PublicKey) []byte {
	raw, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil
	}
	sum := sha256.Sum256(raw)
	return sum[:20]
}
