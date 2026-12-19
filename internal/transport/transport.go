package transport

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// ErrPinMismatch is returned when the gateway leaf certificate does not match
// the configured SHA-256 pin.
var ErrPinMismatch = errors.New("transport: TLS certificate pin mismatch")

// FrameConn carries fixed-size frames. UDP keeps datagram boundaries; TLS is a
// stream, so it uses io.ReadFull/WriteFull with the same frame size.
type FrameConn interface {
	ReadFrame() ([]byte, error)
	WriteFrame([]byte) error
	Close() error
}

type udpConn struct {
	c   *net.UDPConn
	buf []byte
}

func DialUDP(addr string, frameSize int) (*udpConn, error) {
	a, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := net.DialUDP("udp", nil, a)
	if err != nil {
		return nil, err
	}
	return &udpConn{c: c, buf: make([]byte, frameSize)}, nil
}

func (u *udpConn) ReadFrame() ([]byte, error) {
	n, err := u.c.Read(u.buf)
	if err != nil {
		return nil, err
	}
	return u.buf[:n], nil
}

func (u *udpConn) WriteFrame(b []byte) error {
	_, err := u.c.Write(b)
	return err
}

func (u *udpConn) Close() error { return u.c.Close() }

type tlsConn struct {
	c   *tls.Conn
	buf []byte
}

func DialTLS(addr, serverName string, insecure bool, frameSize int) (*tlsConn, error) {
	return DialTLSECH(addr, serverName, insecure, frameSize, nil)
}

// DialTLSECH is DialTLS with an optional serialized ECHConfigList.
func DialTLSECH(addr, serverName string, insecure bool, frameSize int, echConfig []byte) (*tlsConn, error) {
	return DialTLSECHOpts(addr, TLSOptions{
		ServerName:         serverName,
		InsecureSkipVerify: insecure,
		FrameSize:          frameSize,
		ECHConfig:          echConfig,
	})
}

// TLSOptions configures DialTLSECHOpts.
type TLSOptions struct {
	ServerName string
	FrameSize  int
	ECHConfig  []byte

	// RootCAs, when non-nil, enables normal X.509 chain verification against
	// these roots.
	RootCAs *x509.CertPool

	// InsecureSkipVerify skips chain verification. It is ignored when
	// PinSHA256 is set, because the pin is the authentication mechanism then.
	InsecureSkipVerify bool

	// PinSHA256 is the expected SHA-256 of the gateway leaf certificate DER
	// (the value printed by cmd/vca). When set, the TLS handshake is completed
	// normally and PeerCertificates[0].Raw is then compared in constant time;
	// a mismatch closes the connection and returns ErrPinMismatch.
	//
	// Pin mode replaces InsecureSkipVerify. Because a local VCA root is not in
	// the system store, pin-only mode sets InsecureSkipVerify internally so the
	// self-signed leaf can complete the handshake; the pin still authenticates
	// exactly that leaf. Supply RootCAs to require chain verification as well.
	PinSHA256 []byte
}

// DialTLSECHPin dials with a leaf SHA-256 pin and optional ECHConfigList.
// pin must be the 32-byte SHA-256 of the leaf certificate DER.
func DialTLSECHPin(addr, serverName string, pin []byte, frameSize int, echConfig []byte) (*tlsConn, error) {
	return DialTLSECHOpts(addr, TLSOptions{
		ServerName: serverName,
		FrameSize:  frameSize,
		ECHConfig:  echConfig,
		PinSHA256:  pin,
	})
}

// DialTLSECHOpts dials TLS 1.3 with optional ECH and optional leaf pinning.
func DialTLSECHOpts(addr string, opts TLSOptions) (*tlsConn, error) {
	if opts.FrameSize <= 0 {
		return nil, fmt.Errorf("transport: bad frame size %d", opts.FrameSize)
	}
	pin := opts.PinSHA256
	if len(pin) != 0 && len(pin) != sha256.Size {
		return nil, fmt.Errorf("transport: pin must be %d bytes, got %d", sha256.Size, len(pin))
	}

	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: opts.ServerName,
		RootCAs:    opts.RootCAs,
	}
	if len(pin) > 0 {
		// Pin mode authenticates the leaf itself. A self-signed VCA leaf is
		// expected here; only require chain verification when roots are given.
		cfg.InsecureSkipVerify = opts.RootCAs == nil
	} else {
		cfg.InsecureSkipVerify = opts.InsecureSkipVerify
	}
	if len(opts.ECHConfig) > 0 {
		cfg.EncryptedClientHelloConfigList = opts.ECHConfig
	}

	c, err := tls.Dial("tcp", addr, cfg)
	if err != nil {
		return nil, err
	}
	if len(pin) > 0 {
		if err := verifyPin(c.ConnectionState(), pin); err != nil {
			c.Close()
			return nil, err
		}
	}
	return &tlsConn{c: c, buf: make([]byte, opts.FrameSize)}, nil
}

// verifyPin compares the leaf certificate DER against want in constant time.
// The caller has already completed the TLS handshake.
func verifyPin(st tls.ConnectionState, want []byte) error {
	if len(st.PeerCertificates) == 0 {
		return fmt.Errorf("%w: server presented no certificate", ErrPinMismatch)
	}
	got := sha256.Sum256(st.PeerCertificates[0].Raw)
	if subtle.ConstantTimeCompare(got[:], want) != 1 {
		return fmt.Errorf("%w: got %s want %s",
			ErrPinMismatch, hex.EncodeToString(got[:]), hex.EncodeToString(want))
	}
	return nil
}

// ParsePin decodes a hex SHA-256 pin. It accepts an optional "sha256:" prefix
// and ignores ':', '-', and whitespace separators.
func ParsePin(s string) ([sha256.Size]byte, error) {
	var out [sha256.Size]byte
	t := strings.ToLower(strings.TrimSpace(s))
	t = strings.TrimPrefix(t, "sha256:")
	t = strings.TrimPrefix(t, "0x")
	t = strings.NewReplacer(":", "", "-", "", " ", "", "\t", "").Replace(t)
	raw, err := hex.DecodeString(t)
	if err != nil {
		return out, fmt.Errorf("transport: parse pin: %w", err)
	}
	if len(raw) != sha256.Size {
		return out, fmt.Errorf("transport: pin must be %d bytes, got %d", sha256.Size, len(raw))
	}
	copy(out[:], raw)
	return out, nil
}

func (t *tlsConn) ReadFrame() ([]byte, error) {
	if _, err := io.ReadFull(t.c, t.buf); err != nil {
		return nil, err
	}
	return t.buf, nil
}

func (t *tlsConn) WriteFrame(b []byte) error {
	for len(b) > 0 {
		n, err := t.c.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

func (t *tlsConn) Close() error { return t.c.Close() }

func (t *tlsConn) SetReadDeadline(dl time.Time) error { return t.c.SetReadDeadline(dl) }
