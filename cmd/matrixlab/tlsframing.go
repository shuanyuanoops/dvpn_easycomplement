package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"time"

	"dvpn-sim/internal/transport"
)

// The TLS gateway is a byte stream, so variable-size frames need an explicit
// boundary. Length framing writes a 2-byte big-endian application frame length
// before every frame. Fixed mode keeps the legacy behaviour (read/write
// exactly 1200 bytes) so the existing gateway and transport package stay
// backward compatible.
//
// The 2-byte prefix is transport framing, not part of the authenticated frame:
// TLS already authenticates it in transit. The frame MAC also binds the total
// frame length (internal/frame), so a truncated or re-framed application frame
// that survives to the receiver still fails authentication.

type lengthFrameConn struct {
	c   net.Conn
	max int
}

func (l *lengthFrameConn) ReadFrame() ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(l.c, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n < 1 {
		return nil, fmt.Errorf("matrixlab: TLS frame length prefix is zero")
	}
	if n > l.max {
		return nil, fmt.Errorf("matrixlab: TLS frame length %d exceeds max %d", n, l.max)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(l.c, b); err != nil {
		return nil, err
	}
	return b, nil
}

func (l *lengthFrameConn) WriteFrame(b []byte) error {
	if len(b) == 0 || len(b) > l.max || len(b) > 0xffff {
		return fmt.Errorf("matrixlab: frame length %d outside (0,%d]", len(b), l.max)
	}
	// Coalesce 2-byte length prefix and payload into one Write call so TLS
	// emits a single record per application frame.
	pkt := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(pkt[:2], uint16(len(b)))
	copy(pkt[2:], b)
	return writeFull(l.c, pkt)
}

func (l *lengthFrameConn) Close() error { return l.c.Close() }

func (l *lengthFrameConn) SetReadDeadline(t time.Time) error { return l.c.SetReadDeadline(t) }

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

// dialTLSLengthFramed dials TLS 1.3 with the same ECH/pin options as
// transport.DialTLSECHOpts and returns an explicit-length stream connection.
// It exists because internal/transport intentionally keeps its fixed-frame
// contract; the variable data plane lives in cmd/matrixlab.
func dialTLSLengthFramed(addr, serverName string, insecure bool, pinHex string, maxFrame int, echConfig []byte) (*lengthFrameConn, error) {
	if maxFrame <= 0 || maxFrame > 0xffff {
		return nil, fmt.Errorf("matrixlab: bad TLS max frame %d", maxFrame)
	}
	var pin []byte
	if pinHex != "" {
		p, err := transport.ParsePin(pinHex)
		if err != nil {
			return nil, err
		}
		pin = p[:]
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: serverName,
	}
	if len(pin) > 0 {
		// Pin mode authenticates the leaf itself; the self-signed VCA leaf is
		// expected. The pin is checked immediately after the handshake.
		cfg.InsecureSkipVerify = true
	} else {
		cfg.InsecureSkipVerify = insecure
	}
	if len(echConfig) > 0 {
		cfg.EncryptedClientHelloConfigList = echConfig
	}
	c, err := tls.Dial("tcp", addr, cfg)
	if err != nil {
		return nil, err
	}
	if len(echConfig) > 0 && !c.ConnectionState().ECHAccepted {
		c.Close()
		return nil, fmt.Errorf("matrixlab: ECH was requested but not accepted by gateway")
	}
	if len(pin) > 0 {
		if err := verifyLeafPin(c.ConnectionState(), pin); err != nil {
			c.Close()
			return nil, err
		}
	}
	return &lengthFrameConn{c: c, max: maxFrame}, nil
}

// verifyLeafPin compares the gateway leaf DER SHA-256 against want in constant
// time and reports transport.ErrPinMismatch on failure.
func verifyLeafPin(st tls.ConnectionState, want []byte) error {
	if len(st.PeerCertificates) == 0 {
		return fmt.Errorf("%w: server presented no certificate", transport.ErrPinMismatch)
	}
	got := sha256.Sum256(st.PeerCertificates[0].Raw)
	if subtle.ConstantTimeCompare(got[:], want) != 1 {
		return fmt.Errorf("%w: got %s want %s", transport.ErrPinMismatch,
			hex.EncodeToString(got[:]), hex.EncodeToString(want))
	}
	return nil
}
