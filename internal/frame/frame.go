package frame

import (
	"encoding/binary"
	"errors"
)

const (
	TypeForward      byte = 0
	TypeReply        byte = 1
	TypeHandshake    byte = 2
	TypeAck          byte = 3 // legacy cell ACK; unused by the matrix TUN path
	TypeSingle       byte = 4
	TypeReceipt      byte = 5 // one dual-signed L1 BatchReceipt (JSON)
	TypeReceiptQuery byte = 6 // request retransmission of batches after a batch id

	// Session-level AEAD control frames. TypeSessionInit carries the client
	// X25519 public key and client nonce; TypeSessionAck echoes the client
	// nonce and adds the exit nonce. Both are forwarded opaquely by entry/
	// middle relays and are authenticated by the existing per-hop MAC. They are
	// control frames: they are never counted in a data batch.
	TypeSessionInit byte = 7
	TypeSessionAck  byte = 8

	// HeaderSize is 2 length + 1 type + 8 tag + 8 seq. The legacy
	// Encode/Decode layout is still used by the old data planes; the current
	// single-layer matrix path uses the authenticated envelope in auth.go,
	// whose fixed header also carries a 32-byte MAC (AuthHeaderSize).
	//
	// There is deliberately no sender-declared "metered" field. The receiver
	// of a link signs the number of ciphertext bytes it actually received
	// (len(inner) from the length prefix below), so a sender cannot understate
	// traffic in the frame header. The length prefix is itself part of the
	// received framing and is cross-checked against the UDP/TLS frame size.
	HeaderSize = 19
)

// Encode wraps an inner cell into a fixed-size wire frame:
//
//	[2-byte length][1-byte type][8-byte circuit][8-byte seq][inner][zero padding]
//
// The length field is the only byte-count declaration on the wire. Receivers
// ignore padding and meter exactly len(inner).
func Encode(inner []byte, size int, typ byte, tag, seq uint64) ([]byte, error) {
	if size < HeaderSize {
		return nil, errors.New("frame size too small")
	}
	if len(inner)+HeaderSize > size {
		return nil, errors.New("inner too large for frame")
	}
	b := make([]byte, size)
	binary.BigEndian.PutUint16(b[:2], uint16(len(inner)))
	b[2] = typ
	binary.BigEndian.PutUint64(b[3:11], tag)
	binary.BigEndian.PutUint64(b[11:19], seq)
	copy(b[HeaderSize:], inner)
	return b, nil
}

// Decode strips the header and padding. The returned inner slice is exactly
// the received ciphertext; its length is the metering metric.
func Decode(buf []byte) (inner []byte, typ byte, tag, seq uint64, err error) {
	if len(buf) < HeaderSize {
		return nil, 0, 0, 0, errors.New("short frame")
	}
	n := int(binary.BigEndian.Uint16(buf[:2]))
	if n > len(buf)-HeaderSize {
		return nil, 0, 0, 0, errors.New("length exceeds frame")
	}
	return buf[HeaderSize : HeaderSize+n], buf[2],
		binary.BigEndian.Uint64(buf[3:11]),
		binary.BigEndian.Uint64(buf[11:19]), nil
}
