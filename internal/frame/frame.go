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
	TypeReceipt      byte = 5 // one signed per-link metering receipt
	TypeReceiptQuery byte = 6 // request retransmission of receipts after a seq

	// HeaderSize is 2 length + 1 type + 8 tag + 8 seq + 4 metered payload bytes.
	// Metered is the plaintext payload size carried for per-link metering; a
	// forwarding relay does not need the payload key to know it.
	HeaderSize = 23
)

// Encode wraps an inner cell into a fixed-size wire frame with metered=0:
//
//	[2-byte length][1-byte type][8-byte circuit][8-byte seq][4-byte metered][inner][zero padding]
func Encode(inner []byte, size int, typ byte, tag, seq uint64) ([]byte, error) {
	return EncodeMetered(inner, size, typ, tag, seq, 0)
}

// EncodeMetered is Encode plus the per-link metered plaintext byte count. All
// three forward links carry the same value for one cell; the sequence number,
// by contrast, is allocated independently by each link's sender.
func EncodeMetered(inner []byte, size int, typ byte, tag, seq uint64, metered uint32) ([]byte, error) {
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
	binary.BigEndian.PutUint32(b[19:23], metered)
	copy(b[HeaderSize:], inner)
	return b, nil
}

// Decode strips the header and padding.
func Decode(buf []byte) (inner []byte, typ byte, tag, seq uint64, err error) {
	inner, typ, tag, seq, _, err = DecodeMetered(buf)
	return inner, typ, tag, seq, err
}

// DecodeMetered is Decode plus the metered payload byte count.
func DecodeMetered(buf []byte) (inner []byte, typ byte, tag, seq uint64, metered uint32, err error) {
	if len(buf) < HeaderSize {
		return nil, 0, 0, 0, 0, errors.New("short frame")
	}
	n := int(binary.BigEndian.Uint16(buf[:2]))
	if n > len(buf)-HeaderSize {
		return nil, 0, 0, 0, 0, errors.New("length exceeds frame")
	}
	return buf[HeaderSize : HeaderSize+n], buf[2],
		binary.BigEndian.Uint64(buf[3:11]),
		binary.BigEndian.Uint64(buf[11:19]),
		binary.BigEndian.Uint32(buf[19:23]), nil
}
