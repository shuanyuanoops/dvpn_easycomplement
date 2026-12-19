package frame

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
)

// This file adds a per-link authenticated envelope on top of the legacy
// length/type/tag/seq frame. The legacy Encode/Decode functions stay byte
// compatible for the old in-repo data planes; the current single-layer matrix
// path uses EncodeAuth/DecodeAuth below.
//
// Authenticated frame layout (variable size; 1200 bytes in fixed mode):
//
//	[2-byte inner length][1-byte type][8-byte tag][8-byte seq]
//	[32-byte HMAC-SHA256][inner][zero padding]
//
// HeaderSize (19) is the length/type/tag/seq prefix; MACOffset is the first
// MAC byte; AuthHeaderSize (51) is the first inner byte. The 2-byte prefix is
// the *inner* ciphertext length only: padding is never included in it, so the
// metering layer keeps measuring exactly len(inner).
//
// The per-link HMAC covers the immutable header fields, the exact inner
// ciphertext, the total frame size, and the directed-link context (session,
// epoch, link position, direction). Binding the total frame size is what makes
// trimmed trailing padding detectable: a receiver always authenticates against
// the frame length it actually received (UDP datagram length or the explicit
// TLS length prefix), so changing that length changes the MAC input.
//
// Padding bytes are therefore outside the authenticated *inner* but their
// length is authenticated. They are also required to be zero by DecodeAuth,
// so a modified padding byte is rejected before any relay acts on the frame.
// This keeps the inner length independent of the target frame size while still
// rejecting truncation and padding tampering; see TestAuthFrameLengthAndPadding.
const (
	MACSize   = 32
	MACOffset = HeaderSize
	// AuthHeaderSize is the first byte of the inner cell in an authenticated
	// frame.
	AuthHeaderSize = HeaderSize + MACSize

	macKeySize = 32

	macKeyDomain = "dvpn-link-mac-key-v1"
	macDomain    = "dvpn-frame-mac-v1"
)

// Direction is the business flow direction of a frame on a link, never the
// local send/receive role of one endpoint: Forward is Client -> Destination
// (through the exit), while Reverse is the historical protocol wire name for
// the business direction Destination -> Client (conceptually Backward). The
// wire value "REVERSE" is kept for compatibility. Replies, receipts and queries
// travel upstream on the same Reverse MAC channel, but only metered data frames
// are usage evidence. Direction is part of both the HKDF key derivation and the
// MAC message, so a frame captured in one direction cannot be replayed in the
// other.
type Direction byte

const (
	Forward Direction = 0
	Reverse Direction = 1
)

func (d Direction) Valid() bool { return d == Forward || d == Reverse }

func (d Direction) valid() bool { return d.Valid() }

func (d Direction) String() string {
	switch d {
	case Forward:
		return "forward"
	case Reverse:
		return "reverse"
	default:
		return "direction(" + strconv.Itoa(int(d)) + ")"
	}
}

// Name is the canonical upper-case direction used by the metering layer. It is
// deliberately different from String (log-friendly lower case) so receipts and
// audit reports can carry an unambiguous FORWARD/REVERSE value without changing
// existing log output.
func (d Direction) Name() string {
	switch d {
	case Forward:
		return "FORWARD"
	case Reverse:
		return "REVERSE"
	default:
		return "DIRECTION(" + strconv.Itoa(int(d)) + ")"
	}
}

// ParseDirection accepts the canonical names plus the lower-case log names.
func ParseDirection(s string) (Direction, error) {
	switch s {
	case "FORWARD", "forward":
		return Forward, nil
	case "REVERSE", "reverse":
		return Reverse, nil
	default:
		return Forward, fmt.Errorf("frame: unknown direction %q", s)
	}
}

// MarshalJSON writes the canonical name. Without this a Direction would be
// serialized as a bare 0/1, which is easy to mix up in ledgers and audit
// reports; the metering layer must never confuse the two directions.
func (d Direction) MarshalJSON() ([]byte, error) {
	if !d.Valid() {
		return nil, fmt.Errorf("frame: cannot encode invalid direction %d", d)
	}
	return []byte(strconv.Quote(d.Name())), nil
}

// UnmarshalJSON parses the canonical name.
func (d *Direction) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("frame: direction must be a string: %w", err)
	}
	dir, err := ParseDirection(s)
	if err != nil {
		return err
	}
	*d = dir
	return nil
}

// Context identifies one directed adjacent link between participants. Position
// is the receiver's routing position in the legacy 3-hop layout (0 = client ->
// pos0, 1 = pos0 -> pos1, 2 = pos1 -> exit); it is path-local, not a global L0/
// L1/L2 identifier. Both endpoints of the link must use the same Context for a
// given business Direction.
type Context struct {
	Session   string
	Epoch     int64
	Position  int
	Direction Direction
}

// LinkID is the legacy path-local link spelling bound into the MAC context
// (session + "/" + position). It omits the direction suffix because Direction
// is a separate MAC context field; the metering-layer LinkSpec.LinkID adds the
// "/reverse" suffix for reverse-direction ledgers.
func (c Context) LinkID() string { return c.Session + "/" + strconv.Itoa(c.Position) }

// Validate checks that the context is well formed.
func (c Context) Validate() error {
	if c.Session == "" {
		return errors.New("frame: MAC context has no session")
	}
	if c.Epoch <= 0 {
		return fmt.Errorf("frame: MAC context epoch %d must be positive", c.Epoch)
	}
	if c.Position < 0 || c.Position > 2 {
		return fmt.Errorf("frame: MAC context position %d out of range", c.Position)
	}
	if !c.Direction.valid() {
		return fmt.Errorf("frame: MAC context %s is invalid", c.Direction)
	}
	return nil
}

// DeriveKey derives one directional per-link MAC key from X25519 ECDH between
// two adjacent participants. localPriv is the caller's temporary X25519 private
// key, peerPub is the neighbor's published temporary X25519 public key. Both
// endpoints compute the same key for the same Context because ECDH is
// symmetric and the HKDF info is direction/link/session/epoch bound.
//
// The shared secret is never used directly: HKDF-SHA256 with a distinct domain
// string separates link MAC keys from the payload handshake key, and the
// context bytes separate every link and direction that share an X25519 key.
func DeriveKey(localPriv, peerPub []byte, ctx Context) ([]byte, error) {
	if err := ctx.Validate(); err != nil {
		return nil, err
	}
	if len(localPriv) != 32 {
		return nil, fmt.Errorf("frame: local X25519 private key is %d bytes, want 32", len(localPriv))
	}
	if len(peerPub) != 32 {
		return nil, fmt.Errorf("frame: peer X25519 public key is %d bytes, want 32", len(peerPub))
	}
	curve := ecdh.X25519()
	priv, err := curve.NewPrivateKey(localPriv)
	if err != nil {
		return nil, fmt.Errorf("frame: local X25519 key: %w", err)
	}
	pub, err := curve.NewPublicKey(peerPub)
	if err != nil {
		return nil, fmt.Errorf("frame: peer X25519 key: %w", err)
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("frame: link key ECDH: %w", err)
	}
	info := append([]byte(macKeyDomain), 0)
	info = appendBytes(info, []byte(ctx.Session))
	info = appendUint64(info, uint64(ctx.Epoch))
	info = appendUint32(info, uint32(ctx.Position))
	info = append(info, byte(ctx.Direction))
	key, err := hkdf.Key(sha256.New, shared, nil, string(info), macKeySize)
	if err != nil {
		return nil, fmt.Errorf("frame: link key HKDF: %w", err)
	}
	return key, nil
}

// AuthFrame is one decoded authenticated frame. Inner points into the caller's
// receive buffer and is valid until that buffer is reused. FrameSize is the
// actual received frame length (header + inner + zero padding); it is part of
// the authenticated bytes and must be used when re-encoding or re-verifying.
type AuthFrame struct {
	Type      byte
	Tag       uint64
	Seq       uint64
	Inner     []byte
	FrameSize int

	mac []byte
}

// PaddingSize returns the number of zero padding bytes in a frame of
// frameSize carrying innerLen ciphertext bytes. It is negative when the inner
// cell does not fit.
func PaddingSize(innerLen, frameSize int) int {
	return frameSize - AuthHeaderSize - innerLen
}

// MinFrameSize is the smallest legal frame for an inner cell of innerLen bytes.
func MinFrameSize(innerLen int) int { return AuthHeaderSize + innerLen }

// EncodeAuth builds an authenticated frame of exactly size bytes. size may be
// any value from AuthHeaderSize+len(inner) (no padding) up to 65535; the
// caller's padding policy chooses it. The caller supplies the per-link MAC key
// and the directed-link context; the receiver must use the same key, context
// and actual frame length.
func EncodeAuth(inner []byte, size int, typ byte, tag, seq uint64, key []byte, ctx Context) ([]byte, error) {
	if size < AuthHeaderSize {
		return nil, errors.New("frame: authenticated frame size too small")
	}
	if size > 0xffff {
		return nil, errors.New("frame: authenticated frame size exceeds the 16-bit transport limit")
	}
	if len(inner) > 0xffff {
		return nil, errors.New("frame: inner too large for the 16-bit length prefix")
	}
	if len(inner)+AuthHeaderSize > size {
		return nil, errors.New("frame: inner too large for authenticated frame")
	}
	mac, err := computeMAC(key, typ, tag, seq, inner, size, ctx)
	if err != nil {
		return nil, err
	}
	b := make([]byte, size)
	binary.BigEndian.PutUint16(b[:2], uint16(len(inner)))
	b[2] = typ
	binary.BigEndian.PutUint64(b[3:11], tag)
	binary.BigEndian.PutUint64(b[11:19], seq)
	copy(b[MACOffset:AuthHeaderSize], mac)
	copy(b[AuthHeaderSize:], inner)
	return b, nil
}

// DecodeAuth parses an authenticated frame without verifying it. Call Verify on
// the result (or use VerifyAuth) before acting on Type, Inner, or Seq.
//
// DecodeAuth rejects nonzero padding. Padding is generated as zeros, and its
// length is authenticated via the total frame size, so accepting arbitrary
// padding bytes would give an unauthenticated byte range a chance to influence
// framing decisions. Rejecting it early also makes a padding-byte tamper fail
// even before the HMAC check.
func DecodeAuth(buf []byte) (AuthFrame, error) {
	if len(buf) < AuthHeaderSize {
		return AuthFrame{}, errors.New("frame: short authenticated frame")
	}
	n := int(binary.BigEndian.Uint16(buf[:2]))
	if n > len(buf)-AuthHeaderSize {
		return AuthFrame{}, errors.New("frame: authenticated frame length exceeds datagram")
	}
	for i := AuthHeaderSize + n; i < len(buf); i++ {
		if buf[i] != 0 {
			return AuthFrame{}, errors.New("frame: nonzero padding byte")
		}
	}
	return AuthFrame{
		Type:      buf[2],
		Tag:       binary.BigEndian.Uint64(buf[3:11]),
		Seq:       binary.BigEndian.Uint64(buf[11:19]),
		Inner:     buf[AuthHeaderSize : AuthHeaderSize+n],
		FrameSize: len(buf),
		mac:       buf[MACOffset:AuthHeaderSize],
	}, nil
}

// VerifyAuth parses and authenticates one frame in a single call.
func VerifyAuth(buf []byte, key []byte, ctx Context) (AuthFrame, error) {
	f, err := DecodeAuth(buf)
	if err != nil {
		return f, err
	}
	if err := f.Verify(key, ctx); err != nil {
		return f, err
	}
	return f, nil
}

// Verify checks the frame MAC against the supplied per-link key and directed
// link context. It returns an error for a wrong key, a wrong link/direction/
// session/epoch, or any modification of the header or inner cell.
func (f AuthFrame) Verify(key []byte, ctx Context) error {
	if f.FrameSize < AuthHeaderSize || f.FrameSize < AuthHeaderSize+len(f.Inner) {
		return errors.New("frame: invalid frame size for MAC verification")
	}
	want, err := computeMAC(key, f.Type, f.Tag, f.Seq, f.Inner, f.FrameSize, ctx)
	if err != nil {
		return err
	}
	if !hmac.Equal(want, f.mac) {
		return errors.New("frame: MAC verification failed")
	}
	return nil
}

// computeMAC is the canonical authenticated byte string:
//
//	domain || 0 || type || tag || seq || innerLen || frameLen || inner
//	|| sessionLen || session || epoch || position || direction
//
// All variable-length fields are length-prefixed so a session or link ID cannot
// make two different frames have the same authenticated bytes. frameLen is the
// total frame size, which authenticates the amount of trailing zero padding.
func computeMAC(key []byte, typ byte, tag, seq uint64, inner []byte, frameLen int, ctx Context) ([]byte, error) {
	if err := ctx.Validate(); err != nil {
		return nil, err
	}
	if len(key) != macKeySize {
		return nil, fmt.Errorf("frame: MAC key is %d bytes, want %d", len(key), macKeySize)
	}
	if uint64(len(inner)) > (1<<32)-1 {
		return nil, errors.New("frame: inner too large for MAC length prefix")
	}
	if frameLen < AuthHeaderSize || frameLen < AuthHeaderSize+len(inner) || frameLen > 0xffff {
		return nil, fmt.Errorf("frame: invalid total frame size %d for inner %d", frameLen, len(inner))
	}
	h := hmac.New(sha256.New, key)
	h.Write([]byte(macDomain))
	h.Write([]byte{0})
	h.Write([]byte{typ})
	h.Write(appendUint64(nil, tag))
	h.Write(appendUint64(nil, seq))
	h.Write(appendUint32(nil, uint32(len(inner))))
	h.Write(appendUint32(nil, uint32(frameLen)))
	h.Write(inner)
	h.Write(appendBytes(nil, []byte(ctx.Session)))
	h.Write(appendUint64(nil, uint64(ctx.Epoch)))
	h.Write(appendUint32(nil, uint32(ctx.Position)))
	h.Write([]byte{byte(ctx.Direction)})
	return h.Sum(nil), nil
}

func appendBytes(dst, v []byte) []byte {
	dst = appendUint32(dst, uint32(len(v)))
	return append(dst, v...)
}

func appendUint32(dst []byte, v uint32) []byte {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], v)
	return append(dst, n[:]...)
}

func appendUint64(dst []byte, v uint64) []byte {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], v)
	return append(dst, n[:]...)
}
