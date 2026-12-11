package frame

// Session-level AEAD associated data.
//
// Data is encrypted once by the client and opened once by the exit; entry and
// middle relays only forward the opaque inner cell and re-MAC it per hop. The
// outer frame type therefore changes along the path (TypeSingle on L0, then
// TypeForward on L1/L2), so it cannot be part of end-to-end AEAD AAD. Instead
// both endpoints bind the canonical direction-specific data type:
//
//	forward data: TypeForward
//	reverse data: TypeReply
//
// with the shared session id, epoch and direction. Direction is duplicated in
// the key derivation and in the AAD, so a frame sealed for one direction cannot
// be opened as the other even if a caller mixes up the keys.
//
// The AAD is not secret; it is authenticated. Every variable-length field is
// length-prefixed to avoid ambiguity.
const sessionAADDomain = "dvpn-session-aad-v1"

// SessionAAD builds the authenticated associated data for one session data
// frame. session must be non-empty and epoch positive; direction must be
// Forward or Reverse. The caller supplies the canonical data frame type
// (TypeForward for forward data, TypeReply for reverse data).
func SessionAAD(session string, epoch int64, dir Direction, typ byte) []byte {
	b := make([]byte, 0, len(sessionAADDomain)+len(session)+32)
	b = append(b, sessionAADDomain...)
	b = append(b, 0)
	b = appendBytes(b, []byte(session))
	b = appendUint64(b, uint64(epoch))
	b = append(b, byte(dir))
	b = append(b, typ)
	return b
}
