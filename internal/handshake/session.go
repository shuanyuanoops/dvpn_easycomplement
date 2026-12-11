package handshake

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
)

// Session-level AEAD.
//
// This file replaces the per-packet X25519/HKDF handshake used by the matrix
// data plane with one session agreement between the client and the exit. The
// X25519 keypairs are the existing temporary matrix keys (ClientPriv/ExitPub
// at the client, ExitPriv/ClientPub at the exit); no new identity key is
// introduced.
//
// The shared secret is expanded once into two different AEAD keys. The HKDF
// info binds the session id, epoch, both nonces, the direction and a dedicated
// domain string, so forward and reverse keys can never collide and the same
// X25519 pair used elsewhere (for example per-link MAC keys) yields an
// unrelated session key.
//
// Data frames then carry only an explicit 12-byte nonce and a 16-byte GCM tag
// (SessionOverhead) in addition to the plaintext. There is no ephemeral X25519
// public key and no client public key prefix on each packet.

const (
	// SessionVersion is the wire version of session-init and session-ack.
	SessionVersion byte = 1

	// SessionNonceSize is the client/exit contribution to the session key.
	SessionNonceSize = 32

	// SessionKeySize is the size of each directional AEAD key.
	SessionKeySize = 32

	// SessionNonceBufSize is the explicit AEAD nonce carried by every data
	// frame. SessionTagSize is the AES-GCM tag.
	SessionNonceBufSize = 12
	SessionTagSize      = 16

	// SessionOverhead is the exact per-data-frame ciphertext expansion:
	// nonce (12) + GCM tag (16). The outer frame header/MAC/padding are
	// accounted for separately and are unchanged.
	SessionOverhead = SessionNonceBufSize + SessionTagSize

	// SessionInitSize / SessionAckSize are the inner payload sizes:
	// version (1) || client pub (32) || client nonce (32) || init proof (32)
	// and
	// version (1) || client nonce (32) || exit nonce (32) || ack proof (32).
	// The proofs are key-confirmation tags derived from the X25519 shared
	// secret, so a malicious entry/middle relay that can re-MAC a frame for the
	// next link still cannot substitute the client public key/nonce or the exit
	// nonce without being detected by the peer.
	SessionInitSize = 1 + PubSize + SessionNonceSize + sha256.Size
	SessionAckSize  = 1 + SessionNonceSize + SessionNonceSize + sha256.Size

	// domain strings keep session AEAD keys separated from the payload
	// handshake key ("dvpn-handshake-v1") and the per-link MAC key
	// ("dvpn-link-mac-key-v1").
	sessionKeyDomain  = "dvpn-session-aead-v1"
	sessionAuthDomain = "dvpn-session-auth-v1"
	sessionFwdLabel   = "forward"
	sessionRevLabel   = "reverse"
)

// SessionKeys is one directional AEAD keypair. Forward encrypts client -> exit
// data; Reverse encrypts exit -> client data. They are always distinct.
type SessionKeys struct {
	Forward []byte
	Reverse []byte
}

// Valid reports whether both keys have the expected length and differ.
func (k SessionKeys) Valid() bool {
	return len(k.Forward) == SessionKeySize && len(k.Reverse) == SessionKeySize &&
		!equalBytes(k.Forward, k.Reverse)
}

// Agree performs the one-time X25519 agreement and derives the two directional
// session keys. Both endpoints call it with their own private key and the
// peer's public key; because ECDH is symmetric they obtain the same result.
//
// clientNonce and exitNonce are the two 32-byte contributions exchanged in
// session-init and session-ack. Binding both means the keys are fresh for each
// handshake even if the same X25519 keypair is reused across epochs, and an
// init replay cannot silently install a different session.
func Agree(localPriv, peerPub []byte, session string, epoch int64, clientNonce, exitNonce []byte) (SessionKeys, error) {
	shared, err := SessionSecret(localPriv, peerPub)
	if err != nil {
		return SessionKeys{}, err
	}
	return DeriveSessionKeys(shared, session, epoch, clientNonce, exitNonce)
}

// SessionSecret performs the one X25519 agreement between the existing client
// and exit temporary keys. Both endpoints derive the same 32-byte secret.
func SessionSecret(localPriv, peerPub []byte) ([]byte, error) {
	if len(localPriv) != 32 {
		return nil, fmt.Errorf("handshake: session local X25519 private key is %d bytes, want 32", len(localPriv))
	}
	if len(peerPub) != 32 {
		return nil, fmt.Errorf("handshake: session peer X25519 public key is %d bytes, want 32", len(peerPub))
	}
	curve := ecdh.X25519()
	priv, err := curve.NewPrivateKey(localPriv)
	if err != nil {
		return nil, fmt.Errorf("handshake: session local X25519 key: %w", err)
	}
	pub, err := curve.NewPublicKey(peerPub)
	if err != nil {
		return nil, fmt.Errorf("handshake: session peer X25519 key: %w", err)
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("handshake: session ECDH: %w", err)
	}
	return shared, nil
}

// DeriveSessionKeys expands one X25519 shared secret into the independent
// forward and reverse keys. It validates the handshake context and rejects a
// degenerate result.
func DeriveSessionKeys(shared []byte, session string, epoch int64, clientNonce, exitNonce []byte) (SessionKeys, error) {
	var keys SessionKeys
	if len(shared) != 32 {
		return keys, fmt.Errorf("handshake: session shared secret is %d bytes, want 32", len(shared))
	}
	if session == "" {
		return keys, errors.New("handshake: session id is empty")
	}
	if epoch <= 0 {
		return keys, fmt.Errorf("handshake: session epoch %d must be positive", epoch)
	}
	if len(clientNonce) != SessionNonceSize {
		return keys, fmt.Errorf("handshake: client nonce is %d bytes, want %d", len(clientNonce), SessionNonceSize)
	}
	if len(exitNonce) != SessionNonceSize {
		return keys, fmt.Errorf("handshake: exit nonce is %d bytes, want %d", len(exitNonce), SessionNonceSize)
	}
	var err error
	keys.Forward, err = deriveSessionKey(shared, session, epoch, clientNonce, exitNonce, sessionFwdLabel)
	if err != nil {
		return SessionKeys{}, err
	}
	keys.Reverse, err = deriveSessionKey(shared, session, epoch, clientNonce, exitNonce, sessionRevLabel)
	if err != nil {
		return SessionKeys{}, err
	}
	if !keys.Valid() {
		return SessionKeys{}, errors.New("handshake: derived session keys are not distinct")
	}
	return keys, nil
}

func deriveSessionKey(shared []byte, session string, epoch int64, clientNonce, exitNonce []byte, label string) ([]byte, error) {
	info := make([]byte, 0, len(sessionKeyDomain)+len(session)+len(clientNonce)+len(exitNonce)+64)
	info = append(info, sessionKeyDomain...)
	info = append(info, 0)
	info = appendSessionBytes(info, []byte(session))
	info = appendSessionUint64(info, uint64(epoch))
	info = appendSessionBytes(info, clientNonce)
	info = appendSessionBytes(info, exitNonce)
	info = appendSessionBytes(info, []byte(label))
	key, err := hkdf.Key(sha256.New, shared, nil, string(info), SessionKeySize)
	if err != nil {
		return nil, fmt.Errorf("handshake: session HKDF: %w", err)
	}
	return key, nil
}

// SessionNonce encodes a sequence number as the explicit 12-byte GCM nonce.
// The first four bytes are zero and the sequence occupies the low eight bytes,
// so the nonce is unique for every sequence number under one key. A sequence
// number of zero is reserved and must not be used.
func SessionNonce(seq uint64) []byte {
	n := make([]byte, SessionNonceBufSize)
	binary.BigEndian.PutUint64(n[SessionNonceBufSize-8:], seq)
	return n
}

// SessionNonceSeq reverses SessionNonce and rejects malformed nonces.
func SessionNonceSeq(nonce []byte) (uint64, error) {
	if len(nonce) != SessionNonceBufSize {
		return 0, fmt.Errorf("handshake: session nonce is %d bytes, want %d", len(nonce), SessionNonceBufSize)
	}
	if !equalBytes(nonce[:SessionNonceBufSize-8], make([]byte, SessionNonceBufSize-8)) {
		return 0, errors.New("handshake: session nonce has a non-zero high prefix")
	}
	seq := binary.BigEndian.Uint64(nonce[SessionNonceBufSize-8:])
	if seq == 0 {
		return 0, errors.New("handshake: session nonce carries sequence 0")
	}
	return seq, nil
}

// SealSession encrypts plaintext with a direction key. The output is exactly
// nonce (12) || ciphertext+tag (len(plaintext)+16); the caller selects the
// unique seq for this key. aad must bind the session, epoch, direction and
// frame type.
func SealSession(key, aad, plaintext []byte, seq uint64) ([]byte, error) {
	if len(key) != SessionKeySize {
		return nil, fmt.Errorf("handshake: session key is %d bytes, want %d", len(key), SessionKeySize)
	}
	if seq == 0 {
		return nil, errors.New("handshake: session sequence 0 is reserved")
	}
	gcm, err := sessionAEAD(key)
	if err != nil {
		return nil, err
	}
	nonce := SessionNonce(seq)
	out := make([]byte, 0, SessionOverhead+len(plaintext))
	out = append(out, nonce...)
	return gcm.Seal(out, nonce, plaintext, aad), nil
}

// OpenSession authenticates and decrypts one session data frame. It returns
// the plaintext and the embedded sequence number so the caller can apply its
// replay window before accepting the plaintext.
func OpenSession(key, aad, sealed []byte) ([]byte, uint64, error) {
	if len(key) != SessionKeySize {
		return nil, 0, fmt.Errorf("handshake: session key is %d bytes, want %d", len(key), SessionKeySize)
	}
	if len(sealed) < SessionOverhead {
		return nil, 0, errors.New("handshake: sealed session payload too short")
	}
	nonce := sealed[:SessionNonceBufSize]
	seq, err := SessionNonceSeq(nonce)
	if err != nil {
		return nil, 0, err
	}
	gcm, err := sessionAEAD(key)
	if err != nil {
		return nil, 0, err
	}
	plain, err := gcm.Open(nil, nonce, sealed[SessionNonceBufSize:], aad)
	if err != nil {
		return nil, 0, errors.New("handshake: session AEAD authentication failed")
	}
	return plain, seq, nil
}

func sessionAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// MarshalSessionInit builds the session-init payload:
// version || client X25519 pub || client nonce || init proof.
func MarshalSessionInit(clientPub, clientNonce, proof []byte) ([]byte, error) {
	if len(clientPub) != PubSize {
		return nil, fmt.Errorf("handshake: session init client pub is %d bytes, want %d", len(clientPub), PubSize)
	}
	if len(clientNonce) != SessionNonceSize {
		return nil, fmt.Errorf("handshake: session init client nonce is %d bytes, want %d", len(clientNonce), SessionNonceSize)
	}
	if len(proof) != sha256.Size {
		return nil, fmt.Errorf("handshake: session init proof is %d bytes, want %d", len(proof), sha256.Size)
	}
	out := make([]byte, 0, SessionInitSize)
	out = append(out, SessionVersion)
	out = append(out, clientPub...)
	out = append(out, clientNonce...)
	out = append(out, proof...)
	return out, nil
}

// ParseSessionInit validates and splits a session-init payload.
func ParseSessionInit(b []byte) (clientPub, clientNonce, proof []byte, err error) {
	if len(b) != SessionInitSize {
		return nil, nil, nil, fmt.Errorf("handshake: session init is %d bytes, want %d", len(b), SessionInitSize)
	}
	if b[0] != SessionVersion {
		return nil, nil, nil, fmt.Errorf("handshake: session init version %d, want %d", b[0], SessionVersion)
	}
	return append([]byte(nil), b[1:1+PubSize]...),
		append([]byte(nil), b[1+PubSize:1+PubSize+SessionNonceSize]...),
		append([]byte(nil), b[1+PubSize+SessionNonceSize:]...), nil
}

// MarshalSessionAck builds the session-ack payload:
// version || client nonce echo || exit nonce || ack proof.
func MarshalSessionAck(clientNonce, exitNonce, proof []byte) ([]byte, error) {
	if len(clientNonce) != SessionNonceSize {
		return nil, fmt.Errorf("handshake: session ack client nonce is %d bytes, want %d", len(clientNonce), SessionNonceSize)
	}
	if len(exitNonce) != SessionNonceSize {
		return nil, fmt.Errorf("handshake: session ack exit nonce is %d bytes, want %d", len(exitNonce), SessionNonceSize)
	}
	if len(proof) != sha256.Size {
		return nil, fmt.Errorf("handshake: session ack proof is %d bytes, want %d", len(proof), sha256.Size)
	}
	out := make([]byte, 0, SessionAckSize)
	out = append(out, SessionVersion)
	out = append(out, clientNonce...)
	out = append(out, exitNonce...)
	out = append(out, proof...)
	return out, nil
}

// ParseSessionAck validates and splits a session-ack payload.
func ParseSessionAck(b []byte) (clientNonce, exitNonce, proof []byte, err error) {
	if len(b) != SessionAckSize {
		return nil, nil, nil, fmt.Errorf("handshake: session ack is %d bytes, want %d", len(b), SessionAckSize)
	}
	if b[0] != SessionVersion {
		return nil, nil, nil, fmt.Errorf("handshake: session ack version %d, want %d", b[0], SessionVersion)
	}
	return append([]byte(nil), b[1:1+SessionNonceSize]...),
		append([]byte(nil), b[1+SessionNonceSize:1+SessionNonceSize+SessionNonceSize]...),
		append([]byte(nil), b[1+SessionNonceSize+SessionNonceSize:]...), nil
}

// SessionInitProof is the client's key-confirmation tag over the init payload.
// It is computed from the X25519 shared secret and bound to the session,
// epoch, client public key and client nonce. The exit verifies it before
// deriving or installing any session state, so a relay that substitutes the
// client public key or nonce is rejected even though it can re-MAC the frame
// for the next hop.
func SessionInitProof(shared []byte, session string, epoch int64, clientPub, clientNonce []byte) ([]byte, error) {
	if len(clientPub) != PubSize {
		return nil, fmt.Errorf("handshake: session init proof client pub is %d bytes, want %d", len(clientPub), PubSize)
	}
	if len(clientNonce) != SessionNonceSize {
		return nil, fmt.Errorf("handshake: session init proof client nonce is %d bytes, want %d", len(clientNonce), SessionNonceSize)
	}
	key, err := sessionAuthKey(shared, session, epoch)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("init"))
	mac.Write(appendSessionBytes(nil, []byte(session)))
	mac.Write(appendSessionUint64(nil, uint64(epoch)))
	mac.Write(clientPub)
	mac.Write(clientNonce)
	return mac.Sum(nil), nil
}

// SessionAckProof is the exit's key-confirmation tag over the ack payload. The
// client verifies it before installing the session, so a relay cannot replace
// the exit nonce without detection.
func SessionAckProof(shared []byte, session string, epoch int64, clientNonce, exitNonce []byte) ([]byte, error) {
	if len(clientNonce) != SessionNonceSize {
		return nil, fmt.Errorf("handshake: session ack proof client nonce is %d bytes, want %d", len(clientNonce), SessionNonceSize)
	}
	if len(exitNonce) != SessionNonceSize {
		return nil, fmt.Errorf("handshake: session ack proof exit nonce is %d bytes, want %d", len(exitNonce), SessionNonceSize)
	}
	key, err := sessionAuthKey(shared, session, epoch)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("ack"))
	mac.Write(appendSessionBytes(nil, []byte(session)))
	mac.Write(appendSessionUint64(nil, uint64(epoch)))
	mac.Write(clientNonce)
	mac.Write(exitNonce)
	return mac.Sum(nil), nil
}

func sessionAuthKey(shared []byte, session string, epoch int64) ([]byte, error) {
	if len(shared) != 32 {
		return nil, fmt.Errorf("handshake: session shared secret is %d bytes, want 32", len(shared))
	}
	if session == "" {
		return nil, errors.New("handshake: session id is empty")
	}
	if epoch <= 0 {
		return nil, fmt.Errorf("handshake: session epoch %d must be positive", epoch)
	}
	info := append([]byte(sessionAuthDomain), 0)
	info = appendSessionBytes(info, []byte(session))
	info = appendSessionUint64(info, uint64(epoch))
	key, err := hkdf.Key(sha256.New, shared, nil, string(info), SessionKeySize)
	if err != nil {
		return nil, fmt.Errorf("handshake: session auth HKDF: %w", err)
	}
	return key, nil
}

// ReplayGuard is a 64-entry sliding replay window for session sequence
// numbers. It is safe for concurrent use. The zero value is ready to use.
type ReplayGuard struct {
	mu   sync.Mutex
	init bool
	max  uint64
	bits uint64 // bit 0 is max, bit k is max-k
}

// Accept records seq and reports whether it is fresh. A duplicate, a sequence
// older than the window, or sequence 0 is rejected without changing state.
func (g *ReplayGuard) Accept(seq uint64) bool {
	if seq == 0 {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.init {
		g.init = true
		g.max = seq
		g.bits = 1
		return true
	}
	if seq > g.max {
		shift := seq - g.max
		if shift >= 64 {
			g.bits = 1
		} else {
			g.bits = (g.bits << shift) | 1
		}
		g.max = seq
		return true
	}
	delta := g.max - seq
	if delta >= 64 {
		return false
	}
	mask := uint64(1) << delta
	if g.bits&mask != 0 {
		return false
	}
	g.bits |= mask
	return true
}

// Seen reports whether seq is inside the current window and already accepted.
// It does not change state.
func (g *ReplayGuard) Seen(seq uint64) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.init || seq == 0 || seq > g.max {
		return false
	}
	delta := g.max - seq
	if delta >= 64 {
		return false
	}
	return g.bits&(uint64(1)<<delta) != 0
}

func appendSessionBytes(dst, v []byte) []byte {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(v)))
	dst = append(dst, n[:]...)
	return append(dst, v...)
}

func appendSessionUint64(dst []byte, v uint64) []byte {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], v)
	return append(dst, n[:]...)
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}
