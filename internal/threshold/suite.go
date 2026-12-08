package threshold

import (
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
)

const (
	// NumNodes is the number of assignment servers in Scheme C.
	NumNodes = 3

	// DefaultThreshold is the 2-of-3 quorum used by Scheme C.
	DefaultThreshold = 2

	// PublicKeyLen is the length of a participant public key in bytes.
	PublicKeyLen = 32

	// chunkLen is the number of bytes embedded in a single ElGamal pair.
	// edwards25519.EmbedLen() is 29 bytes, so a 32-byte key needs two chunks.
	chunkLen = 16

	// numChunks is the number of ElGamal pairs per shuffleable submission.
	numChunks = 2

	// aesKeyLen is the AES-256 key length.
	aesKeyLen = 32

	// gcmNonceLen is the standard AES-GCM nonce length.
	gcmNonceLen = 12

	// hkdfInfo domain-separates the hybrid KEM key derivation.
	hkdfInfo = "dvpn-sim/threshold/hybrid-elgamal/v1"
)

var (
	// ErrNotEnoughShares is returned when fewer than the threshold number of
	// distinct decryption shares are supplied.
	ErrNotEnoughShares = errors.New("threshold: not enough decryption shares")

	// ErrDuplicateShare is returned when two decryption shares carry the same
	// AS index.
	ErrDuplicateShare = errors.New("threshold: duplicate decryption share index")

	// ErrInvalidCiphertext is returned when a serialized ciphertext is malformed.
	ErrInvalidCiphertext = errors.New("threshold: invalid ciphertext")

	// ErrInvalidPublicKey is returned for inputs that are not 32-byte keys.
	ErrInvalidPublicKey = errors.New("threshold: participant public key must be 32 bytes")

	// ErrDecrypt is returned when AES-GCM authentication fails, i.e. the
	// supplied shared point is not the one the ciphertext was created under.
	ErrDecrypt = errors.New("threshold: hybrid decryption failed")
)

// NewSuite returns the kyber suite used by every scheme in this package:
// edwards25519 with SHA-256 hashing, Blake2XB XOF and crypto/rand randomness.
func NewSuite() *edwards25519.SuiteEd25519 {
	return edwards25519.NewBlakeSHA256Ed25519()
}

// deriveAESKey derives the 32-byte AES-256-GCM key from a shared curve point.
// The point encoding is the only input, so both the encryptor (r*Y) and the
// threshold quorum (sum lambda_i * s_i*C1) derive exactly the same key.
func deriveAESKey(shared kyber.Point) ([]byte, error) {
	if shared == nil {
		return nil, errors.New("threshold: nil shared point")
	}
	raw, err := shared.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("threshold: marshal shared point: %w", err)
	}
	key, err := hkdf.Key(sha256.New, raw, nil, hkdfInfo, aesKeyLen)
	if err != nil {
		return nil, fmt.Errorf("threshold: hkdf: %w", err)
	}
	return key, nil
}

// splitParticipantKey splits a 32-byte key into two 16-byte chunks.
func splitParticipantKey(pub []byte) ([numChunks][]byte, error) {
	var chunks [numChunks][]byte
	if len(pub) != PublicKeyLen {
		return chunks, ErrInvalidPublicKey
	}
	for j := 0; j < numChunks; j++ {
		chunks[j] = pub[j*chunkLen : (j+1)*chunkLen]
	}
	return chunks, nil
}
