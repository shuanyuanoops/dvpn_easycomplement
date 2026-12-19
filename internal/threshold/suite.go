package threshold

import (
	"bytes"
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

// ValidatePrimeOrderPoint checks that p is a non-nil point in the prime-order-l
// subgroup of edwards25519 (rejecting both pure torsion points of order 2, 4, 8
// and mixed points P_l + T with non-trivial torsion T). When allowIdentity is
// false, the neutral element is also rejected.
func ValidatePrimeOrderPoint(suite *edwards25519.SuiteEd25519, p kyber.Point, allowIdentity bool) error {
	if suite == nil {
		return errors.New("threshold: nil suite")
	}
	if p == nil {
		return errors.New("threshold: nil curve point")
	}
	identity := suite.Point().Null()
	if !allowIdentity && p.Equal(identity) {
		return errors.New("threshold: curve point is the identity")
	}
	// Compute l*P = (l - 1)*P + P. Since -1 mod l = l - 1 in canonical scalar
	// form, kyber's scalar multiplication executes exact multiplication by l - 1.
	// Because l ≡ 5 (mod 8) is coprime to the cofactor 8, l*(P_l + T) == O iff
	// T == O, i.e. P lies strictly in the prime-order subgroup.
	minusOne := suite.Scalar().Neg(suite.Scalar().One())
	check := suite.Point().Add(suite.Point().Mul(minusOne, p), p)
	if !check.Equal(identity) {
		return errors.New("threshold: curve point is not in the prime-order subgroup")
	}
	return nil
}

// UnmarshalPrimeOrderPoint decodes a 32-byte canonical edwards25519 point and
// checks prime-order subgroup membership.
func UnmarshalPrimeOrderPoint(suite *edwards25519.SuiteEd25519, raw []byte, allowIdentity bool) (kyber.Point, error) {
	if suite == nil {
		return nil, errors.New("threshold: nil suite")
	}
	if len(raw) != PublicKeyLen {
		return nil, fmt.Errorf("threshold: curve point must be %d bytes, got %d", PublicKeyLen, len(raw))
	}
	p := suite.Point()
	if err := p.UnmarshalBinary(raw); err != nil {
		return nil, fmt.Errorf("threshold: invalid curve point: %w", err)
	}
	canon, err := p.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("threshold: marshal curve point: %w", err)
	}
	if !bytes.Equal(canon, raw) {
		return nil, errors.New("threshold: non-canonical curve point encoding")
	}
	if err := ValidatePrimeOrderPoint(suite, p, allowIdentity); err != nil {
		return nil, err
	}
	return p, nil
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
