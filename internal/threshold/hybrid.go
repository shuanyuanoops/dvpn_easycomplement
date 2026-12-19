package threshold

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sort"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
	"go.dedis.ch/kyber/v4/share/dkg/pedersen"
)

// Ciphertext is a hybrid threshold-ElGamal ciphertext. Only C1, the GCM nonce
// and the AEAD payload are stored; the shared point r*Y must be recomputed by a
// threshold quorum and is deliberately absent from the wire format.
type Ciphertext struct {
	// C1 is r*G for the fresh encryption scalar r.
	C1 kyber.Point

	// Nonce is the AES-GCM nonce.
	Nonce []byte

	// Payload is AES-256-GCM(key = HKDF(r*Y), nonce = Nonce, plaintext, aad = C1).
	Payload []byte
}

// Encrypt encrypts msg (normally a 32-byte participant public key) under the
// public threshold key using hashed ElGamal as KEM and AES-256-GCM as DEM.
func Encrypt(suite *edwards25519.SuiteEd25519, thresholdKey kyber.Point, msg []byte) (*Ciphertext, error) {
	if suite == nil {
		return nil, errors.New("threshold: nil suite")
	}
	if err := ValidatePrimeOrderPoint(suite, thresholdKey, false); err != nil {
		return nil, fmt.Errorf("threshold: threshold public key: %w", err)
	}
	if len(msg) == 0 {
		return nil, errors.New("threshold: empty plaintext")
	}

	r := suite.Scalar().Pick(suite.RandomStream())
	c1 := suite.Point().Mul(r, nil)
	shared := suite.Point().Mul(r, thresholdKey)

	key, err := deriveAESKey(shared)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("threshold: aes: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("threshold: gcm: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("threshold: nonce: %w", err)
	}
	aad, err := c1.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("threshold: marshal C1: %w", err)
	}

	return &Ciphertext{
		C1:      c1,
		Nonce:   nonce,
		Payload: gcm.Seal(nil, nonce, msg, aad),
	}, nil
}

// DecryptShare is one AS's partial decryption: s_i*C1 for a ciphertext C1.
type DecryptShare struct {
	// Index is the AS index as assigned by the DKG.
	Index uint32

	// Point is s_i*C1.
	Point kyber.Point
}

// PartialDecrypt computes the AS's decryption share s_i*C1. One share alone is
// not the ElGamal shared point r*Y and cannot open the ciphertext.
func PartialDecrypt(suite *edwards25519.SuiteEd25519, keyShare *dkg.DistKeyShare, ct *Ciphertext) (*DecryptShare, error) {
	if suite == nil || keyShare == nil || keyShare.Share == nil || keyShare.Share.V == nil {
		return nil, errors.New("threshold: invalid key share")
	}
	if ct == nil || ct.C1 == nil {
		return nil, ErrInvalidCiphertext
	}
	if err := ValidatePrimeOrderPoint(suite, ct.C1, false); err != nil {
		return nil, fmt.Errorf("%w: C1: %v", ErrInvalidCiphertext, err)
	}
	return &DecryptShare{
		Index: keyShare.Share.I,
		Point: suite.Point().Mul(keyShare.Share.V, ct.C1),
	}, nil
}

// CombinePartialDecryptions Lagrange-combines t (or more) distinct partial
// decryptions into s*C1 = r*Y. Shares are interpolated at x = index+1, matching
// kyber's share.PriShare indexing convention (DKG node index i is evaluated at
// x = i+1).
func CombinePartialDecryptions(suite *edwards25519.SuiteEd25519, shares []*DecryptShare, threshold int) (kyber.Point, error) {
	if suite == nil {
		return nil, errors.New("threshold: nil suite")
	}
	if threshold < 1 {
		return nil, fmt.Errorf("threshold: invalid threshold %d", threshold)
	}
	if len(shares) < threshold {
		return nil, fmt.Errorf("%w: have %d, need %d", ErrNotEnoughShares, len(shares), threshold)
	}

	// Deduplicate and sort by index so the interpolation order is public and
	// deterministic. More than t shares is fine; we use the first t.
	byIndex := make(map[uint32]*DecryptShare, len(shares))
	for _, s := range shares {
		if s == nil || s.Point == nil {
			return nil, errors.New("threshold: nil decryption share")
		}
		if err := ValidatePrimeOrderPoint(suite, s.Point, true); err != nil {
			return nil, fmt.Errorf("threshold: decryption share %d: %w", s.Index, err)
		}
		if _, ok := byIndex[s.Index]; ok {
			return nil, fmt.Errorf("%w: index %d", ErrDuplicateShare, s.Index)
		}
		byIndex[s.Index] = s
	}
	indices := make([]uint32, 0, len(byIndex))
	for idx := range byIndex {
		indices = append(indices, idx)
	}
	sort.Slice(indices, func(i, j int) bool { return indices[i] < indices[j] })
	if len(indices) < threshold {
		return nil, fmt.Errorf("%w: have %d distinct, need %d", ErrNotEnoughShares, len(indices), threshold)
	}
	indices = indices[:threshold]

	// lambda_i = prod_{j != i} x_j / (x_j - x_i), the Lagrange basis at 0.
	xs := make([]kyber.Scalar, len(indices))
	for i, idx := range indices {
		xs[i] = suite.Scalar().SetInt64(int64(idx) + 1)
	}
	combined := suite.Point().Null()
	for i, idx := range indices {
		num := suite.Scalar().One()
		den := suite.Scalar().One()
		for j := range indices {
			if i == j {
				continue
			}
			num.Mul(num, xs[j])
			diff := suite.Scalar().Sub(xs[j], xs[i])
			den.Mul(den, diff)
		}
		lambda := suite.Scalar().Div(num, den)
		term := suite.Point().Mul(lambda, byIndex[idx].Point)
		combined = combined.Add(combined, term)
	}
	return combined, nil
}

// OpenCiphertext derives the AES key from a recovered shared point and
// authenticates/decrypts the payload. It returns ErrDecrypt if the point is
// wrong or the ciphertext was tampered with.
func OpenCiphertext(suite *edwards25519.SuiteEd25519, ct *Ciphertext, shared kyber.Point) ([]byte, error) {
	if suite == nil || ct == nil || ct.C1 == nil || shared == nil {
		return nil, ErrInvalidCiphertext
	}
	if len(ct.Nonce) != gcmNonceLen || len(ct.Payload) < 16 {
		return nil, ErrInvalidCiphertext
	}
	key, err := deriveAESKey(shared)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("threshold: aes: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("threshold: gcm: %w", err)
	}
	aad, err := ct.C1.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("threshold: marshal C1: %w", err)
	}
	out, err := gcm.Open(nil, ct.Nonce, ct.Payload, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDecrypt, err)
	}
	return out, nil
}

// CombineDecrypt Lagrange-combines the partial decryptions and opens the hybrid
// ciphertext. At least threshold distinct AS shares are required.
func CombineDecrypt(suite *edwards25519.SuiteEd25519, ct *Ciphertext, shares []*DecryptShare, threshold int) ([]byte, error) {
	shared, err := CombinePartialDecryptions(suite, shares, threshold)
	if err != nil {
		return nil, err
	}
	return OpenCiphertext(suite, ct, shared)
}

// MarshalBinary encodes C1 || nonce || payload.
func (c *Ciphertext) MarshalBinary() ([]byte, error) {
	if c == nil || c.C1 == nil {
		return nil, ErrInvalidCiphertext
	}
	if len(c.Nonce) != gcmNonceLen || len(c.Payload) < 16 {
		return nil, ErrInvalidCiphertext
	}
	c1, err := c.C1.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("threshold: marshal C1: %w", err)
	}
	out := make([]byte, 0, len(c1)+len(c.Nonce)+len(c.Payload))
	out = append(out, c1...)
	out = append(out, c.Nonce...)
	out = append(out, c.Payload...)
	return out, nil
}

// UnmarshalCiphertext parses the C1 || nonce || payload format produced by
// Ciphertext.MarshalBinary.
func UnmarshalCiphertext(suite *edwards25519.SuiteEd25519, data []byte) (*Ciphertext, error) {
	if suite == nil {
		return nil, errors.New("threshold: nil suite")
	}
	pointLen := suite.Point().MarshalSize()
	if len(data) < pointLen+gcmNonceLen+16 {
		return nil, ErrInvalidCiphertext
	}
	c1 := suite.Point()
	if err := c1.UnmarshalBinary(data[:pointLen]); err != nil {
		return nil, fmt.Errorf("%w: bad C1: %v", ErrInvalidCiphertext, err)
	}
	return &Ciphertext{
		C1:      c1,
		Nonce:   append([]byte(nil), data[pointLen:pointLen+gcmNonceLen]...),
		Payload: append([]byte(nil), data[pointLen+gcmNonceLen:]...),
	}, nil
}
