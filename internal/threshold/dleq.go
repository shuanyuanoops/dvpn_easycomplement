package threshold

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
)

// The DLEQ challenge is domain-separated and bound to the AS index, the chunk
// number and the whole submission (both ElGamal pairs). A proof made for one
// submission, chunk or AS therefore cannot be replayed for another.
const (
	dleqChallengeDomain  = "dvpn-sim/threshold/dleq/challenge/v1"
	dleqSubmissionDomain = "dvpn-sim/threshold/dleq/submission/v1"
)

// DLEQProof is one Chaum-Pedersen proof for one chunk of a SubmissionShare.
//
// Statement: P_i = s_i*C1 and V_i = s_i*G, where G is the edwards25519 base
// point, C1 is the chunk ciphertext, V_i = PublicShare(commits, i) is the AS's
// Feldman public share, and s_i is the AS's private DKG share. The proof shows
// log_G(V_i) = log_{C1}(P_i) without revealing s_i.
//
// The prover samples a random a and sends
//
//	A = a*G, B = a*C1, z = a + e*s_i mod q
//
// for the Fiat-Shamir challenge e derived from the domain separator, AS index,
// chunk number, submission digest and the statement/commitment points. The
// verifier checks z*G == A + e*V_i and z*C1 == B + e*P_i.
type DLEQProof struct {
	// A is a*G.
	A kyber.Point

	// B is a*C1.
	B kyber.Point

	// Z is a + e*s_i mod q.
	Z kyber.Scalar
}

func (p *DLEQProof) validateShape() error {
	if p == nil {
		return errors.New("threshold: missing DLEQ proof")
	}
	if p.A == nil || p.B == nil || p.Z == nil {
		return errors.New("threshold: incomplete DLEQ proof")
	}
	return nil
}

// submissionDigest binds a DLEQ proof to the complete submission: both chunk
// ciphertext pairs, not just the chunk being proved.
func submissionDigest(sub *Submission) ([32]byte, error) {
	var out [32]byte
	if sub == nil {
		return out, ErrInvalidCiphertext
	}
	h := sha256.New()
	h.Write([]byte(dleqSubmissionDomain))
	for j := 0; j < numChunks; j++ {
		if err := hashPoint(h, sub.Pairs[j].C1); err != nil {
			return out, fmt.Errorf("threshold: submission chunk %d C1: %w", j, err)
		}
		if err := hashPoint(h, sub.Pairs[j].C2); err != nil {
			return out, fmt.Errorf("threshold: submission chunk %d C2: %w", j, err)
		}
	}
	copy(out[:], h.Sum(nil))
	return out, nil
}

// hashPoint writes a length-prefixed point encoding into a transcript.
func hashPoint(h hash.Hash, p kyber.Point) error {
	if p == nil {
		return errors.New("nil point")
	}
	raw, err := p.MarshalBinary()
	if err != nil {
		return err
	}
	writeUint32(h, uint32(len(raw)))
	_, _ = h.Write(raw)
	return nil
}

func writeUint32(h hash.Hash, v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	_, _ = h.Write(b[:])
}

// dleqChallenge computes the Fiat-Shamir challenge for one chunk. The domain
// separator plus index/chunk/submission binding prevents cross-statement,
// cross-submission and cross-AS replay.
func dleqChallenge(suite *edwards25519.SuiteEd25519, index uint32, chunk int, digest [32]byte, c1, pubShare, part, a, b kyber.Point) (kyber.Scalar, error) {
	if suite == nil {
		return nil, errors.New("threshold: nil suite")
	}
	h := sha256.New()
	_, _ = h.Write([]byte(dleqChallengeDomain))
	writeUint32(h, index)
	_, _ = h.Write([]byte{byte(chunk)})
	_, _ = h.Write(digest[:])
	for _, p := range []kyber.Point{c1, pubShare, part, a, b} {
		if err := hashPoint(h, p); err != nil {
			return nil, fmt.Errorf("threshold: DLEQ challenge: %w", err)
		}
	}
	return suite.Scalar().SetBytes(h.Sum(nil)), nil
}

// proveDLEQChunk creates the Chaum-Pedersen proof for one chunk. s is the AS
// private share; pubShare must equal s*G and part must equal s*C1.
func proveDLEQChunk(suite *edwards25519.SuiteEd25519, index uint32, chunk int, digest [32]byte, c1, pubShare, part kyber.Point, s kyber.Scalar) (*DLEQProof, error) {
	if suite == nil || s == nil {
		return nil, errors.New("threshold: invalid DLEQ prover input")
	}
	if c1 == nil || pubShare == nil || part == nil {
		return nil, ErrInvalidCiphertext
	}
	a := suite.Scalar().Pick(suite.RandomStream())
	A := suite.Point().Mul(a, nil)
	B := suite.Point().Mul(a, c1)
	e, err := dleqChallenge(suite, index, chunk, digest, c1, pubShare, part, A, B)
	if err != nil {
		return nil, err
	}
	z := suite.Scalar().Mul(e, s)
	z.Add(z, a)
	return &DLEQProof{A: A, B: B, Z: z}, nil
}

// VerifySubmissionShareDLEQ checks the Chaum-Pedersen proof for every chunk of
// one AS submission share. Verify it before combining any partial decryption:
// without it a malicious AS can choose P_i so that the Lagrange combination is
// an attacker-chosen point and therefore an attacker-chosen plaintext.
//
// pubShare is the Feldman public share for the AS index:
// PublicShare(commits, index) or share.NewPubPoly(...).Eval(index).V.
func VerifySubmissionShareDLEQ(suite *edwards25519.SuiteEd25519, sub *Submission, index uint32, pubShare kyber.Point, share *SubmissionShare) error {
	if suite == nil || sub == nil {
		return ErrInvalidCiphertext
	}
	if pubShare == nil {
		return errors.New("threshold: DLEQ verification needs the AS public share")
	}
	if share == nil {
		return errors.New("threshold: nil submission share")
	}
	if share.Index != index {
		return fmt.Errorf("threshold: DLEQ share index %d, want %d", share.Index, index)
	}
	digest, err := submissionDigest(sub)
	if err != nil {
		return err
	}
	if err := ValidatePrimeOrderPoint(suite, pubShare, false); err != nil {
		return fmt.Errorf("threshold: AS public share: %w", err)
	}
	for j := 0; j < numChunks; j++ {
		c1 := sub.Pairs[j].C1
		if c1 == nil {
			return fmt.Errorf("threshold: submission chunk %d has no C1", j)
		}
		// Reject identity and any non-prime-order torsion component on C1, C2,
		// part, A, B so a malicious AS or submitter cannot bypass DLEQ via
		// cofactor-8 points (e.g. adding an order-2 torsion point and grinding
		// an even Fiat-Shamir challenge e).
		if err := ValidatePrimeOrderPoint(suite, c1, false); err != nil {
			return fmt.Errorf("threshold: submission chunk %d C1: %w", j, err)
		}
		if err := ValidatePrimeOrderPoint(suite, sub.Pairs[j].C2, true); err != nil {
			return fmt.Errorf("threshold: submission chunk %d C2: %w", j, err)
		}
		part := share.Parts[j]
		if part == nil {
			return fmt.Errorf("threshold: submission share chunk %d has no part", j)
		}
		if err := ValidatePrimeOrderPoint(suite, part, false); err != nil {
			return fmt.Errorf("threshold: submission share chunk %d part: %w", j, err)
		}
		proof := share.DLEQ[j]
		if err := proof.validateShape(); err != nil {
			return fmt.Errorf("threshold: chunk %d: %w", j, err)
		}
		if err := ValidatePrimeOrderPoint(suite, proof.A, true); err != nil {
			return fmt.Errorf("threshold: chunk %d proof A: %w", j, err)
		}
		if err := ValidatePrimeOrderPoint(suite, proof.B, true); err != nil {
			return fmt.Errorf("threshold: chunk %d proof B: %w", j, err)
		}
		e, err := dleqChallenge(suite, index, j, digest, c1, pubShare, part, proof.A, proof.B)
		if err != nil {
			return err
		}
		// z*G == A + e*V_i
		left := suite.Point().Mul(proof.Z, nil)
		right := suite.Point().Add(proof.A, suite.Point().Mul(e, pubShare))
		if !left.Equal(right) {
			return fmt.Errorf("threshold: DLEQ verification failed for AS %d chunk %d (log_G V != log_C1 P)", index, j)
		}
		// z*C1 == B + e*P_i
		left = suite.Point().Mul(proof.Z, c1)
		right = suite.Point().Add(proof.B, suite.Point().Mul(e, part))
		if !left.Equal(right) {
			return fmt.Errorf("threshold: DLEQ verification failed for AS %d chunk %d (partial decryption mismatches C1)", index, j)
		}
	}
	return nil
}

// VerifyDLEQ is the method form of VerifySubmissionShareDLEQ.
func (s *SubmissionShare) VerifyDLEQ(suite *edwards25519.SuiteEd25519, sub *Submission, index uint32, pubShare kyber.Point) error {
	return VerifySubmissionShareDLEQ(suite, sub, index, pubShare, s)
}
