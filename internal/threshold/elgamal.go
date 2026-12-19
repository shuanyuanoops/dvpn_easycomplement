package threshold

import (
	"errors"
	"fmt"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
	"go.dedis.ch/kyber/v4/share/dkg/pedersen"
)

// Pair is one ElGamal ciphertext pair:
//
//	C1 = r*G
//	C2 = M + r*Y
//
// where M is a 16-byte chunk embedded in an edwards25519 point.
type Pair struct {
	C1 kyber.Point
	C2 kyber.Point
}

// Submission is the shuffleable encrypted form of one 32-byte participant
// public key: two ElGamal pairs, one per 16-byte chunk. The two pairs must be
// shuffled together as one sequence so an adversary cannot mix chunks from
// different submitters.
type Submission struct {
	Pairs [numChunks]Pair
}

// EncryptSubmission encrypts a 32-byte participant public key as two ElGamal
// pairs under the threshold public key Y. Each chunk is embedded in a fresh
// point M_j; the ciphertext is (r_j*G, M_j + r_j*Y).
func EncryptSubmission(suite *edwards25519.SuiteEd25519, thresholdKey kyber.Point, participantKey []byte) (*Submission, error) {
	if suite == nil {
		return nil, errors.New("threshold: nil suite")
	}
	if err := ValidatePrimeOrderPoint(suite, thresholdKey, false); err != nil {
		return nil, fmt.Errorf("threshold: threshold public key: %w", err)
	}
	chunks, err := splitParticipantKey(participantKey)
	if err != nil {
		return nil, err
	}

	var sub Submission
	for j := 0; j < numChunks; j++ {
		r := suite.Scalar().Pick(suite.RandomStream())
		m := suite.Point().Embed(chunks[j], suite.RandomStream())
		c1 := suite.Point().Mul(r, nil)
		c2 := suite.Point().Mul(r, thresholdKey)
		c2 = c2.Add(c2, m)
		sub.Pairs[j] = Pair{C1: c1, C2: c2}
	}
	return &sub, nil
}

// SubmissionShare is one AS's partial decryption of both pairs of a submission,
// together with one Chaum-Pedersen DLEQ proof per chunk.
type SubmissionShare struct {
	// Index is the AS index as assigned by the DKG.
	Index uint32

	// Parts[j] is s_i*C1_j.
	Parts [numChunks]kyber.Point

	// DLEQ[j] proves log_G(V_i) = log_{C1_j}(Parts[j]), where V_i is this AS's
	// Feldman public share. A combiner MUST verify every proof before using
	// Parts; see VerifySubmissionShareDLEQ.
	DLEQ [numChunks]*DLEQProof
}

// PartialDecryptSubmission computes s_i*C1_j and a DLEQ proof for both chunk
// pairs. The proof statement uses the AS public share derived from the DKG
// Feldman commitments in keyShare.Commits, so any verifier holding the public
// DKG can check it without ever seeing s_i.
func PartialDecryptSubmission(suite *edwards25519.SuiteEd25519, keyShare *dkg.DistKeyShare, sub *Submission) (*SubmissionShare, error) {
	if suite == nil || keyShare == nil || keyShare.Share == nil || keyShare.Share.V == nil {
		return nil, errors.New("threshold: invalid key share")
	}
	if len(keyShare.Commits) == 0 {
		return nil, errors.New("threshold: key share has no Feldman commitments")
	}
	if sub == nil {
		return nil, ErrInvalidCiphertext
	}
	digest, err := submissionDigest(sub)
	if err != nil {
		return nil, err
	}
	index := keyShare.Share.I
	// V_i is the Feldman public share g^{f(i+1)}, equivalent to
	// share.NewPubPoly(suite, base, commits).Eval(index).V.
	pubShare, err := PublicShare(suite, keyShare.Commits, index)
	if err != nil {
		return nil, err
	}
	share := &SubmissionShare{Index: index}
	for j := 0; j < numChunks; j++ {
		if sub.Pairs[j].C1 == nil || sub.Pairs[j].C2 == nil {
			return nil, ErrInvalidCiphertext
		}
		// Reject identity or non-prime-order points before multiplying by s_i,
		// preventing small-subgroup leakage of s_i mod 8.
		if err := ValidatePrimeOrderPoint(suite, sub.Pairs[j].C1, false); err != nil {
			return nil, fmt.Errorf("%w: chunk %d C1: %v", ErrInvalidCiphertext, j, err)
		}
		if err := ValidatePrimeOrderPoint(suite, sub.Pairs[j].C2, true); err != nil {
			return nil, fmt.Errorf("%w: chunk %d C2: %v", ErrInvalidCiphertext, j, err)
		}
		share.Parts[j] = suite.Point().Mul(keyShare.Share.V, sub.Pairs[j].C1)
		proof, err := proveDLEQChunk(suite, index, j, digest, sub.Pairs[j].C1, pubShare, share.Parts[j], keyShare.Share.V)
		if err != nil {
			return nil, fmt.Errorf("threshold: DLEQ for AS %d chunk %d: %w", index, j, err)
		}
		share.DLEQ[j] = proof
	}
	return share, nil
}

// CombineSubmissionShares Lagrange-combines the partial decryptions of both
// chunk pairs, subtracts the shared point from C2_j and recovers the embedded
// 32-byte participant public key. At least threshold distinct shares are needed.
func CombineSubmissionShares(suite *edwards25519.SuiteEd25519, sub *Submission, shares []*SubmissionShare, threshold int) ([]byte, error) {
	if suite == nil || sub == nil {
		return nil, ErrInvalidCiphertext
	}
	if len(shares) < threshold {
		return nil, fmt.Errorf("%w: have %d, need %d", ErrNotEnoughShares, len(shares), threshold)
	}

	// Convert per-chunk shares into the generic DecryptShare form so the
	// Lagrange interpolation lives in one place.
	out := make([]byte, 0, PublicKeyLen)
	for j := 0; j < numChunks; j++ {
		partials := make([]*DecryptShare, len(shares))
		for i, s := range shares {
			if s == nil || s.Parts[j] == nil {
				return nil, errors.New("threshold: nil submission share")
			}
			partials[i] = &DecryptShare{Index: s.Index, Point: s.Parts[j]}
		}
		shared, err := CombinePartialDecryptions(suite, partials, threshold)
		if err != nil {
			return nil, err
		}
		if sub.Pairs[j].C2 == nil {
			return nil, ErrInvalidCiphertext
		}
		m := suite.Point().Sub(sub.Pairs[j].C2, shared)
		chunk, err := m.Data()
		if err != nil {
			return nil, fmt.Errorf("%w: chunk %d: %v", ErrDecrypt, j, err)
		}
		if len(chunk) != chunkLen {
			return nil, fmt.Errorf("%w: chunk %d has %d bytes", ErrDecrypt, j, len(chunk))
		}
		out = append(out, chunk...)
	}
	return out, nil
}
