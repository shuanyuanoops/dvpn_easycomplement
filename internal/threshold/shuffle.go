package threshold

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
	"go.dedis.ch/kyber/v4/proof"
	"go.dedis.ch/kyber/v4/shuffle"
)

const (
	// shuffleProtocol is the Fiat-Shamir protocol name bound into the proof.
	shuffleProtocol = "SequencesShuffle"

	// challengeDomain separates the sequence-shuffle challenge derivation.
	challengeDomain = "dvpn-sim/threshold/neff-sequence-challenge/v1"
)

// ShuffleResult is a shuffled batch together with its non-interactive Neff
// proof. Submissions are the re-randomized output sequences.
type ShuffleResult struct {
	// Submissions is the shuffled output, same length as the input batch.
	Submissions []*Submission

	// Proof is the Fiat-Shamir Neff sequence-shuffle proof.
	Proof []byte
}

// ShuffleSubmissions applies kyber's Neff sequence shuffle to a batch of
// encrypted submissions. The two chunk pairs of a submission are kept together
// (one common permutation for all rows), and each pair is re-randomized with a
// fresh ElGamal blinding factor.
//
// The challenge used to combine the rows into one ElGamal shuffle is derived
// deterministically from the threshold key plus all input and output points, so
// VerifyShuffle can recompute it without any secret. If stream is nil the
// suite's crypto/rand-backed stream is used.
func ShuffleSubmissions(suite *edwards25519.SuiteEd25519, thresholdKey kyber.Point, submissions []*Submission, stream cipher.Stream) (*ShuffleResult, error) {
	if suite == nil || thresholdKey == nil {
		return nil, errors.New("threshold: nil suite or threshold key")
	}
	if len(submissions) < 2 {
		return nil, fmt.Errorf("threshold: need at least 2 submissions to shuffle, got %d", len(submissions))
	}
	if stream == nil {
		stream = suite.RandomStream()
	}

	X, Y, err := submissionPoints(submissions)
	if err != nil {
		return nil, err
	}

	xBar, yBar, getProver := shuffle.SequencesShuffle(suite, nil, thresholdKey, X, Y, stream)
	e, err := sequenceChallenge(suite, thresholdKey, X, Y, xBar, yBar)
	if err != nil {
		return nil, err
	}
	prover, err := getProver(e)
	if err != nil {
		return nil, fmt.Errorf("threshold: build shuffle prover: %w", err)
	}
	prf, err := proof.HashProve(suite, shuffleProtocol, prover)
	if err != nil {
		return nil, fmt.Errorf("threshold: prove shuffle: %w", err)
	}

	out, err := submissionsFromPoints(xBar, yBar)
	if err != nil {
		return nil, err
	}
	return &ShuffleResult{Submissions: out, Proof: prf}, nil
}

// VerifyShuffle checks the Neff proof that result.Submissions is a
// re-randomization of a permutation of the input submissions. It returns an
// error if the proof does not verify, the dimensions differ, or any point is
// missing.
func VerifyShuffle(suite *edwards25519.SuiteEd25519, thresholdKey kyber.Point, inputs []*Submission, result *ShuffleResult) error {
	if suite == nil || thresholdKey == nil {
		return errors.New("threshold: nil suite or threshold key")
	}
	if result == nil || len(result.Proof) == 0 {
		return errors.New("threshold: missing shuffle proof")
	}
	if len(inputs) < 2 || len(result.Submissions) != len(inputs) {
		return fmt.Errorf("threshold: shuffle batch size mismatch: inputs=%d outputs=%d", len(inputs), len(result.Submissions))
	}

	X, Y, err := submissionPoints(inputs)
	if err != nil {
		return err
	}
	xBar, yBar, err := submissionPoints(result.Submissions)
	if err != nil {
		return err
	}

	e, err := sequenceChallenge(suite, thresholdKey, X, Y, xBar, yBar)
	if err != nil {
		return err
	}
	xUp, yUp, xDown, yDown := shuffle.GetSequenceVerifiable(suite, X, Y, xBar, yBar, e)
	verifier := shuffle.Verifier(suite, nil, thresholdKey, xUp, yUp, xDown, yDown)
	if err := proof.HashVerify(suite, shuffleProtocol, verifier, result.Proof); err != nil {
		return fmt.Errorf("threshold: shuffle proof verification failed: %w", err)
	}
	return nil
}

// submissionPoints converts submissions into kyber's [sequence][batch] layout:
// row j is chunk j across all submissions.
func submissionPoints(subs []*Submission) ([][]kyber.Point, [][]kyber.Point, error) {
	X := make([][]kyber.Point, numChunks)
	Y := make([][]kyber.Point, numChunks)
	for j := 0; j < numChunks; j++ {
		X[j] = make([]kyber.Point, len(subs))
		Y[j] = make([]kyber.Point, len(subs))
		for i, sub := range subs {
			if sub == nil || sub.Pairs[j].C1 == nil || sub.Pairs[j].C2 == nil {
				return nil, nil, fmt.Errorf("threshold: submission %d chunk %d is nil", i, j)
			}
			X[j][i] = sub.Pairs[j].C1
			Y[j][i] = sub.Pairs[j].C2
		}
	}
	return X, Y, nil
}

// submissionsFromPoints is the inverse of submissionPoints.
func submissionsFromPoints(X, Y [][]kyber.Point) ([]*Submission, error) {
	if len(X) != numChunks || len(Y) != numChunks || len(X[0]) != len(Y[0]) {
		return nil, errors.New("threshold: malformed shuffle output")
	}
	n := len(X[0])
	out := make([]*Submission, n)
	for i := 0; i < n; i++ {
		sub := &Submission{}
		for j := 0; j < numChunks; j++ {
			if X[j][i] == nil || Y[j][i] == nil {
				return nil, errors.New("threshold: nil shuffle output point")
			}
			sub.Pairs[j] = Pair{C1: X[j][i], C2: Y[j][i]}
		}
		out[i] = sub
	}
	return out, nil
}

// sequenceChallenge derives the row-weighting scalars e[j] for the sequence
// shuffle. The derivation binds the threshold key and every input/output point,
// which is what makes the non-interactive sequence proof sound: a prover cannot
// change the outputs (or the permutation) after seeing e.
func sequenceChallenge(suite *edwards25519.SuiteEd25519, thresholdKey kyber.Point, X, Y, xBar, yBar [][]kyber.Point) ([]kyber.Scalar, error) {
	if len(X) != numChunks || len(Y) != numChunks || len(xBar) != numChunks || len(yBar) != numChunks {
		return nil, errors.New("threshold: malformed shuffle dimensions")
	}
	if len(X[0]) != len(xBar[0]) {
		return nil, errors.New("threshold: input/output batch size mismatch")
	}

	h := suite.Hash()
	if _, err := io.WriteString(h, challengeDomain); err != nil {
		return nil, err
	}
	if err := writePoint(h, thresholdKey); err != nil {
		return nil, err
	}
	if err := binary.Write(h, binary.BigEndian, uint32(len(X))); err != nil {
		return nil, err
	}
	if err := binary.Write(h, binary.BigEndian, uint32(len(X[0]))); err != nil {
		return nil, err
	}
	for _, matrix := range [][][]kyber.Point{X, Y, xBar, yBar} {
		for j := range matrix {
			for i := range matrix[j] {
				if err := writePoint(h, matrix[j][i]); err != nil {
					return nil, err
				}
			}
		}
	}
	digest := h.Sum(nil)

	e := make([]kyber.Scalar, numChunks)
	for j := range e {
		hj := suite.Hash()
		if _, err := io.WriteString(hj, challengeDomain); err != nil {
			return nil, err
		}
		if _, err := hj.Write(digest); err != nil {
			return nil, err
		}
		if _, err := hj.Write([]byte{byte(j)}); err != nil {
			return nil, err
		}
		e[j] = suite.Scalar().SetBytes(hj.Sum(nil))
	}
	return e, nil
}

// writePoint writes a point's canonical encoding into h and rejects nil points.
func writePoint(h hash.Hash, p kyber.Point) error {
	if p == nil {
		return errors.New("threshold: nil point in shuffle transcript")
	}
	if _, err := p.MarshalTo(h); err != nil {
		return fmt.Errorf("threshold: hash point: %w", err)
	}
	return nil
}
