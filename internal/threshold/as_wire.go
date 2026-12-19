package threshold

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
)

// MaxPartialRequestSubmissions bounds one HTTP request to an AS. It keeps a
// single request small and prevents an unauthenticated caller from forcing an
// unbounded amount of scalar multiplication.
const MaxPartialRequestSubmissions = 256

// PartialRequest is the body of POST /partial on cmd/asnode. It accepts either
//
//	{"submissions":[<submission>, ...], "dkg_hash":"...", "inputs":[...], "shuffle_proof":"..."}
//
// or a bare submission object, or a bare JSON array of submissions.
// DKGHash, Inputs, and ShuffleProof are optional wire fields that let an AS
// bind requests to its DKG and verify a Neff shuffle proof before performing
// threshold partial decryption.
type PartialRequest struct {
	Submissions  []*Submission
	DKGHash      string
	Inputs       []*Submission
	ShuffleProof []byte
}

func (r *PartialRequest) MarshalJSON() ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("threshold: nil partial request")
	}
	return json.Marshal(struct {
		Submissions  []*Submission `json:"submissions"`
		DKGHash      string        `json:"dkg_hash,omitempty"`
		Inputs       []*Submission `json:"inputs,omitempty"`
		ShuffleProof []byte        `json:"shuffle_proof,omitempty"`
	}{
		Submissions:  r.Submissions,
		DKGHash:      r.DKGHash,
		Inputs:       r.Inputs,
		ShuffleProof: r.ShuffleProof,
	})
}

// UnmarshalPartialRequest accepts the three request shapes above and enforces
// a non-empty batch with at most MaxPartialRequestSubmissions entries.
func UnmarshalPartialRequest(suite *edwards25519.SuiteEd25519, b []byte) (*PartialRequest, error) {
	if suite == nil {
		return nil, fmt.Errorf("threshold: nil suite")
	}
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return nil, fmt.Errorf("threshold: empty partial request")
	}
	var raw []json.RawMessage
	var rawInputs []json.RawMessage
	var dkgHash string
	var shuffleProof []byte
	if b[0] == '[' {
		if err := json.Unmarshal(b, &raw); err != nil {
			return nil, fmt.Errorf("threshold: partial request array: %w", err)
		}
	} else {
		var envelope struct {
			Submissions  []json.RawMessage `json:"submissions"`
			DKGHash      string            `json:"dkg_hash"`
			Inputs       []json.RawMessage `json:"inputs"`
			ShuffleProof []byte            `json:"shuffle_proof"`
		}
		if err := json.Unmarshal(b, &envelope); err != nil {
			return nil, fmt.Errorf("threshold: partial request: %w", err)
		}
		if envelope.Submissions != nil {
			raw = envelope.Submissions
			rawInputs = envelope.Inputs
			dkgHash = strings.TrimSpace(envelope.DKGHash)
			shuffleProof = envelope.ShuffleProof
		} else {
			raw = []json.RawMessage{append([]byte(nil), b...)}
		}
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("threshold: partial request has no submissions")
	}
	if len(raw) > MaxPartialRequestSubmissions {
		return nil, fmt.Errorf("threshold: partial request has %d submissions, max %d", len(raw), MaxPartialRequestSubmissions)
	}
	req := &PartialRequest{
		Submissions:  make([]*Submission, 0, len(raw)),
		DKGHash:      dkgHash,
		ShuffleProof: shuffleProof,
	}
	for i, rb := range raw {
		sub, err := UnmarshalSubmission(suite, rb)
		if err != nil {
			return nil, fmt.Errorf("threshold: partial request submission %d: %w", i, err)
		}
		req.Submissions = append(req.Submissions, sub)
	}
	if len(rawInputs) > 0 {
		if len(rawInputs) > MaxPartialRequestSubmissions {
			return nil, fmt.Errorf("threshold: partial request has %d inputs, max %d", len(rawInputs), MaxPartialRequestSubmissions)
		}
		req.Inputs = make([]*Submission, 0, len(rawInputs))
		for i, rb := range rawInputs {
			sub, err := UnmarshalSubmission(suite, rb)
			if err != nil {
				return nil, fmt.Errorf("threshold: partial request input %d: %w", i, err)
			}
			req.Inputs = append(req.Inputs, sub)
		}
	}
	return req, nil
}

// PartialResponse is one AS's response to POST /partial. It carries that AS's
// index and one public SubmissionShare per requested submission: parts are
// s_i*C1_j points and every share carries a DLEQ proof. No private scalar is
// present.
type PartialResponse struct {
	Index     uint32             `json:"index"`
	Threshold uint32             `json:"threshold"`
	Shares    []*SubmissionShare `json:"shares"`
}

// Validate checks that the response is well-formed for want submissions, that
// every share is tagged with the responding AS's index, and that every chunk
// carries a structurally complete DLEQ proof. Cryptographic DLEQ verification
// is separate (VerifySubmissionShareDLEQ) and must also pass before combining.
func (r *PartialResponse) Validate(want int) error {
	if r == nil {
		return fmt.Errorf("threshold: nil partial response")
	}
	if r.Threshold < 1 {
		return fmt.Errorf("threshold: partial response has invalid threshold %d", r.Threshold)
	}
	if len(r.Shares) != want {
		return fmt.Errorf("threshold: partial response has %d shares, want %d", len(r.Shares), want)
	}
	for i, s := range r.Shares {
		if s == nil {
			return fmt.Errorf("threshold: partial response share %d is nil", i)
		}
		if s.Index != r.Index {
			return fmt.Errorf("threshold: partial response share %d has index %d, want %d", i, s.Index, r.Index)
		}
		for j := 0; j < numChunks; j++ {
			if s.Parts[j] == nil {
				return fmt.Errorf("threshold: partial response share %d part %d is nil", i, j)
			}
			if err := s.DLEQ[j].validateShape(); err != nil {
				return fmt.Errorf("threshold: partial response share %d part %d: %w", i, j, err)
			}
		}
	}
	return nil
}

// ASPublicInfo is the public-only body of GET /pub on cmd/asnode. It lets a
// publisher bind the AS's index and Feldman commitments to the public DKG
// (dkg_hash) before requesting or accepting any partial decryption.
type ASPublicInfo struct {
	Index       uint32   `json:"index"`
	Threshold   uint32   `json:"threshold"`
	DKGHash     string   `json:"dkg_hash"`
	PublicKey   []byte   `json:"public_key"`
	PublicShare []byte   `json:"public_share"`
	Commits     [][]byte `json:"commits"`
}

// PublicInfo returns the public-only /pub view of this AS share.
func (a *ASShare) PublicInfo() (*ASPublicInfo, error) {
	if a == nil {
		return nil, fmt.Errorf("threshold: nil AS share")
	}
	if a.DKGHash == "" {
		return nil, fmt.Errorf("threshold: AS %d share has no dkg_hash binding", a.Index)
	}
	pubShare, err := a.PublicShare()
	if err != nil {
		return nil, err
	}
	pubKey, err := a.PublicKey.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("threshold: marshal public key: %w", err)
	}
	pubShareRaw, err := pubShare.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("threshold: marshal public share: %w", err)
	}
	commits, err := marshalPoints(a.Commits)
	if err != nil {
		return nil, err
	}
	return &ASPublicInfo{
		Index:       a.Index,
		Threshold:   a.Threshold,
		DKGHash:     a.DKGHash,
		PublicKey:   pubKey,
		PublicShare: pubShareRaw,
		Commits:     commits,
	}, nil
}

// VerifyForDKG checks a /pub response against the public DKG the publisher
// loaded:
//
//   - dkg_hash must be the canonical hash of that DKG (so the AS cannot point
//     at a different DKG);
//   - the reported commits must equal the DKG's commitments;
//   - the index must be an actual node of the DKG;
//   - public_share must equal PublicShare(commits, index) and public_key must
//     equal the DKG public key.
//
// It returns the verified Feldman public share for the DLEQ checks.
func (i *ASPublicInfo) VerifyForDKG(suite *edwards25519.SuiteEd25519, dkg *PublicDKG) (kyber.Point, error) {
	if suite == nil {
		return nil, fmt.Errorf("threshold: nil suite")
	}
	if i == nil {
		return nil, fmt.Errorf("threshold: nil AS public info")
	}
	if dkg == nil {
		return nil, fmt.Errorf("threshold: nil public DKG")
	}
	if err := dkg.Validate(); err != nil {
		return nil, fmt.Errorf("public DKG: %w", err)
	}
	if i.DKGHash == "" {
		return nil, fmt.Errorf("threshold: AS %d /pub has no dkg_hash", i.Index)
	}
	wantHash, err := dkg.HashHex()
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(i.DKGHash, wantHash) {
		return nil, fmt.Errorf("threshold: AS %d /pub belongs to a different DKG", i.Index)
	}
	if !dkg.HasNode(i.Index) {
		return nil, fmt.Errorf("threshold: AS /pub index %d is not a node of the public DKG", i.Index)
	}
	if i.Threshold != dkg.Threshold {
		return nil, fmt.Errorf("threshold: AS %d /pub threshold %d, DKG threshold %d", i.Index, i.Threshold, dkg.Threshold)
	}
	commits, err := unmarshalPoints(suite, i.Commits)
	if err != nil {
		return nil, fmt.Errorf("threshold: AS %d /pub commits: %w", i.Index, err)
	}
	if !pointsEqual(commits, dkg.Commits) {
		return nil, fmt.Errorf("threshold: AS %d /pub commitments differ from the public DKG", i.Index)
	}
	pub, err := unmarshalPoint(suite, i.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("threshold: AS %d /pub public key: %w", i.Index, err)
	}
	if !pub.Equal(dkg.PublicKey) {
		return nil, fmt.Errorf("threshold: AS %d /pub public key differs from the public DKG", i.Index)
	}
	pubShare, err := unmarshalPoint(suite, i.PublicShare)
	if err != nil {
		return nil, fmt.Errorf("threshold: AS %d /pub public share: %w", i.Index, err)
	}
	want, err := PublicShare(suite, dkg.Commits, i.Index)
	if err != nil {
		return nil, err
	}
	if !pubShare.Equal(want) {
		return nil, fmt.Errorf("threshold: AS %d /pub public_share != PublicShare(commits,%d)", i.Index, i.Index)
	}
	return want, nil
}
