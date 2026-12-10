package threshold

import (
	"encoding/json"
	"errors"
	"fmt"

	"go.dedis.ch/kyber/v4"
)

// Submission MarshalJSON exposes the same two-pair wire form used on the DHT
// ("c1"/"c2" arrays of base64-encoded points). It lets submissions travel in
// HTTP bodies and in the public publication evidence bundle without a second
// encoding scheme.
func (s *Submission) MarshalJSON() ([]byte, error) {
	return s.MarshalBinary()
}

func (s *Submission) UnmarshalJSON(b []byte) error {
	sub, err := UnmarshalSubmission(NewSuite(), b)
	if err != nil {
		return err
	}
	*s = *sub
	return nil
}

// dleqJSON is the wire form of one Chaum-Pedersen proof. It contains only
// public points and one scalar; no DKG private share is present.
type dleqJSON struct {
	A []byte `json:"a"`
	B []byte `json:"b"`
	Z []byte `json:"z"`
}

// MarshalJSON encodes A, B and z.
func (p *DLEQProof) MarshalJSON() ([]byte, error) {
	if err := p.validateShape(); err != nil {
		return nil, err
	}
	out := dleqJSON{}
	var err error
	if out.A, err = p.A.MarshalBinary(); err != nil {
		return nil, fmt.Errorf("threshold: marshal DLEQ A: %w", err)
	}
	if out.B, err = p.B.MarshalBinary(); err != nil {
		return nil, fmt.Errorf("threshold: marshal DLEQ B: %w", err)
	}
	if out.Z, err = p.Z.MarshalBinary(); err != nil {
		return nil, fmt.Errorf("threshold: marshal DLEQ z: %w", err)
	}
	return json.Marshal(out)
}

// UnmarshalJSON decodes A, B and z and rejects unknown fields.
func (p *DLEQProof) UnmarshalJSON(b []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return err
	}
	for key := range fields {
		if key != "a" && key != "b" && key != "z" {
			return fmt.Errorf("threshold: DLEQ proof has unexpected field %q", key)
		}
	}
	var in dleqJSON
	if err := json.Unmarshal(b, &in); err != nil {
		return err
	}
	suite := NewSuite()
	a, err := unmarshalPoint(suite, in.A)
	if err != nil {
		return fmt.Errorf("threshold: DLEQ A: %w", err)
	}
	bb, err := unmarshalPoint(suite, in.B)
	if err != nil {
		return fmt.Errorf("threshold: DLEQ B: %w", err)
	}
	if len(in.Z) != suite.Scalar().MarshalSize() {
		return fmt.Errorf("threshold: DLEQ z has %d bytes, want %d", len(in.Z), suite.Scalar().MarshalSize())
	}
	z := suite.Scalar().SetBytes(in.Z)
	*p = DLEQProof{A: a, B: bb, Z: z}
	return nil
}

// SubmissionShare MarshalJSON contains only the AS index, the public
// decryption points and the public DLEQ proofs. It has no private scalar and no
// field that could carry one.
func (s *SubmissionShare) MarshalJSON() ([]byte, error) {
	if s == nil {
		return nil, errors.New("threshold: nil submission share")
	}
	out := struct {
		Index uint32        `json:"index"`
		Parts [2][]byte     `json:"parts"`
		DLEQ  [2]*DLEQProof `json:"dleq"`
	}{Index: s.Index}
	for j := 0; j < numChunks; j++ {
		if s.Parts[j] == nil {
			return nil, fmt.Errorf("threshold: submission share part %d is nil", j)
		}
		b, err := s.Parts[j].MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("threshold: marshal submission share part %d: %w", j, err)
		}
		out.Parts[j] = b
		// Never serialize a share without its proof: the publication would be
		// unverifiable, and a combiner must fail closed on a missing DLEQ.
		if s.DLEQ[j] == nil {
			return nil, fmt.Errorf("threshold: submission share part %d has no DLEQ proof", j)
		}
		out.DLEQ[j] = s.DLEQ[j]
	}
	return json.Marshal(out)
}

func (s *SubmissionShare) UnmarshalJSON(b []byte) error {
	// Reject any field other than index/parts/dleq. In particular a malicious
	// AS cannot smuggle a private scalar into a response that a combiner
	// decodes.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return err
	}
	for key := range fields {
		if key != "index" && key != "parts" && key != "dleq" {
			return fmt.Errorf("threshold: submission share has unexpected field %q", key)
		}
	}
	var in struct {
		Index uint32            `json:"index"`
		Parts []json.RawMessage `json:"parts"`
		DLEQ  []json.RawMessage `json:"dleq"`
	}
	if err := json.Unmarshal(b, &in); err != nil {
		return err
	}
	if len(in.Parts) != numChunks {
		return fmt.Errorf("threshold: submission share has %d parts, want %d", len(in.Parts), numChunks)
	}
	if in.DLEQ != nil && len(in.DLEQ) != numChunks {
		return fmt.Errorf("threshold: submission share has %d DLEQ proofs, want %d", len(in.DLEQ), numChunks)
	}
	suite := NewSuite()
	share := &SubmissionShare{Index: in.Index}
	for j := 0; j < numChunks; j++ {
		var raw []byte
		if err := json.Unmarshal(in.Parts[j], &raw); err != nil {
			return fmt.Errorf("threshold: submission share part %d: %w", j, err)
		}
		if len(raw) == 0 {
			return fmt.Errorf("threshold: submission share part %d is missing", j)
		}
		p := suite.Point()
		if err := p.UnmarshalBinary(raw); err != nil {
			return fmt.Errorf("threshold: submission share part %d: %w", j, err)
		}
		share.Parts[j] = p
	}
	if in.DLEQ != nil {
		for j := 0; j < numChunks; j++ {
			var proof DLEQProof
			if err := json.Unmarshal(in.DLEQ[j], &proof); err != nil {
				return fmt.Errorf("threshold: submission share DLEQ %d: %w", j, err)
			}
			share.DLEQ[j] = &proof
		}
	}
	*s = *share
	return nil
}

type publicDKGJSON struct {
	Format    string           `json:"format"`
	Threshold uint32           `json:"threshold"`
	Commits   [][]byte         `json:"commits"`
	PublicKey []byte           `json:"public_key,omitempty"`
	Nodes     []publicNodeJSON `json:"nodes,omitempty"`
}

type publicNodeJSON struct {
	Index  uint32 `json:"index"`
	Public []byte `json:"public"`
}

// MarshalJSON writes a public-only DKG document: threshold, Feldman
// commitments, threshold public key, and public node keys.
func (p PublicDKG) MarshalJSON() ([]byte, error) {
	out := publicDKGJSON{Format: p.Format, Threshold: p.Threshold}
	if out.Format == "" {
		out.Format = PublicDKGFormat
	}
	commits, err := marshalPoints(p.Commits)
	if err != nil {
		return nil, err
	}
	out.Commits = commits
	if p.PublicKey != nil {
		b, err := p.PublicKey.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("threshold: marshal public key: %w", err)
		}
		out.PublicKey = b
	}
	for _, n := range p.Nodes {
		if n.Public == nil {
			return nil, fmt.Errorf("threshold: public node %d is nil", n.Index)
		}
		b, err := n.Public.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("threshold: marshal node %d: %w", n.Index, err)
		}
		out.Nodes = append(out.Nodes, publicNodeJSON{Index: n.Index, Public: b})
	}
	return json.Marshal(out)
}

// UnmarshalJSON accepts a public DKG document. A missing public_key is derived
// from commits[0]; a missing format is filled with PublicDKGFormat. Callers
// that load from disk should use LoadPublicDKG, which rejects private fields.
func (p *PublicDKG) UnmarshalJSON(b []byte) error {
	var in publicDKGJSON
	if err := json.Unmarshal(b, &in); err != nil {
		return err
	}
	suite := NewSuite()
	commits, err := unmarshalPoints(suite, in.Commits)
	if err != nil {
		return err
	}
	pub := kyber.Point(nil)
	if len(in.PublicKey) > 0 {
		pub, err = unmarshalPoint(suite, in.PublicKey)
		if err != nil {
			return fmt.Errorf("threshold: public key: %w", err)
		}
	} else if len(commits) > 0 {
		pub = commits[0]
	}
	nodes := make([]PublicNode, 0, len(in.Nodes))
	for _, n := range in.Nodes {
		np, err := unmarshalPoint(suite, n.Public)
		if err != nil {
			return fmt.Errorf("threshold: public node %d: %w", n.Index, err)
		}
		nodes = append(nodes, PublicNode{Index: n.Index, Public: np})
	}
	format := in.Format
	if format == "" {
		format = PublicDKGFormat
	}
	*p = PublicDKG{Format: format, Threshold: in.Threshold, Commits: commits, PublicKey: pub, Nodes: nodes}
	return nil
}
