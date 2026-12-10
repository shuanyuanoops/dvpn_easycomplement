package threshold

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
	"go.dedis.ch/kyber/v4/share"
	"go.dedis.ch/kyber/v4/share/dkg/pedersen"
)

// DKGFile is the legacy all-shares serialization used by the in-process
// prototype before the AS split. matrixlab dkg no longer writes it: it writes a
// public-only file plus one file per AS. The type is kept so LoadDKG can still
// read old setup files and so public-only DKG files can be consumed by commands
// that only need the public key (matrixlab init).
type DKGFile struct {
	Threshold uint32     `json:"threshold"`
	Commits   [][]byte   `json:"commits"`
	Shares    []ShareRec `json:"shares,omitempty"`
}

type ShareRec struct {
	Index uint32 `json:"index"`
	V     []byte `json:"v"`
}

// Save writes every AS share. This is a legacy setup/test helper;
// cmd/matrixlab dkg now uses SavePublic + SaveShare instead. Deprecated: there
// is deliberately no caller on the publish path.
func (d *DKGResult) Save(path string) error {
	if d == nil {
		return errors.New("threshold: nil DKG result")
	}
	f := DKGFile{Threshold: d.Threshold}
	for _, p := range d.Commits {
		b, err := p.MarshalBinary()
		if err != nil {
			return err
		}
		f.Commits = append(f.Commits, b)
	}
	for _, s := range d.Shares {
		if s == nil || s.Share == nil {
			return errors.New("threshold: nil share")
		}
		v, err := s.Share.V.MarshalBinary()
		if err != nil {
			return err
		}
		f.Shares = append(f.Shares, ShareRec{Index: s.Share.I, V: v})
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

func LoadDKG(path string, suite *edwards25519.SuiteEd25519) (*DKGResult, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f DKGFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	if len(f.Commits) == 0 {
		return nil, errors.New("threshold: empty DKG file")
	}
	var commits []kyber.Point
	for _, raw := range f.Commits {
		p := suite.Point()
		if err := p.UnmarshalBinary(raw); err != nil {
			return nil, err
		}
		commits = append(commits, p)
	}
	d := &DKGResult{Threshold: f.Threshold, Commits: commits, PublicKey: commits[0]}
	for _, rec := range f.Shares {
		v := suite.Scalar()
		if err := v.UnmarshalBinary(rec.V); err != nil {
			return nil, err
		}
		d.Shares = append(d.Shares, &dkg.DistKeyShare{Commits: commits, Share: &share.PriShare{I: rec.Index, V: v}})
	}
	return d, nil
}

// SubmissionFile is one encrypted submission plus the functional client/relay
// bit. The bit is not an identity and does not reveal a participant label.
type SubmissionFile struct {
	Sub    *Submission `json:"sub"`
	Client bool        `json:"client"`
}

func (s *Submission) MarshalBinary() ([]byte, error) {
	if s == nil {
		return nil, errors.New("threshold: nil submission")
	}
	var err error
	var out struct {
		C1 [2][]byte `json:"c1"`
		C2 [2][]byte `json:"c2"`
	}
	for i := 0; i < 2; i++ {
		out.C1[i], err = s.Pairs[i].C1.MarshalBinary()
		if err != nil {
			return nil, err
		}
		out.C2[i], err = s.Pairs[i].C2.MarshalBinary()
		if err != nil {
			return nil, err
		}
	}
	return json.Marshal(out)
}

func UnmarshalSubmission(suite *edwards25519.SuiteEd25519, b []byte) (*Submission, error) {
	var in struct {
		C1 [2][]byte `json:"c1"`
		C2 [2][]byte `json:"c2"`
	}
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, err
	}
	sub := &Submission{}
	for i := 0; i < 2; i++ {
		c1 := suite.Point()
		c2 := suite.Point()
		if err := c1.UnmarshalBinary(in.C1[i]); err != nil {
			return nil, err
		}
		if err := c2.UnmarshalBinary(in.C2[i]); err != nil {
			return nil, err
		}
		sub.Pairs[i] = Pair{C1: c1, C2: c2}
	}
	return sub, nil
}

func (s *SubmissionFile) Marshal() ([]byte, error) {
	raw, err := s.Sub.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Sub    []byte `json:"sub"`
		Client bool   `json:"client"`
	}{Sub: raw, Client: s.Client})
}

func UnmarshalSubmissionFile(suite *edwards25519.SuiteEd25519, b []byte) (*SubmissionFile, error) {
	var in struct {
		Sub    []byte `json:"sub"`
		Client bool   `json:"client"`
	}
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, err
	}
	sub, err := UnmarshalSubmission(suite, in.Sub)
	if err != nil {
		return nil, fmt.Errorf("threshold: submission: %w", err)
	}
	return &SubmissionFile{Sub: sub, Client: in.Client}, nil
}
