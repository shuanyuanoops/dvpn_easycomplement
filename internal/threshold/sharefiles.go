package threshold

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
	"go.dedis.ch/kyber/v4/share"
	"go.dedis.ch/kyber/v4/share/dkg/pedersen"
)

const (
	// PublicDKGFormat identifies a public-only DKG file. Such a file carries
	// the threshold, the Feldman commitments/public key and the public node
	// keys; it never carries a private share.
	PublicDKGFormat = "dvpn-sim/dkg-public/v1"

	// ASShareFormat identifies one assignment server's private share file.
	// The file contains exactly one AS's index and scalar share, the public
	// commitments/public key needed to use it, and the canonical dkg_hash of
	// the public DKG it belongs to.
	ASShareFormat = "dvpn-sim/as-share/v1"

	// PublicationFormat identifies the public evidence bundle written by
	// matrixlab publish and consumed by cmd/verifier.
	PublicationFormat = "dvpn-sim/scheme-c-publication/v1"
)

// PublicNode is the public identity of one assignment server. It is public
// setup metadata from the DKG's long-term node list, not a private share.
type PublicNode struct {
	Index  uint32
	Public kyber.Point
}

// PublicDKG is the public part of a completed DKG. It is safe to publish and
// is the only DKG artifact matrixlab publish accepts.
type PublicDKG struct {
	Format    string
	Threshold uint32
	Commits   []kyber.Point
	PublicKey kyber.Point
	Nodes     []PublicNode
}

// PublicView returns the public-only projection of a DKG result. The private
// shares remain in the DKGResult and are deliberately not part of the result.
func (d *DKGResult) PublicView() *PublicDKG {
	if d == nil {
		return nil
	}
	nodes := make([]PublicNode, 0, len(d.Nodes))
	for _, n := range d.Nodes {
		nodes = append(nodes, PublicNode{Index: n.Index, Public: n.Public})
	}
	return &PublicDKG{
		Format:    PublicDKGFormat,
		Threshold: d.Threshold,
		Commits:   append([]kyber.Point(nil), d.Commits...),
		PublicKey: d.PublicKey,
		Nodes:     nodes,
	}
}

// Validate checks that the public DKG is exactly the Scheme C 2-of-3 setup:
// threshold 2, exactly 2 Feldman commitments, a non-identity public key equal
// to Commits[0], and exactly 3 unique public node entries. It rejects 1-of-1,
// 2-of-2 and 2-of-5 configurations and any empty node list.
func (p *PublicDKG) Validate() error {
	if p == nil {
		return errors.New("threshold: nil public DKG")
	}
	if p.Format != "" && p.Format != PublicDKGFormat {
		return fmt.Errorf("threshold: unsupported DKG format %q", p.Format)
	}
	if p.Threshold != DefaultThreshold {
		return fmt.Errorf("threshold: public DKG threshold is %d, want exactly %d (2-of-3)", p.Threshold, DefaultThreshold)
	}
	if len(p.Commits) == 0 {
		return errors.New("threshold: public DKG has no commitments")
	}
	if uint32(len(p.Commits)) != p.Threshold {
		return fmt.Errorf("threshold: public DKG has %d commitments, want threshold %d", len(p.Commits), p.Threshold)
	}
	suite := NewSuite()
	identity := suite.Point().Null()
	for i, c := range p.Commits {
		if c == nil {
			return fmt.Errorf("threshold: commitment %d is nil", i)
		}
		if c.Equal(identity) {
			return fmt.Errorf("threshold: commitment %d is the identity", i)
		}
	}
	if p.PublicKey == nil {
		return errors.New("threshold: public DKG has no public key")
	}
	if p.PublicKey.Equal(identity) {
		return errors.New("threshold: public DKG public key is the identity")
	}
	if !p.PublicKey.Equal(p.Commits[0]) {
		return errors.New("threshold: public DKG public key != commits[0]")
	}
	if len(p.Nodes) != NumNodes {
		return fmt.Errorf("threshold: public DKG has %d nodes, want exactly %d", len(p.Nodes), NumNodes)
	}
	seen := make(map[uint32]bool, len(p.Nodes))
	for _, n := range p.Nodes {
		if n.Public == nil {
			return fmt.Errorf("threshold: public node %d is nil", n.Index)
		}
		if n.Public.Equal(identity) {
			return fmt.Errorf("threshold: public node %d is the identity", n.Index)
		}
		if seen[n.Index] {
			return fmt.Errorf("threshold: duplicate public node index %d", n.Index)
		}
		seen[n.Index] = true
	}
	return nil
}

// PublicShare returns the Feldman public share g^{f(index+1)} = prod
// Commits[k] * (index+1)^k for one AS. It is computed from public commitments
// only; no private scalar is involved.
func PublicShare(suite *edwards25519.SuiteEd25519, commits []kyber.Point, index uint32) (kyber.Point, error) {
	if suite == nil {
		return nil, errors.New("threshold: nil suite")
	}
	if len(commits) == 0 {
		return nil, errors.New("threshold: no commitments")
	}
	x := suite.Scalar().SetInt64(int64(index) + 1)
	pow := suite.Scalar().One()
	out := suite.Point().Null()
	for i, c := range commits {
		if c == nil {
			return nil, fmt.Errorf("threshold: commitment %d is nil", i)
		}
		out.Add(out, suite.Point().Mul(pow, c))
		pow.Mul(pow, x)
	}
	return out, nil
}

// CheckShare verifies that private scalar v is exactly the share committed to
// for the given AS index: v*G == PublicShare(commits, index). This is the
// Feldman check an AS can run after loading its own share file.
func CheckShare(suite *edwards25519.SuiteEd25519, commits []kyber.Point, index uint32, v kyber.Scalar) error {
	if suite == nil || v == nil {
		return errors.New("threshold: invalid share")
	}
	want, err := PublicShare(suite, commits, index)
	if err != nil {
		return err
	}
	got := suite.Point().Mul(v, nil)
	if !got.Equal(want) {
		return fmt.Errorf("threshold: share for AS %d does not match the public commitments", index)
	}
	return nil
}

// ASShare is one assignment server's private key share plus the public DKG
// data needed to use it. It is the only private DKG artifact cmd/asnode loads.
// DKGHash binds the file to one canonical public DKG; cmd/asnode must load the
// public DKG from -dkg and call VerifyForDKG before serving any partial.
type ASShare struct {
	Index     uint32
	Threshold uint32
	NumNodes  uint32
	DKGHash   string
	PublicKey kyber.Point
	Commits   []kyber.Point
	Share     *dkg.DistKeyShare
}

// PublicShare returns this AS's public share derived from the commitments.
func (a *ASShare) PublicShare() (kyber.Point, error) {
	if a == nil {
		return nil, errors.New("threshold: nil AS share")
	}
	return PublicShare(NewSuite(), a.Commits, a.Index)
}

// shareFileJSON is the on-disk representation of one AS share. It deliberately
// has a single scalar field and no array of shares.
type shareFileJSON struct {
	Format    string   `json:"format"`
	Index     uint32   `json:"index"`
	Threshold uint32   `json:"threshold"`
	NumNodes  uint32   `json:"num_nodes"`
	DKGHash   string   `json:"dkg_hash"`
	PublicKey []byte   `json:"public_key"`
	Commits   [][]byte `json:"commits"`
	Share     []byte   `json:"share"`
}

// SavePublic writes only the public DKG projection. The output contains no
// private share and is mode 0644 because it is public setup data.
func (d *DKGResult) SavePublic(path string) error {
	p := d.PublicView()
	if p == nil {
		return errors.New("threshold: nil DKG result")
	}
	if err := p.Validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// SaveShare writes exactly one AS's private share (index/share) bound to the
// canonical public DKG (dkg_hash). The caller must both know the index and keep
// the resulting file private (mode 0600). The file contains no other AS's share.
func (d *DKGResult) SaveShare(path string, index int) error {
	if d == nil {
		return errors.New("threshold: nil DKG result")
	}
	if index < 0 || index >= len(d.Shares) {
		return fmt.Errorf("threshold: share index %d out of range [0,%d)", index, len(d.Shares))
	}
	s := d.Shares[index]
	if s == nil || s.Share == nil || s.Share.V == nil {
		return fmt.Errorf("threshold: AS %d has no private share", index)
	}
	if s.Share.I != uint32(index) {
		return fmt.Errorf("threshold: AS %d carries index %d", index, s.Share.I)
	}
	if err := CheckShare(NewSuite(), d.Commits, s.Share.I, s.Share.V); err != nil {
		return err
	}
	p := d.PublicView()
	if err := p.Validate(); err != nil {
		return fmt.Errorf("threshold: AS %d share: %w", index, err)
	}
	dkgHash, err := p.HashHex()
	if err != nil {
		return err
	}
	pubRaw, err := d.PublicKey.MarshalBinary()
	if err != nil {
		return fmt.Errorf("threshold: marshal public key: %w", err)
	}
	rec := shareFileJSON{
		Format:    ASShareFormat,
		Index:     s.Share.I,
		Threshold: d.Threshold,
		NumNodes:  uint32(len(d.Nodes)),
		DKGHash:   dkgHash,
		PublicKey: pubRaw,
	}
	for i, c := range d.Commits {
		raw, err := c.MarshalBinary()
		if err != nil {
			return fmt.Errorf("threshold: marshal commitment %d: %w", i, err)
		}
		rec.Commits = append(rec.Commits, raw)
	}
	v, err := s.Share.V.MarshalBinary()
	if err != nil {
		return fmt.Errorf("threshold: marshal AS %d share: %w", index, err)
	}
	rec.Share = v
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// LoadPublicDKG loads a public-only DKG file. It rejects legacy all-shares
// DKG files and per-AS share files by inspecting the raw JSON keys before
// decoding; publish uses this function and has no path to a private share.
func LoadPublicDKG(path string, suite *edwards25519.SuiteEd25519) (*PublicDKG, error) {
	if suite == nil {
		return nil, errors.New("threshold: nil suite")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return nil, fmt.Errorf("threshold: public DKG %s: %w", path, err)
	}
	for _, key := range []string{"shares", "share", "private_share", "v", "secret"} {
		if _, ok := fields[key]; ok {
			return nil, fmt.Errorf("threshold: %s is not a public DKG file: it contains private field %q", path, key)
		}
	}
	var p PublicDKG
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("threshold: public DKG %s: %w", path, err)
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("threshold: public DKG %s: %w", path, err)
	}
	return &p, nil
}

// LoadASShare loads one AS's share file. It rejects public DKG files and files
// that contain more than one share, and it verifies the scalar against the
// Feldman commitments before returning it.
func LoadASShare(path string, suite *edwards25519.SuiteEd25519) (*ASShare, error) {
	if suite == nil {
		return nil, errors.New("threshold: nil suite")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return nil, fmt.Errorf("threshold: AS share %s: %w", path, err)
	}
	if _, ok := fields["shares"]; ok {
		return nil, fmt.Errorf("threshold: %s contains multiple shares; AS share files have exactly one", path)
	}
	rawShare, ok := fields["share"]
	if !ok {
		return nil, fmt.Errorf("threshold: %s has no share field", path)
	}
	var rec shareFileJSON
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, fmt.Errorf("threshold: AS share %s: %w", path, err)
	}
	if rec.Format != "" && rec.Format != ASShareFormat {
		return nil, fmt.Errorf("threshold: unsupported AS share format %q", rec.Format)
	}
	if len(rawShare) == 0 || string(rawShare) == "null" {
		return nil, fmt.Errorf("threshold: %s has an empty share", path)
	}
	if rec.DKGHash == "" {
		return nil, fmt.Errorf("threshold: %s has no dkg_hash binding; regenerate it with matrixlab dkg", path)
	}
	hashRaw, err := hex.DecodeString(rec.DKGHash)
	if err != nil || len(hashRaw) != 32 {
		return nil, fmt.Errorf("threshold: %s has invalid dkg_hash %q", path, rec.DKGHash)
	}
	rec.DKGHash = strings.ToLower(rec.DKGHash)
	if rec.Threshold < 1 {
		return nil, fmt.Errorf("threshold: %s has invalid threshold %d", path, rec.Threshold)
	}
	if uint32(len(rec.Commits)) != rec.Threshold {
		return nil, fmt.Errorf("threshold: %s has %d commitments, want threshold %d", path, len(rec.Commits), rec.Threshold)
	}
	if rec.NumNodes > 0 && rec.Index >= rec.NumNodes {
		return nil, fmt.Errorf("threshold: %s has AS index %d, num_nodes %d", path, rec.Index, rec.NumNodes)
	}
	commits, err := unmarshalPoints(suite, rec.Commits)
	if err != nil {
		return nil, fmt.Errorf("threshold: AS share %s: %w", path, err)
	}
	pub, err := unmarshalPoint(suite, rec.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("threshold: AS share %s: %w", path, err)
	}
	if !pub.Equal(commits[0]) {
		return nil, fmt.Errorf("threshold: AS share %s public key != commits[0]", path)
	}
	v := suite.Scalar()
	if err := v.UnmarshalBinary(rec.Share); err != nil {
		return nil, fmt.Errorf("threshold: AS share %s scalar: %w", path, err)
	}
	if err := CheckShare(suite, commits, rec.Index, v); err != nil {
		return nil, fmt.Errorf("threshold: AS share %s: %w", path, err)
	}
	return &ASShare{
		Index:     rec.Index,
		Threshold: rec.Threshold,
		NumNodes:  rec.NumNodes,
		DKGHash:   rec.DKGHash,
		PublicKey: pub,
		Commits:   commits,
		Share:     &dkg.DistKeyShare{Commits: commits, Share: &share.PriShare{I: rec.Index, V: v}},
	}, nil
}

// VerifyForDKG checks that this AS share file belongs to the supplied public
// DKG: the canonical dkg_hash must match, the index must be one of the DKG's
// nodes, the commitments/public key must be identical, and the private scalar
// must be the Feldman share for that index. A share file from another DKG (or
// one with a forged index) is rejected before it can serve any partial.
func (a *ASShare) VerifyForDKG(suite *edwards25519.SuiteEd25519, dkg *PublicDKG) error {
	if suite == nil {
		return errors.New("threshold: nil suite")
	}
	if a == nil {
		return errors.New("threshold: nil AS share")
	}
	if dkg == nil {
		return errors.New("threshold: nil public DKG")
	}
	if err := dkg.Validate(); err != nil {
		return fmt.Errorf("public DKG: %w", err)
	}
	if a.DKGHash == "" {
		return errors.New("AS share has no dkg_hash binding")
	}
	wantHash, err := dkg.HashHex()
	if err != nil {
		return err
	}
	if !strings.EqualFold(a.DKGHash, wantHash) {
		return fmt.Errorf("AS %d share belongs to a different DKG (share dkg_hash=%s, expected %s)", a.Index, a.DKGHash, wantHash)
	}
	if !dkg.HasNode(a.Index) {
		return fmt.Errorf("AS share index %d is not a node of the public DKG", a.Index)
	}
	if a.Threshold != dkg.Threshold {
		return fmt.Errorf("AS share threshold %d, DKG threshold %d", a.Threshold, dkg.Threshold)
	}
	if a.NumNodes != uint32(len(dkg.Nodes)) {
		return fmt.Errorf("AS share num_nodes %d, DKG has %d nodes", a.NumNodes, len(dkg.Nodes))
	}
	if !pointsEqual(a.Commits, dkg.Commits) {
		return errors.New("AS share commitments differ from the public DKG")
	}
	if a.PublicKey == nil || !a.PublicKey.Equal(dkg.PublicKey) {
		return errors.New("AS share public key differs from the public DKG")
	}
	if a.Share == nil || a.Share.Share == nil || a.Share.Share.V == nil {
		return fmt.Errorf("AS %d share has no private scalar", a.Index)
	}
	if a.Share.Share.I != a.Index {
		return fmt.Errorf("AS share index %d carries scalar index %d", a.Index, a.Share.Share.I)
	}
	if !pointsEqual(a.Share.Commits, dkg.Commits) {
		return errors.New("AS share key-share commitments differ from the public DKG")
	}
	if err := CheckShare(suite, dkg.Commits, a.Index, a.Share.Share.V); err != nil {
		return err
	}
	got, err := a.PublicShare()
	if err != nil {
		return err
	}
	want, err := PublicShare(suite, dkg.Commits, a.Index)
	if err != nil {
		return err
	}
	if !got.Equal(want) {
		return fmt.Errorf("AS %d public share does not match the DKG commitments", a.Index)
	}
	return nil
}

// LoadASShareForDKG loads one AS share file and the public DKG, then verifies
// that the share is bound to that exact DKG. It is the library form of
// cmd/asnode's -share/-dkg startup check.
func LoadASShareForDKG(sharePath, dkgPath string, suite *edwards25519.SuiteEd25519) (*ASShare, error) {
	if suite == nil {
		return nil, errors.New("threshold: nil suite")
	}
	dkg, err := LoadPublicDKG(dkgPath, suite)
	if err != nil {
		return nil, fmt.Errorf("load public DKG %s: %w", dkgPath, err)
	}
	share, err := LoadASShare(sharePath, suite)
	if err != nil {
		return nil, fmt.Errorf("load AS share %s: %w", sharePath, err)
	}
	if err := share.VerifyForDKG(suite, dkg); err != nil {
		return nil, fmt.Errorf("AS share %s is not bound to DKG %s: %w", sharePath, dkgPath, err)
	}
	return share, nil
}

func marshalPoints(points []kyber.Point) ([][]byte, error) {
	out := make([][]byte, len(points))
	for i, p := range points {
		if p == nil {
			return nil, fmt.Errorf("threshold: point %d is nil", i)
		}
		b, err := p.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("threshold: marshal point %d: %w", i, err)
		}
		out[i] = b
	}
	return out, nil
}

func unmarshalPoint(suite *edwards25519.SuiteEd25519, b []byte) (kyber.Point, error) {
	if suite == nil {
		return nil, errors.New("threshold: nil suite")
	}
	if len(b) == 0 {
		return nil, errors.New("threshold: empty point encoding")
	}
	p := suite.Point()
	if err := p.UnmarshalBinary(b); err != nil {
		return nil, err
	}
	return p, nil
}

func unmarshalPoints(suite *edwards25519.SuiteEd25519, raw [][]byte) ([]kyber.Point, error) {
	out := make([]kyber.Point, len(raw))
	for i, b := range raw {
		p, err := unmarshalPoint(suite, b)
		if err != nil {
			return nil, fmt.Errorf("threshold: point %d: %w", i, err)
		}
		out[i] = p
	}
	return out, nil
}

// Save writes the canonical public DKG projection. It never writes shares.
func (p *PublicDKG) Save(path string) error {
	if p == nil {
		return errors.New("threshold: nil public DKG")
	}
	if err := p.Validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// SaveASShare writes exactly one AS share in the split-share format consumed
// by cmd/asnode and cmd/verifier. It contains no other AS's share.
func SaveASShare(path string, a *ASShare) error {
	if a == nil || a.Share == nil || a.Share.Share == nil || a.Share.Share.V == nil {
		return errors.New("threshold: nil AS share")
	}
	pubRaw, err := a.PublicKey.MarshalBinary()
	if err != nil {
		return err
	}
	rec := shareFileJSON{
		Format: ASShareFormat, Index: a.Index, Threshold: a.Threshold,
		NumNodes: a.NumNodes, DKGHash: a.DKGHash, PublicKey: pubRaw,
	}
	for _, c := range a.Commits {
		raw, err := c.MarshalBinary()
		if err != nil {
			return err
		}
		rec.Commits = append(rec.Commits, raw)
	}
	v, err := a.Share.Share.V.MarshalBinary()
	if err != nil {
		return err
	}
	rec.Share = v
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}
