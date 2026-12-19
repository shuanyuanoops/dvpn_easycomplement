package threshold

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
	pedersen "go.dedis.ch/kyber/v4/share/dkg/pedersen"
)

// Whitelisted committee signing domains. Restricting asnode /sign to explicit
// protocol domains prevents cross-protocol signature oracle attacks.
const (
	CommitteeDomainDirectory = "dvpn-sim/committee/relay-directory/v1"
	CommitteeDomainHopTicket = "dvpn-sim/committee/hop-ticket/v1"

	committeeChallengeDomain = "dvpn-sim/threshold/committee-schnorr/v1"
)

// ValidCommitteeDomain reports whether domain is an explicitly authorized
// hybrid-governance committee signing domain.
func ValidCommitteeDomain(domain string) bool {
	switch domain {
	case CommitteeDomainDirectory, CommitteeDomainHopTicket:
		return true
	default:
		return false
	}
}

// CommitteePartialSig is one AS's Schnorr signature under its Feldman public
// share V_i = s_i * G = PublicShare(commits, Index).
type CommitteePartialSig struct {
	Index uint32 `json:"index"`
	R     []byte `json:"r"` // 32-byte canonical prime-order edwards25519 point k*G
	Z     []byte `json:"z"` // 32-byte scalar k + e*s_i mod l
}

// CommitteeSig is an accountable t-of-n committee signature over a domain-bound
// 32-byte message digest. Any verifier holding only PublicDKG (dkg.json) can
// check that at least Threshold distinct DKG committee members signed the exact
// (domain, dkg_hash, digest) statement.
type CommitteeSig struct {
	DKGHash string                `json:"dkg_hash"`
	Domain  string                `json:"domain"`
	Sigs    []CommitteePartialSig `json:"sigs"`
}

func committeeChallenge(suite *edwards25519.SuiteEd25519, domain, dkgHash string, index uint32, rPoint, pubShare kyber.Point, digest []byte) (kyber.Scalar, error) {
	if suite == nil {
		return nil, errors.New("threshold: nil suite")
	}
	h := sha256.New()
	writeBytes(h, []byte(committeeChallengeDomain))
	writeBytes(h, []byte(domain))
	writeBytes(h, []byte(strings.ToLower(strings.TrimSpace(dkgHash))))
	writeUint32(h, index)
	if err := hashPoint(h, rPoint); err != nil {
		return nil, fmt.Errorf("threshold: committee challenge R: %w", err)
	}
	if err := hashPoint(h, pubShare); err != nil {
		return nil, fmt.Errorf("threshold: committee challenge pubShare: %w", err)
	}
	writeBytes(h, digest)
	return suite.Scalar().SetBytes(h.Sum(nil)), nil
}

// SignCommitteeDigest produces one AS's Schnorr signature over a 32-byte digest
// using its private Feldman DKG share s_i. Every signature samples a fresh
// CSPRNG nonce k so private share recovery from nonce reuse cannot occur.
func SignCommitteeDigest(suite *edwards25519.SuiteEd25519, share *ASShare, domain string, digest []byte) (*CommitteePartialSig, error) {
	if suite == nil {
		return nil, errors.New("threshold: nil suite")
	}
	if share == nil || share.Share == nil || share.Share.Share == nil || share.Share.Share.V == nil {
		return nil, errors.New("threshold: invalid AS share")
	}
	if !ValidCommitteeDomain(domain) {
		return nil, fmt.Errorf("threshold: unauthorized committee signing domain %q", domain)
	}
	if len(digest) != sha256.Size {
		return nil, fmt.Errorf("threshold: committee digest must be %d bytes, got %d", sha256.Size, len(digest))
	}
	if share.DKGHash == "" {
		return nil, errors.New("threshold: AS share has no dkg_hash binding")
	}
	pubShare, err := share.PublicShare()
	if err != nil {
		return nil, err
	}
	if err := ValidatePrimeOrderPoint(suite, pubShare, false); err != nil {
		return nil, fmt.Errorf("threshold: AS public share: %w", err)
	}
	k := suite.Scalar().Pick(suite.RandomStream())
	zero := suite.Scalar().Zero()
	for k.Equal(zero) {
		k = suite.Scalar().Pick(suite.RandomStream())
	}
	rPoint := suite.Point().Mul(k, nil)
	e, err := committeeChallenge(suite, domain, share.DKGHash, share.Index, rPoint, pubShare, digest)
	if err != nil {
		return nil, err
	}
	z := suite.Scalar().Mul(e, share.Share.Share.V)
	z.Add(z, k)
	rRaw, err := rPoint.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("threshold: marshal R: %w", err)
	}
	zRaw, err := z.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("threshold: marshal Z: %w", err)
	}
	return &CommitteePartialSig{
		Index: share.Index,
		R:     rRaw,
		Z:     zRaw,
	}, nil
}

// VerifyCommitteePartialSig verifies one AS's Schnorr signature against the
// public DKG commitments for (domain, dkgHash, digest).
func VerifyCommitteePartialSig(suite *edwards25519.SuiteEd25519, dkg *PublicDKG, domain string, digest []byte, sig CommitteePartialSig) error {
	if suite == nil {
		return errors.New("threshold: nil suite")
	}
	if dkg == nil {
		return errors.New("threshold: nil public DKG")
	}
	if err := dkg.Validate(); err != nil {
		return fmt.Errorf("threshold: public DKG: %w", err)
	}
	if !ValidCommitteeDomain(domain) {
		return fmt.Errorf("threshold: unauthorized committee signing domain %q", domain)
	}
	if len(digest) != sha256.Size {
		return fmt.Errorf("threshold: committee digest must be %d bytes, got %d", sha256.Size, len(digest))
	}
	if !dkg.HasNode(sig.Index) {
		return fmt.Errorf("threshold: signer index %d is not a DKG member", sig.Index)
	}
	rPoint, err := UnmarshalPrimeOrderPoint(suite, sig.R, false)
	if err != nil {
		return fmt.Errorf("threshold: signer %d R: %w", sig.Index, err)
	}
	if len(sig.Z) != PublicKeyLen {
		return fmt.Errorf("threshold: signer %d Z must be %d bytes", sig.Index, PublicKeyLen)
	}
	z := suite.Scalar()
	if err := z.UnmarshalBinary(sig.Z); err != nil {
		return fmt.Errorf("threshold: signer %d Z: %w", sig.Index, err)
	}
	zCanon, err := z.MarshalBinary()
	if err != nil || !bytes.Equal(zCanon, sig.Z) {
		return fmt.Errorf("threshold: signer %d Z is not canonical", sig.Index)
	}
	pubShare, err := PublicShare(suite, dkg.Commits, sig.Index)
	if err != nil {
		return fmt.Errorf("threshold: signer %d public share: %w", sig.Index, err)
	}
	if err := ValidatePrimeOrderPoint(suite, pubShare, false); err != nil {
		return fmt.Errorf("threshold: signer %d public share: %w", sig.Index, err)
	}
	dkgHash, err := dkg.HashHex()
	if err != nil {
		return err
	}
	e, err := committeeChallenge(suite, domain, dkgHash, sig.Index, rPoint, pubShare, digest)
	if err != nil {
		return err
	}
	left := suite.Point().Mul(z, nil)
	right := suite.Point().Add(rPoint, suite.Point().Mul(e, pubShare))
	if !left.Equal(right) {
		return fmt.Errorf("threshold: invalid committee signature from AS %d", sig.Index)
	}
	return nil
}

// AssembleCommitteeSig sorts and deduplicates partial signatures and verifies
// that they satisfy dkg.Threshold.
func AssembleCommitteeSig(suite *edwards25519.SuiteEd25519, dkg *PublicDKG, domain string, digest []byte, partials []CommitteePartialSig) (*CommitteeSig, error) {
	if dkg == nil {
		return nil, errors.New("threshold: nil public DKG")
	}
	dkgHash, err := dkg.HashHex()
	if err != nil {
		return nil, err
	}
	sorted := append([]CommitteePartialSig(nil), partials...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Index < sorted[j].Index })
	cs := &CommitteeSig{
		DKGHash: dkgHash,
		Domain:  domain,
		Sigs:    sorted,
	}
	if err := cs.Verify(suite, dkg, domain, digest); err != nil {
		return nil, err
	}
	return cs, nil
}

// Verify checks that cs belongs to dkg and domain and carries at least
// dkg.Threshold valid signatures from distinct DKG committee members.
func (c *CommitteeSig) Verify(suite *edwards25519.SuiteEd25519, dkg *PublicDKG, domain string, digest []byte) error {
	if c == nil {
		return errors.New("threshold: missing committee signature")
	}
	if dkg == nil {
		return errors.New("threshold: nil public DKG")
	}
	if err := dkg.Validate(); err != nil {
		return fmt.Errorf("threshold: public DKG: %w", err)
	}
	wantHash, err := dkg.HashHex()
	if err != nil {
		return err
	}
	if !strings.EqualFold(c.DKGHash, wantHash) {
		return fmt.Errorf("threshold: committee signature dkg_hash %q does not match DKG %q", c.DKGHash, wantHash)
	}
	if c.Domain != domain {
		return fmt.Errorf("threshold: committee signature domain %q, want %q", c.Domain, domain)
	}
	if uint32(len(c.Sigs)) < dkg.Threshold {
		return fmt.Errorf("threshold: committee signature has %d signers, need at least %d", len(c.Sigs), dkg.Threshold)
	}
	seen := make(map[uint32]bool, len(c.Sigs))
	for _, s := range c.Sigs {
		if seen[s.Index] {
			return fmt.Errorf("threshold: duplicate committee signer index %d", s.Index)
		}
		seen[s.Index] = true
		if err := VerifyCommitteePartialSig(suite, dkg, domain, digest, s); err != nil {
			return err
		}
	}
	return nil
}

// CommitteeSignRequest is the body of POST /sign on cmd/asnode.
type CommitteeSignRequest struct {
	DKGHash string `json:"dkg_hash"`
	Domain  string `json:"domain"`
	Digest  string `json:"digest"` // 32-byte lowercase hex digest
}

// CommitteeSignResponse is the response from POST /sign on cmd/asnode.
type CommitteeSignResponse struct {
	DKGHash   string              `json:"dkg_hash"`
	Domain    string              `json:"domain"`
	Threshold uint32              `json:"threshold"`
	Sig       CommitteePartialSig `json:"sig"`
}

// DecodeDigest validates and decodes the 32-byte hex digest in CommitteeSignRequest.
func (r *CommitteeSignRequest) DecodeDigest() ([]byte, error) {
	if r == nil {
		return nil, errors.New("threshold: nil committee sign request")
	}
	if !ValidCommitteeDomain(r.Domain) {
		return nil, fmt.Errorf("threshold: unauthorized committee signing domain %q", r.Domain)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(r.Digest))
	if err != nil || len(raw) != sha256.Size {
		return nil, fmt.Errorf("threshold: committee sign digest must be %d bytes of hex", sha256.Size)
	}
	return raw, nil
}

// ShuffleRequest is the body of POST /shuffle on cmd/asnode for cascaded
// multi-AS Neff shuffles.
type ShuffleRequest struct {
	DKGHash     string        `json:"dkg_hash"`
	Submissions []*Submission `json:"submissions"`
}

// ShuffleResponse is the response of POST /shuffle on cmd/asnode.
type ShuffleResponse struct {
	Index       uint32        `json:"index"`
	DKGHash     string        `json:"dkg_hash"`
	Submissions []*Submission `json:"submissions"`
	Proof       []byte        `json:"proof"`
}

// NewASShareFromDKG builds an ASShare from a DKGResult index (helper for tests
// and tooling).
func NewASShareFromDKG(d *DKGResult, index int) (*ASShare, error) {
	if d == nil || index < 0 || index >= len(d.Shares) {
		return nil, errors.New("threshold: invalid DKG result or share index")
	}
	pub := d.PublicView()
	hash, err := pub.HashHex()
	if err != nil {
		return nil, err
	}
	sh := d.Shares[index]
	return &ASShare{
		Index:     sh.Share.I,
		Threshold: d.Threshold,
		NumNodes:  uint32(len(d.Nodes)),
		DKGHash:   hash,
		PublicKey: d.PublicKey,
		Commits:   d.Commits,
		Share: &pedersen.DistKeyShare{
			Commits: sh.Commits,
			Share:   sh.Share,
		},
	}, nil
}
