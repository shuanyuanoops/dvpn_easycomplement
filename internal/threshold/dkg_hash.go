package threshold

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"sort"

	"go.dedis.ch/kyber/v4"
)

// dkgHashDomain domain-separates the canonical public DKG hash. The hash binds
// the threshold, format, Feldman commitments, threshold public key and the
// complete public node list (sorted by index). AS share files and /pub
// responses carry this hash so a share cannot be silently moved to a different
// DKG.
const dkgHashDomain = "dvpn-sim/dkg-public-hash/v1"

// HashHex returns the SHA-256 of the canonical public DKG encoding as lowercase
// hex. The encoding is independent of JSON whitespace and node ordering: nodes
// are sorted by index and every point is length-prefixed.
func (p *PublicDKG) HashHex() (string, error) {
	if p == nil {
		return "", errors.New("threshold: nil public DKG")
	}
	h := sha256.New()
	_, _ = h.Write([]byte(dkgHashDomain))
	writeUint32(h, p.Threshold)
	format := p.Format
	if format == "" {
		format = PublicDKGFormat
	}
	writeBytes(h, []byte(format))
	writeUint32(h, uint32(len(p.Commits)))
	for i, c := range p.Commits {
		if err := writePointToHash(h, c); err != nil {
			return "", fmt.Errorf("threshold: DKG commitment %d: %w", i, err)
		}
	}
	if err := writePointToHash(h, p.PublicKey); err != nil {
		return "", fmt.Errorf("threshold: DKG public key: %w", err)
	}
	nodes := canonicalNodes(p.Nodes)
	writeUint32(h, uint32(len(nodes)))
	for _, n := range nodes {
		writeUint32(h, n.Index)
		if err := writePointToHash(h, n.Public); err != nil {
			return "", fmt.Errorf("threshold: DKG node %d: %w", n.Index, err)
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeBytes(h hash.Hash, b []byte) {
	writeUint32(h, uint32(len(b)))
	_, _ = h.Write(b)
}

func writePointToHash(h hash.Hash, p kyber.Point) error {
	if p == nil {
		return errors.New("nil point")
	}
	raw, err := p.MarshalBinary()
	if err != nil {
		return err
	}
	writeBytes(h, raw)
	return nil
}

// canonicalNodes returns a copy sorted by index, so a public DKG hash does not
// depend on the order in which the node list was serialized.
func canonicalNodes(nodes []PublicNode) []PublicNode {
	out := append([]PublicNode(nil), nodes...)
	sort.Slice(out, func(i, j int) bool { return out[i].Index < out[j].Index })
	return out
}

// NodePublic returns the long-term public key for an AS index.
func (p *PublicDKG) NodePublic(index uint32) (kyber.Point, bool) {
	if p == nil {
		return nil, false
	}
	for _, n := range p.Nodes {
		if n.Index == index {
			return n.Public, true
		}
	}
	return nil, false
}

// HasNode reports whether index is one of the DKG's qualified AS nodes.
func (p *PublicDKG) HasNode(index uint32) bool {
	_, ok := p.NodePublic(index)
	return ok
}

// pointEqual compares two optionally-nil points.
func pointEqual(a, b kyber.Point) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(b)
}

// pointsEqual compares two point slices element by element.
func pointsEqual(a, b []kyber.Point) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !pointEqual(a[i], b[i]) {
			return false
		}
	}
	return true
}
