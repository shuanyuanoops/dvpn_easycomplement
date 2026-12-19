package sampling

import (
	"errors"
	"fmt"
)

// Tree is a Merkle tree over candidate leaf hashes (lower-case hex).
//
// Leaves are kept in registration order: BuildTree does not sort candidates, so
// the index of a candidate is its position in the input slice. An empty set has
// Root == EmptyRoot and no leaves.
//
// Internal nodes use NodeDomain || left || right. When a level has an odd number
// of nodes, the last node is duplicated (right = left) rather than promoted.
// This choice is part of the proof contract: a proof is a pure function of the
// leaf index and a verifier needs no leaf count to check it. The set size is
// committed separately as Commitment.Count; VerifyProof alone only proves
// membership in a tree with the given root, while VerifyReveal additionally
// checks the index against the committed count.
type Tree struct {
	Leaves []string
	Root   string
}

// BuildTree hashes candidates in input order and builds their Merkle root.
// Every candidate is validated; the returned leaves are Candidate.Hash values.
func BuildTree(candidates []Candidate) (*Tree, error) {
	leaves := make([]string, len(candidates))
	nodes := make([][32]byte, len(candidates))
	for i := range candidates {
		h, err := candidates[i].Hash()
		if err != nil {
			return nil, fmt.Errorf("sampling: candidate %d: %w", i, err)
		}
		leaf, err := decodeHash(h)
		if err != nil {
			return nil, fmt.Errorf("sampling: candidate %d: %w", i, err)
		}
		leaves[i] = h
		nodes[i] = leaf
	}
	root := [32]byte{}
	if len(nodes) > 0 {
		root = merkleRoot(nodes)
	}
	return &Tree{Leaves: leaves, Root: encodeHash(root)}, nil
}

// merkleRoot reduces nodes level by level, duplicating an odd trailing node.
func merkleRoot(level [][32]byte) [32]byte {
	for len(level) > 1 {
		next := make([][32]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			right := level[i]
			if i+1 < len(level) {
				right = level[i+1]
			}
			next = append(next, nodeHash(level[i], right))
		}
		level = next
	}
	if len(level) == 0 {
		return [32]byte{}
	}
	return level[0]
}

// nodeHash implements sha256(NodeDomain || left || right).
func nodeHash(left, right [32]byte) [32]byte {
	return hashParts([]byte(NodeDomain), left[:], right[:])
}

// Proof returns the inclusion proof for the leaf at index. The proof is ordered
// from the leaf level up to the root. The tree root is re-derived from Leaves and
// must match t.Root, so a corrupted Tree returns an error instead of a proof
// that cannot verify.
func (t *Tree) Proof(index int) ([]string, error) {
	if t == nil {
		return nil, errors.New("sampling: nil tree")
	}
	if index < 0 || index >= len(t.Leaves) {
		return nil, fmt.Errorf("sampling: leaf index %d out of range [0, %d)", index, len(t.Leaves))
	}
	wantRoot, err := decodeHash(t.Root)
	if err != nil {
		return nil, fmt.Errorf("sampling: tree root: %w", err)
	}
	level := make([][32]byte, len(t.Leaves))
	for i, s := range t.Leaves {
		h, err := decodeHash(s)
		if err != nil {
			return nil, fmt.Errorf("sampling: tree leaf %d: %w", i, err)
		}
		level[i] = h
	}
	var proof []string
	idx := index
	for len(level) > 1 {
		sibling := idx ^ 1
		if sibling >= len(level) {
			// Odd trailing node: duplicate it, matching merkleRoot.
			sibling = idx
		}
		proof = append(proof, encodeHash(level[sibling]))

		next := make([][32]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			right := level[i]
			if i+1 < len(level) {
				right = level[i+1]
			}
			next = append(next, nodeHash(level[i], right))
		}
		level = next
		idx /= 2
	}
	if level[0] != wantRoot {
		return nil, errors.New("sampling: tree root does not match its leaves")
	}
	return proof, nil
}

// VerifyProof reports whether leafHash is the leaf at index in the tree with the
// given root, using the odd-node-duplication rule described on Tree.
//
// The proof length is chosen by the caller, but a proof is only accepted if the
// index fits in len(proof) bits, so trailing proof elements cannot turn into an
// unbounded path. VerifyProof does not know the committed set size: use
// VerifyReveal (or check index < Commitment.Count) for that.
func VerifyProof(root, leafHash string, index int, proof []string) bool {
	if index < 0 {
		return false
	}
	rootBytes, err := decodeHash(root)
	if err != nil {
		return false
	}
	if rootBytes == ([32]byte{}) {
		// The empty tree has no leaves; nothing can be a member of it.
		return false
	}
	current, err := decodeHash(leafHash)
	if err != nil {
		return false
	}
	// A 64-bit index needs at most 63 path bits; anything deeper is malformed.
	if len(proof) > 62 {
		return false
	}
	if uint64(index)>>uint(len(proof)) != 0 {
		return false
	}
	for _, siblingHex := range proof {
		sibling, err := decodeHash(siblingHex)
		if err != nil {
			return false
		}
		if index&1 == 1 {
			current = nodeHash(sibling, current)
		} else {
			current = nodeHash(current, sibling)
		}
		index >>= 1
	}
	return current == rootBytes
}
