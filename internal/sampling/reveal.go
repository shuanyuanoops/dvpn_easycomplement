package sampling

import (
	"errors"
	"fmt"
	"sort"
)

// Sample is one revealed candidate plus its Merkle inclusion proof. Only selected
// candidates are ever exposed; the rest of the committed set stays private.
type Sample struct {
	Index     int       `json:"index"`
	Candidate Candidate `json:"candidate"`
	LeafHash  string    `json:"leaf_hash"`
	Proof     []string  `json:"proof"`
}

// Reveal is the selective disclosure of selected samples. Count is the total
// number of committed candidates (not the number of samples); CommitmentRoot and
// Count must match the verified Commitment.
type Reveal struct {
	Version        int      `json:"version"`
	CommitmentRoot string   `json:"commitment_root"`
	Count          int      `json:"count"`
	Samples        []Sample `json:"samples"`
}

// BuildReveal builds inclusion proofs for indices against the candidate set.
// Indices may be in any order; duplicates and out-of-range values are rejected.
// Samples are emitted in ascending index order so the reveal is canonical.
func BuildReveal(candidates []Candidate, indices []int) (*Reveal, error) {
	tree, err := BuildTree(candidates)
	if err != nil {
		return nil, err
	}
	ordered := append([]int(nil), indices...)
	sort.Ints(ordered)
	for i, idx := range ordered {
		if idx < 0 || idx >= len(candidates) {
			return nil, fmt.Errorf("sampling: reveal index %d out of range [0, %d)", idx, len(candidates))
		}
		if i > 0 && ordered[i-1] == idx {
			return nil, fmt.Errorf("sampling: duplicate reveal index %d", idx)
		}
	}
	samples := make([]Sample, 0, len(ordered))
	for _, idx := range ordered {
		proof, err := tree.Proof(idx)
		if err != nil {
			return nil, err
		}
		samples = append(samples, Sample{
			Index:     idx,
			Candidate: candidates[idx],
			LeafHash:  tree.Leaves[idx],
			Proof:     proof,
		})
	}
	return &Reveal{
		Version:        Version,
		CommitmentRoot: tree.Root,
		Count:          len(candidates),
		Samples:        samples,
	}, nil
}

// Expectation pins the binding fields a verifier expects for every revealed
// sample. Empty strings, a zero Epoch and an empty Protocol mean "do not check
// that field"; a non-zero value must match the candidate exactly. Audited epochs
// are positive, so 0 is an unambiguous "unset".
type Expectation struct {
	Session   string
	Epoch     int64
	ExitID    string
	ClientID  string
	Direction string
	Protocol  Protocol
}

func (e Expectation) check(c Candidate) error {
	if e.Session != "" && c.Session != e.Session {
		return fmt.Errorf("sampling: sample session %q does not match expected %q", c.Session, e.Session)
	}
	if e.Epoch != 0 && c.Epoch != e.Epoch {
		return fmt.Errorf("sampling: sample epoch %d does not match expected %d", c.Epoch, e.Epoch)
	}
	if e.ExitID != "" && c.ExitID != e.ExitID {
		return fmt.Errorf("sampling: sample exit %q does not match expected %q", c.ExitID, e.ExitID)
	}
	if e.ClientID != "" && c.ClientID != e.ClientID {
		return fmt.Errorf("sampling: sample client %q does not match expected %q", c.ClientID, e.ClientID)
	}
	if e.Direction != "" && c.Direction != e.Direction {
		return fmt.Errorf("sampling: sample direction %q does not match expected %q", c.Direction, e.Direction)
	}
	if e.Protocol != "" && c.Protocol != e.Protocol {
		return fmt.Errorf("sampling: sample protocol %q does not match expected %q", c.Protocol, e.Protocol)
	}
	return nil
}

// VerifyReveal checks a reveal against the caller's already-verified commitment
// root/count and the expected sample indices (normally Select's output).
//
// It verifies:
//   - the reveal version and its root/count match the commitment values;
//   - expectedIndices contains no duplicates and lies inside [0, count);
//   - the reveal reveals exactly the expected indices, with no duplicate index;
//   - every sample's leaf hash equals Candidate.Hash() of its record;
//   - every inclusion proof verifies against the committed root;
//   - every revealed candidate is structurally valid.
//
// Callers that need Session/Epoch/ExitID/Direction binding should use
// VerifyRevealWithExpectation (or check those fields themselves). VerifyReveal
// does not verify the commitment signature; call Commitment.Verify first.
func VerifyReveal(root string, count int, reveal Reveal, expectedIndices []int) error {
	return VerifyRevealWithExpectation(root, count, reveal, expectedIndices, Expectation{})
}

// VerifyRevealWithExpectation is VerifyReveal plus binding checks against exp.
// It is the recommended entry point for an auditor: it both proves membership in
// the committed set and confirms the samples belong to the session/epoch/exit
// the auditor is auditing.
func VerifyRevealWithExpectation(root string, count int, reveal Reveal, expectedIndices []int, exp Expectation) error {
	if reveal.Version != Version {
		return fmt.Errorf("sampling: reveal version %d, want %d", reveal.Version, Version)
	}
	rootCanonical, err := normalizeRoot(root)
	if err != nil {
		return fmt.Errorf("sampling: verify reveal root: %w", err)
	}
	revealRoot, err := normalizeRoot(reveal.CommitmentRoot)
	if err != nil {
		return fmt.Errorf("sampling: reveal commitment root: %w", err)
	}
	if rootCanonical != revealRoot {
		return fmt.Errorf("sampling: reveal root %q does not match commitment root %q", reveal.CommitmentRoot, root)
	}
	if count < 0 {
		return fmt.Errorf("sampling: negative commitment count %d", count)
	}
	if count != reveal.Count {
		return fmt.Errorf("sampling: reveal count %d does not match commitment count %d", reveal.Count, count)
	}

	expected := make(map[int]struct{}, len(expectedIndices))
	for _, idx := range expectedIndices {
		if idx < 0 || idx >= count {
			return fmt.Errorf("sampling: expected index %d out of range [0, %d)", idx, count)
		}
		if _, ok := expected[idx]; ok {
			return fmt.Errorf("sampling: duplicate expected index %d", idx)
		}
		expected[idx] = struct{}{}
	}
	if len(reveal.Samples) != len(expectedIndices) {
		return fmt.Errorf("sampling: reveal has %d samples, want %d", len(reveal.Samples), len(expectedIndices))
	}

	seen := make(map[int]struct{}, len(reveal.Samples))
	for i, sample := range reveal.Samples {
		if sample.Index < 0 || sample.Index >= count {
			return fmt.Errorf("sampling: sample %d index %d out of range [0, %d)", i, sample.Index, count)
		}
		if _, ok := seen[sample.Index]; ok {
			return fmt.Errorf("sampling: duplicate sample index %d", sample.Index)
		}
		seen[sample.Index] = struct{}{}
		if _, ok := expected[sample.Index]; !ok {
			return fmt.Errorf("sampling: sample index %d was not an expected sample", sample.Index)
		}

		if err := sample.Candidate.Validate(); err != nil {
			return fmt.Errorf("sampling: sample %d: %w", i, err)
		}
		if err := exp.check(sample.Candidate); err != nil {
			return fmt.Errorf("sampling: sample %d: %w", i, err)
		}

		computed, err := sample.Candidate.Hash()
		if err != nil {
			return fmt.Errorf("sampling: sample %d: %w", i, err)
		}
		wantLeaf, err := decodeHash(computed)
		if err != nil {
			return fmt.Errorf("sampling: sample %d: %w", i, err)
		}
		gotLeaf, err := decodeHash(sample.LeafHash)
		if err != nil {
			return fmt.Errorf("sampling: sample %d leaf hash: %w", i, err)
		}
		if wantLeaf != gotLeaf {
			return fmt.Errorf("sampling: sample %d leaf hash does not match its candidate", i)
		}
		if !VerifyProof(rootCanonical, sample.LeafHash, sample.Index, sample.Proof) {
			return fmt.Errorf("sampling: sample %d inclusion proof failed", i)
		}
	}
	for idx := range expected {
		if _, ok := seen[idx]; !ok {
			return errors.New("sampling: reveal is missing an expected sample")
		}
	}
	return nil
}
