package sampling

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sort"
)

// Select deterministically chooses k distinct candidate indices from [0, n)
// using a public seed and the commitment root.
//
// # Algorithm
//
// For counter = 0, 1, 2, ... it computes
//
//	SHA-256(seed || root || uint64_be(counter))
//
// and takes the first 8 bytes as a big-endian uint64 v. Values below
// 2^64 mod n are rejected (rejection sampling) so that v mod n is uniform; the
// accepted value becomes an index. Duplicate indices are redrawn with the next
// counter. The result is sorted ascending.
//
// root is the lower-case hex Merkle root from BuildTree / Commitment.Root; it is
// normalized to lower case before hashing, so callers cannot get different
// samples from the same root written in different case. Because root is always
// 64 hex characters, the seed||root boundary is unambiguous. seed should be a
// public, unpredictable beacon value; it may be empty (selection is still
// deterministic, but then only root and counter drive it).
//
// k <= 0 returns an empty slice. k >= n returns every index in ascending order.
// n < 0 and a malformed root are errors.
func Select(root string, seed []byte, n, k int) ([]int, error) {
	if n < 0 {
		return nil, fmt.Errorf("sampling: select from negative candidate count %d", n)
	}
	canonicalRoot, err := normalizeRoot(root)
	if err != nil {
		return nil, fmt.Errorf("sampling: select: %w", err)
	}
	if k <= 0 || n == 0 {
		return []int{}, nil
	}
	if k >= n {
		all := make([]int, n)
		for i := range all {
			all[i] = i
		}
		return all, nil
	}

	// 2^64 mod n, computed with wrapping unsigned negation:
	// (-n) mod n == (2^64 - n) mod n == 2^64 mod n.
	limit := -uint64(n) % uint64(n)
	selected := make([]int, 0, k)
	seen := make(map[int]struct{}, k)
	rootBytes := []byte(canonicalRoot)
	var counter uint64
	for len(selected) < k {
		var ctr [8]byte
		binary.BigEndian.PutUint64(ctr[:], counter)
		counter++

		h := sha256.New()
		_, _ = h.Write(seed)
		_, _ = h.Write(rootBytes)
		_, _ = h.Write(ctr[:])
		sum := h.Sum(nil)
		v := binary.BigEndian.Uint64(sum[:8])
		if v < limit {
			continue
		}
		idx := int(v % uint64(n))
		if _, ok := seen[idx]; ok {
			continue
		}
		seen[idx] = struct{}{}
		selected = append(selected, idx)
	}
	sort.Ints(selected)
	return selected, nil
}
