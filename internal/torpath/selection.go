package torpath

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"sort"
	"strings"
)

// Default relay-selection values used by cmd/matrixlab. They are simulation
// defaults, not chain-derived policy: a deployment must take stake and
// capacity from an authenticated registry instead of trusting these fields.
const (
	DefaultMinStake uint64 = 1000
	DefaultReuseCap int    = 4
)

// RelayInfo is the public, plaintext selection metadata of one relay. It is
// deliberately not part of the 32-byte Scheme C submission ciphertext: the
// submission carries only the temporary X25519 public key, while this metadata
// is published next to that key (pub-*.json and the DHT "meta:<pub>" record).
//
// LINKABILITY: publishing AS/stake/capacity next to the temporary payload key
// links "this hop" to a network location and an operator balance. A relay that
// submits a fresh key every epoch still has a per-epoch metadata fingerprint
// (AS + stake + capacity + price), and a stable operator can be re-identified
// across epochs by that fingerprint. This is accepted for the prototype and
// documented as a limitation.
type RelayInfo struct {
	Pub        []byte
	AS         string
	Online     bool
	Stake      uint64
	Tier       string // advertised service tier: basic/standard/high_assurance
	OperatorID string // stable-ish audit/admission id; empty = per-epoch pub only
	MaxPaths   int    // max concurrent paths (rows) this epoch; 0 = not offered
	MaxBytes   uint64 // max admitted wire bytes this epoch; 0 = not offered
	Price      uint64 // opaque price unit chosen by the deployment; 0 = free
}

// TierRank returns the ordering of a service tier. Empty is treated as basic so
// old metadata stays selectable under the default required tier. Unknown
// non-empty tiers return -1 and are never eligible.
func TierRank(tier string) int {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case "", "basic":
		return 0
	case "standard":
		return 1
	case "high_assurance", "high":
		return 2
	default:
		return -1
	}
}

// HasCapacity reports whether the relay advertises any usable capacity. Capacity
// is "max concurrent paths OR max bytes", so either field being positive is
// enough. A relay with neither is not selectable.
func (r RelayInfo) HasCapacity() bool { return r.MaxPaths > 0 || r.MaxBytes > 0 }

// Eligible applies the selection filter: online, stake >= minStake, a usable
// capacity, a non-empty AS, and a well-formed 32-byte temporary public key.
func (r RelayInfo) Eligible(minStake uint64) bool {
	return len(r.Pub) == 32 &&
		r.AS != "" &&
		r.Online &&
		r.Stake >= minStake &&
		r.HasCapacity()
}

// SelectionConstraints are the per-epoch selection rules. ReuseCap is an
// absolute, per-relay cap on how many generated rows may contain a relay in
// this epoch. A non-positive cap is rejected rather than treated as unlimited.
type SelectionConstraints struct {
	MinStake uint64
	ReuseCap int
	// RequiredTier filters relays below the requested service tier. Callers
	// that must preserve exact decrypted-relay coverage (the Scheme C
	// publisher) pre-check every relay and fail closed instead of silently
	// filtering one out, because the matrix verifier requires every decrypted
	// relay to appear exactly once.
	RequiredTier string
}

// RelayUsage is one relay's use count after a successful build. Pub copies the
// candidate key so the report does not alias caller memory.
type RelayUsage struct {
	Pub  []byte
	AS   string
	Uses int
}

// SelectionReport is public evidence of the filter and reuse accounting. It is
// safe to publish: it contains only plaintext metadata the caller supplied.
type SelectionReport struct {
	Seed       [32]byte
	MinStake   uint64
	ReuseCap   int
	Candidates int
	Eligible   int
	Offline    int
	LowStake   int
	NoCapacity int
	NoAS       int
	BelowTier  int
	Usage      []RelayUsage // sorted by Pub
}

// ErrRelayOffline, ErrRelayLimit and ErrRelayNoCapacity are admission errors.
// They are returned by the testable EpochUsage helper below; the relay runtime
// does not call them (see the reroute design comment on EpochUsage).
var (
	ErrRelayOffline    = errors.New("torpath: relay is offline")
	ErrRelayLimit      = errors.New("torpath: relay admission limit exceeded")
	ErrRelayNoCapacity = errors.New("torpath: relay advertises no capacity")
)

// CheckAdmission tests whether a relay would accept one additional path of
// addBytes bytes, given its already-admitted activePaths and usedBytes. It
// checks the advertised online flag and both capacity dimensions; it does not
// mutate any state.
func (r RelayInfo) CheckAdmission(activePaths int, usedBytes, addBytes uint64) error {
	if !r.Online {
		return ErrRelayOffline
	}
	if !r.HasCapacity() {
		return ErrRelayNoCapacity
	}
	if r.MaxPaths > 0 && activePaths >= r.MaxPaths {
		return fmt.Errorf("%w: paths %d/%d", ErrRelayLimit, activePaths, r.MaxPaths)
	}
	if r.MaxBytes > 0 && (addBytes > r.MaxBytes || usedBytes > r.MaxBytes-addBytes) {
		return fmt.Errorf("%w: bytes %d+%d > %d", ErrRelayLimit, usedBytes, addBytes, r.MaxBytes)
	}
	return nil
}

// EpochUsage is a per-epoch admission ledger keyed by relay public key. It is a
// minimal, fully testable capacity/limit helper.
//
// DESIGN FOR REJECTION/REROUTE (deliberately not wired into cmd/matrixlab
// relay): the relay process has no authenticated RelayInfo view, and this task
// forbids modifying the relay runtime, so faking a runtime rejection would be
// untestable. The intended integration is:
//
//  1. The client reads per-relay RelayInfo from the published matrix metadata.
//  2. Before using a row, the client calls Admit for every hop in the row. A
//     non-nil error marks that relay unavailable for the epoch.
//  3. The client asks the AS quorum for a new constrained matrix (or reruns the
//     deterministic selection with the same seed and the unavailable relay
//     removed) and never sends a circuit through a rejected hop.
//  4. A relay that wants to enforce its own limit would answer a control
//     request with a signed REJECT carrying epoch, relay pub and limit; the
//     client then falls back to step 2. Mid-path failover is out of scope: a
//     circuit is only rerouted before its first data frame.
//
// What remains is the authenticated RelayInfo feed (chain registry) and the
// relay control-message reject path; neither exists in this task.
type EpochUsage struct {
	paths map[string]int
	bytes map[string]uint64
}

// NewEpochUsage returns an empty per-epoch ledger.
func NewEpochUsage() *EpochUsage {
	return &EpochUsage{paths: map[string]int{}, bytes: map[string]uint64{}}
}

// Paths returns the admitted path count for one relay public key.
func (u *EpochUsage) Paths(pub []byte) int { return u.paths[string(pub)] }

// Bytes returns the admitted wire-byte count for one relay public key.
func (u *EpochUsage) Bytes(pub []byte) uint64 { return u.bytes[string(pub)] }

// Admit charges one path and addBytes to a relay after CheckAdmission passes.
// It is the only mutating entry point; a failed check leaves the ledger
// unchanged.
func (u *EpochUsage) Admit(r RelayInfo, addBytes uint64) error {
	if err := r.CheckAdmission(u.paths[string(r.Pub)], u.bytes[string(r.Pub)], addBytes); err != nil {
		return err
	}
	u.paths[string(r.Pub)]++
	u.bytes[string(r.Pub)] += addBytes
	return nil
}

// BuildMatrixConstrained deterministically assigns each client a three-relay
// path using one shared relay pool (no fixed entry/middle/exit roles). Every
// row satisfies:
//
//   - online == true;
//   - stake >= constraints.MinStake;
//   - capacity > 0 (MaxPaths or MaxBytes);
//   - three distinct AS values within the row;
//   - no duplicate relay public key within the row;
//   - each relay appears at most constraints.ReuseCap times across all rows.
//
// Candidates are sorted by public key before selection, so the result depends
// only on the seed, the client order and the candidate set, not on map or input
// order. Selection is a seeded randomized backtracking search; if no assignment
// satisfies the constraints the builder returns an error and never falls back
// to duplicates, an ineligible relay, or an over-cap assignment.
func BuildMatrixConstrained(clientPubs [][]byte, relays []RelayInfo, seed [32]byte, constraints SelectionConstraints) (*BlindNetwork, *SelectionReport, error) {
	if len(clientPubs) == 0 {
		return nil, nil, errors.New("torpath: constrained build needs at least one client")
	}
	if constraints.ReuseCap <= 0 {
		return nil, nil, fmt.Errorf("torpath: reuse cap must be positive, got %d", constraints.ReuseCap)
	}
	if constraints.RequiredTier != "" && TierRank(constraints.RequiredTier) < 0 {
		return nil, nil, fmt.Errorf("torpath: unknown required tier %q", constraints.RequiredTier)
	}

	seenClients := make(map[string]bool, len(clientPubs))
	for i, cp := range clientPubs {
		if len(cp) != 32 {
			return nil, nil, fmt.Errorf("torpath: client pub %d must be 32 bytes", i)
		}
		if seenClients[string(cp)] {
			return nil, nil, fmt.Errorf("torpath: duplicate client pub %x", cp)
		}
		seenClients[string(cp)] = true
	}

	// Validate and sort the candidate pool. Duplicate pubs are an error rather
	// than an implicit dedupe: two metadata records for one key would make the
	// AS/stake accounting ambiguous.
	rawCandidates := len(relays)
	pool := append([]RelayInfo(nil), relays...)
	sort.Slice(pool, func(i, j int) bool { return bytes.Compare(pool[i].Pub, pool[j].Pub) < 0 })
	deduped := make([]RelayInfo, 0, len(pool))
	for i, r := range pool {
		if len(r.Pub) != 32 {
			return nil, nil, fmt.Errorf("torpath: relay pub %d must be 32 bytes", i)
		}
		if n := len(deduped); n > 0 && bytes.Equal(deduped[n-1].Pub, r.Pub) {
			// The same key can appear twice (for example one duplicated
			// submission). Identical metadata is the same candidate and is
			// deduped; conflicting metadata for one key is ambiguous and is
			// rejected rather than silently picking one.
			if !sameRelayInfo(deduped[n-1], r) {
				return nil, nil, fmt.Errorf("torpath: conflicting metadata for relay pub %x", r.Pub)
			}
			continue
		}
		deduped = append(deduped, r)
	}
	pool = deduped

	report := &SelectionReport{
		Seed:       seed,
		MinStake:   constraints.MinStake,
		ReuseCap:   constraints.ReuseCap,
		Candidates: rawCandidates,
	}
	var eligible []RelayInfo
	for _, r := range pool {
		switch {
		case r.AS == "":
			report.NoAS++
		case !r.Online:
			report.Offline++
		case r.Stake < constraints.MinStake:
			report.LowStake++
		case TierRank(r.Tier) < TierRank(constraints.RequiredTier):
			report.BelowTier++
		case !r.HasCapacity():
			report.NoCapacity++
		default:
			eligible = append(eligible, r)
		}
	}
	report.Eligible = len(eligible)
	if len(eligible) < 3 {
		return nil, nil, fmt.Errorf("torpath: %d eligible relays, need at least 3 for a path (offline=%d low_stake=%d below_tier=%d no_capacity=%d no_as=%d)",
			len(eligible), report.Offline, report.LowStake, report.BelowTier, report.NoCapacity, report.NoAS)
	}
	asSet := make(map[string]bool, len(eligible))
	for _, r := range eligible {
		asSet[r.AS] = true
	}
	if len(asSet) < 3 {
		return nil, nil, fmt.Errorf("torpath: eligible relays span %d distinct AS values, need at least 3", len(asSet))
	}

	// A few whole-matrix attempts reduce greedy false negatives while keeping
	// the output a pure function of the seed. Attempt 0 uses the seed directly;
	// later attempts hash the attempt number into it.
	for attempt := 0; attempt < 8; attempt++ {
		rng := seededRand(seed, attempt)
		counts := make(map[string]int, len(eligible))
		rows := make([]Row, 0, len(clientPubs))
		ok := true
		for i, cp := range clientPubs {
			pick, found := chooseConstrainedRow(rng, eligible, counts, constraints.ReuseCap)
			if !found {
				ok = false
				break
			}
			for _, idx := range pick {
				counts[string(eligible[idx].Pub)]++
			}
			rows = append(rows, Row{
				ID:        i,
				ClientPub: cp,
				EntryPub:  eligible[pick[0]].Pub,
				MiddlePub: eligible[pick[1]].Pub,
				ExitPub:   eligible[pick[2]].Pub,
			})
		}
		if !ok {
			continue
		}
		for pass := 0; pass < 3; pass++ {
			rng.Shuffle(len(rows), func(i, j int) { rows[i], rows[j] = rows[j], rows[i] })
		}
		n := &BlindNetwork{Rows: rows, rowsByClient: make(map[string]int, len(rows))}
		for _, row := range rows {
			n.rowsByClient[string(row.ClientPub)] = row.ID
		}
		report.Usage = make([]RelayUsage, 0, len(eligible))
		for _, r := range eligible {
			report.Usage = append(report.Usage, RelayUsage{
				Pub:  append([]byte(nil), r.Pub...),
				AS:   r.AS,
				Uses: counts[string(r.Pub)],
			})
		}
		return n, report, nil
	}
	return nil, nil, fmt.Errorf("torpath: cannot satisfy reuse cap %d with %d eligible relays for %d clients (insufficient AS/capacity distribution)",
		constraints.ReuseCap, len(eligible), len(clientPubs))
}

// sameRelayInfo reports whether two records for the same public key carry the
// same public metadata.
func sameRelayInfo(a, b RelayInfo) bool {
	return bytes.Equal(a.Pub, b.Pub) &&
		a.AS == b.AS &&
		a.Online == b.Online &&
		a.Stake == b.Stake &&
		a.Tier == b.Tier &&
		a.OperatorID == b.OperatorID &&
		a.MaxPaths == b.MaxPaths &&
		a.MaxBytes == b.MaxBytes &&
		a.Price == b.Price
}

// chooseConstrainedRow runs a seeded depth-3 backtracking search over a random
// permutation of eligible relays. It enforces the per-epoch counts and the
// per-row AS/public-key uniqueness constraints.
func chooseConstrainedRow(rng *mrand.Rand, eligible []RelayInfo, counts map[string]int, reuseCap int) ([3]int, bool) {
	order := rng.Perm(len(eligible))
	var pick [3]int
	var dfs func(depth, start int) bool
	dfs = func(depth, start int) bool {
		if depth == 3 {
			return true
		}
		for oi := start; oi < len(order); oi++ {
			idx := order[oi]
			r := eligible[idx]
			if counts[string(r.Pub)] >= reuseCap {
				continue
			}
			duplicateAS := false
			for k := 0; k < depth; k++ {
				if eligible[pick[k]].AS == r.AS {
					duplicateAS = true
					break
				}
			}
			if duplicateAS {
				continue
			}
			pick[depth] = idx
			if dfs(depth+1, oi+1) {
				return true
			}
		}
		return false
	}
	if !dfs(0, 0) {
		return pick, false
	}
	return pick, true
}

// seededRand derives the deterministic PRNG for one build attempt. A fixed
// seed plus a fixed attempt number always produces the same stream.
func seededRand(seed [32]byte, attempt int) *mrand.Rand {
	s := seed
	if attempt > 0 {
		h := sha256.New()
		h.Write(seed[:])
		h.Write([]byte{byte(attempt)})
		copy(s[:], h.Sum(nil))
	}
	return mrand.New(mrand.NewPCG(
		binary.BigEndian.Uint64(s[0:8]),
		binary.BigEndian.Uint64(s[8:16]),
	))
}
