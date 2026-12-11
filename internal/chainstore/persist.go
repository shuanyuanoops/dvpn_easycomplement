package chainstore

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"dvpn-sim/internal/linkmeter"
)

// Open loads a store from path. A missing state file starts an empty ledger; a
// malformed or inconsistent file is an error rather than silently losing data.
// An empty path means memory-only operation (no persistence).
//
// Open configures no auditor trust anchor, so the store can register nodes but
// every settlement fails closed with ErrAuditRequired. Use OpenWithOptions with
// Options.AuditorPub to enable audited settlements.
func Open(path string) (*Store, error) {
	return OpenWithOptions(path, Options{})
}

// OpenWithOptions is Open with an explicit audit policy. The auditor public key
// is copied into the store and cannot be changed afterwards, so a request can
// never supply its own trust anchor.
func OpenWithOptions(path string, opts Options) (*Store, error) {
	if len(opts.AuditorPub) != 0 && len(opts.AuditorPub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("chainstore: auditor public key is %d bytes, want %d",
			len(opts.AuditorPub), ed25519.PublicKeySize)
	}
	st := emptyState()
	if path != "" {
		b, err := os.ReadFile(path)
		switch {
		case err == nil:
			if err := json.Unmarshal(b, &st); err != nil {
				return nil, fmt.Errorf("chainstore: parse %s: %w", path, err)
			}
			if err := normalize(&st); err != nil {
				return nil, fmt.Errorf("chainstore: invalid state %s: %w", path, err)
			}
		case os.IsNotExist(err):
			// First run: keep the empty state.
		default:
			return nil, fmt.Errorf("chainstore: read %s: %w", path, err)
		}
	}
	return &Store{
		path:       path,
		state:      st,
		auditorPub: append(ed25519.PublicKey(nil), opts.AuditorPub...),
	}, nil
}

// normalize upgrades defaults and derives aggregate counters from the primary
// records (nodes and settlements), so a hand-edited or older state file cannot
// make Treasury/Paid disagree with the entries shown by GET /state.
func normalize(st *State) error {
	if st.Version == 0 {
		st.Version = StateVersion
	}
	if st.Version > StateVersion {
		return fmt.Errorf("state version %d is newer than supported %d", st.Version, StateVersion)
	}
	if st.Nodes == nil {
		st.Nodes = map[string]Node{}
	}
	if st.Settlements == nil {
		st.Settlements = []Settlement{}
	}

	st.Treasury = 0
	st.Paid = 0
	for id, n := range st.Nodes {
		if n.Stake < 0 {
			return fmt.Errorf("node %q has negative stake %d", id, n.Stake)
		}
		if n.Price < 0 {
			return fmt.Errorf("node %q has negative price %d", id, n.Price)
		}
		if n.Earned < 0 {
			return fmt.Errorf("node %q has negative earned %d", id, n.Earned)
		}
		n.Node = id
		n.Earned = 0
		n.Pub = append([]byte(nil), n.Pub...)
		st.Nodes[id] = n
		st.Treasury += n.Stake
	}

	type settlementKey struct {
		session   string
		node      string
		epoch     int64
		direction string
	}
	seen := make(map[settlementKey]struct{}, len(st.Settlements))
	type auditKey struct {
		hash      string
		direction string
	}
	seenAudit := make(map[auditKey]struct{}, len(st.Settlements))
	for i := range st.Settlements {
		settlement := st.Settlements[i]
		if settlement.Epoch <= 0 || settlement.Bytes < 0 ||
			settlement.Packets < 0 || settlement.Amount < 0 {
			return fmt.Errorf("settlement %d has an invalid epoch or negative field", i)
		}
		dir, err := NormalizeDirection(settlement.Direction)
		if err != nil {
			return fmt.Errorf("settlement %d: %w", i, err)
		}
		settlement.Direction = dir
		st.Settlements[i] = settlement
		if settlement.AuditHash != "" && !linkmeter.IsAuditHash(settlement.AuditHash) {
			return fmt.Errorf("settlement %d has a malformed audit hash", i)
		}
		if settlement.AuditSummaryHash != "" && !linkmeter.IsAuditHash(settlement.AuditSummaryHash) {
			return fmt.Errorf("settlement %d has a malformed audit summary hash", i)
		}
		if settlement.GrantHash != "" && !linkmeter.IsAuditHash(settlement.GrantHash) {
			return fmt.Errorf("settlement %d has a malformed grant hash", i)
		}
		if settlement.ClaimHash != "" && !linkmeter.IsAuditHash(settlement.ClaimHash) {
			return fmt.Errorf("settlement %d has a malformed claim hash", i)
		}
		if settlement.ReverseGrantHash != "" && !linkmeter.IsAuditHash(settlement.ReverseGrantHash) {
			return fmt.Errorf("settlement %d has a malformed reverse grant hash", i)
		}
		node, ok := st.Nodes[settlement.Node]
		if !ok {
			return fmt.Errorf("settlement %d references unknown node %q", i, settlement.Node)
		}
		if settlement.Bytes != 0 && node.Price > maxInt64/settlement.Bytes {
			return fmt.Errorf("settlement %d amount multiplication overflows", i)
		}
		if settlement.Amount != settlement.Bytes*node.Price {
			return fmt.Errorf("settlement %d amount %d != bytes %d * node price %d",
				i, settlement.Amount, settlement.Bytes, node.Price)
		}
		key := settlementKey{session: settlement.Session, node: settlement.Node,
			epoch: settlement.Epoch, direction: dir}
		if _, duplicate := seen[key]; duplicate {
			return fmt.Errorf("duplicate settlement for session %q node %q epoch %d direction %s",
				settlement.Session, settlement.Node, settlement.Epoch, dir)
		}
		seen[key] = struct{}{}
		if settlement.AuditHash != "" {
			ak := auditKey{hash: settlement.AuditHash, direction: dir}
			if _, duplicate := seenAudit[ak]; duplicate {
				return fmt.Errorf("settlement %d reuses audit hash %s direction %s", i, settlement.AuditHash, dir)
			}
			seenAudit[ak] = struct{}{}
		}
		node.Earned += settlement.Amount
		st.Nodes[settlement.Node] = node
		st.Paid += settlement.Amount
	}
	return nil
}

// save atomically replaces the state file: encode to a temporary file in the
// same directory, fsync it, then rename over the target. A crash therefore
// leaves either the old complete state or the new complete state, never a
// partially written JSON document.
func (s *Store) save(st State) error {
	if s.path == "" {
		return nil
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("chainstore: encode state: %w", err)
	}
	b = append(b, '\n')

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("chainstore: create state directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".chaind-state-*.tmp")
	if err != nil {
		return fmt.Errorf("chainstore: create temp state: %w", err)
	}
	name := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			tmp.Close()
			os.Remove(name)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("chainstore: chmod temp state: %w", err)
	}
	if _, err := tmp.Write(b); err != nil {
		return fmt.Errorf("chainstore: write temp state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("chainstore: sync temp state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("chainstore: close temp state: %w", err)
	}
	if err := os.Rename(name, s.path); err != nil {
		return fmt.Errorf("chainstore: rename state: %w", err)
	}
	committed = true

	// Best effort: make the rename durable too. Failure here does not undo the
	// accepted write, so only report it as a log-worthy error.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
