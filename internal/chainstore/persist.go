package chainstore

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/usage"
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
	if opts.SettlementGrace < 0 {
		return nil, fmt.Errorf("chainstore: settlement grace %s is negative", opts.SettlementGrace)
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
		path:            path,
		state:           st,
		auditorPub:      append(ed25519.PublicKey(nil), opts.AuditorPub...),
		settlementGrace: opts.SettlementGrace,
		now:             time.Now,
	}, nil
}

// isLegacyExitSettlement reports whether a persisted v4-or-older Settlement
// has the schema shape of the pre-registered-Grant legacy exit path. Before
// GrantRecords were mandatory, Settlement had no ClientPub/BudgetSubject/
// GrantVersion and no permissionless NodeReport flag; only the legacy exit
// AuditReport path (anchored at exit L2 forward/reverse) could produce such a
// record. A record carrying any post-legacy grant/NodeReport marker must not be
// silently guessed into L2.
func isLegacyExitSettlement(s Settlement) bool {
	return s.ClientPub == "" && s.BudgetSubject == "" && s.GrantVersion == 0 && !s.Permissionless
}

func legacyExitLink(session, dir string) string {
	if dir == DirectionReverse {
		return linkmeter.ReverseLinkID(session, 2)
	}
	return linkmeter.LinkID(session, 2)
}

// migratedSettlementLink resolves and validates Settlement.Link deterministically.
// fromVersion is the state version observed before normalize upgrades it.
func migratedSettlementLink(st *State, s Settlement, dir string, fromVersion int) (string, error) {
	if rec, ok := st.Grants[s.GrantHash]; ok {
		if rec.Session != s.Session || rec.Client != s.Client || rec.Node != s.Node ||
			rec.Epoch != s.Epoch || rec.Direction != dir {
			return "", fmt.Errorf("settlement scope does not match registered grant %s", s.GrantHash)
		}
		if rec.Link == "" {
			return "", fmt.Errorf("registered grant %s has empty link", s.GrantHash)
		}
		if s.Link != "" && s.Link != rec.Link {
			return "", fmt.Errorf("settlement link %q does not match registered grant link %q", s.Link, rec.Link)
		}
		return rec.Link, nil
	}
	if !isLegacyExitSettlement(s) {
		return "", fmt.Errorf("settlement has no registered grant and is not a legacy exit record")
	}
	inferred := legacyExitLink(s.Session, dir)
	if s.Link != "" {
		if s.Link != inferred {
			return "", fmt.Errorf("legacy exit settlement link %q does not match inferred %q", s.Link, inferred)
		}
		return s.Link, nil
	}
	if fromVersion > 4 {
		return "", fmt.Errorf("v%d settlement is missing link and has no registered grant", fromVersion)
	}
	return inferred, nil
}

// normalize upgrades defaults and derives aggregate counters from the primary
// records (nodes and settlements), so a hand-edited or older state file cannot
// make Treasury/Paid disagree with the entries shown by GET /state.
func normalize(st *State) error {
	fromVersion := st.Version
	if st.Version == 0 {
		st.Version = StateVersion
	}
	if st.Version < StateVersion {
		// Older states had no grant/client-binding maps or Settlement.Link;
		// empty maps are valid and settlements are migrated below.
		st.Version = StateVersion
	}
	if st.Version > StateVersion {
		return fmt.Errorf("state version %d is newer than supported %d", st.Version, StateVersion)
	}
	if st.Nodes == nil {
		st.Nodes = map[string]Node{}
	}
	if st.Grants == nil {
		st.Grants = map[string]GrantRecord{}
	}
	if st.GrantKeys == nil {
		st.GrantKeys = map[string]string{}
	}
	if st.ClientBindings == nil {
		st.ClientBindings = map[string]ClientBinding{}
	}
	if st.PubOwners == nil {
		st.PubOwners = map[string]string{}
	}
	if st.SessionOwners == nil {
		st.SessionOwners = map[string]string{}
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

	// Rebuild the grant lineage index from the records and bind every client
	// id to one signing key/budget subject. This is derived state: a
	// hand-edited GrantKeys map cannot point a lineage at the wrong grant.
	st.GrantKeys = map[string]string{}
	type grantLineage struct {
		hash    string
		version uint64
	}
	lineage := map[string]grantLineage{}
	for hash, g := range st.Grants {
		if !linkmeter.IsAuditHash(hash) || g.GrantHash != hash {
			return fmt.Errorf("grant %q has a malformed hash", hash)
		}
		if g.GrantVersion == 0 || g.Session == "" || g.Client == "" || g.Node == "" ||
			g.Link == "" || g.Nonce == "" {
			return fmt.Errorf("grant %s is missing required fields", hash)
		}
		if g.Direction != usage.DirectionForward && g.Direction != usage.DirectionReverse {
			return fmt.Errorf("grant %s has invalid direction %q", hash, g.Direction)
		}
		if g.Epoch <= 0 || g.MaxBytes < 0 || g.MaxPackets < 0 || g.Price < 0 || g.Expiry <= 0 {
			return fmt.Errorf("grant %s has invalid numeric fields", hash)
		}
		if g.UsedBytes < 0 || g.UsedPackets < 0 ||
			g.UsedBytes > g.MaxBytes || g.UsedPackets > g.MaxPackets {
			return fmt.Errorf("grant %s has invalid used/cap fields", hash)
		}
		if len(g.ClientPub) != ed25519.PublicKeySize || len(g.ReceiptPub) != ed25519.PublicKeySize {
			return fmt.Errorf("grant %s has malformed client/receipt keys", hash)
		}
		if g.BudgetSubject == "" {
			return fmt.Errorf("grant %s has no budget subject", hash)
		}
		if _, ok := st.Nodes[g.Node]; !ok {
			return fmt.Errorf("grant %s references unknown node %q", hash, g.Node)
		}
		// The grant price is locked by the signed grant. The node may later
		// change its price; old grants must stay loadable and settle at their
		// signed price, so this is deliberately not compared to node.Price.
		binding, ok := st.ClientBindings[g.Client]
		if !ok {
			st.ClientBindings[g.Client] = ClientBinding{
				Client: g.Client, Pub: append([]byte(nil), g.ClientPub...),
				BudgetSubject: g.BudgetSubject, BoundAt: g.RegisteredAt,
			}
		} else if !bytes.Equal(binding.Pub, g.ClientPub) || binding.BudgetSubject != g.BudgetSubject {
			return fmt.Errorf("grant %s conflicts with the client binding for %q", hash, g.Client)
		}
		key := grantKey(g.Client, g.Session, g.Node, g.Epoch, g.Link, g.Direction)
		cur, ok := lineage[key]
		if ok && cur.version == g.GrantVersion {
			return fmt.Errorf("grants %s and %s share lineage version %d", cur.hash, hash, g.GrantVersion)
		}
		if !ok || g.GrantVersion > cur.version {
			lineage[key] = grantLineage{hash: hash, version: g.GrantVersion}
		}
	}
	for key, l := range lineage {
		st.GrantKeys[key] = l.hash
	}
	// Rebuild session -> client. A session id is a global evidence key; a
	// legacy state that contains the same session under two clients is kept
	// readable but marked ambiguous, so no new grant or legacy settlement can
	// claim it. Both registered grants and settled records contribute owners;
	// legacy settlements used to be invisible to this index.
	st.SessionOwners = map[string]string{}
	ambiguous := map[string]bool{}
	claimSessionOwner := func(session, client string) {
		if ambiguous[session] {
			return
		}
		if owner, ok := st.SessionOwners[session]; ok && owner != client {
			ambiguous[session] = true
			delete(st.SessionOwners, session)
			return
		}
		st.SessionOwners[session] = client
	}
	for _, g := range st.Grants {
		claimSessionOwner(g.Session, g.Client)
	}
	// Rebuild the reverse pub -> client index. One signing key may own exactly
	// one client id; this is what stops a key from inheriting several budgets.
	st.PubOwners = map[string]string{}
	for id, b := range st.ClientBindings {
		if id == "" || len(b.Pub) != ed25519.PublicKeySize || b.BudgetSubject == "" {
			return fmt.Errorf("client binding %q is malformed", id)
		}
		b.Client = id
		b.Pub = append([]byte(nil), b.Pub...)
		st.ClientBindings[id] = b
		pubHex := hex.EncodeToString(b.Pub)
		if owner, ok := st.PubOwners[pubHex]; ok && owner != id {
			return fmt.Errorf("signing key %s is bound to both %q and %q", pubHex, owner, id)
		}
		st.PubOwners[pubHex] = id
	}

	type settlementKey struct {
		client    string
		session   string
		node      string
		epoch     int64
		direction string
		link      string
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
			settlement.Packets < 0 || settlement.Amount < 0 || settlement.Price < 0 {
			return fmt.Errorf("settlement %d has an invalid epoch or negative field", i)
		}
		dir, err := NormalizeDirection(settlement.Direction)
		if err != nil {
			return fmt.Errorf("settlement %d: %w", i, err)
		}
		settlement.Direction = dir
		link, err := migratedSettlementLink(st, settlement, dir, fromVersion)
		if err != nil {
			return fmt.Errorf("settlement %d: %w", i, err)
		}
		settlement.Link = link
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
		if settlement.HeldBytes < 0 || settlement.HeldPackets < 0 {
			return fmt.Errorf("settlement %d has negative held bytes/packets", i)
		}
		if (settlement.HeldBytes > 0 || settlement.HeldPackets > 0) && settlement.HeldReason == "" {
			return fmt.Errorf("settlement %d has held amounts without a reason", i)
		}
		if settlement.ClientPub != "" && !linkmeter.IsAuditHash(settlement.ClientPub) {
			return fmt.Errorf("settlement %d has a malformed client_pub", i)
		}
		node, ok := st.Nodes[settlement.Node]
		if !ok {
			return fmt.Errorf("settlement %d references unknown node %q", i, settlement.Node)
		}
		// Pre-v4 records have no Price and were priced with node.Price. New
		// records carry the grant-locked price explicitly, so a later node
		// price change cannot rewrite an already accepted settlement.
		price := settlement.Price
		if price == 0 {
			price = node.Price
		}
		if settlement.Bytes != 0 && price > maxInt64/settlement.Bytes {
			return fmt.Errorf("settlement %d amount multiplication overflows", i)
		}
		if settlement.Amount != settlement.Bytes*price {
			return fmt.Errorf("settlement %d amount %d != bytes %d * price %d",
				i, settlement.Amount, settlement.Bytes, price)
		}
		settlement.Price = price
		st.Settlements[i] = settlement
		key := settlementKey{client: settlement.Client, session: settlement.Session,
			node: settlement.Node, epoch: settlement.Epoch, direction: dir, link: link}
		if _, duplicate := seen[key]; duplicate {
			return fmt.Errorf("duplicate settlement for client %q session %q node %q epoch %d direction %s link %s",
				settlement.Client, settlement.Session, settlement.Node, settlement.Epoch, dir, link)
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
		claimSessionOwner(settlement.Session, settlement.Client)
	}
	for session := range ambiguous {
		st.SessionOwners[session] = ""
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
