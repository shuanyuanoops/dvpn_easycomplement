// Package chainstore implements the single-process simulated ledger behind
// cmd/chaind.
//
// It is deliberately not a blockchain: there is no consensus, no peer-to-peer
// gossip, no block production and no reorg handling. Every write is validated
// and persisted by the one process that owns the state file. The purpose is to
// pin down the on-chain boundary from docs/CHAIN.md so a real chain adapter can
// replace this package later.
//
// What is stored: relay registration (public key, endpoint, region, price,
// stake), usage settlements (client/node ids, epoch, paid bytes/packets, amount,
// grant/claim hashes, mandatory auditor report hash, optional client-signed
// audit summary hash) and aggregate counters. What is never accepted or stored:
// payload, target addresses, raw grant/claim documents, raw audit reports or
// per-link ledgers, raw audit summary evidence, per-packet logs or temporary
// keys. Every settlement must carry an auditor report; it is verified against
// the provisioned trust anchor before acceptance and then reduced to its
// single-use hash. The audit summary hash is an independent, optional binding;
// it never replaces the mandatory audit report hash.
package chainstore

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"dvpn-sim/internal/linkmeter"
)

// MinStake is the minimum registration stake, in the same unit as Amount.
const MinStake = int64(100)

// StateVersion is the schema version written to the JSON state file.
const StateVersion = 1

// SettleDirection names the independently settled service direction. The empty
// string is accepted as FORWARD for backward compatibility with existing
// clients and state files.
const (
	DirectionForward = "FORWARD"
	DirectionReverse = "REVERSE"
)

var (
	// ErrInvalidRequest covers malformed or incomplete requests.
	ErrInvalidRequest = errors.New("invalid request")
	// ErrDuplicateNode means the node id is already registered.
	ErrDuplicateNode = errors.New("duplicate node")
	// ErrBadSignature means pub/sig are malformed or do not verify.
	ErrBadSignature = errors.New("bad signature")
	// ErrLowStake means a registration stake is below MinStake.
	ErrLowStake = errors.New("stake below minimum")
	// ErrUnknownNode means a settlement names a node that is not registered.
	ErrUnknownNode = errors.New("unknown node")
	// ErrInactiveNode means the node is inactive or has no positive stake.
	ErrInactiveNode = errors.New("node inactive or stake not positive")
	// ErrDuplicateEpoch means (session, node, epoch, direction) was already
	// settled. The name is kept for compatibility with earlier callers.
	ErrDuplicateEpoch = errors.New("session/node/epoch/direction already settled")
	// ErrInvalidDirection means the settlement direction is not FORWARD or
	// REVERSE (the empty string is accepted as FORWARD).
	ErrInvalidDirection = errors.New("invalid settlement direction")
	// ErrReverseAuthRequired means a reverse settlement did not carry a valid
	// client-signed reverse authorization.
	ErrReverseAuthRequired = errors.New("reverse authorization required")
	// ErrReverseAuthMismatch means the reverse authorization names different
	// identities or a smaller cap than the settlement requests.
	ErrReverseAuthMismatch = errors.New("reverse authorization mismatch")
	// ErrInvalidEpoch means a settlement epoch is not positive.
	ErrInvalidEpoch = errors.New("epoch must be positive")
	// ErrAmountMismatch means the settlement amount is not exactly
	// bytes * node_price.
	ErrAmountMismatch = errors.New("amount does not match bytes * node price")
	// ErrAuditReused means an audit report hash was already consumed by a
	// previous settlement. An audit report is single-use.
	ErrAuditReused = errors.New("auditor report already used")
	// ErrNegativeValue means a numeric field was negative.
	ErrNegativeValue = errors.New("negative value")
	// ErrOverflow means a counter would overflow int64.
	ErrOverflow = errors.New("counter overflow")
	// ErrAuditRequired means the store is configured to require a signed
	// auditor report and the settlement did not carry one.
	ErrAuditRequired = errors.New("auditor report required")
	// ErrBadAudit means an attached audit report is malformed, has a bad
	// signature, failed verification, or is not a PASS report.
	ErrBadAudit = errors.New("bad auditor report")
	// ErrAuditMismatch means the audit report is validly signed but does not
	// describe this settlement (session, totals or audit hash differ).
	ErrAuditMismatch = errors.New("auditor report mismatch")
)

// Options configures a Store.
//
// Settlements always fail closed: no auditor trust anchor means no settlement,
// and a settlement without a signed PASS audit report is rejected. There is no
// "trust the key embedded in the report" mode.
type Options struct {
	// AuditorPub is the audit trust anchor. It must be provisioned out of
	// band, never learned from the request. An empty value is legal for
	// register-only stores, but every Settle call is then rejected with
	// ErrAuditRequired.
	AuditorPub ed25519.PublicKey
}

// RegisterRequest is the JSON body of POST /register. Pub and Sig are raw
// Ed25519 bytes, so encoding/json represents them as base64 strings.
type RegisterRequest struct {
	Node     string `json:"node"`
	Endpoint string `json:"endpoint"`
	Region   string `json:"region"`
	Price    int64  `json:"price"`
	Stake    int64  `json:"stake"`
	Pub      []byte `json:"pub"`
	Sig      []byte `json:"sig"`
}

// ReverseGrant is the client-signed authorization for reverse-direction
// service. The existing usage.Grant authorizes forward WireBytes only; a node
// must not settle reverse service merely because reverse receipts exist. The
// reverse grant caps the reverse bytes/packets the client is willing to pay
// for, and is single-purpose (it is signed under a distinct domain).
//
// The raw document is never stored on chain; only its hash is persisted.
type ReverseGrant struct {
	Session string `json:"session"`
	Client  string `json:"client"`
	Node    string `json:"node"`
	Epoch   int64  `json:"epoch"`
	Bytes   int64  `json:"bytes"`
	Packets int64  `json:"packets"`
	Pub     []byte `json:"pub"`
	Sig     []byte `json:"sig"`
}

// ReverseGrantMessage is the canonical byte string signed by the client.
func ReverseGrantMessage(g ReverseGrant) []byte {
	return []byte(fmt.Sprintf("chaind-reverse-grant-v1|%s|%s|%s|%d|%d|%d|%x",
		g.Session, g.Client, g.Node, g.Epoch, g.Bytes, g.Packets, g.Pub))
}

// SignReverseGrant fills Pub from priv and signs the canonical message.
func SignReverseGrant(g *ReverseGrant, priv ed25519.PrivateKey) {
	g.Pub = append([]byte(nil), priv.Public().(ed25519.PublicKey)...)
	g.Sig = ed25519.Sign(priv, ReverseGrantMessage(*g))
}

// VerifyReverseGrant checks the authorization signature and basic shape.
func VerifyReverseGrant(g ReverseGrant) error {
	if g.Session == "" || g.Client == "" || g.Node == "" {
		return fmt.Errorf("%w: session, client and node are required", ErrInvalidRequest)
	}
	if g.Epoch <= 0 {
		return fmt.Errorf("%w: reverse grant epoch=%d", ErrInvalidEpoch, g.Epoch)
	}
	if g.Bytes < 0 || g.Packets < 0 {
		return fmt.Errorf("%w: reverse grant bytes=%d packets=%d", ErrNegativeValue, g.Bytes, g.Packets)
	}
	if len(g.Pub) != ed25519.PublicKeySize || len(g.Sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: reverse grant key/signature size", ErrBadSignature)
	}
	if !ed25519.Verify(ed25519.PublicKey(g.Pub), ReverseGrantMessage(g), g.Sig) {
		return fmt.Errorf("%w: reverse grant", ErrBadSignature)
	}
	return nil
}

// ReverseGrantHash is the stable identifier of the complete signed reverse
// grant. The chain persists only this hash.
func ReverseGrantHash(g ReverseGrant) (string, error) {
	b, err := json.Marshal(g)
	if err != nil {
		return "", fmt.Errorf("chainstore: encode reverse grant: %w", err)
	}
	h := sha256.New()
	h.Write([]byte("dvpn-reverse-grant-v1"))
	h.Write([]byte{0})
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// SettleRequest is the JSON body of POST /settle.
//
// Pub/Sig are the client's Ed25519 key and signature, base64 in JSON because
// they are []byte. Clients are not registered in this simulation, so the
// ledger authenticates the statement but does not maintain a client balance.
//
// Direction makes the idempotency key (session, node, epoch, direction), so a
// forward and a reverse settlement for the same run are separate records. The
// empty direction means FORWARD for backward compatibility. Reverse settlement
// additionally requires a client-signed ReverseGrant, because the forward usage
// grant authorizes only the forward direction.
//
// Audit and AuditHash are optional for backward compatibility, but when the
// store was opened with Options.AuditorPub every settlement must carry a PASS
// report signed by that auditor. The report is verified and then discarded:
// only AuditHash is persisted. AuditHash is part of the client-signed canonical
// message whenever it is non-empty, so it cannot be altered in transit. The
// same report hash may be used once per direction; a second use in the same
// direction is rejected.
//
// AuditSummaryHash is an optional, separately client-signed reference to the
// key-audit summary. It is validated as lowercase 64-hex when present and
// persisted verbatim; the summary evidence itself is never accepted on chain.
// It is an additional binding, not a replacement for AuditHash: a settlement
// still fails closed without a verified auditor report and matching AuditHash.
type SettleRequest struct {
	Session   string                 `json:"session"`
	Client    string                 `json:"client"`
	Node      string                 `json:"node"`
	Epoch     int64                  `json:"epoch"`
	Direction string                 `json:"direction,omitempty"`
	Bytes     int64                  `json:"bytes"`
	Packets   int64                  `json:"packets"`
	Amount    int64                  `json:"amount"`
	GrantHash string                 `json:"grant_hash"`
	ClaimHash string                 `json:"claim_hash"`
	Audit     *linkmeter.AuditReport `json:"audit,omitempty"`
	AuditHash string                 `json:"audit_hash,omitempty"`
	// AuditSummaryHash is the optional SHA-256 of the key-audit summary. The
	// raw summary is never submitted or persisted.
	AuditSummaryHash string `json:"audit_summary_hash,omitempty"`
	// ReverseGrant is the client-signed reverse-direction authorization. It is
	// verified and reduced to ReverseGrantHash; the raw document is never
	// persisted or put on chain.
	ReverseGrant     *ReverseGrant `json:"reverse_grant,omitempty"`
	ReverseGrantHash string        `json:"reverse_grant_hash,omitempty"`
	Pub              []byte        `json:"pub"`
	Sig              []byte        `json:"sig"`
}

// Node is the persisted registry record. Register signatures are verified and
// then discarded; only the long-term public key is retained.
type Node struct {
	Node     string `json:"node"`
	Endpoint string `json:"endpoint"`
	Region   string `json:"region"`
	Price    int64  `json:"price"`
	Stake    int64  `json:"stake"`
	Pub      []byte `json:"pub"`
	Active   bool   `json:"active"`
	Earned   int64  `json:"earned"`
}

// Settlement is the persisted result of one accepted POST /settle. It stores
// only hashes and aggregates, never the raw grant/claim, audit report, audit
// summary evidence or payload. AuditHash is the report id (SHA-256 of the
// signed audit claim); the per-link ledgers and the report body are not
// retained. AuditSummaryHash is the optional client-signed key-audit summary
// hash and is stored next to, not instead of, AuditHash.
type Settlement struct {
	Session   string `json:"session"`
	Client    string `json:"client"`
	Node      string `json:"node"`
	Epoch     int64  `json:"epoch"`
	Direction string `json:"direction,omitempty"`
	Bytes     int64  `json:"bytes"`
	Packets   int64  `json:"packets"`
	Amount    int64  `json:"amount"`
	GrantHash string `json:"grant_hash"`
	ClaimHash string `json:"claim_hash"`
	AuditHash string `json:"audit_hash,omitempty"`
	// AuditSummaryHash is the optional client-signed SHA-256 of the key-audit
	// summary. It is independent of AuditHash and the raw summary is never
	// persisted.
	AuditSummaryHash string `json:"audit_summary_hash,omitempty"`
	// ReverseGrantHash is present for reverse settlements; the raw grant is
	// never persisted.
	ReverseGrantHash string `json:"reverse_grant_hash,omitempty"`
}

// State is the whole ledger and also the JSON document returned by GET /state.
// Nodes is keyed by node id; Settlements is ordered by acceptance time.
//
// Treasury is the total stake currently held by the simulated ledger (sum of
// node stakes). Paid is the cumulative amount credited to nodes by settlements.
// There is no fee or slashing in this API, so the two counters are independent:
// a settlement increases Paid and Earned but does not move stake.
type State struct {
	Version     int             `json:"version"`
	Nodes       map[string]Node `json:"nodes"`
	Settlements []Settlement    `json:"settlements"`
	Treasury    int64           `json:"treasury"`
	Paid        int64           `json:"paid"`
}

func emptyState() State {
	return State{
		Version:     StateVersion,
		Nodes:       map[string]Node{},
		Settlements: []Settlement{},
	}
}

func (s State) clone() State {
	c := State{
		Version:     s.Version,
		Nodes:       make(map[string]Node, len(s.Nodes)),
		Settlements: make([]Settlement, len(s.Settlements)),
		Treasury:    s.Treasury,
		Paid:        s.Paid,
	}
	copy(c.Settlements, s.Settlements)
	for id, n := range s.Nodes {
		n.Pub = append([]byte(nil), n.Pub...)
		c.Nodes[id] = n
	}
	return c
}

// Store owns the ledger state and serializes all reads and writes. If path is
// empty the store is memory-only; otherwise every accepted write is persisted
// before the new state becomes visible. auditorPub is immutable after Open and
// is the trust anchor for audit-gated settlements.
type Store struct {
	mu         sync.Mutex
	path       string
	state      State
	auditorPub ed25519.PublicKey
}

// AuditRequired reports whether new settlements must carry a valid auditor
// report. Settlements always require one; a store without a configured trust
// anchor cannot verify any report and rejects every settlement.
func (s *Store) AuditRequired() bool { return true }

// RegisterMessage returns the exact canonical byte string signed by a relay
// for POST /register:
//
//	chaind-register-v1|<node>|<endpoint>|<region>|<price>|<stake>|<hex pub>
//
// Integers are decimal, pub is lowercase hex, and the domain tag prevents a
// register signature from being replayed as any other kind of signature.
// Callers should normally use SignRegister instead of building this by hand.
func RegisterMessage(req RegisterRequest) []byte {
	return []byte(fmt.Sprintf("chaind-register-v1|%s|%s|%s|%d|%d|%x",
		req.Node, req.Endpoint, req.Region, req.Price, req.Stake, req.Pub))
}

// NormalizeDirection maps the empty legacy direction to FORWARD and validates
// the explicit values. It is the single source of truth for the settlement
// idempotency key.
func NormalizeDirection(s string) (string, error) {
	switch s {
	case "":
		return DirectionForward, nil
	case DirectionForward, DirectionReverse:
		return s, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrInvalidDirection, s)
	}
}

// SettleMessage returns the exact canonical byte string signed by the client
// for POST /settle:
//
//	chaind-settle-v1|<session>|<client>|<node>|<epoch>|<bytes>|<packets>|<amount>|<grant_hash>|<claim_hash>|<hex pub>
//
// When AuditHash is non-empty it is appended as "|<hash>", so a client-signed
// settlement cannot have its audit reference swapped. When AuditSummaryHash is
// non-empty it is appended as "|audit_summary=<hash>"; the explicit tag keeps
// it distinct from AuditHash and binds the optional summary to the client
// signature. When Direction is non-empty it is appended as
// "|direction=FORWARD|REVERSE", and a reverse settlement also appends
// "|reverse_grant=<hash>". An empty optional field produces the historical
// message, keeping old signatures valid for forward-only stores.
func SettleMessage(req SettleRequest) []byte {
	msg := fmt.Sprintf("chaind-settle-v1|%s|%s|%s|%d|%d|%d|%d|%s|%s|%x",
		req.Session, req.Client, req.Node, req.Epoch, req.Bytes, req.Packets,
		req.Amount, req.GrantHash, req.ClaimHash, req.Pub)
	if req.AuditHash != "" {
		msg += "|" + req.AuditHash
	}
	if req.AuditSummaryHash != "" {
		msg += "|audit_summary=" + req.AuditSummaryHash
	}
	if req.Direction != "" {
		msg += "|direction=" + req.Direction
	}
	if req.ReverseGrantHash != "" {
		msg += "|reverse_grant=" + req.ReverseGrantHash
	}
	return []byte(msg)
}

// SignRegister fills Pub from priv and signs the canonical register message.
func SignRegister(req *RegisterRequest, priv ed25519.PrivateKey) {
	req.Pub = append([]byte(nil), priv.Public().(ed25519.PublicKey)...)
	req.Sig = ed25519.Sign(priv, RegisterMessage(*req))
}

// SignSettle fills Pub from priv and signs the canonical settlement message.
func SignSettle(req *SettleRequest, priv ed25519.PrivateKey) {
	req.Pub = append([]byte(nil), priv.Public().(ed25519.PublicKey)...)
	req.Sig = ed25519.Sign(priv, SettleMessage(*req))
}

// Register validates and accepts a relay registration. Duplicate node ids, a
// stake below MinStake, negative prices and bad signatures are rejected.
func (s *Store) Register(req RegisterRequest) (Node, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := validateRegister(req); err != nil {
		return Node{}, err
	}

	next := s.state.clone()
	if _, exists := next.Nodes[req.Node]; exists {
		return Node{}, fmt.Errorf("%w: %q", ErrDuplicateNode, req.Node)
	}
	if req.Stake > maxInt64-next.Treasury {
		return Node{}, fmt.Errorf("%w: stake would overflow treasury", ErrOverflow)
	}

	node := Node{
		Node:     req.Node,
		Endpoint: req.Endpoint,
		Region:   req.Region,
		Price:    req.Price,
		Stake:    req.Stake,
		Pub:      append([]byte(nil), req.Pub...),
		Active:   true,
	}
	next.Nodes[node.Node] = node
	next.Treasury += req.Stake

	if err := s.save(next); err != nil {
		return Node{}, err
	}
	s.state = next
	return node, nil
}

// Settle validates and accepts one settlement for
// (session, node, epoch, direction). Direction is explicit: FORWARD and REVERSE
// are independent records, each with its own idempotency key. The node must be
// registered, active and have positive stake; the epoch must be positive; the
// direction key must be unique; an audit report must be present, signed by the
// provisioned auditor, single-use per direction, and must bind the same
// client/node/epoch/session/grant_hash/claim_hash as this request. A forward
// settlement settles the report's verified forward totals; a reverse
// settlement settles the report's verified reverse totals and additionally
// requires a client-signed ReverseGrant. The amount is exactly eligible bytes
// * node.Price. The report and reverse grant themselves are discarded; only
// their hashes are stored. An optional AuditSummaryHash is carried through to
// the persisted Settlement only after shape validation and client signature
// verification; it never substitutes for the mandatory audit report. The
// amount is credited to the node's Earned counter.
func (s *Store) Settle(req SettleRequest) (Settlement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	dir, err := NormalizeDirection(req.Direction)
	if err != nil {
		return Settlement{}, err
	}
	if err := validateSettle(req); err != nil {
		return Settlement{}, err
	}

	next := s.state.clone()
	node, ok := next.Nodes[req.Node]
	if !ok {
		return Settlement{}, fmt.Errorf("%w: %q", ErrUnknownNode, req.Node)
	}
	if !node.Active || node.Stake <= 0 {
		return Settlement{}, fmt.Errorf("%w: %q", ErrInactiveNode, req.Node)
	}
	auditHash, err := s.checkAudit(req, dir)
	if err != nil {
		return Settlement{}, err
	}

	for _, existing := range next.Settlements {
		existingDir, dirErr := NormalizeDirection(existing.Direction)
		if dirErr != nil {
			existingDir = existing.Direction
		}
		if existing.Session == req.Session && existing.Node == req.Node &&
			existing.Epoch == req.Epoch && existingDir == dir {
			return Settlement{}, fmt.Errorf("%w: session=%s node=%s epoch=%d direction=%s",
				ErrDuplicateEpoch, req.Session, req.Node, req.Epoch, dir)
		}
	}

	// The chain, not the client or the auditor, owns the price relation.
	if req.Bytes != 0 && node.Price > maxInt64/req.Bytes {
		return Settlement{}, fmt.Errorf("%w: amount multiplication", ErrOverflow)
	}
	wantAmount := req.Bytes * node.Price
	if req.Amount != wantAmount {
		return Settlement{}, fmt.Errorf("%w: amount=%d bytes=%d price=%d want=%d",
			ErrAmountMismatch, req.Amount, req.Bytes, node.Price, wantAmount)
	}
	if req.Amount > maxInt64-node.Earned {
		return Settlement{}, fmt.Errorf("%w: node earned", ErrOverflow)
	}
	if req.Amount > maxInt64-next.Paid {
		return Settlement{}, fmt.Errorf("%w: paid total", ErrOverflow)
	}

	settlement := Settlement{
		Session:          req.Session,
		Client:           req.Client,
		Node:             req.Node,
		Epoch:            req.Epoch,
		Direction:        dir,
		Bytes:            req.Bytes,
		Packets:          req.Packets,
		Amount:           req.Amount,
		GrantHash:        req.GrantHash,
		ClaimHash:        req.ClaimHash,
		AuditHash:        auditHash,
		AuditSummaryHash: req.AuditSummaryHash,
		ReverseGrantHash: req.ReverseGrantHash,
	}
	node.Earned += req.Amount
	next.Nodes[node.Node] = node
	next.Settlements = append(next.Settlements, settlement)
	next.Paid += req.Amount

	if err := s.save(next); err != nil {
		return Settlement{}, err
	}
	s.state = next
	return settlement, nil
}

// StakeRequest is the JSON body of POST /stake. The stake update is signed by
// the node's own key under a distinct domain so it cannot be replayed as a
// registration or a settlement.
type StakeRequest struct {
	Node  string `json:"node"`
	Stake int64  `json:"stake"`
	Pub   []byte `json:"pub"`
	Sig   []byte `json:"sig"`
}

// StakeMessage is the canonical string signed for POST /stake:
//
//	chaind-stake-v1|<node>|<stake>|<hex pub>
func StakeMessage(req StakeRequest) []byte {
	return []byte(fmt.Sprintf("chaind-stake-v1|%s|%d|%x", req.Node, req.Stake, req.Pub))
}

// SignStake fills Pub from priv and signs the canonical stake message.
func SignStake(req *StakeRequest, priv ed25519.PrivateKey) {
	req.Pub = append([]byte(nil), priv.Public().(ed25519.PublicKey)...)
	req.Sig = ed25519.Sign(priv, StakeMessage(*req))
}

// UpdateStake replaces a registered node's stake. The node owner must sign the
// update. The minimum stake rule is enforced so a node cannot silently become
// ineligible while remaining registered.
func (s *Store) UpdateStake(req StakeRequest) (Node, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if req.Node == "" {
		return Node{}, fmt.Errorf("%w: node is required", ErrInvalidRequest)
	}
	if req.Stake < MinStake {
		return Node{}, fmt.Errorf("%w: stake=%d minimum=%d", ErrLowStake, req.Stake, MinStake)
	}
	if len(req.Pub) != ed25519.PublicKeySize || len(req.Sig) != ed25519.SignatureSize {
		return Node{}, fmt.Errorf("%w: stake key/signature size", ErrBadSignature)
	}
	if !ed25519.Verify(ed25519.PublicKey(req.Pub), StakeMessage(req), req.Sig) {
		return Node{}, fmt.Errorf("%w: stake", ErrBadSignature)
	}

	next := s.state.clone()
	node, ok := next.Nodes[req.Node]
	if !ok {
		return Node{}, fmt.Errorf("%w: %q", ErrUnknownNode, req.Node)
	}
	if !bytes.Equal(node.Pub, req.Pub) {
		return Node{}, fmt.Errorf("%w: stake signed by a different node key", ErrBadSignature)
	}
	delta := req.Stake - node.Stake
	if delta > 0 && delta > maxInt64-next.Treasury {
		return Node{}, fmt.Errorf("%w: treasury", ErrOverflow)
	}
	if delta < 0 && -delta > next.Treasury {
		return Node{}, fmt.Errorf("%w: treasury", ErrOverflow)
	}
	node.Stake = req.Stake
	next.Nodes[node.Node] = node
	next.Treasury += delta
	if err := s.save(next); err != nil {
		return Node{}, err
	}
	s.state = next
	return node, nil
}

// Settlement status values returned by SettlementStatus.
const (
	SettlementSettled  = "SETTLED"
	SettlementNotFound = "NOT_FOUND"
)

// SettlementStatus is the answer to GET /settlement. Settlement is omitted
// when not found. The chain never exposes the raw audit report or reverse
// grant, only the reduced settlement record.
type SettlementStatus struct {
	Found      bool       `json:"found"`
	Status     string     `json:"status"`
	Settlement Settlement `json:"settlement,omitempty"`
}

// SettlementStatus looks up the settlement for
// (session, node, epoch, direction). Direction is normalized so the empty
// legacy value matches a stored forward settlement.
func (s *Store) SettlementStatus(session, node string, epoch int64, direction string) (SettlementStatus, error) {
	dir, err := NormalizeDirection(direction)
	if err != nil {
		return SettlementStatus{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, st := range s.state.Settlements {
		stDir, dirErr := NormalizeDirection(st.Direction)
		if dirErr != nil {
			stDir = st.Direction
		}
		if st.Session == session && st.Node == node && st.Epoch == epoch && stDir == dir {
			return SettlementStatus{Found: true, Status: SettlementSettled, Settlement: st}, nil
		}
	}
	return SettlementStatus{Found: false, Status: SettlementNotFound}, nil
}

// Snapshot returns a point-in-time deep copy of the public ledger state. It
// contains no payloads, raw grants/claims or request signatures.
func (s *Store) Snapshot() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.clone()
}

// checkAudit authenticates the mandatory audit report attached to a
// settlement and returns the audit hash to persist. It is called with the
// store lock held. dir is the normalized settlement direction.
//
// Rules (all fail closed):
//   - an auditor trust anchor must be configured;
//   - a full report is required;
//   - it must verify under the pinned key and pass the report consistency
//     checks (including any exit evidence the auditor attached);
//   - it must name exactly this settlement's session, client, node and epoch;
//   - it must carry exactly this settlement's grant_hash and claim_hash;
//   - forward: its paid bytes/packets and report totals must equal the settled
//     bytes/packets;
//   - reverse: a client-signed reverse authorization is required, it must name
//     the same session/client/node/epoch, the settled bytes/packets must fit
//     its cap, and the report's independently verified reverse totals must
//     equal the settled bytes/packets;
//   - the client must have signed the matching AuditHash;
//   - the report hash must not have been used by an earlier settlement in the
//     same direction. The same report may back one forward and one reverse
//     settlement, never two settlements of one direction.
func (s *Store) checkAudit(req SettleRequest, dir string) (string, error) {
	if len(s.auditorPub) == 0 {
		return "", fmt.Errorf("%w: no auditor trust anchor configured; settlement fails closed",
			ErrAuditRequired)
	}
	if req.Audit == nil {
		return "", fmt.Errorf("%w: a signed auditor report is mandatory", ErrAuditRequired)
	}

	report := *req.Audit
	if err := report.Verify(s.auditorPub); err != nil {
		return "", fmt.Errorf("%w: %v", ErrBadAudit, err)
	}
	if err := report.CheckConsistency(); err != nil {
		return "", fmt.Errorf("%w: %v", ErrBadAudit, err)
	}
	if report.Session != req.Session || report.Client != req.Client ||
		report.Node != req.Node || report.Epoch != req.Epoch {
		return "", fmt.Errorf("%w: report session=%q client=%q node=%q epoch=%d, settlement session=%q client=%q node=%q epoch=%d",
			ErrAuditMismatch,
			report.Session, report.Client, report.Node, report.Epoch,
			req.Session, req.Client, req.Node, req.Epoch)
	}
	if report.GrantHash != req.GrantHash || report.ClaimHash != req.ClaimHash {
		return "", fmt.Errorf("%w: report grant_hash=%q claim_hash=%q, settlement grant_hash=%q claim_hash=%q",
			ErrAuditMismatch, report.GrantHash, report.ClaimHash, req.GrantHash, req.ClaimHash)
	}

	switch dir {
	case DirectionForward:
		if req.ReverseGrant != nil || req.ReverseGrantHash != "" {
			return "", fmt.Errorf("%w: forward settlement carries reverse authorization", ErrInvalidRequest)
		}
		if report.PaidBytes != req.Bytes || report.PaidPackets != req.Packets ||
			report.Totals.Bytes != req.Bytes || report.Totals.Packets != req.Packets {
			return "", fmt.Errorf("%w: report paid bytes=%d packets=%d totals bytes=%d packets=%d, settlement bytes=%d packets=%d",
				ErrAuditMismatch, report.PaidBytes, report.PaidPackets,
				report.Totals.Bytes, report.Totals.Packets, req.Bytes, req.Packets)
		}
	case DirectionReverse:
		if req.ReverseGrant == nil {
			return "", fmt.Errorf("%w: reverse settlement requires a client-signed reverse authorization",
				ErrReverseAuthRequired)
		}
		if err := VerifyReverseGrant(*req.ReverseGrant); err != nil {
			return "", fmt.Errorf("%w: %v", ErrReverseAuthRequired, err)
		}
		rg := *req.ReverseGrant
		if rg.Session != req.Session || rg.Client != req.Client ||
			rg.Node != req.Node || rg.Epoch != req.Epoch {
			return "", fmt.Errorf("%w: reverse grant session=%q client=%q node=%q epoch=%d, settlement session=%q client=%q node=%q epoch=%d",
				ErrReverseAuthMismatch,
				rg.Session, rg.Client, rg.Node, rg.Epoch,
				req.Session, req.Client, req.Node, req.Epoch)
		}
		grantHash, err := ReverseGrantHash(rg)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrReverseAuthMismatch, err)
		}
		if req.ReverseGrantHash == "" || req.ReverseGrantHash != grantHash {
			return "", fmt.Errorf("%w: reverse_grant_hash %q, authorization hash %q",
				ErrReverseAuthMismatch, req.ReverseGrantHash, grantHash)
		}
		if req.Bytes > rg.Bytes || req.Packets > rg.Packets {
			return "", fmt.Errorf("%w: settlement bytes=%d packets=%d exceed reverse authorization bytes=%d packets=%d",
				ErrReverseAuthMismatch, req.Bytes, req.Packets, rg.Bytes, rg.Packets)
		}
		if report.ReverseTotals == nil || !report.ReverseTotals.Match {
			return "", fmt.Errorf("%w: report has no matching verified reverse totals", ErrAuditMismatch)
		}
		if report.ReverseTotals.Bytes != req.Bytes || report.ReverseTotals.Packets != req.Packets {
			return "", fmt.Errorf("%w: report reverse totals bytes=%d packets=%d, settlement bytes=%d packets=%d",
				ErrAuditMismatch, report.ReverseTotals.Bytes, report.ReverseTotals.Packets,
				req.Bytes, req.Packets)
		}
	default:
		return "", fmt.Errorf("%w: %q", ErrInvalidDirection, dir)
	}

	hash, err := report.Hash()
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrBadAudit, err)
	}
	if req.AuditHash == "" {
		return "", fmt.Errorf("%w: audit_hash is required with an audit report", ErrAuditMismatch)
	}
	if req.AuditHash != hash {
		return "", fmt.Errorf("%w: audit_hash %q, report hash %q", ErrAuditMismatch, req.AuditHash, hash)
	}
	for _, existing := range s.state.Settlements {
		if existing.AuditHash == "" || existing.AuditHash != hash {
			continue
		}
		existingDir, dirErr := NormalizeDirection(existing.Direction)
		if dirErr != nil {
			existingDir = existing.Direction
		}
		if existingDir == dir {
			return "", fmt.Errorf("%w: audit_hash %s direction %s", ErrAuditReused, hash, dir)
		}
	}
	return hash, nil
}

func validateRegister(req RegisterRequest) error {
	if req.Node == "" {
		return fmt.Errorf("%w: node is required", ErrInvalidRequest)
	}
	if len(req.Pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: pub must be %d bytes", ErrInvalidRequest, ed25519.PublicKeySize)
	}
	if len(req.Sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: sig must be %d bytes", ErrInvalidRequest, ed25519.SignatureSize)
	}
	if req.Price < 0 {
		return fmt.Errorf("%w: price=%d", ErrNegativeValue, req.Price)
	}
	if req.Stake < MinStake {
		return fmt.Errorf("%w: stake=%d minimum=%d", ErrLowStake, req.Stake, MinStake)
	}
	if !ed25519.Verify(ed25519.PublicKey(req.Pub), RegisterMessage(req), req.Sig) {
		return fmt.Errorf("%w: register", ErrBadSignature)
	}
	return nil
}

func validateSettle(req SettleRequest) error {
	if req.Session == "" || req.Client == "" || req.Node == "" {
		return fmt.Errorf("%w: session, client and node are required", ErrInvalidRequest)
	}
	if req.Epoch <= 0 {
		return fmt.Errorf("%w: epoch=%d", ErrInvalidEpoch, req.Epoch)
	}
	if req.Bytes < 0 || req.Packets < 0 || req.Amount < 0 {
		return fmt.Errorf("%w: bytes=%d packets=%d amount=%d",
			ErrNegativeValue, req.Bytes, req.Packets, req.Amount)
	}
	if !linkmeter.IsAuditHash(req.GrantHash) || !linkmeter.IsAuditHash(req.ClaimHash) {
		return fmt.Errorf("%w: grant_hash and claim_hash must be %d lowercase hex characters",
			ErrInvalidRequest, 64)
	}
	if req.AuditSummaryHash != "" && !linkmeter.IsAuditHash(req.AuditSummaryHash) {
		return fmt.Errorf("%w: audit_summary_hash must be %d lowercase hex characters",
			ErrInvalidRequest, 64)
	}
	if len(req.Pub) != ed25519.PublicKeySize || len(req.Sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: bad key or signature size", ErrBadSignature)
	}
	if !ed25519.Verify(ed25519.PublicKey(req.Pub), SettleMessage(req), req.Sig) {
		return fmt.Errorf("%w: settlement", ErrBadSignature)
	}
	return nil
}

const maxInt64 = int64(^uint64(0) >> 1)
