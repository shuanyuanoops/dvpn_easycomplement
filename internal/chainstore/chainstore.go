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
	"time"

	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/nodesettle"
	"dvpn-sim/internal/usage"
)

// MinStake is the minimum registration stake, in the same unit as Amount.
const MinStake = int64(100)

// StateVersion is the schema version written to the JSON state file.
//
// Version 4 adds the client dimension to grant lineage keys and settlement
// idempotency keys, records each settlement's locked price, and derives
// SessionOwners (session -> client). Version 3 state is upgraded on load: the
// new indexes are rebuilt from the grants and settlements already present.
const StateVersion = 5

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
	// ErrDuplicateEpoch means (client, session, node, epoch, direction) was
	// already settled. The name is kept for compatibility with earlier callers.
	ErrDuplicateEpoch = errors.New("client/session/node/epoch/direction already settled")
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
	// bytes * the registered Grant's locked price.
	ErrAmountMismatch = errors.New("amount does not match bytes * price")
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
	// ErrGrantRequired means a node-scoped settlement did not name a grant that
	// was registered on chain before the session opened.
	ErrGrantRequired = errors.New("registered client grant required")
	// ErrGrantMismatch means the registered grant names different identities,
	// link, direction or price than the settlement/report.
	ErrGrantMismatch = errors.New("client grant mismatch")
	// ErrGrantCap means the settlement would exceed the grant's remaining
	// bytes/packets cap.
	ErrGrantCap = errors.New("client grant cap exceeded")
	// ErrGrantExpired means the grant's signed expiry has passed.
	ErrGrantExpired = errors.New("client grant expired")
	// ErrGrantVersion means a replacement grant did not increase the version.
	ErrGrantVersion = errors.New("client grant version must increase")
	// ErrGrantShrink means a replacement grant tried to reduce an already
	// accepted cap or a cap below bytes/packets already settled.
	ErrGrantShrink = errors.New("accepted client grant cannot be shrunk")
	// ErrClientBinding means the client id is already bound to a different
	// signing key or budget subject.
	ErrClientBinding = errors.New("client identity already bound to another key/budget")
	// ErrPubBound means one signing key is already bound to a different client
	// id. Without this reverse index a key could create multiple client ids and
	// inherit several budgets.
	ErrPubBound = errors.New("signing key already bound to another client")
	// ErrSessionOwned means the session id was already claimed by a different
	// client. Session ids are global evidence keys (manifests, ledgers,
	// settlements), so two clients may not share one.
	ErrSessionOwned = errors.New("session id already owned by another client")
	// ErrSessionAmbiguous means a migrated state contains the same session id
	// under more than one client. Historical settlements remain readable, but
	// no new grant may claim that session.
	ErrSessionAmbiguous = errors.New("session id has conflicting owners")
	// ErrGrantSuperseded means the settlement references an older grant in a
	// lineage that has a newer registered version. The newer cap is absolute;
	// allowing the old grant to settle too would exceed that cap.
	ErrGrantSuperseded = errors.New("client grant was superseded by a newer version")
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

	// SettlementGrace extends a grant's signed Expiry for settlement only. A
	// grant authorizes service until Expiry; a settlement submitted later may
	// still pay for service that happened before it. The grace must be
	// explicit: zero keeps the historical "settle before Expiry" rule, while a
	// production chain should set it to at least one epoch plus the evidence
	// collection window.
	SettlementGrace time.Duration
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
	// NodeReport is the auditor-signed node-scoped settlement report for one
	// relay and one direction. It is mutually exclusive with Audit: the exit
	// path keeps using Audit unchanged, while a relay settlement uses
	// NodeReport. In either case AuditHash is the report id the client signs.
	NodeReport *nodesettle.Report `json:"node_report,omitempty"`
	AuditHash  string             `json:"audit_hash,omitempty"`
	// AuditSummaryHash is the optional SHA-256 of the key-audit summary. The
	// raw summary is never submitted or persisted.
	AuditSummaryHash string `json:"audit_summary_hash,omitempty"`
	// ReverseGrant is the client-signed reverse-direction authorization. It is
	// verified and reduced to ReverseGrantHash; the raw document is never
	// persisted or put on chain.
	ReverseGrant     *ReverseGrant `json:"reverse_grant,omitempty"`
	ReverseGrantHash string        `json:"reverse_grant_hash,omitempty"`
	// Permissionless means the client signed the grant once before the
	// session and does not sign this settlement. The registered grant plus the
	// auditor-signed node report authorize payment; anyone may submit it. Only
	// the NodeReport branch accepts this mode.
	Permissionless bool   `json:"permissionless,omitempty"`
	Pub            []byte `json:"pub"`
	Sig            []byte `json:"sig"`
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

// ClientBinding is the ledger's client id -> signing key / budget subject
// binding. The client id used to be an unbound string; a permissionless
// settlement must not let a new key inherit an old client's budget. The first
// registered grant for a client creates the binding; every later grant must
// present the same key and budget subject.
type ClientBinding struct {
	Client        string `json:"client"`
	Pub           []byte `json:"pub"`
	BudgetSubject string `json:"budget_subject"`
	BoundAt       int64  `json:"bound_at"`
}

// GrantRecord is the chain's normalized view of one client-signed pre-session
// grant. The raw signed document is verified at registration and then reduced
// to this record (plus its hash); the chain never stores the signature bytes.
// UsedBytes/UsedPackets are the cumulative settled amounts for this exact
// (session,node,epoch,link,direction) grant lineage.
type GrantRecord struct {
	GrantHash     string `json:"grant_hash"`
	GrantVersion  uint64 `json:"grant_version"`
	Session       string `json:"session"`
	Client        string `json:"client"`
	ClientPub     []byte `json:"client_pub"`
	BudgetSubject string `json:"budget_subject"`
	Node          string `json:"node"`
	Link          string `json:"link"`
	Direction     string `json:"direction"`
	Epoch         int64  `json:"epoch"`
	MaxBytes      int64  `json:"max_bytes"`
	MaxPackets    int64  `json:"max_packets"`
	Price         int64  `json:"price"`
	Expiry        int64  `json:"expiry"`
	Nonce         string `json:"nonce"`
	ReceiptPub    []byte `json:"receipt_pub"`
	RegisteredAt  int64  `json:"registered_at"`
	UsedBytes     int64  `json:"used_bytes"`
	UsedPackets   int64  `json:"used_packets"`
}

// GrantRequest is the JSON body of POST /grant.
type GrantRequest struct {
	Grant usage.Grant `json:"grant"`
}

// TotalBytes returns the absolute cap after the replacement rules are applied.
// It is the same as MaxBytes; it exists to make call sites read clearly.
func (r GrantRecord) TotalBytes() int64 { return r.MaxBytes }

// RemainingBytes returns the still-settleable cap. A malformed record
// (negative or Used > Max) reports zero remaining rather than a negative or
// overflowed value; grantForSettlement separately rejects such state.
func (r GrantRecord) RemainingBytes() int64 {
	if r.MaxBytes < 0 || r.UsedBytes < 0 || r.UsedBytes > r.MaxBytes {
		return 0
	}
	return r.MaxBytes - r.UsedBytes
}

// RemainingPackets returns the still-settleable packet cap, clamped to zero for
// malformed records.
func (r GrantRecord) RemainingPackets() int64 {
	if r.MaxPackets < 0 || r.UsedPackets < 0 || r.UsedPackets > r.MaxPackets {
		return 0
	}
	return r.MaxPackets - r.UsedPackets
}

// Settlement is the persisted result of one accepted POST /settle. It stores
// only hashes and aggregates, never the raw grant/claim, audit report, audit
// summary evidence or payload. AuditHash is the report id (SHA-256 of the
// signed path audit report, or of the signed node settlement report); the
// per-link ledgers and the report body are not retained. AuditSummaryHash is the optional client-signed key-audit summary
// hash and is stored next to, not instead of, AuditHash.
//
// Link is the Grant-authorized link scope derived from the verified
// GrantRecord/NodeReport (or, for legacy exit Audit compatibility, from the
// registered legacy Grant). It is part of the settlement idempotency key:
// (Client, Session, Node, Epoch, Direction, Link). Older v4 settlements lacked
// this field and are migrated deterministically on load by persist.normalize.
type Settlement struct {
	Session   string `json:"session"`
	Client    string `json:"client"`
	Node      string `json:"node"`
	Epoch     int64  `json:"epoch"`
	Direction string `json:"direction,omitempty"`
	Link      string `json:"link,omitempty"`
	Bytes     int64  `json:"bytes"`
	Packets   int64  `json:"packets"`
	Amount    int64  `json:"amount"`
	// Price is the per-byte price actually used for Amount. New settlements
	// always use the registered Grant's locked price (there is no node.Price
	// fallback). Zero means a pre-v4 record, upgraded on load.
	Price     int64  `json:"price,omitempty"`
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
	// ClientPub/BudgetSubject/GrantVersion bind the settlement to the
	// registered client identity and grant lineage. They are hex/empty when
	// the legacy exit path did not register a grant.
	ClientPub     string `json:"client_pub,omitempty"`
	BudgetSubject string `json:"budget_subject,omitempty"`
	GrantVersion  uint64 `json:"grant_version,omitempty"`
	// Permissionless is true when the client signed only the pre-session grant
	// and this settlement was submitted without a second client signature.
	Permissionless bool `json:"permissionless,omitempty"`
	// HeldBytes/HeldPackets are claimed but unconfirmed amounts. They are not
	// paid, not refunded, and not an escrow balance; they are an accounting
	// marker for evidence still under dispute or missing.
	HeldBytes   int64  `json:"held_bytes,omitempty"`
	HeldPackets int64  `json:"held_packets,omitempty"`
	HeldReason  string `json:"held_reason,omitempty"`
}

// State is the whole ledger and also the JSON document returned by GET /state.
// Nodes is keyed by node id; Settlements is ordered by acceptance time.
//
// Treasury is the total stake currently held by the simulated ledger (sum of
// node stakes). Paid is the cumulative amount credited to nodes by settlements.
// There is no fee or slashing in this API, so the two counters are independent:
// a settlement increases Paid and Earned but does not move stake.
type State struct {
	Version        int                      `json:"version"`
	Nodes          map[string]Node          `json:"nodes"`
	Grants         map[string]GrantRecord   `json:"grants,omitempty"`
	GrantKeys      map[string]string        `json:"grant_keys,omitempty"`
	ClientBindings map[string]ClientBinding `json:"client_bindings,omitempty"`
	// PubOwners is the reverse index of ClientBindings: hex signing pub ->
	// client id. It prevents one key from inheriting multiple client ids.
	PubOwners map[string]string `json:"pub_owners,omitempty"`
	// SessionOwners binds each session id to the client that first used it.
	// An empty value marks a legacy conflict: historical records stay
	// readable, but no new grant may claim that session.
	SessionOwners map[string]string `json:"session_owners,omitempty"`
	Settlements   []Settlement      `json:"settlements"`
	Treasury      int64             `json:"treasury"`
	Paid          int64             `json:"paid"`
}

func emptyState() State {
	return State{
		Version:        StateVersion,
		Nodes:          map[string]Node{},
		Grants:         map[string]GrantRecord{},
		GrantKeys:      map[string]string{},
		ClientBindings: map[string]ClientBinding{},
		PubOwners:      map[string]string{},
		SessionOwners:  map[string]string{},
		Settlements:    []Settlement{},
	}
}

func (s State) clone() State {
	c := State{
		Version:        s.Version,
		Nodes:          make(map[string]Node, len(s.Nodes)),
		Grants:         make(map[string]GrantRecord, len(s.Grants)),
		GrantKeys:      make(map[string]string, len(s.GrantKeys)),
		ClientBindings: make(map[string]ClientBinding, len(s.ClientBindings)),
		PubOwners:      make(map[string]string, len(s.PubOwners)),
		SessionOwners:  make(map[string]string, len(s.SessionOwners)),
		Settlements:    make([]Settlement, len(s.Settlements)),
		Treasury:       s.Treasury,
		Paid:           s.Paid,
	}
	copy(c.Settlements, s.Settlements)
	for id, n := range s.Nodes {
		n.Pub = append([]byte(nil), n.Pub...)
		c.Nodes[id] = n
	}
	for hash, g := range s.Grants {
		g.ClientPub = append([]byte(nil), g.ClientPub...)
		g.ReceiptPub = append([]byte(nil), g.ReceiptPub...)
		c.Grants[hash] = g
	}
	for key, hash := range s.GrantKeys {
		c.GrantKeys[key] = hash
	}
	for id, b := range s.ClientBindings {
		b.Pub = append([]byte(nil), b.Pub...)
		c.ClientBindings[id] = b
	}
	for pub, client := range s.PubOwners {
		c.PubOwners[pub] = client
	}
	for session, client := range s.SessionOwners {
		c.SessionOwners[session] = client
	}
	return c
}

// Store owns the ledger state and serializes all reads and writes. If path is
// empty the store is memory-only; otherwise every accepted write is persisted
// before the new state becomes visible. auditorPub is immutable after Open and
// is the trust anchor for audit-gated settlements.
type Store struct {
	mu              sync.Mutex
	path            string
	state           State
	auditorPub      ed25519.PublicKey
	settlementGrace time.Duration
	// now is injectable for deterministic boundary tests. Production uses
	// time.Now; every store-time decision goes through this function.
	now func() time.Time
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

// grantKey is the stable lineage key for replacement grants. The client is
// part of the key: two clients may never share a session id (SessionOwners
// rejects that), but including Client here also keeps a migrated state with a
// legacy session conflict from cross-linking their grants.
func grantKey(client, session, node string, epoch int64, link, direction string) string {
	return fmt.Sprintf("%s\x00%s\x00%s\x00%d\x00%s\x00%s", client, session, node, epoch, link, direction)
}

// RegisterGrant validates and records a client-signed pre-session grant. It is
// the P1 on-chain half of "the client signed once, before the session"; a node
// report settlement then references the grant hash and needs no second client
// signature.
//
// Rules (all fail closed):
//   - the grant signature, schema, direction/link/expiry/nonce and client key
//     binding must verify;
//   - the node must be registered, active and charge exactly the signed price;
//   - a client id is bound to the first signing key and budget subject it uses;
//   - a session id is globally unique: the first grant claims it for one client,
//     and another client may not reuse it;
//   - a replacement grant must raise GrantVersion and may never lower the
//     accepted cap, an already-used amount, or the expiry;
//   - an identical grant hash is idempotent.
func (s *Store) RegisterGrant(req GrantRequest) (GrantRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	g := req.Grant
	now := s.now().UTC()
	if g.Version != usage.GrantSchemaVersion {
		return GrantRecord{}, fmt.Errorf("%w: grant schema version %d, want %d",
			ErrInvalidRequest, g.Version, usage.GrantSchemaVersion)
	}
	if !usage.VerifyGrantAt(g, now) {
		if now.Unix() > g.Expiry && g.Expiry > 0 {
			return GrantRecord{}, fmt.Errorf("%w: expiry=%d now=%d", ErrGrantExpired, g.Expiry, now.Unix())
		}
		return GrantRecord{}, fmt.Errorf("%w: grant signature/shape", ErrBadSignature)
	}
	next := s.state.clone()
	node, ok := next.Nodes[g.Node]
	if !ok {
		return GrantRecord{}, fmt.Errorf("%w: %q", ErrUnknownNode, g.Node)
	}
	if !node.Active || node.Stake <= 0 {
		return GrantRecord{}, fmt.Errorf("%w: %q", ErrInactiveNode, g.Node)
	}
	if g.Price != node.Price {
		return GrantRecord{}, fmt.Errorf("%w: grant price=%d node price=%d", ErrGrantMismatch, g.Price, node.Price)
	}
	pubHex := hex.EncodeToString(g.Pub)
	if owner, ok := next.PubOwners[pubHex]; ok && owner != g.Client {
		return GrantRecord{}, fmt.Errorf("%w: key %s owns client %q", ErrPubBound, pubHex, owner)
	}
	binding, bound := next.ClientBindings[g.Client]
	if !bound {
		next.ClientBindings[g.Client] = ClientBinding{
			Client:        g.Client,
			Pub:           append([]byte(nil), g.Pub...),
			BudgetSubject: g.BudgetSubject,
			BoundAt:       now.Unix(),
		}
		next.PubOwners[pubHex] = g.Client
	} else if !bytes.Equal(binding.Pub, g.Pub) || binding.BudgetSubject != g.BudgetSubject {
		return GrantRecord{}, fmt.Errorf("%w: client %q pub/budget", ErrClientBinding, g.Client)
	}
	hash, err := usage.GrantHash(g)
	if err != nil {
		return GrantRecord{}, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	if existing, ok := next.Grants[hash]; ok {
		return existing, nil
	}
	// A session id is a global evidence key (manifest, ledger, settlement).
	// Letting two clients share one would make their evidence and idempotency
	// records ambiguous even though the grant hash itself is unique.
	if owner, ok := next.SessionOwners[g.Session]; ok {
		if owner == "" {
			return GrantRecord{}, fmt.Errorf("%w: session %q", ErrSessionAmbiguous, g.Session)
		}
		if owner != g.Client {
			return GrantRecord{}, fmt.Errorf("%w: session %q belongs to client %q",
				ErrSessionOwned, g.Session, owner)
		}
	}
	key := grantKey(g.Client, g.Session, g.Node, g.Epoch, g.Link, g.Direction)
	usedBytes, usedPackets := int64(0), int64(0)
	if curHash, ok := next.GrantKeys[key]; ok {
		old, ok := next.Grants[curHash]
		if !ok {
			return GrantRecord{}, fmt.Errorf("%w: current grant %s is missing", ErrInvalidRequest, curHash)
		}
		if g.GrantVersion <= old.GrantVersion {
			return GrantRecord{}, fmt.Errorf("%w: new=%d current=%d", ErrGrantVersion, g.GrantVersion, old.GrantVersion)
		}
		if g.MaxBytes < old.MaxBytes || g.MaxPackets < old.MaxPackets ||
			g.MaxBytes < old.UsedBytes || g.MaxPackets < old.UsedPackets ||
			g.Expiry < old.Expiry {
			return GrantRecord{}, fmt.Errorf("%w: current max=%d/%d used=%d/%d expiry=%d, new max=%d/%d expiry=%d",
				ErrGrantShrink, old.MaxBytes, old.MaxPackets, old.UsedBytes, old.UsedPackets, old.Expiry,
				g.MaxBytes, g.MaxPackets, g.Expiry)
		}
		if g.Price != old.Price {
			return GrantRecord{}, fmt.Errorf("%w: price cannot change within a grant lineage", ErrGrantMismatch)
		}
		usedBytes, usedPackets = old.UsedBytes, old.UsedPackets
	}
	rec := GrantRecord{
		GrantHash:     hash,
		GrantVersion:  g.GrantVersion,
		Session:       g.Session,
		Client:        g.Client,
		ClientPub:     append([]byte(nil), g.Pub...),
		BudgetSubject: g.BudgetSubject,
		Node:          g.Node,
		Link:          g.Link,
		Direction:     g.Direction,
		Epoch:         g.Epoch,
		MaxBytes:      g.MaxBytes,
		MaxPackets:    g.MaxPackets,
		Price:         g.Price,
		Expiry:        g.Expiry,
		Nonce:         g.Nonce,
		ReceiptPub:    append([]byte(nil), g.ReceiptPub...),
		RegisteredAt:  now.Unix(),
		UsedBytes:     usedBytes,
		UsedPackets:   usedPackets,
	}
	next.Grants[hash] = rec
	next.GrantKeys[key] = hash
	next.SessionOwners[g.Session] = g.Client
	if err := s.save(next); err != nil {
		return GrantRecord{}, err
	}
	s.state = next
	return rec, nil
}

// GrantStatus returns the registered record for hash. It is a read-only helper
// for CLIs and tests.
func (s *Store) GrantStatus(hash string) (GrantRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.state.Grants[hash]
	return rec, ok
}

// settlementLinkForRequest derives the settlement's Link scope from the
// verified grant record and the direction-specific report format. It is called
// after checkAudit/checkNodeReport and before the idempotency check, but it
// deliberately does not perform expiry/cap checks: duplicate detection must
// keep ErrDuplicateEpoch precedence when an earlier settlement consumed the
// grant cap. grantForSettlement re-checks the full scope/cap/expiry rules
// before the settlement is committed.
func (s *Store) settlementLinkForRequest(req SettleRequest, dir string) (string, GrantRecord, error) {
	rec, ok := s.state.Grants[req.GrantHash]
	if !ok {
		return "", GrantRecord{}, fmt.Errorf("%w: grant_hash=%s", ErrGrantRequired, req.GrantHash)
	}
	if rec.Session != req.Session || rec.Client != req.Client || rec.Node != req.Node ||
		rec.Epoch != req.Epoch || rec.Direction != dir {
		return "", GrantRecord{}, fmt.Errorf("%w: grant session=%q client=%q node=%q epoch=%d direction=%s",
			ErrGrantMismatch, rec.Session, rec.Client, rec.Node, rec.Epoch, rec.Direction)
	}
	if rec.Link == "" {
		return "", GrantRecord{}, fmt.Errorf("%w: registered grant has empty link", ErrGrantMismatch)
	}
	switch {
	case req.NodeReport != nil:
		report := req.NodeReport
		if len(report.Links) != 1 || len(report.LinkIDs) != 1 || report.LinkIDs[0] != rec.Link {
			return "", GrantRecord{}, fmt.Errorf("%w: grant link %q does not match node report links %v",
				ErrGrantMismatch, rec.Link, report.LinkIDs)
		}
		return rec.Link, rec, nil
	case req.Audit != nil:
		// Legacy AuditReport is an exit-path compatibility format. Bind the
		// registered grant link to the exit endpoint link for the direction.
		expectedLink := linkmeter.LinkID(req.Session, 2)
		if dir == DirectionReverse {
			expectedLink = linkmeter.ReverseLinkID(req.Session, 2)
		}
		if rec.Link != expectedLink {
			return "", GrantRecord{}, fmt.Errorf("%w: legacy exit grant link %q, want %q",
				ErrGrantMismatch, rec.Link, expectedLink)
		}
		return rec.Link, rec, nil
	default:
		return "", GrantRecord{}, fmt.Errorf("%w: settlement requires an audit or node report", ErrAuditRequired)
	}
}

// grantForSettlement loads and checks the registered grant for a settlement.
// Every settlement path (NodeReport and legacy AuditReport) must reference a
// registered GrantRecord: there is no node.Price fallback and no unregistered
// legacy bypass. The registered Grant owns scope, expiry+grace, cap, locked
// price and lineage supersession; the report/audit must bind to the same link
// and authorization scope.
func (s *Store) grantForSettlement(req SettleRequest, dir string) (GrantRecord, error) {
	rec, ok := s.state.Grants[req.GrantHash]
	if !ok {
		return GrantRecord{}, fmt.Errorf("%w: grant_hash=%s", ErrGrantRequired, req.GrantHash)
	}
	if rec.Session != req.Session || rec.Client != req.Client || rec.Node != req.Node ||
		rec.Epoch != req.Epoch || rec.Direction != dir {
		return GrantRecord{}, fmt.Errorf("%w: grant session=%q client=%q node=%q epoch=%d direction=%s",
			ErrGrantMismatch, rec.Session, rec.Client, rec.Node, rec.Epoch, rec.Direction)
	}
	now := s.now().UTC()
	if deadline := usage.GrantSettlementDeadline(rec.Expiry, s.settlementGrace); now.After(deadline) {
		return GrantRecord{}, fmt.Errorf("%w: expiry=%d grace=%s now=%s",
			ErrGrantExpired, rec.Expiry, s.settlementGrace, now.Format(time.RFC3339Nano))
	}
	if rec.MaxBytes < 0 || rec.MaxPackets < 0 || rec.UsedBytes < 0 || rec.UsedPackets < 0 ||
		rec.UsedBytes > rec.MaxBytes || rec.UsedPackets > rec.MaxPackets {
		return GrantRecord{}, fmt.Errorf("%w: corrupt used/cap bytes=%d/%d packets=%d/%d",
			ErrGrantCap, rec.UsedBytes, rec.MaxBytes, rec.UsedPackets, rec.MaxPackets)
	}
	remainingBytes := rec.MaxBytes - rec.UsedBytes
	remainingPackets := rec.MaxPackets - rec.UsedPackets
	if req.Bytes > remainingBytes || req.Packets > remainingPackets {
		return GrantRecord{}, fmt.Errorf("%w: requested=%d/%d remaining=%d/%d",
			ErrGrantCap, req.Bytes, req.Packets, remainingBytes, remainingPackets)
	}
	lineage := grantKey(rec.Client, rec.Session, rec.Node, rec.Epoch, rec.Link, rec.Direction)
	if current, ok := s.state.GrantKeys[lineage]; ok && current != req.GrantHash {
		return GrantRecord{}, fmt.Errorf("%w: current=%s requested=%s", ErrGrantSuperseded, current, req.GrantHash)
	}
	binding, ok := s.state.ClientBindings[rec.Client]
	if !ok || !bytes.Equal(binding.Pub, rec.ClientPub) || binding.BudgetSubject != rec.BudgetSubject {
		return GrantRecord{}, fmt.Errorf("%w: client %q pub/budget binding missing or changed", ErrClientBinding, rec.Client)
	}

	if req.NodeReport != nil {
		report := req.NodeReport
		// One Grant binds one Link; the report must cover exactly that link.
		if len(report.Links) != 1 || len(report.LinkIDs) != 1 || report.LinkIDs[0] != rec.Link {
			return GrantRecord{}, fmt.Errorf("%w: grant link %q does not match node report links %v",
				ErrGrantMismatch, rec.Link, report.LinkIDs)
		}
		// The frozen Claim cap applies to the full Claim = Verified + Held,
		// not just the paid Verified part. Chaind has no raw Claim document,
		// so it uses the auditor-signed discrepancy fields with overflow-safe
		// bounds and rejects the whole report over cap (never clamps).
		const maxUintAsInt64 = uint64(maxInt64)
		if report.VerifiedBytes > maxUintAsInt64 || report.HeldBytes > maxUintAsInt64 ||
			report.VerifiedPackets > maxUintAsInt64 || report.HeldPackets > maxUintAsInt64 {
			return GrantRecord{}, fmt.Errorf("%w: node report verified/held exceeds int64", ErrInvalidRequest)
		}
		if report.VerifiedBytes > uint64(maxInt64)-report.HeldBytes {
			return GrantRecord{}, fmt.Errorf("%w: node report claimed bytes overflow", ErrGrantCap)
		}
		if report.VerifiedPackets > uint64(maxInt64)-report.HeldPackets {
			return GrantRecord{}, fmt.Errorf("%w: node report claimed packets overflow", ErrGrantCap)
		}
		claimedBytes := int64(report.VerifiedBytes + report.HeldBytes)
		claimedPackets := int64(report.VerifiedPackets + report.HeldPackets)
		if claimedBytes > remainingBytes || claimedPackets > remainingPackets {
			return GrantRecord{}, fmt.Errorf("%w: claimed=%d/%d remaining=%d/%d",
				ErrGrantCap, claimedBytes, claimedPackets, remainingBytes, remainingPackets)
		}
	} else if req.Audit != nil {
		// Legacy AuditReport is an exit-path compatibility format. It carries
		// all three path links, so accepting any of them would let a Grant
		// scoped to L0/L1 settle the exit's L2 service. Bind the registered
		// grant link to the exit endpoint link for the requested direction.
		expectedLink := linkmeter.LinkID(req.Session, 2)
		if dir == DirectionReverse {
			expectedLink = linkmeter.ReverseLinkID(req.Session, 2)
		}
		if rec.Link != expectedLink {
			return GrantRecord{}, fmt.Errorf("%w: legacy exit grant link %q, want %q",
				ErrGrantMismatch, rec.Link, expectedLink)
		}
	}
	return rec, nil
}

// Settle validates and accepts one settlement for
// (client, session, node, epoch, direction, link). Direction is explicit:
// FORWARD and REVERSE are independent records, and distinct Links are
// independent settlement scopes. The node must be
// registered, active and have positive stake; the epoch must be positive; the
// direction key must be unique; an audit report must be present, signed by the
// provisioned auditor, single-use per direction, and must bind the same
// client/node/epoch/session/grant_hash/claim_hash as this request. A forward
// settlement settles the report's verified forward totals; a reverse
// settlement settles the report's verified reverse totals and additionally
// requires a client-signed ReverseGrant. Every settlement references a
// registered Grant and the amount is exactly eligible bytes * that Grant's
// locked price; there is no node.Price fallback. The report and reverse grant
// themselves are discarded; only their hashes are stored. An optional
// AuditSummaryHash is carried through to the persisted Settlement only after
// shape validation and client signature verification; it never substitutes for
// the mandatory audit report. The amount is credited to the node's Earned
// counter.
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
	if owner, ok := s.state.SessionOwners[req.Session]; ok {
		if owner == "" {
			return Settlement{}, fmt.Errorf("%w: session %q", ErrSessionAmbiguous, req.Session)
		}
		if owner != req.Client {
			return Settlement{}, fmt.Errorf("%w: session %q belongs to client %q",
				ErrSessionOwned, req.Session, owner)
		}
	}
	var auditHash string
	if req.NodeReport != nil {
		auditHash, err = s.checkNodeReport(req, dir)
	} else {
		auditHash, err = s.checkAudit(req, dir)
	}
	if err != nil {
		return Settlement{}, err
	}

	link, _, err := s.settlementLinkForRequest(req, dir)
	if err != nil {
		return Settlement{}, err
	}
	for _, existing := range next.Settlements {
		existingDir, dirErr := NormalizeDirection(existing.Direction)
		if dirErr != nil {
			existingDir = existing.Direction
		}
		if existing.Session == req.Session && existing.Client == req.Client &&
			existing.Node == req.Node && existing.Epoch == req.Epoch && existingDir == dir &&
			existing.Link == link {
			return Settlement{}, fmt.Errorf("%w: client=%s session=%s node=%s epoch=%d direction=%s link=%s",
				ErrDuplicateEpoch, req.Client, req.Session, req.Node, req.Epoch, dir, link)
		}
	}
	grantRec, err := s.grantForSettlement(req, dir)
	if err != nil {
		return Settlement{}, err
	}
	if grantRec.Link != link {
		return Settlement{}, fmt.Errorf("%w: derived link=%q grant link=%q", ErrGrantMismatch, link, grantRec.Link)
	}

	// The chain, not the client or the auditor, owns the price relation. Every
	// settlement references a registered grant, whose signed price is locked;
	// there is no fallback to the mutable node.Price.
	price := grantRec.Price
	if req.Bytes != 0 && price > maxInt64/req.Bytes {
		return Settlement{}, fmt.Errorf("%w: amount multiplication", ErrOverflow)
	}
	wantAmount := req.Bytes * price
	if req.Amount != wantAmount {
		return Settlement{}, fmt.Errorf("%w: amount=%d bytes=%d price=%d want=%d",
			ErrAmountMismatch, req.Amount, req.Bytes, price, wantAmount)
	}
	if req.Amount > maxInt64-node.Earned {
		return Settlement{}, fmt.Errorf("%w: node earned", ErrOverflow)
	}
	if req.Amount > maxInt64-next.Paid {
		return Settlement{}, fmt.Errorf("%w: paid total", ErrOverflow)
	}

	heldBytes, heldPackets, heldReason := int64(0), int64(0), ""
	if req.NodeReport != nil {
		if req.NodeReport.HeldBytes > uint64(maxInt64) || req.NodeReport.HeldPackets > uint64(maxInt64) {
			return Settlement{}, fmt.Errorf("%w: held bytes/packets exceed int64", ErrInvalidRequest)
		}
		heldBytes = int64(req.NodeReport.HeldBytes)
		heldPackets = int64(req.NodeReport.HeldPackets)
		heldReason = req.NodeReport.HeldReason
	}
	settlement := Settlement{
		Session:          req.Session,
		Client:           req.Client,
		Node:             req.Node,
		Epoch:            req.Epoch,
		Direction:        dir,
		Link:             link,
		Bytes:            req.Bytes,
		Packets:          req.Packets,
		Amount:           req.Amount,
		Price:            price,
		GrantHash:        req.GrantHash,
		ClaimHash:        req.ClaimHash,
		AuditHash:        auditHash,
		AuditSummaryHash: req.AuditSummaryHash,
		ReverseGrantHash: req.ReverseGrantHash,
		Permissionless:   req.Permissionless,
		HeldBytes:        heldBytes,
		HeldPackets:      heldPackets,
		HeldReason:       heldReason,
	}
	settlement.ClientPub = hex.EncodeToString(grantRec.ClientPub)
	settlement.BudgetSubject = grantRec.BudgetSubject
	settlement.GrantVersion = grantRec.GrantVersion
	grantRec.UsedBytes += req.Bytes
	grantRec.UsedPackets += req.Packets
	next.Grants[req.GrantHash] = grantRec
	node.Earned += req.Amount
	next.Nodes[node.Node] = node
	next.Settlements = append(next.Settlements, settlement)
	next.Paid += req.Amount
	// Both new-grant and legacy settlements claim the session for their client,
	// so two clients can never share one global evidence key or collide in the
	// status lookup.
	if _, ok := next.SessionOwners[req.Session]; !ok {
		next.SessionOwners[req.Session] = req.Client
	}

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

// SettlementStatus looks up a settlement without client/link qualification.
//
// Deprecated: the settlement idempotency key includes Client and Link. Use
// SettlementStatusForScope when either is known; this compatibility wrapper
// returns an ambiguity error if more than one settlement matches.
func (s *Store) SettlementStatus(session, node string, epoch int64, direction string) (SettlementStatus, error) {
	return s.SettlementStatusForScope("", session, node, epoch, direction, "")
}

// SettlementStatusForClient looks up the settlement for
// (client, session, node, epoch, direction) without a Link qualifier. The
// client is optional only for backward-compatible lookups when a single record
// matches; if multiple Links match, an ambiguous error is returned and callers
// must use SettlementStatusForScope with a Link.
func (s *Store) SettlementStatusForClient(client, session, node string, epoch int64, direction string) (SettlementStatus, error) {
	return s.SettlementStatusForScope(client, session, node, epoch, direction, "")
}

// SettlementStatusForScope looks up the settlement for
// (client, session, node, epoch, direction, link). An empty client or link is
// accepted only when the remaining key matches at most one record; multiple
// matches return ErrInvalidRequest instead of silently choosing one. Direction
// is normalized so the empty legacy value matches a stored forward settlement.
func (s *Store) SettlementStatusForScope(client, session, node string, epoch int64, direction, link string) (SettlementStatus, error) {
	dir, err := NormalizeDirection(direction)
	if err != nil {
		return SettlementStatus{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var found *Settlement
	for i := range s.state.Settlements {
		st := s.state.Settlements[i]
		stDir, dirErr := NormalizeDirection(st.Direction)
		if dirErr != nil {
			stDir = st.Direction
		}
		if st.Session != session || st.Node != node || st.Epoch != epoch || stDir != dir {
			continue
		}
		if client != "" && st.Client != client {
			continue
		}
		if link != "" && st.Link != link {
			continue
		}
		if found != nil {
			return SettlementStatus{}, fmt.Errorf("%w: ambiguous settlement lookup: multiple settlements match session %q node %q epoch %d direction %s; specify client and link",
				ErrInvalidRequest, session, node, epoch, dir)
		}
		match := st
		found = &match
	}
	if found == nil {
		return SettlementStatus{Found: false, Status: SettlementNotFound}, nil
	}
	return SettlementStatus{Found: true, Status: SettlementSettled, Settlement: *found}, nil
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

// checkNodeReport is the node-scoped analogue of checkAudit. It is a separate
// function so the exit branch (checkAudit) keeps its exact behavior and
// invariants. It fails closed:
//
//   - an auditor trust anchor must be configured;
//   - a node report is required and must be signed by that pinned auditor;
//   - the report must pass nodesettle.CheckConsistency (links, role, per-link
//     accepted totals, verified <= accepted, hashes, timestamp, auditor key);
//   - it must name exactly this settlement's session/client/node/epoch, its
//     direction, and its grant_hash/claim_hash;
//   - its verified bytes/packets must equal the settled bytes/packets;
//   - the client must have signed the report hash as AuditHash;
//   - the report hash must not have been used by an earlier settlement in the
//     same direction. The idempotency key itself remains
//     (session,node,epoch,direction) in Settle.
//
// The node report is a payment authorization for the node, not evidence that a
// packet reached the public destination.
func (s *Store) checkNodeReport(req SettleRequest, dir string) (string, error) {
	if len(s.auditorPub) == 0 {
		return "", fmt.Errorf("%w: no auditor trust anchor configured; settlement fails closed",
			ErrAuditRequired)
	}
	if req.NodeReport == nil {
		return "", fmt.Errorf("%w: a signed node settlement report is mandatory", ErrAuditRequired)
	}
	if req.Audit != nil {
		return "", fmt.Errorf("%w: audit and node_report are mutually exclusive", ErrInvalidRequest)
	}
	if req.ReverseGrant != nil || req.ReverseGrantHash != "" {
		return "", fmt.Errorf("%w: a node report settlement does not carry a reverse authorization; direction is bound in the report", ErrInvalidRequest)
	}
	report := *req.NodeReport
	if err := report.Verify(s.auditorPub); err != nil {
		return "", fmt.Errorf("%w: %v", ErrBadAudit, err)
	}
	if report.Session != req.Session || report.Client != req.Client ||
		report.Node != req.Node || report.Epoch != req.Epoch {
		return "", fmt.Errorf("%w: node report session=%q client=%q node=%q epoch=%d, settlement session=%q client=%q node=%q epoch=%d",
			ErrAuditMismatch,
			report.Session, report.Client, report.Node, report.Epoch,
			req.Session, req.Client, req.Node, req.Epoch)
	}
	if report.Direction != dir {
		return "", fmt.Errorf("%w: node report direction=%q, settlement direction=%q",
			ErrAuditMismatch, report.Direction, dir)
	}
	if report.GrantHash != req.GrantHash || report.ClaimHash != req.ClaimHash {
		return "", fmt.Errorf("%w: node report grant_hash=%q claim_hash=%q, settlement grant_hash=%q claim_hash=%q",
			ErrAuditMismatch, report.GrantHash, report.ClaimHash, req.GrantHash, req.ClaimHash)
	}
	if req.Bytes < 0 || req.Packets < 0 {
		return "", fmt.Errorf("%w: negative settlement bytes/packets", ErrInvalidRequest)
	}
	if report.VerifiedBytes != uint64(req.Bytes) || report.VerifiedPackets != uint64(req.Packets) {
		return "", fmt.Errorf("%w: node report verified bytes=%d packets=%d, settlement bytes=%d packets=%d",
			ErrAuditMismatch, report.VerifiedBytes, report.VerifiedPackets, req.Bytes, req.Packets)
	}
	hash, err := report.Hash()
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrBadAudit, err)
	}
	if req.AuditHash == "" {
		return "", fmt.Errorf("%w: audit_hash is required with a node report", ErrAuditMismatch)
	}
	if req.AuditHash != hash {
		return "", fmt.Errorf("%w: audit_hash %q, node report hash %q", ErrAuditMismatch, req.AuditHash, hash)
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
			return "", fmt.Errorf("%w: node report hash %s direction %s", ErrAuditReused, hash, dir)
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
	if req.Audit != nil && req.NodeReport != nil {
		return fmt.Errorf("%w: audit and node_report are mutually exclusive", ErrInvalidRequest)
	}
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
	if req.Permissionless {
		if req.NodeReport == nil {
			return fmt.Errorf("%w: permissionless settlement requires a node report", ErrInvalidRequest)
		}
		// The grant was signed before the session; the auditor report and the
		// registered grant are the authorization. A second client signature is
		// not required, but if one is supplied it must still verify.
		if len(req.Pub) == 0 && len(req.Sig) == 0 {
			return nil
		}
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
