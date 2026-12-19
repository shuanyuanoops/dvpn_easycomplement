// Package sampling implements the client-side randomized-audit primitives from
// docs/增强.md §4: Flow/Session candidate registration, a Merkle commitment over
// the fixed candidate set, deterministic public-seed sample selection, selective
// reveal with inclusion proofs, and result classification/statistics.
//
// # Privacy boundary
//
// A Candidate never carries payload bytes, URLs, request contents or destination
// addresses. FlowID is a pseudonym: callers must derive it per Session (or per
// Session/Epoch) so it cannot be linked across audit windows. ClientID and
// ExitID are pseudonymous identifiers, not IP addresses.
//
// # Integrity boundary
//
// The commitment fixes the registered candidate set. A reveal exposes only the
// selected candidates plus their Merkle inclusion proofs, and the commitment
// signature binds session, epoch, tier, count and root to the client key. A
// commitment cannot prove that the client registered every real flow; it only
// prevents changing the already-registered set after the fact (see docs/增强.md
// §4.5). Callers must verify the commitment signature before trusting its
// Root/Count, and must check Session/Epoch/ExitID/Direction binding when
// verifying a reveal.
//
// # Wire formats
//
// All hashes are lower-case hex. Canonical JSON is versioned and uses a fixed
// field order; it is produced with HTML escaping disabled so a byte sequence is
// stable across encoders. Domain separators:
//
//	leaf:       sha256("dvpn-sampling-leaf-v1\n" || canonical)
//	node:       sha256("dvpn-sampling-node-v1\n" || left || right)
//	commitment: "dvpn-sampling-commitment-v1" + "\n" + canonical JSON without Signature
package sampling

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Version is the schema version for Candidate, Commitment and Reveal.
const Version = 1

// Domain separators. They are exported so independent implementations can
// reproduce the hashes.
const (
	// LeafDomain prefixes the canonical candidate bytes before hashing.
	LeafDomain = "dvpn-sampling-leaf-v1\n"
	// NodeDomain prefixes left||right before hashing an internal Merkle node.
	NodeDomain = "dvpn-sampling-node-v1\n"
	// CommitmentDomain prefixes the signed commitment payload.
	CommitmentDomain = "dvpn-sampling-commitment-v1"
)

// DirectionForward is the only audited flow direction in this version. Reverse
// traffic is accounted for by the existing receipt/meter path, not by a second
// candidate row, so that one Flow/Session is counted once.
const DirectionForward = "FORWARD"

// EmptyRoot is the Merkle root of an empty candidate set: the hex encoding of 32
// zero bytes.
const EmptyRoot = "0000000000000000000000000000000000000000000000000000000000000000"

// Protocol is the coarse transport class of an audited flow. It is deliberately
// coarse: finer classification would leak application behaviour.
type Protocol string

const (
	// TCP is a connection-oriented flow with observable connect/response phases.
	TCP Protocol = "TCP"
	// UDP is a datagram flow; response observation depends on the application.
	UDP Protocol = "UDP"
	// OTHER is any flow that cannot be classified as TCP or UDP.
	OTHER Protocol = "OTHER"
)

// Valid reports whether p is one of the supported protocol classes.
func (p Protocol) Valid() bool {
	switch p {
	case TCP, UDP, OTHER:
		return true
	default:
		return false
	}
}

// Result is the observed outcome class of one audited flow. The classes separate
// client/application failures from evidence that can be attributed to an Exit.
type Result string

const (
	// SuccessObserved means traffic made the expected visible progress.
	SuccessObserved Result = "SUCCESS_OBSERVED"
	// NoResponse means no response was observed inside the audit window.
	NoResponse Result = "NO_RESPONSE"
	// ConnectionFailed means the connection could not be established.
	ConnectionFailed Result = "CONNECTION_FAILED"
	// ClientAborted means the client cancelled or its local network failed.
	ClientAborted Result = "CLIENT_ABORTED"
	// ProtocolUnsupported means the flow cannot be judged reliably.
	ProtocolUnsupported Result = "PROTOCOL_UNSUPPORTED"
	// AuditIncomplete means records are missing or auditing did not finish.
	AuditIncomplete Result = "AUDIT_INCOMPLETE"
)

// Valid reports whether r is one of the six defined result classes.
func (r Result) Valid() bool {
	switch r {
	case SuccessObserved, NoResponse, ConnectionFailed,
		ClientAborted, ProtocolUnsupported, AuditIncomplete:
		return true
	default:
		return false
	}
}

// Auditable reports whether r may enter the failure-rate denominator.
//
// Only SuccessObserved, NoResponse and ConnectionFailed carry a statement about
// the path. ClientAborted, ProtocolUnsupported and AuditIncomplete are excluded:
// they describe the client, the protocol or the evidence, not the Exit.
func (r Result) Auditable() bool {
	switch r {
	case SuccessObserved, NoResponse, ConnectionFailed:
		return true
	default:
		return false
	}
}

// Candidate is one registered Flow/Session audit record. It intentionally stores
// only the fields needed for classification and statistics; payload, URL and
// destination address are never part of a candidate.
type Candidate struct {
	Version       int      `json:"version"`
	Session       string   `json:"session"`
	FlowID        string   `json:"flow_id"` // pseudonym, no destination address
	ExitID        string   `json:"exit_id"`
	ClientID      string   `json:"client_id"`
	Direction     string   `json:"direction"` // FORWARD
	Epoch         int64    `json:"epoch"`
	Protocol      Protocol `json:"protocol"`
	StartUnixNano int64    `json:"start_unix_nano"`
	EndUnixNano   int64    `json:"end_unix_nano"`
	RequestBytes  uint64   `json:"request_bytes"`
	ResponseBytes uint64   `json:"response_bytes"`
	Result        Result   `json:"result"`
}

// Validate checks that the candidate is complete enough to commit and classify.
// It rejects unsupported versions, empty Session/FlowID/ExitID, a direction other
// than FORWARD, a non-positive epoch, unknown protocol/result classes and an
// invalid observation window. ClientID is optional metadata and may be empty.
func (c Candidate) Validate() error {
	if c.Version != Version {
		return fmt.Errorf("sampling: candidate version %d, want %d", c.Version, Version)
	}
	if c.Session == "" {
		return errors.New("sampling: candidate session is empty")
	}
	if c.FlowID == "" {
		return errors.New("sampling: candidate flow id is empty")
	}
	if c.ExitID == "" {
		return errors.New("sampling: candidate exit id is empty")
	}
	if c.Direction != DirectionForward {
		return fmt.Errorf("sampling: candidate direction %q, want %q", c.Direction, DirectionForward)
	}
	if c.Epoch <= 0 {
		return fmt.Errorf("sampling: candidate epoch %d must be positive", c.Epoch)
	}
	if !c.Protocol.Valid() {
		return fmt.Errorf("sampling: candidate protocol %q is invalid", c.Protocol)
	}
	if c.StartUnixNano <= 0 {
		return fmt.Errorf("sampling: candidate start time %d must be positive", c.StartUnixNano)
	}
	if c.EndUnixNano < c.StartUnixNano {
		return fmt.Errorf("sampling: candidate end time %d is before start time %d", c.EndUnixNano, c.StartUnixNano)
	}
	if !c.Result.Valid() {
		return fmt.Errorf("sampling: candidate result %q is invalid", c.Result)
	}
	return nil
}

// canonicalCandidate is the versioned canonical wire shape of Candidate. The
// field order is part of the hash contract; do not reorder it.
type canonicalCandidate struct {
	Version       int      `json:"version"`
	Session       string   `json:"session"`
	FlowID        string   `json:"flow_id"`
	ExitID        string   `json:"exit_id"`
	ClientID      string   `json:"client_id"`
	Direction     string   `json:"direction"`
	Epoch         int64    `json:"epoch"`
	Protocol      Protocol `json:"protocol"`
	StartUnixNano int64    `json:"start_unix_nano"`
	EndUnixNano   int64    `json:"end_unix_nano"`
	RequestBytes  uint64   `json:"request_bytes"`
	ResponseBytes uint64   `json:"response_bytes"`
	Result        Result   `json:"result"`
}

// Canonical returns the deterministic JSON bytes committed by Hash. The encoding
// uses a fixed field order and no HTML escaping, and the candidate is validated
// first so an incomplete record can never be committed.
func (c Candidate) Canonical() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return canonicalJSON(canonicalCandidate{
		Version:       c.Version,
		Session:       c.Session,
		FlowID:        c.FlowID,
		ExitID:        c.ExitID,
		ClientID:      c.ClientID,
		Direction:     c.Direction,
		Epoch:         c.Epoch,
		Protocol:      c.Protocol,
		StartUnixNano: c.StartUnixNano,
		EndUnixNano:   c.EndUnixNano,
		RequestBytes:  c.RequestBytes,
		ResponseBytes: c.ResponseBytes,
		Result:        c.Result,
	})
}

// Hash returns lower-case hex SHA-256(LeafDomain || Canonical()).
func (c Candidate) Hash() (string, error) {
	canonical, err := c.Canonical()
	if err != nil {
		return "", err
	}
	sum := hashParts([]byte(LeafDomain), canonical)
	return hex.EncodeToString(sum[:]), nil
}

// canonicalJSON marshals v without HTML escaping and without the trailing
// newline that json.Encoder adds. Struct field order is preserved, so the output
// is deterministic.
func canonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("sampling: canonical json: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// hashParts hashes the concatenation of parts in order.
func hashParts(parts ...[]byte) [32]byte {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write(p) // hash.Hash.Write never returns an error
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// decodeHash decodes a 32-byte hash from hex. Upper-case input is accepted;
// callers that produce new data must emit lower-case hex.
func decodeHash(s string) ([32]byte, error) {
	var out [32]byte
	if len(s) != 2*len(out) {
		return out, fmt.Errorf("sampling: hash %q must be %d hex characters", s, 2*len(out))
	}
	raw, err := hex.DecodeString(s)
	if err != nil {
		return out, fmt.Errorf("sampling: hash %q: %w", s, err)
	}
	copy(out[:], raw)
	return out, nil
}

// encodeHash returns the canonical lower-case hex form of h.
func encodeHash(h [32]byte) string {
	return hex.EncodeToString(h[:])
}

// normalizeRoot validates a Merkle root and returns its canonical lower-case
// form. The empty root (all zeroes) is a valid root only for an empty set; that
// count/root relation is enforced by Commitment.Validate.
func normalizeRoot(root string) (string, error) {
	if _, err := decodeHash(root); err != nil {
		return "", fmt.Errorf("sampling: merkle root: %w", err)
	}
	return strings.ToLower(root), nil
}
