package evidence

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"dvpn-sim/internal/exitmeter"
	"dvpn-sim/internal/linkmeter"
)

// Version is the stored-record schema version.
const Version = 1

// EvidenceType names one kind of submitted evidence.
type EvidenceType string

const (
	// TypeBatchReceipt is one dual-signed L1 BatchReceipt.
	TypeBatchReceipt EvidenceType = "BatchReceipt"
	// TypeExitMeter is one signed exit-local counter snapshot.
	TypeExitMeter EvidenceType = "ExitMeter"
	// TypeSessionEvent is a signed session lifecycle event.
	TypeSessionEvent EvidenceType = "SessionEvent"
	// TypeManifest is a signed session evidence manifest.
	TypeManifest EvidenceType = "SessionManifest"
)

// EvidenceTypes is the complete accepted set.
func EvidenceTypes() []EvidenceType {
	return []EvidenceType{TypeBatchReceipt, TypeExitMeter, TypeSessionEvent, TypeManifest}
}

// Valid reports whether t is a known evidence type.
func (t EvidenceType) Valid() bool {
	switch t {
	case TypeBatchReceipt, TypeExitMeter, TypeSessionEvent, TypeManifest:
		return true
	default:
		return false
	}
}

// Direction names used in stored records and manifests. They are the canonical
// linkmeter/exitmeter spellings, kept as strings so a record never depends on a
// numeric enum written by a different process.
const (
	DirectionForward = "FORWARD"
	DirectionReverse = "REVERSE"
)

// ValidDirection reports whether d is FORWARD or REVERSE.
func ValidDirection(d string) bool { return d == DirectionForward || d == DirectionReverse }

// Record is one persisted piece of evidence. It deliberately duplicates the
// few indexed fields from body: those fields are what the collector indexes and
// what a query returns without decoding the whole document. Body is always the
// normalized typed document; unknown JSON fields are dropped on ingestion.
//
// Signature is the evidence document's own signature (receiver signature for a
// batch, meter signature for an exit meter, producer signature for a manifest).
// It is hex so the stored JSONL stays human-readable. The full signatures stay
// in Body.
type Record struct {
	Version    int          `json:"version"`
	EvidenceID string       `json:"evidence_id"`
	Identity   string       `json:"identity"`
	Type       EvidenceType `json:"evidence_type"`

	SourceNodeID string `json:"source_node_id"`
	Session      string `json:"session"`
	FlowID       string `json:"flow_id,omitempty"`
	LinkID       string `json:"link_id,omitempty"`
	Direction    string `json:"direction,omitempty"`
	Epoch        int64  `json:"epoch"`
	BatchID      uint64 `json:"batch_id,omitempty"`

	BodyHash   string `json:"body_hash"`
	ReceivedAt string `json:"received_at"`
	Signature  string `json:"signature,omitempty"`
	RequestID  string `json:"request_id"`

	Body json.RawMessage `json:"body"`
}

// RequestMeta is the authenticated request context persisted next to a record
// so an idempotent retry survives a collector restart.
type RequestMeta struct {
	RequestID string
	NodeID    string
	BodyHash  string
}

// Conflict is one refused or detected inconsistency. Conflicts are append-only
// evidence too: an auditor must be able to see that the collector rejected a
// second document for an existing evidence identity.
type Conflict struct {
	At                 string `json:"at"`
	Kind               string `json:"kind"`
	Identity           string `json:"identity,omitempty"`
	Session            string `json:"session,omitempty"`
	RequestID          string `json:"request_id,omitempty"`
	NodeID             string `json:"node_id,omitempty"`
	ExistingEvidenceID string `json:"existing_evidence_id,omitempty"`
	IncomingEvidenceID string `json:"incoming_evidence_id,omitempty"`
	ExistingBodyHash   string `json:"existing_body_hash,omitempty"`
	IncomingBodyHash   string `json:"incoming_body_hash,omitempty"`
	Detail             string `json:"detail,omitempty"`
}

// AppendResult reports how a submission was stored.
type AppendResult struct {
	Record    Record
	Duplicate bool
	Conflict  bool
	Detail    string
}

// ParsedEvidence is a normalized evidence document plus the indexed summary
// fields extracted from it. It is what the HTTP layer turns into a Record.
type ParsedEvidence struct {
	Type      EvidenceType
	Body      json.RawMessage
	BodyHash  string
	Session   string
	FlowID    string
	LinkID    string
	Direction string
	Epoch     int64
	BatchID   uint64
	Signature string
}

// ParseEvidence decodes and structurally validates one evidence document of
// type t. It is used both by the collector before persistence and by tests that
// build records directly. Signature verification against trust anchors is the
// auditor's job; the collector does verify signatures that are self-contained
// (batch dual signature, session event, manifest self signature).
func ParseEvidence(t EvidenceType, raw []byte) (ParsedEvidence, error) {
	if !t.Valid() {
		return ParsedEvidence{}, fmt.Errorf("evidence: unknown type %q", t)
	}
	if len(raw) == 0 {
		return ParsedEvidence{}, fmt.Errorf("evidence: empty %s body", t)
	}
	switch t {
	case TypeBatchReceipt:
		var b linkmeter.BatchReceipt
		if err := json.Unmarshal(raw, &b); err != nil {
			return ParsedEvidence{}, fmt.Errorf("evidence: decode BatchReceipt: %w", err)
		}
		if err := b.Validate(); err != nil {
			return ParsedEvidence{}, fmt.Errorf("evidence: invalid BatchReceipt: %w", err)
		}
		if err := linkmeter.VerifyBatchBoth(b); err != nil {
			return ParsedEvidence{}, fmt.Errorf("evidence: BatchReceipt signatures: %w", err)
		}
		body, err := json.Marshal(b)
		if err != nil {
			return ParsedEvidence{}, err
		}
		return newParsed(t, body, b.Session, b.FlowID, b.LinkID,
			linkmeter.DirectionName(b.Direction), b.Epoch, b.BatchID, b.Signature)
	case TypeExitMeter:
		rec, err := exitmeter.Unmarshal(raw)
		if err != nil {
			return ParsedEvidence{}, fmt.Errorf("evidence: decode ExitMeter: %w", err)
		}
		if err := rec.Validate(); err != nil {
			return ParsedEvidence{}, fmt.Errorf("evidence: invalid ExitMeter: %w", err)
		}
		body, err := json.Marshal(rec)
		if err != nil {
			return ParsedEvidence{}, err
		}
		return newParsed(t, body, rec.Session, rec.FlowID, "", "", rec.Epoch, 0, rec.Signature)
	case TypeSessionEvent:
		var ev SessionEvent
		if err := json.Unmarshal(raw, &ev); err != nil {
			return ParsedEvidence{}, fmt.Errorf("evidence: decode SessionEvent: %w", err)
		}
		if err := ev.Validate(); err != nil {
			return ParsedEvidence{}, fmt.Errorf("evidence: invalid SessionEvent: %w", err)
		}
		pub, err := ev.NodeKey()
		if err != nil {
			return ParsedEvidence{}, err
		}
		if err := ev.Verify(pub); err != nil {
			return ParsedEvidence{}, fmt.Errorf("evidence: SessionEvent signature: %w", err)
		}
		body, err := json.Marshal(ev)
		if err != nil {
			return ParsedEvidence{}, err
		}
		return newParsed(t, body, ev.Session, ev.FlowID, "", "", ev.Epoch, 0, ev.Signature)
	case TypeManifest:
		var m Manifest
		if err := json.Unmarshal(raw, &m); err != nil {
			return ParsedEvidence{}, fmt.Errorf("evidence: decode SessionManifest: %w", err)
		}
		if err := m.Validate(); err != nil {
			return ParsedEvidence{}, fmt.Errorf("evidence: invalid SessionManifest: %w", err)
		}
		if err := m.Verify(m.ProducerPub); err != nil {
			return ParsedEvidence{}, fmt.Errorf("evidence: SessionManifest signature: %w", err)
		}
		body, err := json.Marshal(m)
		if err != nil {
			return ParsedEvidence{}, err
		}
		return newParsed(t, body, m.SessionID, m.FlowID, "", "", m.Epoch, 0, m.Signature)
	}
	return ParsedEvidence{}, fmt.Errorf("evidence: unreachable type %q", t)
}

func newParsed(t EvidenceType, body []byte, session, flow, link, direction string, epoch int64, batchID uint64, sig []byte) (ParsedEvidence, error) {
	sum := sha256.Sum256(body)
	return ParsedEvidence{
		Type:      t,
		Body:      json.RawMessage(body),
		BodyHash:  hex.EncodeToString(sum[:]),
		Session:   session,
		FlowID:    flow,
		LinkID:    link,
		Direction: direction,
		Epoch:     epoch,
		BatchID:   batchID,
		Signature: hex.EncodeToString(sig),
	}, nil
}

// evidenceIdentity returns the stable identity used for duplicate/conflict
// detection. Two documents with the same identity but a different body hash are
// a conflict, never an overwrite.
//
// Exit meters are intentionally keyed by content hash: the exit publishes
// periodic snapshots and a later, larger snapshot is new evidence, not a
// conflict. Receipts, events and manifests have a natural stable id and must
// never change under the same id.
func evidenceIdentity(p ParsedEvidence) string {
	switch p.Type {
	case TypeBatchReceipt:
		return strings.Join([]string{"receipt", p.Session, p.FlowID, p.LinkID, p.Direction,
			fmt.Sprintf("%d", p.Epoch), fmt.Sprintf("%d", p.BatchID)}, "|")
	case TypeExitMeter:
		return strings.Join([]string{"exit-meter", p.Session, p.FlowID,
			fmt.Sprintf("%d", p.Epoch), p.BodyHash}, "|")
	case TypeSessionEvent:
		var ev SessionEvent
		_ = json.Unmarshal(p.Body, &ev)
		return strings.Join([]string{"event", p.Session, fmt.Sprintf("%d", p.Epoch), ev.EventID}, "|")
	case TypeManifest:
		var m Manifest
		_ = json.Unmarshal(p.Body, &m)
		return strings.Join([]string{"manifest", m.ManifestID}, "|")
	}
	return string(p.Type) + "|" + p.Session + "|" + p.BodyHash
}

// EvidenceID is the content id of one record: SHA-256 over identity and body
// hash. It is what audit reports list instead of raw evidence.
func EvidenceID(identity, bodyHash string) string {
	sum := sha256.Sum256([]byte(identity + "\x00" + bodyHash))
	return hex.EncodeToString(sum[:])
}

// IsHash reports whether s is a lowercase hex SHA-256.
func IsHash(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// DecodeKey decodes a 32-byte Ed25519 public key from hex.
func DecodeKey(s string) (ed25519.PublicKey, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("evidence: public key is not hex: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("evidence: public key is %d bytes, want %d", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

// EncodeKey returns the lowercase hex form used as a node id.
func EncodeKey(pub ed25519.PublicKey) string { return hex.EncodeToString(pub) }

// HashBytes returns the lowercase hex SHA-256 of b.
func HashBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// FormatTime is the canonical stored timestamp. RFC3339Nano keeps sub-second
// ordering for periodic exit-meter snapshots.
func FormatTime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// ParseTime parses a stored timestamp.
func ParseTime(s string) (time.Time, error) {
	return time.Parse(time.RFC3339Nano, s)
}

// ---------------------------------------------------------------------------
// SessionEvent
// ---------------------------------------------------------------------------

// SessionEvent is a signed session lifecycle marker. Event is START, CLOSE or
// ERROR. Reason is a short bounded operator-visible label; it must not contain
// payload or a destination address.
type SessionEvent struct {
	Version   int    `json:"version"`
	EventID   string `json:"event_id"`
	Session   string `json:"session"`
	FlowID    string `json:"flow_id"`
	Epoch     int64  `json:"epoch"`
	NodeID    string `json:"node_id"`
	Event     string `json:"event"`
	At        string `json:"at"`
	Reason    string `json:"reason,omitempty"`
	Signature []byte `json:"signature,omitempty"`
}

// Session event names.
const (
	EventStart = "START"
	EventClose = "CLOSE"
	EventError = "ERROR"
)

const sessionEventDomain = "dvpn-session-evidence-event-v1"

// NodeKey returns the event signer's key from NodeID. NodeID is the hex public
// key, so the event is self-certifying.
func (e SessionEvent) NodeKey() (ed25519.PublicKey, error) {
	return DecodeKey(e.NodeID)
}

// Validate checks the event structure. It does not verify the signature.
func (e SessionEvent) Validate() error {
	if e.Version != Version {
		return fmt.Errorf("evidence: session event version %d, want %d", e.Version, Version)
	}
	if e.EventID == "" || len(e.EventID) > 128 {
		return fmt.Errorf("evidence: session event has an invalid event_id")
	}
	if e.Session == "" || e.FlowID == "" {
		return fmt.Errorf("evidence: session event has no session/flow")
	}
	if e.Epoch <= 0 {
		return fmt.Errorf("evidence: session event epoch %d must be positive", e.Epoch)
	}
	if _, err := DecodeKey(e.NodeID); err != nil {
		return err
	}
	switch e.Event {
	case EventStart, EventClose, EventError:
	default:
		return fmt.Errorf("evidence: session event %q is not START/CLOSE/ERROR", e.Event)
	}
	if _, err := ParseTime(e.At); err != nil {
		return fmt.Errorf("evidence: session event at %q: %w", e.At, err)
	}
	if len(e.Reason) > 256 {
		return fmt.Errorf("evidence: session event reason is %d bytes, maximum 256", len(e.Reason))
	}
	if len(e.Signature) != 0 && len(e.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("evidence: session event signature is %d bytes", len(e.Signature))
	}
	return nil
}

func (e SessionEvent) message() []byte {
	c := e
	c.Signature = nil
	b, _ := json.Marshal(c)
	out := make([]byte, 0, len(sessionEventDomain)+1+len(b))
	out = append(out, sessionEventDomain...)
	out = append(out, '\n')
	out = append(out, b...)
	return out
}

// Sign signs the event with the node's Ed25519 key and sets NodeID.
func (e *SessionEvent) Sign(priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("evidence: session event key is %d bytes", len(priv))
	}
	e.NodeID = EncodeKey(priv.Public().(ed25519.PublicKey))
	e.Signature = nil
	if err := e.Validate(); err != nil {
		return err
	}
	e.Signature = ed25519.Sign(priv, e.message())
	return nil
}

// Verify checks the signature under pub and pins NodeID to that key.
func (e SessionEvent) Verify(pub ed25519.PublicKey) error {
	if err := e.Validate(); err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("evidence: expected event key is %d bytes", len(pub))
	}
	if e.NodeID != EncodeKey(pub) {
		return fmt.Errorf("evidence: session event node_id %s does not match signer %x", e.NodeID, pub)
	}
	if len(e.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("evidence: session event has no signature")
	}
	if !ed25519.Verify(pub, e.message(), e.Signature) {
		return fmt.Errorf("evidence: session event signature invalid")
	}
	return nil
}

// Hash returns the content id of the signed event.
func (e SessionEvent) Hash() (string, error) {
	return HashBytes(e.message()), nil
}
