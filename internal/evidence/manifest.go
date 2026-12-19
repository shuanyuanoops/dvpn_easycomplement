package evidence

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// This file defines the signed Session Evidence Manifest. It answers "which
// evidence should exist for this session", not "how many batches will exist".
// A session creator (for the MVP: the client) signs the expected nodes, links,
// directions, sender/receiver mapping and deadline. Actual batch ranges are
// registered only when the session closes, in a separate final manifest.
//
// The manifest is deliberately not a settlement document. It never contains an
// amount or a batch count known in advance.

// ManifestVersion is the manifest schema version.
const ManifestVersion = 1

const manifestDomain = "dvpn-session-evidence-manifest-v1"

// NodeRef names one expected participant. NodeID is normally the hex Ed25519
// receipt key (self-certifying); Pub is always present so the auditor never
// has to guess. Roles: "client", "relay", "exit".
type NodeRef struct {
	NodeID string `json:"node_id"`
	Role   string `json:"role,omitempty"`
	Pub    string `json:"pub"`
}

// NodeKey decodes the node's public key.
func (n NodeRef) NodeKey() (ed25519.PublicKey, error) {
	keyHex := n.Pub
	if keyHex == "" {
		keyHex = n.NodeID
	}
	return DecodeKey(keyHex)
}

// LinkMapping pins the sender and receiver of one directed link. LinkID is the
// direction-specific id ("session/0" for FORWARD, "session/0/reverse" for
// REVERSE) so a forward batch can never satisfy a reverse expectation.
type LinkMapping struct {
	LinkID         string `json:"link_id"`
	Direction      string `json:"direction"`
	SenderNodeID   string `json:"sender_node_id"`
	ReceiverNodeID string `json:"receiver_node_id"`
}

// SequencePolicy records the expected sequence discipline without inventing a
// final batch count. StartSeq is usually 1. EpochBoundBatchIDs means every
// BatchID must embed the manifest epoch. RequireNoGaps asks the auditor to
// require every sequence in a registered final range to be covered.
type SequencePolicy struct {
	StartSeq           uint64 `json:"start_seq,omitempty"`
	EpochBoundBatchIDs bool   `json:"epoch_bound_batch_ids"`
	RequireNoGaps      bool   `json:"require_no_gaps,omitempty"`
}

// EvidenceRange is one actual sequence range registered at session close. It
// is the "actual range" of the doc, never a predicted batch count.
type EvidenceRange struct {
	LinkID    string `json:"link_id"`
	Direction string `json:"direction"`
	FirstSeq  uint64 `json:"first_seq"`
	LastSeq   uint64 `json:"last_seq"`
}

// GrantRef records one pre-session client grant for a node/link/direction. The
// open manifest must name every grant the session will spend; the singular
// GrantHash field is kept for the legacy exit grant and backward compatibility.
type GrantRef struct {
	Node      string `json:"node"`
	Link      string `json:"link"`
	Direction string `json:"direction"`
	GrantHash string `json:"grant_hash"`
}

// Manifest is the signed expected-evidence declaration for one session/epoch.
//
// Open manifest: expected nodes/links/directions/mapping + deadline, no actual
// ranges. Final manifest: Final=true and optional ActualRanges registered at
// close. The auditor accepts either, but reports when a final manifest was
// required and absent.
type Manifest struct {
	Version    int    `json:"version"`
	ManifestID string `json:"manifest_id"`
	SessionID  string `json:"session_id"`
	FlowID     string `json:"flow_id"`
	Epoch      int64  `json:"epoch"`
	Final      bool   `json:"final"`

	ExpectedNodes         []NodeRef      `json:"expected_nodes"`
	ExpectedLinks         []string       `json:"expected_links"`
	ExpectedDirections    []string       `json:"expected_directions"`
	SenderReceiverMapping []LinkMapping  `json:"sender_receiver_mapping"`
	SequencePolicy        SequencePolicy `json:"sequence_policy"`

	// ExpectedEvidenceTypes is an optional explicit list. Empty means
	// BatchReceipt for every expected link/direction.
	ExpectedEvidenceTypes []EvidenceType `json:"expected_evidence_types,omitempty"`

	GrantHash string `json:"grant_hash"`
	ClaimHash string `json:"claim_hash"`
	// GrantRefs names every pre-session grant (one per node/link/direction).
	// The singular GrantHash above is still required for the legacy exit grant.
	GrantRefs []GrantRef `json:"grant_refs,omitempty"`

	EvidenceDeadline string          `json:"evidence_deadline"`
	ActualRanges     []EvidenceRange `json:"actual_ranges,omitempty"`

	ProducerNodeID string `json:"producer_node_id"`
	ProducerPub    []byte `json:"producer_pub"`
	CreatedAt      string `json:"created_at"`

	ManifestHash string `json:"manifest_hash"`
	Signature    []byte `json:"signature,omitempty"`
}

// NodeKey returns one expected node's key by node id.
func (m Manifest) NodeKey(nodeID string) (ed25519.PublicKey, bool) {
	for _, n := range m.ExpectedNodes {
		if n.NodeID == nodeID {
			key, err := n.NodeKey()
			if err != nil {
				return nil, false
			}
			return key, true
		}
	}
	return nil, false
}

// HasNodeRole reports whether any expected node with role exists.
func (m Manifest) HasNodeRole(role string) bool {
	for _, n := range m.ExpectedNodes {
		if n.Role == role {
			return true
		}
	}
	return false
}

// ExpectedPairs returns the directed link expectations. The explicit mapping is
// authoritative; the cross product is only a fallback for externally built
// manifests that omit it.
func (m Manifest) ExpectedPairs() []LinkMapping {
	if len(m.SenderReceiverMapping) > 0 {
		return append([]LinkMapping(nil), m.SenderReceiverMapping...)
	}
	out := make([]LinkMapping, 0, len(m.ExpectedLinks)*len(m.ExpectedDirections))
	for _, link := range m.ExpectedLinks {
		for _, dir := range m.ExpectedDirections {
			out = append(out, LinkMapping{LinkID: link, Direction: dir})
		}
	}
	return out
}

// ExpectedTypes returns the explicit expected evidence types or the default:
// receipts for every expected link/direction. Session events are only required
// when explicitly listed, so an external manifest cannot fail a run just because
// the collector did not receive an optional event.
func (m Manifest) ExpectedTypes() map[EvidenceType]bool {
	out := map[EvidenceType]bool{}
	if len(m.ExpectedEvidenceTypes) > 0 {
		for _, t := range m.ExpectedEvidenceTypes {
			out[t] = true
		}
		return out
	}
	out[TypeBatchReceipt] = true
	return out
}

// Validate checks the whole manifest including its hash and signature shape.
// It does not verify the signature cryptographically; use Verify for that.
func (m Manifest) Validate() error {
	if err := m.validateStatic(); err != nil {
		return err
	}
	if !IsHash(m.ManifestHash) {
		return fmt.Errorf("evidence: manifest_hash is not a hex SHA-256")
	}
	if len(m.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("evidence: manifest has no valid signature")
	}
	return nil
}

func (m Manifest) validateStatic() error {
	if m.Version != ManifestVersion {
		return fmt.Errorf("evidence: manifest version %d, want %d", m.Version, ManifestVersion)
	}
	if m.ManifestID == "" || len(m.ManifestID) > 256 {
		return fmt.Errorf("evidence: manifest has an invalid manifest_id")
	}
	if m.SessionID == "" || m.FlowID == "" {
		return fmt.Errorf("evidence: manifest has no session_id/flow_id")
	}
	if m.Epoch <= 0 {
		return fmt.Errorf("evidence: manifest epoch %d must be positive", m.Epoch)
	}
	if len(m.ExpectedNodes) == 0 {
		return fmt.Errorf("evidence: manifest lists no expected nodes")
	}
	seenNode := map[string]bool{}
	for i, n := range m.ExpectedNodes {
		if n.NodeID == "" {
			return fmt.Errorf("evidence: manifest expected node %d has no node_id", i)
		}
		if seenNode[n.NodeID] {
			return fmt.Errorf("evidence: manifest repeats expected node %q", n.NodeID)
		}
		seenNode[n.NodeID] = true
		key, err := n.NodeKey()
		if err != nil {
			return fmt.Errorf("evidence: manifest expected node %q: %w", n.NodeID, err)
		}
		if EncodeKey(key) != n.NodeID && n.Pub != "" {
			// A stable alias is allowed, but the id must not pretend to be a
			// different key.
			if got, err := DecodeKey(n.NodeID); err == nil && !bytes.Equal(got, key) {
				return fmt.Errorf("evidence: manifest node %q pub does not match its key id", n.NodeID)
			}
		}
	}
	if len(m.ExpectedLinks) == 0 {
		return fmt.Errorf("evidence: manifest lists no expected links")
	}
	seenLink := map[string]bool{}
	for _, l := range m.ExpectedLinks {
		if l == "" || seenLink[l] {
			return fmt.Errorf("evidence: manifest has an empty or duplicate expected link")
		}
		seenLink[l] = true
	}
	if len(m.ExpectedDirections) == 0 {
		return fmt.Errorf("evidence: manifest lists no expected directions")
	}
	seenDir := map[string]bool{}
	for _, d := range m.ExpectedDirections {
		if !ValidDirection(d) {
			return fmt.Errorf("evidence: manifest has invalid direction %q", d)
		}
		if seenDir[d] {
			return fmt.Errorf("evidence: manifest repeats direction %q", d)
		}
		seenDir[d] = true
	}
	if len(m.SenderReceiverMapping) == 0 {
		return fmt.Errorf("evidence: manifest has no sender_receiver_mapping")
	}
	seenPair := map[string]bool{}
	for _, p := range m.SenderReceiverMapping {
		if !seenLink[p.LinkID] {
			return fmt.Errorf("evidence: manifest maps unknown link %q", p.LinkID)
		}
		if !seenDir[p.Direction] {
			return fmt.Errorf("evidence: manifest maps unknown direction %q", p.Direction)
		}
		key := p.LinkID + "\x00" + p.Direction
		if seenPair[key] {
			return fmt.Errorf("evidence: manifest repeats mapping %s/%s", p.LinkID, p.Direction)
		}
		seenPair[key] = true
		if !seenNode[p.SenderNodeID] {
			return fmt.Errorf("evidence: manifest link %s/%s has unknown sender %q", p.LinkID, p.Direction, p.SenderNodeID)
		}
		if !seenNode[p.ReceiverNodeID] {
			return fmt.Errorf("evidence: manifest link %s/%s has unknown receiver %q", p.LinkID, p.Direction, p.ReceiverNodeID)
		}
	}
	if m.SequencePolicy.StartSeq > 0 && m.SequencePolicy.StartSeq != 1 {
		return fmt.Errorf("evidence: manifest sequence start_seq %d must be 1", m.SequencePolicy.StartSeq)
	}
	// The grant hash is always available: the client signs the grant before it
	// sends data. The claim hash cannot be known when the open manifest is
	// registered, so an open manifest must leave it empty rather than invent a
	// value. A final manifest registers the actual claim and therefore requires
	// a real claim hash.
	if !IsHash(m.GrantHash) {
		return fmt.Errorf("evidence: manifest grant_hash must be a hex SHA-256")
	}
	seenGrantRef := map[string]bool{}
	for i, ref := range m.GrantRefs {
		if ref.Node == "" || ref.Link == "" || ref.Direction == "" {
			return fmt.Errorf("evidence: grant_ref %d is missing node/link/direction", i)
		}
		if !seenNode[ref.Node] {
			return fmt.Errorf("evidence: grant_ref %d names unknown node %q", i, ref.Node)
		}
		if !seenLink[ref.Link] {
			return fmt.Errorf("evidence: grant_ref %d names unknown link %q", i, ref.Link)
		}
		if !seenDir[ref.Direction] {
			return fmt.Errorf("evidence: grant_ref %d names unknown direction %q", i, ref.Direction)
		}
		if !IsHash(ref.GrantHash) {
			return fmt.Errorf("evidence: grant_ref %d grant_hash is not a hex SHA-256", i)
		}
		key := ref.Node + "\x00" + ref.Link + "\x00" + ref.Direction
		if seenGrantRef[key] {
			return fmt.Errorf("evidence: manifest repeats grant_ref for %s/%s/%s", ref.Node, ref.Link, ref.Direction)
		}
		seenGrantRef[key] = true
	}
	if m.Final {
		if !IsHash(m.ClaimHash) {
			return fmt.Errorf("evidence: final manifest claim_hash must be a hex SHA-256")
		}
	} else if m.ClaimHash != "" && !IsHash(m.ClaimHash) {
		return fmt.Errorf("evidence: manifest claim_hash must be empty or a hex SHA-256")
	}
	created, err := ParseTime(m.CreatedAt)
	if err != nil {
		return fmt.Errorf("evidence: manifest created_at: %w", err)
	}
	deadline, err := ParseTime(m.EvidenceDeadline)
	if err != nil {
		return fmt.Errorf("evidence: manifest evidence_deadline: %w", err)
	}
	if deadline.Before(created) {
		return fmt.Errorf("evidence: manifest deadline %s is before created_at %s",
			m.EvidenceDeadline, m.CreatedAt)
	}
	if len(m.ActualRanges) > 0 && !m.Final {
		return fmt.Errorf("evidence: open manifest must not register actual ranges")
	}
	seenRange := map[string]bool{}
	for _, r := range m.ActualRanges {
		if !seenLink[r.LinkID] || !seenDir[r.Direction] {
			return fmt.Errorf("evidence: manifest range %s/%s is not an expected link/direction", r.LinkID, r.Direction)
		}
		if seenRange[r.LinkID+"\x00"+r.Direction] {
			return fmt.Errorf("evidence: manifest repeats range %s/%s", r.LinkID, r.Direction)
		}
		seenRange[r.LinkID+"\x00"+r.Direction] = true
		if r.FirstSeq == 0 || r.LastSeq < r.FirstSeq {
			return fmt.Errorf("evidence: manifest range %s/%s %d..%d is invalid", r.LinkID, r.Direction, r.FirstSeq, r.LastSeq)
		}
	}
	if m.ProducerNodeID == "" {
		return fmt.Errorf("evidence: manifest has no producer_node_id")
	}
	if len(m.ProducerPub) != ed25519.PublicKeySize {
		return fmt.Errorf("evidence: manifest producer_pub is %d bytes", len(m.ProducerPub))
	}
	if got, err := DecodeKey(m.ProducerNodeID); err == nil {
		if !bytes.Equal(got, m.ProducerPub) {
			return fmt.Errorf("evidence: manifest producer_node_id does not match producer_pub")
		}
	}
	return nil
}

func (m Manifest) message() []byte {
	c := m
	c.Signature = nil
	b, _ := json.Marshal(c)
	out := make([]byte, 0, len(manifestDomain)+1+len(b))
	out = append(out, manifestDomain...)
	out = append(out, '\n')
	out = append(out, b...)
	return out
}

// Hash is SHA-256 over the manifest with ManifestHash and Signature cleared.
// It commits to every expectation and to the producer key.
func (m Manifest) Hash() (string, error) {
	c := m
	c.ManifestHash = ""
	c.Signature = nil
	b, err := json.Marshal(c)
	if err != nil {
		return "", fmt.Errorf("evidence: encode manifest: %w", err)
	}
	out := make([]byte, 0, len(manifestDomain)+1+len(b))
	out = append(out, manifestDomain...)
	out = append(out, '\n')
	out = append(out, b...)
	return HashBytes(out), nil
}

// Sign fills ProducerPub/ManifestHash and signs the manifest. The signer is the
// trusted session creator (the client in the MVP).
func (m *Manifest) Sign(priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("evidence: manifest signing key is %d bytes", len(priv))
	}
	pub := priv.Public().(ed25519.PublicKey)
	m.ProducerPub = append([]byte(nil), pub...)
	if m.ProducerNodeID == "" {
		m.ProducerNodeID = EncodeKey(pub)
	}
	m.ManifestHash = ""
	m.Signature = nil
	if err := m.validateStatic(); err != nil {
		return err
	}
	hash, err := m.Hash()
	if err != nil {
		return err
	}
	m.ManifestHash = hash
	m.Signature = ed25519.Sign(priv, m.message())
	return nil
}

// Verify checks the manifest hash and signature under pub. The caller supplies
// the trust anchor; a manifest is never trusted just because it names its own
// producer key.
func (m Manifest) Verify(pub ed25519.PublicKey) error {
	if err := m.Validate(); err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("evidence: manifest expected key is %d bytes", len(pub))
	}
	if !bytes.Equal(m.ProducerPub, pub) {
		return fmt.Errorf("evidence: manifest producer_pub %x does not match expected %x", m.ProducerPub, pub)
	}
	want, err := m.Hash()
	if err != nil {
		return err
	}
	if want != m.ManifestHash {
		return fmt.Errorf("evidence: manifest_hash %s does not commit to the manifest", m.ManifestHash)
	}
	if !ed25519.Verify(pub, m.message(), m.Signature) {
		return fmt.Errorf("evidence: manifest signature invalid")
	}
	return nil
}

// SortManifests orders manifests deterministically (open before final, then by
// creation time and id).
func SortManifests(ms []Manifest) {
	sort.SliceStable(ms, func(i, j int) bool {
		if ms[i].Final != ms[j].Final {
			return !ms[i].Final
		}
		if ms[i].CreatedAt != ms[j].CreatedAt {
			return ms[i].CreatedAt < ms[j].CreatedAt
		}
		return ms[i].ManifestID < ms[j].ManifestID
	})
}

// SelectManifest returns the authoritative manifest for a session/epoch from a
// record set: the latest final manifest if present, otherwise the latest open
// one. It also returns the source ("final" or "open") and whether one exists.
func SelectManifest(records []Record, session string, epoch int64) (Manifest, string, bool) {
	var open, final []Manifest
	for _, rec := range records {
		if rec.Type != TypeManifest || rec.Session != session || rec.Epoch != epoch {
			continue
		}
		var m Manifest
		if err := json.Unmarshal(rec.Body, &m); err != nil {
			continue
		}
		if m.Final {
			final = append(final, m)
		} else {
			open = append(open, m)
		}
	}
	if len(final) > 0 {
		SortManifests(final)
		return final[len(final)-1], "final", true
	}
	if len(open) > 0 {
		SortManifests(open)
		return open[len(open)-1], "open", true
	}
	return Manifest{}, "", false
}

// SummaryLine is a short human-readable manifest description for CLI output.
func (m Manifest) SummaryLine() string {
	var b strings.Builder
	fmt.Fprintf(&b, "manifest id=%s session=%s flow=%s epoch=%d final=%v nodes=%d links=%d directions=%s deadline=%s hash=%s",
		m.ManifestID, m.SessionID, m.FlowID, m.Epoch, m.Final, len(m.ExpectedNodes),
		len(m.ExpectedLinks), strings.Join(m.ExpectedDirections, ","), m.EvidenceDeadline, m.ManifestHash)
	return b.String()
}

// Deadline returns the parsed evidence deadline.
func (m Manifest) Deadline() (time.Time, error) { return ParseTime(m.EvidenceDeadline) }
