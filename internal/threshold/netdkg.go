package threshold

// This file contains the wire and persistence layer for a real, multi-process
// Pedersen DKG. Unlike RunDKG (the in-process simulator), a networked DKG
// never assembles all shares in one process:
//
//   - each AS runs cmd/dkgd with its own long-term Ed25519 identity key;
//   - the coordinator (cmd/dkgctl) exchanges only kyber DealBundle,
//     ResponseBundle and JustificationBundle payloads over HTTP;
//   - every envelope is signed by the sender's Ed25519 identity and bound to
//     the session, the configuration, the sender index and the recipient
//     index;
//   - each AS persists exactly one private share file (mode 0600) plus the
//     public transcript. A private share therefore never leaves the process
//     that computed it.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
	"go.dedis.ch/kyber/v4/share"
	pedersen "go.dedis.ch/kyber/v4/share/dkg/pedersen"
)

const (
	// NetDKGManifestFormat identifies a DKG session manifest. A manifest is
	// public: it lists the participating AS indices, their Ed25519 identity
	// public keys and (optionally) their HTTP URLs. It never contains a share.
	NetDKGManifestFormat = "dvpn-sim/netdkg-manifest/v1"

	// NetDKGTranscriptFormat identifies the public result of a networked DKG.
	// It contains the threshold, Feldman commitments, public key, configured
	// nodes and the QUAL set; no private share.
	NetDKGTranscriptFormat = "dvpn-sim/netdkg-transcript/v1"

	// NetDKGShareFormat identifies one AS's private share file. The file has a
	// single scalar share bound to one session and one transcript hash.
	NetDKGShareFormat = "dvpn-sim/netdkg-share/v1"

	// NetDKGStartAckFormat identifies the signed acknowledgement a dkgd node
	// returns when it accepts a session manifest.
	NetDKGStartAckFormat = "dvpn-sim/netdkg-start-ack/v1"

	// NetDKGEnvelopeVersion is the only accepted envelope version.
	NetDKGEnvelopeVersion = 1

	// MaxNetDKGKNodes bounds a session's participant list. The production
	// Scheme C configuration is 3 nodes; the bound just keeps a hostile
	// request from forcing quadratic work over an unbounded list.
	MaxNetDKGKNodes = 16

	// NetDKGPhaseRespond, NetDKGPhaseJustify are the phase trigger names.
	NetDKGPhaseRespond = "respond"
	NetDKGPhaseJustify = "justify"

	// NetDKGKindDeal, NetDKGKindResponse and NetDKGKindJustification are the
	// three kyber DKG message kinds carried by signed envelopes.
	NetDKGKindDeal          = "deal"
	NetDKGKindResponse      = "response"
	NetDKGKindJustification = "justification"
)

const (
	netDKGManifestHashDomain   = "dvpn-sim/netdkg-manifest-hash/v2"
	netDKGTranscriptDomain     = "dvpn-sim/netdkg-transcript-hash/v1"
	netDKGEnvelopeDomain       = "dvpn-sim/netdkg-envelope/v1"
	netDKGStartAckDomain       = "dvpn-sim/netdkg-start-ack/v1"
	netDKGLongtermSecretDomain = "dvpn-sim/netdkg/kyber-longterm-secret/v2"
)

// Sentinel errors let the HTTP layer map protocol failures to status codes
// without string matching.
var (
	// ErrNetDKGMalformed means the message or manifest is structurally invalid.
	ErrNetDKGMalformed = errors.New("netdkg: malformed message")

	// ErrNetDKGSignature means an Ed25519 envelope/ack signature did not
	// verify, or the payload digest does not match the signed message id.
	ErrNetDKGSignature = errors.New("netdkg: invalid signature")

	// ErrNetDKGSession means the message belongs to a different session or a
	// different manifest configuration.
	ErrNetDKGSession = errors.New("netdkg: wrong session")

	// ErrNetDKGRecipient means the message was addressed to another AS.
	ErrNetDKGRecipient = errors.New("netdkg: wrong recipient")

	// ErrNetDKGRole means the inner kyber bundle index does not match the
	// envelope sender (attempt to relay a third party's signed bundle).
	ErrNetDKGRole = errors.New("netdkg: sender/index mismatch")

	// ErrNetDKGReplay means this exact message was already accepted.
	ErrNetDKGReplay = errors.New("netdkg: replayed message")
)

// NetDKGNode is one participating AS in a session manifest. Identity is the
// lowercase hex encoding of the AS's long-term Ed25519 public key. Longterm is
// the lowercase hex encoding of the AS's independent Kyber Edwards25519 public
// key (whose private scalar is derived from the AS's secret seed and never
// leaves dkgd). URL is transport metadata and is deliberately excluded from
// the configuration hash.
type NetDKGNode struct {
	Index    uint32 `json:"index"`
	Identity string `json:"identity"`
	Longterm string `json:"longterm"`
	URL      string `json:"url,omitempty"`
}

// NetDKGManifest is the public session configuration. SessionID is the
// lowercase hex encoding of the 32-byte session id, which doubles as the kyber
// DKG nonce, so kyber's own session checks and our envelope checks agree.
type NetDKGManifest struct {
	Format    string       `json:"format"`
	SessionID string       `json:"session_id"`
	Threshold uint32       `json:"threshold"`
	Nodes     []NetDKGNode `json:"nodes"`
}

// Validate checks a manifest. It requires a 32-byte session id, an explicit
// threshold of at least 2, between threshold and MaxNetDKGKNodes unique nodes,
// unique node indices and 32-byte Ed25519 identities.
func (m *NetDKGManifest) Validate() error {
	if m == nil {
		return fmt.Errorf("%w: nil manifest", ErrNetDKGMalformed)
	}
	if m.Format != "" && m.Format != NetDKGManifestFormat {
		return fmt.Errorf("%w: unsupported manifest format %q", ErrNetDKGMalformed, m.Format)
	}
	if _, err := m.SessionBytes(); err != nil {
		return err
	}
	if m.Threshold < 2 {
		return fmt.Errorf("%w: threshold %d, want >= 2", ErrNetDKGMalformed, m.Threshold)
	}
	if len(m.Nodes) < int(m.Threshold) {
		return fmt.Errorf("%w: %d nodes cannot satisfy threshold %d", ErrNetDKGMalformed, len(m.Nodes), m.Threshold)
	}
	if len(m.Nodes) > MaxNetDKGKNodes {
		return fmt.Errorf("%w: %d nodes, max %d", ErrNetDKGMalformed, len(m.Nodes), MaxNetDKGKNodes)
	}
	suite := NewSuite()
	seenIndex := make(map[uint32]bool, len(m.Nodes))
	seenID := make(map[string]bool, len(m.Nodes))
	seenLT := make(map[string]bool, len(m.Nodes))
	for _, n := range m.Nodes {
		if seenIndex[n.Index] {
			return fmt.Errorf("%w: duplicate node index %d", ErrNetDKGMalformed, n.Index)
		}
		seenIndex[n.Index] = true
		id, err := hex.DecodeString(n.Identity)
		if err != nil || len(id) != ed25519.PublicKeySize {
			return fmt.Errorf("%w: node %d identity must be a 32-byte Ed25519 public key", ErrNetDKGMalformed, n.Index)
		}
		key := strings.ToLower(n.Identity)
		if seenID[key] {
			return fmt.Errorf("%w: duplicate identity for node %d", ErrNetDKGMalformed, n.Index)
		}
		seenID[key] = true
		if _, err := n.LongtermPoint(suite); err != nil {
			return err
		}
		ltKey := strings.ToLower(n.Longterm)
		if seenLT[ltKey] {
			return fmt.Errorf("%w: duplicate longterm public key for node %d", ErrNetDKGMalformed, n.Index)
		}
		seenLT[ltKey] = true
	}
	return nil
}

// SessionBytes decodes the 32-byte session id (kyber nonce). Hex case is not
// significant; the canonical form on the wire is lowercase.
func (m *NetDKGManifest) SessionBytes() ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil manifest", ErrNetDKGMalformed)
	}
	raw, err := hex.DecodeString(m.SessionID)
	if err != nil || len(raw) != pedersen.NonceLength {
		return nil, fmt.Errorf("%w: session_id must be %d bytes of hex", ErrNetDKGMalformed, pedersen.NonceLength)
	}
	return raw, nil
}

// Node returns the manifest entry for an index.
func (m *NetDKGManifest) Node(index uint32) (NetDKGNode, bool) {
	if m == nil {
		return NetDKGNode{}, false
	}
	for _, n := range m.Nodes {
		if n.Index == index {
			return n, true
		}
	}
	return NetDKGNode{}, false
}

// SortedNodes returns the nodes sorted by index. It never mutates the
// manifest. The canonical order is part of every hash and of the kyber node
// list, so all ASes process dealers in the same order.
func (m *NetDKGManifest) SortedNodes() []NetDKGNode {
	out := append([]NetDKGNode(nil), m.Nodes...)
	sort.Slice(out, func(i, j int) bool { return out[i].Index < out[j].Index })
	return out
}

// IdentityBytes decodes one manifest node identity.
func (n NetDKGNode) IdentityBytes() ([]byte, error) {
	id, err := hex.DecodeString(n.Identity)
	if err != nil || len(id) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: node %d identity must be a 32-byte Ed25519 public key", ErrNetDKGMalformed, n.Index)
	}
	return id, nil
}

// LongtermBytes decodes one manifest node's 32-byte Kyber long-term public key.
func (n NetDKGNode) LongtermBytes() ([]byte, error) {
	lt, err := hex.DecodeString(n.Longterm)
	if err != nil || len(lt) != PublicKeyLen {
		return nil, fmt.Errorf("%w: node %d longterm key must be a 32-byte Kyber public point", ErrNetDKGMalformed, n.Index)
	}
	return lt, nil
}

// LongtermPoint decodes and validates one manifest node's Kyber long-term
// public key as a canonical non-identity prime-order edwards25519 point.
func (n NetDKGNode) LongtermPoint(suite *edwards25519.SuiteEd25519) (kyber.Point, error) {
	raw, err := n.LongtermBytes()
	if err != nil {
		return nil, err
	}
	pt, err := UnmarshalPrimeOrderPoint(suite, raw, false)
	if err != nil {
		return nil, fmt.Errorf("%w: node %d longterm key: %v", ErrNetDKGMalformed, n.Index, err)
	}
	return pt, nil
}

// ConfigHash is the SHA-256 of the canonical cryptographic configuration:
// session id, threshold and the sorted (index, Ed25519 identity, Kyber
// longterm public key) list. URLs are excluded because they are only transport
// hints and may legitimately differ without changing the DKG.
func (m *NetDKGManifest) ConfigHash() (string, error) {
	if err := m.Validate(); err != nil {
		return "", err
	}
	session, _ := m.SessionBytes()
	h := sha256.New()
	writeBytes(h, []byte(netDKGManifestHashDomain))
	writeBytes(h, session)
	writeUint32(h, m.Threshold)
	nodes := m.SortedNodes()
	writeUint32(h, uint32(len(nodes)))
	for _, n := range nodes {
		id, err := n.IdentityBytes()
		if err != nil {
			return "", err
		}
		lt, err := n.LongtermBytes()
		if err != nil {
			return "", err
		}
		writeUint32(h, n.Index)
		writeBytes(h, id)
		writeBytes(h, lt)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// KyberLongtermKeyFromSeed derives an AS's secret Kyber long-term scalar and
// public point from the AS's secret 32-byte Ed25519 seed (which never leaves
// dkgd). The scalar is used by kyber's Pedersen DKG to decrypt Round-1 ECIES
// deal shares and sign Schnorr bundles; only the public point is placed in
// /health, the manifest, and the public transcript.
func KyberLongtermKeyFromSeed(suite *edwards25519.SuiteEd25519, seed []byte) (kyber.Scalar, kyber.Point, error) {
	if suite == nil {
		return nil, nil, fmt.Errorf("%w: nil suite", ErrNetDKGMalformed)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, nil, fmt.Errorf("%w: seed must be %d bytes", ErrNetDKGMalformed, ed25519.SeedSize)
	}
	xofInput := make([]byte, 0, len(netDKGLongtermSecretDomain)+len(seed))
	xofInput = append(xofInput, netDKGLongtermSecretDomain...)
	xofInput = append(xofInput, seed...)
	xof := suite.XOF(xofInput)
	zero := suite.Scalar().Zero()
	var scalar kyber.Scalar
	for {
		scalar = suite.Scalar().Pick(xof)
		if !scalar.Equal(zero) {
			break
		}
	}
	pub := suite.Point().Mul(scalar, nil)
	return scalar, pub, nil
}

// KyberLongtermKeyFromPrivateKey derives an AS's secret Kyber long-term keypair
// from its Ed25519 private key's 32-byte secret seed.
func KyberLongtermKeyFromPrivateKey(suite *edwards25519.SuiteEd25519, priv ed25519.PrivateKey) (kyber.Scalar, kyber.Point, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, nil, fmt.Errorf("%w: private key must be %d bytes", ErrNetDKGMalformed, ed25519.PrivateKeySize)
	}
	return KyberLongtermKeyFromSeed(suite, priv.Seed())
}

// KyberNodes returns the sorted dkg.Node list for the manifest, using each
// node's published Kyber long-term public point.
func (m *NetDKGManifest) KyberNodes(suite *edwards25519.SuiteEd25519) ([]pedersen.Node, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	sorted := m.SortedNodes()
	out := make([]pedersen.Node, 0, len(sorted))
	for _, n := range sorted {
		pt, err := n.LongtermPoint(suite)
		if err != nil {
			return nil, err
		}
		out = append(out, pedersen.Node{Index: n.Index, Public: pt})
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Signed envelopes
// ---------------------------------------------------------------------------

// NetDKGEnvelope is one DKG protocol message in transit. Payload carries the
// JSON encoding of a kyber DealBundle/ResponseBundle/JustificationBundle. The
// Ed25519 signature covers the envelope metadata and the SHA-256 of Payload;
// recipient binding means a message signed for one AS cannot be replayed to
// another, and session/config binding means it cannot cross sessions.
type NetDKGEnvelope struct {
	Version    int    `json:"version"`
	Kind       string `json:"kind"`
	SessionID  string `json:"session_id"`
	ConfigHash string `json:"config_hash"`
	Sender     uint32 `json:"sender"`
	Recipient  uint32 `json:"recipient"`
	MessageID  string `json:"message_id"`
	Payload    []byte `json:"payload"`
	Signature  string `json:"signature"`
}

// ValidNetDKGKind reports whether kind is one of the three kyber messages.
func ValidNetDKGKind(kind string) bool {
	switch kind {
	case NetDKGKindDeal, NetDKGKindResponse, NetDKGKindJustification:
		return true
	default:
		return false
	}
}

func netDKGEnvelopeSigningBytes(e *NetDKGEnvelope) []byte {
	return []byte(fmt.Sprintf("%s|%d|%s|%s|%s|%d|%d|%s",
		netDKGEnvelopeDomain, e.Version, e.Kind, e.SessionID, e.ConfigHash,
		e.Sender, e.Recipient, e.MessageID))
}

// SignNetDKGEnvelope signs one payload for one recipient. The returned
// envelope is addressed to recipient and carries sender's Ed25519 signature.
func SignNetDKGEnvelope(m *NetDKGManifest, kind string, sender, recipient uint32, priv ed25519.PrivateKey, payload []byte) (*NetDKGEnvelope, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if !ValidNetDKGKind(kind) {
		return nil, fmt.Errorf("%w: unknown message kind %q", ErrNetDKGMalformed, kind)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: invalid Ed25519 private key", ErrNetDKGMalformed)
	}
	senderNode, ok := m.Node(sender)
	if !ok {
		return nil, fmt.Errorf("%w: sender %d is not a session node", ErrNetDKGMalformed, sender)
	}
	if _, ok := m.Node(recipient); !ok {
		return nil, fmt.Errorf("%w: recipient %d is not a session node", ErrNetDKGMalformed, recipient)
	}
	if sender == recipient {
		return nil, fmt.Errorf("%w: refusing to address a DKG message to self", ErrNetDKGMalformed)
	}
	wantID, err := senderNode.IdentityBytes()
	if err != nil {
		return nil, err
	}
	if !ed25519.PublicKey(wantID).Equal(priv.Public()) {
		return nil, fmt.Errorf("%w: signing key does not match manifest identity for AS %d", ErrNetDKGSignature, sender)
	}
	if len(payload) == 0 {
		return nil, fmt.Errorf("%w: empty payload", ErrNetDKGMalformed)
	}
	session, err := m.SessionBytes()
	if err != nil {
		return nil, err
	}
	configHash, err := m.ConfigHash()
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(payload)
	e := &NetDKGEnvelope{
		Version:    NetDKGEnvelopeVersion,
		Kind:       kind,
		SessionID:  hex.EncodeToString(session),
		ConfigHash: configHash,
		Sender:     sender,
		Recipient:  recipient,
		MessageID:  hex.EncodeToString(sum[:]),
		Payload:    append([]byte(nil), payload...),
	}
	e.Signature = hex.EncodeToString(ed25519.Sign(priv, netDKGEnvelopeSigningBytes(e)))
	return e, nil
}

// Verify checks an envelope against the manifest and the expected kind and
// recipient. It returns ErrNetDKG* sentinels for the HTTP layer.
func (e *NetDKGEnvelope) Verify(m *NetDKGManifest, kind string, recipient uint32) error {
	if e == nil {
		return fmt.Errorf("%w: nil envelope", ErrNetDKGMalformed)
	}
	if e.Version != NetDKGEnvelopeVersion {
		return fmt.Errorf("%w: envelope version %d", ErrNetDKGMalformed, e.Version)
	}
	if !ValidNetDKGKind(e.Kind) || e.Kind != kind {
		return fmt.Errorf("%w: envelope kind %q, want %q", ErrNetDKGMalformed, e.Kind, kind)
	}
	if err := m.Validate(); err != nil {
		return err
	}
	session, err := m.SessionBytes()
	if err != nil {
		return err
	}
	gotSession, err := hex.DecodeString(e.SessionID)
	if err != nil || len(gotSession) != pedersen.NonceLength {
		return fmt.Errorf("%w: envelope session id is malformed", ErrNetDKGMalformed)
	}
	if !equalBytes(gotSession, session) {
		return fmt.Errorf("%w: envelope session %s, active session %s", ErrNetDKGSession, e.SessionID, m.SessionID)
	}
	configHash, err := m.ConfigHash()
	if err != nil {
		return err
	}
	if !strings.EqualFold(e.ConfigHash, configHash) {
		return fmt.Errorf("%w: envelope config hash does not match the active manifest", ErrNetDKGSession)
	}
	if e.Recipient != recipient {
		return fmt.Errorf("%w: envelope addressed to AS %d, this is AS %d", ErrNetDKGRecipient, e.Recipient, recipient)
	}
	if e.Sender == recipient {
		return fmt.Errorf("%w: message from self", ErrNetDKGRole)
	}
	senderNode, ok := m.Node(e.Sender)
	if !ok {
		return fmt.Errorf("%w: sender %d is not a session node", ErrNetDKGRole, e.Sender)
	}
	sum := sha256.Sum256(e.Payload)
	if !strings.EqualFold(e.MessageID, hex.EncodeToString(sum[:])) {
		return fmt.Errorf("%w: payload hash does not match message id", ErrNetDKGSignature)
	}
	sig, err := hex.DecodeString(e.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: malformed Ed25519 signature", ErrNetDKGSignature)
	}
	id, err := senderNode.IdentityBytes()
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(id), netDKGEnvelopeSigningBytes(e), sig) {
		return fmt.Errorf("%w: Ed25519 signature mismatch for AS %d", ErrNetDKGSignature, e.Sender)
	}
	return nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// ---------------------------------------------------------------------------
// kyber bundle JSON encoding
// ---------------------------------------------------------------------------

type dealWire struct {
	ShareIndex     uint32 `json:"share_index"`
	EncryptedShare []byte `json:"encrypted_share"`
}

type dealBundleWire struct {
	DealerIndex uint32     `json:"dealer_index"`
	Deals       []dealWire `json:"deals"`
	Public      [][]byte   `json:"public"`
	SessionID   []byte     `json:"session_id"`
	Signature   []byte     `json:"signature"`
}

// MarshalDealBundle encodes a kyber DealBundle. The encrypted shares stay
// encrypted to each recipient; a forwarding coordinator learns nothing.
func MarshalDealBundle(b *pedersen.DealBundle) ([]byte, error) {
	if b == nil {
		return nil, fmt.Errorf("%w: nil deal bundle", ErrNetDKGMalformed)
	}
	out := dealBundleWire{DealerIndex: b.DealerIndex, SessionID: b.SessionID, Signature: b.Signature}
	if len(b.Deals) > MaxNetDKGKNodes {
		return nil, fmt.Errorf("%w: deal bundle has %d deals, max %d", ErrNetDKGMalformed, len(b.Deals), MaxNetDKGKNodes)
	}
	for _, d := range b.Deals {
		out.Deals = append(out.Deals, dealWire{ShareIndex: d.ShareIndex, EncryptedShare: d.EncryptedShare})
	}
	for i, p := range b.Public {
		raw, err := p.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("%w: marshal deal commitment %d: %v", ErrNetDKGMalformed, i, err)
		}
		out.Public = append(out.Public, raw)
	}
	return json.Marshal(out)
}

// UnmarshalDealBundle decodes a deal bundle. It only decodes; callers must
// still verify the kyber bundle signature with VerifyPacketSignature.
func UnmarshalDealBundle(suite *edwards25519.SuiteEd25519, raw []byte) (*pedersen.DealBundle, error) {
	if suite == nil {
		return nil, fmt.Errorf("%w: nil suite", ErrNetDKGMalformed)
	}
	var in dealBundleWire
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("%w: deal bundle: %v", ErrNetDKGMalformed, err)
	}
	if len(in.Deals) > MaxNetDKGKNodes {
		return nil, fmt.Errorf("%w: deal bundle has %d deals, max %d", ErrNetDKGMalformed, len(in.Deals), MaxNetDKGKNodes)
	}
	b := &pedersen.DealBundle{DealerIndex: in.DealerIndex, SessionID: in.SessionID, Signature: in.Signature}
	for _, d := range in.Deals {
		b.Deals = append(b.Deals, pedersen.Deal{ShareIndex: d.ShareIndex, EncryptedShare: d.EncryptedShare})
	}
	for i, p := range in.Public {
		pt := suite.Point()
		if err := pt.UnmarshalBinary(p); err != nil {
			return nil, fmt.Errorf("%w: deal commitment %d: %v", ErrNetDKGMalformed, i, err)
		}
		b.Public = append(b.Public, pt)
	}
	return b, nil
}

type responseWire struct {
	DealerIndex uint32 `json:"dealer_index"`
	Status      int32  `json:"status"`
}

type responseBundleWire struct {
	ShareIndex uint32         `json:"share_index"`
	Responses  []responseWire `json:"responses"`
	SessionID  []byte         `json:"session_id"`
	Signature  []byte         `json:"signature"`
}

// MarshalResponseBundle encodes a kyber ResponseBundle.
func MarshalResponseBundle(b *pedersen.ResponseBundle) ([]byte, error) {
	if b == nil {
		return nil, fmt.Errorf("%w: nil response bundle", ErrNetDKGMalformed)
	}
	out := responseBundleWire{ShareIndex: b.ShareIndex, SessionID: b.SessionID, Signature: b.Signature}
	if len(b.Responses) > MaxNetDKGKNodes {
		return nil, fmt.Errorf("%w: response bundle has %d responses, max %d", ErrNetDKGMalformed, len(b.Responses), MaxNetDKGKNodes)
	}
	for _, r := range b.Responses {
		out.Responses = append(out.Responses, responseWire{DealerIndex: r.DealerIndex, Status: int32(r.Status)})
	}
	return json.Marshal(out)
}

// UnmarshalResponseBundle decodes a response bundle.
func UnmarshalResponseBundle(suite *edwards25519.SuiteEd25519, raw []byte) (*pedersen.ResponseBundle, error) {
	var in responseBundleWire
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("%w: response bundle: %v", ErrNetDKGMalformed, err)
	}
	if len(in.Responses) > MaxNetDKGKNodes {
		return nil, fmt.Errorf("%w: response bundle has %d responses, max %d", ErrNetDKGMalformed, len(in.Responses), MaxNetDKGKNodes)
	}
	b := &pedersen.ResponseBundle{ShareIndex: in.ShareIndex, SessionID: in.SessionID, Signature: in.Signature}
	for _, r := range in.Responses {
		b.Responses = append(b.Responses, pedersen.Response{DealerIndex: r.DealerIndex, Status: pedersen.Status(r.Status)})
	}
	return b, nil
}

type justificationWire struct {
	ShareIndex uint32 `json:"share_index"`
	Share      []byte `json:"share"`
}

type justificationBundleWire struct {
	DealerIndex    uint32              `json:"dealer_index"`
	Justifications []justificationWire `json:"justifications"`
	SessionID      []byte              `json:"session_id"`
	Signature      []byte              `json:"signature"`
}

// MarshalJustificationBundle encodes a kyber JustificationBundle. A
// justification reveals one deliberately published share, as the protocol
// requires for a complained-about dealer; it is not the AS's final share.
func MarshalJustificationBundle(b *pedersen.JustificationBundle) ([]byte, error) {
	if b == nil {
		return nil, fmt.Errorf("%w: nil justification bundle", ErrNetDKGMalformed)
	}
	out := justificationBundleWire{DealerIndex: b.DealerIndex, SessionID: b.SessionID, Signature: b.Signature}
	if len(b.Justifications) > MaxNetDKGKNodes {
		return nil, fmt.Errorf("%w: justification bundle has %d entries, max %d", ErrNetDKGMalformed, len(b.Justifications), MaxNetDKGKNodes)
	}
	for _, j := range b.Justifications {
		if j.Share == nil {
			return nil, fmt.Errorf("%w: justification for share %d has no scalar", ErrNetDKGMalformed, j.ShareIndex)
		}
		raw, err := j.Share.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("%w: marshal justification %d: %v", ErrNetDKGMalformed, j.ShareIndex, err)
		}
		out.Justifications = append(out.Justifications, justificationWire{ShareIndex: j.ShareIndex, Share: raw})
	}
	return json.Marshal(out)
}

// UnmarshalJustificationBundle decodes a justification bundle.
func UnmarshalJustificationBundle(suite *edwards25519.SuiteEd25519, raw []byte) (*pedersen.JustificationBundle, error) {
	if suite == nil {
		return nil, fmt.Errorf("%w: nil suite", ErrNetDKGMalformed)
	}
	var in justificationBundleWire
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("%w: justification bundle: %v", ErrNetDKGMalformed, err)
	}
	if len(in.Justifications) > MaxNetDKGKNodes {
		return nil, fmt.Errorf("%w: justification bundle has %d entries, max %d", ErrNetDKGMalformed, len(in.Justifications), MaxNetDKGKNodes)
	}
	b := &pedersen.JustificationBundle{DealerIndex: in.DealerIndex, SessionID: in.SessionID, Signature: in.Signature}
	for _, j := range in.Justifications {
		v := suite.Scalar()
		if err := v.UnmarshalBinary(j.Share); err != nil {
			return nil, fmt.Errorf("%w: justification %d scalar: %v", ErrNetDKGMalformed, j.ShareIndex, err)
		}
		b.Justifications = append(b.Justifications, pedersen.Justification{ShareIndex: j.ShareIndex, Share: v})
	}
	return b, nil
}

// ---------------------------------------------------------------------------
// Public transcript
// ---------------------------------------------------------------------------

// NetDKGTranscriptNode is the public identity and kyber long-term public key
// of one configured AS. Longterm is derived from Identity, but it is included
// explicitly so verifiers do not have to know the derivation.
type NetDKGTranscriptNode struct {
	Index    uint32 `json:"index"`
	Identity []byte `json:"identity"`
	Longterm []byte `json:"longterm"`
}

// NetDKGTranscript is the public result of a networked DKG. Nodes is the full
// configured participant list; Qual is the subset of dealers that contributed
// valid deals (with one AS offline, 3 configured nodes yield a 2-node QUAL).
// Commits is the Feldman commitment polynomial; Commits[0] is the public key.
// There is deliberately no private share field.
type NetDKGTranscript struct {
	Format     string                 `json:"format"`
	SessionID  string                 `json:"session_id"`
	ConfigHash string                 `json:"config_hash"`
	Threshold  uint32                 `json:"threshold"`
	Nodes      []NetDKGTranscriptNode `json:"nodes"`
	Qual       []uint32               `json:"qual"`
	Commits    [][]byte               `json:"commits"`
	PublicKey  []byte                 `json:"public_key"`
}

// NewNetDKGTranscript builds the public transcript from one AS's kyber result.
// Every qualified AS computes the same result, so every AS writes the same
// transcript (and the same transcript hash).
func NewNetDKGTranscript(m *NetDKGManifest, res *pedersen.Result) (*NetDKGTranscript, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if res == nil || res.Key == nil {
		return nil, fmt.Errorf("%w: empty DKG result", ErrNetDKGMalformed)
	}
	if uint32(len(res.Key.Commits)) != m.Threshold {
		return nil, fmt.Errorf("%w: result has %d commitments, want threshold %d", ErrNetDKGMalformed, len(res.Key.Commits), m.Threshold)
	}
	if res.Key.Share == nil || res.Key.Share.V == nil {
		return nil, fmt.Errorf("%w: result has no private share", ErrNetDKGMalformed)
	}
	if uint32(len(res.QUAL)) < m.Threshold {
		return nil, fmt.Errorf("%w: QUAL has %d nodes, threshold %d", ErrNetDKGMalformed, len(res.QUAL), m.Threshold)
	}
	session, err := m.SessionBytes()
	if err != nil {
		return nil, err
	}
	configHash, err := m.ConfigHash()
	if err != nil {
		return nil, err
	}
	t := &NetDKGTranscript{
		Format:     NetDKGTranscriptFormat,
		SessionID:  hex.EncodeToString(session),
		ConfigHash: configHash,
		Threshold:  m.Threshold,
	}
	qualSeen := make(map[uint32]bool, len(res.QUAL))
	for _, n := range res.QUAL {
		if _, ok := m.Node(n.Index); !ok {
			return nil, fmt.Errorf("%w: QUAL index %d is not a configured node", ErrNetDKGMalformed, n.Index)
		}
		if qualSeen[n.Index] {
			continue
		}
		qualSeen[n.Index] = true
		t.Qual = append(t.Qual, n.Index)
	}
	sort.Slice(t.Qual, func(i, j int) bool { return t.Qual[i] < t.Qual[j] })
	for _, n := range m.SortedNodes() {
		id, err := n.IdentityBytes()
		if err != nil {
			return nil, err
		}
		lt, err := n.LongtermBytes()
		if err != nil {
			return nil, err
		}
		t.Nodes = append(t.Nodes, NetDKGTranscriptNode{Index: n.Index, Identity: id, Longterm: lt})
	}
	for i, c := range res.Key.Commits {
		raw, err := c.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("%w: marshal commitment %d: %v", ErrNetDKGMalformed, i, err)
		}
		t.Commits = append(t.Commits, raw)
	}
	pub, err := res.Key.Commits[0].MarshalBinary()
	if err != nil {
		return nil, err
	}
	t.PublicKey = pub
	if err := t.Validate(); err != nil {
		return nil, err
	}
	return t, nil
}

// Validate checks the structural and cryptographic consistency of a public
// transcript: exactly threshold commitments, public key == commits[0], node
// list with unique indices/identities and long-term keys derived from the
// identities, and a unique QUAL subset of at least threshold nodes.
func (t *NetDKGTranscript) Validate() error {
	if t == nil {
		return fmt.Errorf("%w: nil transcript", ErrNetDKGMalformed)
	}
	if t.Format != NetDKGTranscriptFormat {
		return fmt.Errorf("%w: unsupported transcript format %q", ErrNetDKGMalformed, t.Format)
	}
	session, err := hex.DecodeString(t.SessionID)
	if err != nil || len(session) != pedersen.NonceLength {
		return fmt.Errorf("%w: transcript session id malformed", ErrNetDKGMalformed)
	}
	configHash, err := hex.DecodeString(t.ConfigHash)
	if err != nil || len(configHash) != sha256.Size {
		return fmt.Errorf("%w: transcript config hash malformed", ErrNetDKGMalformed)
	}
	if t.Threshold < 2 {
		return fmt.Errorf("%w: transcript threshold %d", ErrNetDKGMalformed, t.Threshold)
	}
	if len(t.Nodes) < int(t.Threshold) || len(t.Nodes) > MaxNetDKGKNodes {
		return fmt.Errorf("%w: transcript has %d nodes for threshold %d", ErrNetDKGMalformed, len(t.Nodes), t.Threshold)
	}
	suite := NewSuite()
	seenIndex := make(map[uint32]bool, len(t.Nodes))
	seenID := make(map[string]bool, len(t.Nodes))
	seenLT := make(map[string]bool, len(t.Nodes))
	for _, n := range t.Nodes {
		if seenIndex[n.Index] {
			return fmt.Errorf("%w: duplicate transcript node index %d", ErrNetDKGMalformed, n.Index)
		}
		seenIndex[n.Index] = true
		if len(n.Identity) != ed25519.PublicKeySize {
			return fmt.Errorf("%w: transcript node %d identity must be 32 bytes", ErrNetDKGMalformed, n.Index)
		}
		if seenID[string(n.Identity)] {
			return fmt.Errorf("%w: duplicate transcript identity for node %d", ErrNetDKGMalformed, n.Index)
		}
		seenID[string(n.Identity)] = true
		if _, err := UnmarshalPrimeOrderPoint(suite, n.Longterm, false); err != nil {
			return fmt.Errorf("%w: transcript node %d long-term key: %v", ErrNetDKGMalformed, n.Index, err)
		}
		if seenLT[string(n.Longterm)] {
			return fmt.Errorf("%w: duplicate transcript long-term key for node %d", ErrNetDKGMalformed, n.Index)
		}
		seenLT[string(n.Longterm)] = true
	}
	if len(t.Commits) != int(t.Threshold) {
		return fmt.Errorf("%w: transcript has %d commitments, want threshold %d", ErrNetDKGMalformed, len(t.Commits), t.Threshold)
	}
	commits := make([]kyber.Point, 0, len(t.Commits))
	for i, raw := range t.Commits {
		p, err := UnmarshalPrimeOrderPoint(suite, raw, false)
		if err != nil {
			return fmt.Errorf("%w: transcript commitment %d: %v", ErrNetDKGMalformed, i, err)
		}
		commits = append(commits, p)
	}
	pub := suite.Point()
	if err := pub.UnmarshalBinary(t.PublicKey); err != nil {
		return fmt.Errorf("%w: transcript public key: %v", ErrNetDKGMalformed, err)
	}
	if !pub.Equal(commits[0]) {
		return fmt.Errorf("%w: transcript public key != commits[0]", ErrNetDKGMalformed)
	}
	if len(t.Qual) < int(t.Threshold) {
		return fmt.Errorf("%w: transcript QUAL has %d nodes, threshold %d", ErrNetDKGMalformed, len(t.Qual), t.Threshold)
	}
	seenQual := make(map[uint32]bool, len(t.Qual))
	for _, q := range t.Qual {
		if !seenIndex[q] {
			return fmt.Errorf("%w: transcript QUAL index %d is not a configured node", ErrNetDKGMalformed, q)
		}
		if seenQual[q] {
			return fmt.Errorf("%w: duplicate transcript QUAL index %d", ErrNetDKGMalformed, q)
		}
		seenQual[q] = true
	}
	return nil
}

// MatchesManifest checks that a transcript returned by a remote AS describes
// exactly the session manifest the coordinator ran. This catches a node that
// answers with a transcript from a different (valid-looking) session.
func (t *NetDKGTranscript) MatchesManifest(m *NetDKGManifest) error {
	if err := t.Validate(); err != nil {
		return err
	}
	if err := m.Validate(); err != nil {
		return err
	}
	session, err := m.SessionBytes()
	if err != nil {
		return err
	}
	if !strings.EqualFold(t.SessionID, hex.EncodeToString(session)) {
		return fmt.Errorf("%w: transcript session %s does not match manifest", ErrNetDKGSession, t.SessionID)
	}
	configHash, err := m.ConfigHash()
	if err != nil {
		return err
	}
	if !strings.EqualFold(t.ConfigHash, configHash) {
		return fmt.Errorf("%w: transcript config hash does not match manifest", ErrNetDKGSession)
	}
	if t.Threshold != m.Threshold {
		return fmt.Errorf("%w: transcript threshold %d, manifest threshold %d", ErrNetDKGSession, t.Threshold, m.Threshold)
	}
	if len(t.Nodes) != len(m.Nodes) {
		return fmt.Errorf("%w: transcript has %d nodes, manifest has %d", ErrNetDKGSession, len(t.Nodes), len(m.Nodes))
	}
	byIndex := make(map[uint32]NetDKGTranscriptNode, len(t.Nodes))
	for _, n := range t.Nodes {
		byIndex[n.Index] = n
	}
	for _, n := range m.Nodes {
		tn, ok := byIndex[n.Index]
		if !ok {
			return fmt.Errorf("%w: transcript is missing node %d", ErrNetDKGSession, n.Index)
		}
		id, err := n.IdentityBytes()
		if err != nil {
			return err
		}
		if !equalBytes(id, tn.Identity) {
			return fmt.Errorf("%w: transcript identity for node %d differs", ErrNetDKGSession, n.Index)
		}
		lt, err := n.LongtermBytes()
		if err != nil {
			return err
		}
		if !equalBytes(lt, tn.Longterm) {
			return fmt.Errorf("%w: transcript long-term key for node %d differs", ErrNetDKGSession, n.Index)
		}
	}
	return nil
}

// ToPublicDKG converts a verified network transcript into the public DKG view
// consumed by the existing publish/verifier path. The configured node list is
// used (including an offline node that is not in QUAL); only QUAL nodes can
// serve partial decryptions. This is a compatibility bridge: the network
// transcript itself remains the authoritative artifact.
func (t *NetDKGTranscript) ToPublicDKG() (*PublicDKG, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	if t.Threshold != DefaultThreshold || len(t.Nodes) != NumNodes {
		return nil, fmt.Errorf("%w: ToPublicDKG needs the Scheme C 2-of-3 shape, got threshold %d with %d nodes",
			ErrNetDKGMalformed, t.Threshold, len(t.Nodes))
	}
	suite := NewSuite()
	commits, err := t.CommitsPoints()
	if err != nil {
		return nil, err
	}
	pub, err := t.PublicKeyPoint()
	if err != nil {
		return nil, err
	}
	nodes := make([]PublicNode, 0, len(t.Nodes))
	for _, n := range t.Nodes {
		point := suite.Point()
		if err := point.UnmarshalBinary(n.Longterm); err != nil {
			return nil, fmt.Errorf("%w: transcript node %d long-term key: %v", ErrNetDKGMalformed, n.Index, err)
		}
		nodes = append(nodes, PublicNode{Index: n.Index, Public: point})
	}
	p := &PublicDKG{
		Format:    PublicDKGFormat,
		Threshold: t.Threshold,
		Commits:   commits,
		PublicKey: pub,
		Nodes:     nodes,
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

// ToASShare converts this AS's verified network share into the per-AS share
// type loaded by cmd/asnode, bound to the public DKG produced by
// NetDKGTranscript.ToPublicDKG. The caller must only convert its own share.
func (s *NetDKGShare) ToASShare(t *NetDKGTranscript) (*ASShare, error) {
	suite := NewSuite()
	if err := s.VerifyForTranscript(suite, t); err != nil {
		return nil, err
	}
	p, err := t.ToPublicDKG()
	if err != nil {
		return nil, err
	}
	hash, err := p.HashHex()
	if err != nil {
		return nil, err
	}
	v := suite.Scalar()
	if err := v.UnmarshalBinary(s.Share); err != nil {
		return nil, fmt.Errorf("%w: share scalar: %v", ErrNetDKGMalformed, err)
	}
	return &ASShare{
		Index:     s.Index,
		Threshold: s.Threshold,
		NumNodes:  s.NumNodes,
		DKGHash:   hash,
		PublicKey: p.PublicKey,
		Commits:   p.Commits,
		Share:     &pedersen.DistKeyShare{Commits: p.Commits, Share: &share.PriShare{I: s.Index, V: v}},
	}, nil
}

// PublicKeyPoint returns the decoded threshold public key.
func (t *NetDKGTranscript) PublicKeyPoint() (kyber.Point, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	p := NewSuite().Point()
	if err := p.UnmarshalBinary(t.PublicKey); err != nil {
		return nil, err
	}
	return p, nil
}

// CommitsPoints returns the decoded Feldman commitments.
func (t *NetDKGTranscript) CommitsPoints() ([]kyber.Point, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	return unmarshalPoints(NewSuite(), t.Commits)
}

// HashHex returns the canonical SHA-256 of the public transcript. It covers
// the session/config binding, threshold, sorted node list, QUAL, commitments
// and public key, so two ASes can compare one short hash.
func (t *NetDKGTranscript) HashHex() (string, error) {
	if err := t.Validate(); err != nil {
		return "", err
	}
	session, _ := hex.DecodeString(t.SessionID)
	configHash, _ := hex.DecodeString(t.ConfigHash)
	h := sha256.New()
	writeBytes(h, []byte(netDKGTranscriptDomain))
	writeBytes(h, []byte(t.Format))
	writeBytes(h, session)
	writeBytes(h, configHash)
	writeUint32(h, t.Threshold)
	nodes := append([]NetDKGTranscriptNode(nil), t.Nodes...)
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Index < nodes[j].Index })
	writeUint32(h, uint32(len(nodes)))
	for _, n := range nodes {
		writeUint32(h, n.Index)
		writeBytes(h, n.Identity)
		writeBytes(h, n.Longterm)
	}
	qual := append([]uint32(nil), t.Qual...)
	sort.Slice(qual, func(i, j int) bool { return qual[i] < qual[j] })
	writeUint32(h, uint32(len(qual)))
	for _, q := range qual {
		writeUint32(h, q)
	}
	writeUint32(h, uint32(len(t.Commits)))
	for _, c := range t.Commits {
		writeBytes(h, c)
	}
	writeBytes(h, t.PublicKey)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ---------------------------------------------------------------------------
// Private share persistence
// ---------------------------------------------------------------------------

// NetDKGShare is exactly one AS's private DKG share plus the public data and
// hashes needed to prove which transcript it belongs to. It contains one
// scalar and no field for any other AS's share.
type NetDKGShare struct {
	Format         string   `json:"format"`
	SessionID      string   `json:"session_id"`
	ConfigHash     string   `json:"config_hash"`
	TranscriptHash string   `json:"transcript_hash"`
	Index          uint32   `json:"index"`
	Threshold      uint32   `json:"threshold"`
	NumNodes       uint32   `json:"num_nodes"`
	PublicKey      []byte   `json:"public_key"`
	Commits        [][]byte `json:"commits"`
	Share          []byte   `json:"share"`
}

// NewNetDKGShare builds the private share artifact for this AS from its own
// kyber result and the public transcript. It verifies the scalar against the
// Feldman commitments before returning.
func NewNetDKGShare(m *NetDKGManifest, t *NetDKGTranscript, res *pedersen.Result) (*NetDKGShare, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	if err := t.MatchesManifest(m); err != nil {
		return nil, err
	}
	if res == nil || res.Key == nil || res.Key.Share == nil || res.Key.Share.V == nil {
		return nil, fmt.Errorf("%w: nil result or share", ErrNetDKGMalformed)
	}
	index := res.Key.Share.I
	if _, ok := m.Node(index); !ok {
		return nil, fmt.Errorf("%w: share index %d is not a configured node", ErrNetDKGMalformed, index)
	}
	commits, err := t.CommitsPoints()
	if err != nil {
		return nil, err
	}
	if err := CheckShare(NewSuite(), commits, index, res.Key.Share.V); err != nil {
		return nil, err
	}
	hash, err := t.HashHex()
	if err != nil {
		return nil, err
	}
	raw, err := res.Key.Share.V.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("%w: marshal share: %v", ErrNetDKGMalformed, err)
	}
	return &NetDKGShare{
		Format:         NetDKGShareFormat,
		SessionID:      t.SessionID,
		ConfigHash:     t.ConfigHash,
		TranscriptHash: hash,
		Index:          index,
		Threshold:      t.Threshold,
		NumNodes:       uint32(len(t.Nodes)),
		PublicKey:      append([]byte(nil), t.PublicKey...),
		Commits:        append([][]byte(nil), t.Commits...),
		Share:          raw,
	}, nil
}

// Save writes the share file with mode 0600. The directory must already exist
// and be private. The write is atomic (temp file + rename).
func (s *NetDKGShare) Save(path string) error {
	if err := s.validateShape(); err != nil {
		return err
	}
	// Never persist a scalar that is not the Feldman share for its index.
	commits, err := unmarshalPoints(NewSuite(), s.Commits)
	if err != nil {
		return err
	}
	v := NewSuite().Scalar()
	if err := v.UnmarshalBinary(s.Share); err != nil {
		return fmt.Errorf("%w: share scalar: %v", ErrNetDKGMalformed, err)
	}
	if err := CheckShare(NewSuite(), commits, s.Index, v); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writePrivateFile(path, b)
}

func (s *NetDKGShare) validateShape() error {
	if s == nil {
		return fmt.Errorf("%w: nil share", ErrNetDKGMalformed)
	}
	if s.Format != NetDKGShareFormat {
		return fmt.Errorf("%w: unsupported share format %q", ErrNetDKGMalformed, s.Format)
	}
	if s.TranscriptHash == "" || s.SessionID == "" || s.ConfigHash == "" {
		return fmt.Errorf("%w: share is missing session/config/transcript bindings", ErrNetDKGMalformed)
	}
	if raw, err := hex.DecodeString(s.SessionID); err != nil || len(raw) != pedersen.NonceLength {
		return fmt.Errorf("%w: share session id is malformed", ErrNetDKGMalformed)
	}
	if s.Threshold < 2 {
		return fmt.Errorf("%w: share threshold %d", ErrNetDKGMalformed, s.Threshold)
	}
	if uint32(len(s.Commits)) != s.Threshold {
		return fmt.Errorf("%w: share has %d commitments, want threshold %d", ErrNetDKGMalformed, len(s.Commits), s.Threshold)
	}
	if s.NumNodes == 0 || s.Index >= s.NumNodes {
		return fmt.Errorf("%w: share index %d, num_nodes %d", ErrNetDKGMalformed, s.Index, s.NumNodes)
	}
	if len(s.Share) == 0 {
		return fmt.Errorf("%w: share has no scalar", ErrNetDKGMalformed)
	}
	if len(s.PublicKey) == 0 {
		return fmt.Errorf("%w: share has no public key", ErrNetDKGMalformed)
	}
	return nil
}

// LoadNetDKGShare reads one AS share file, rejects multi-share documents, and
// verifies the scalar against the file's Feldman commitments.
func LoadNetDKGShare(path string, suite *edwards25519.SuiteEd25519) (*NetDKGShare, error) {
	if suite == nil {
		return nil, fmt.Errorf("%w: nil suite", ErrNetDKGMalformed)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrNetDKGMalformed, path, err)
	}
	if _, ok := fields["shares"]; ok {
		return nil, fmt.Errorf("%w: %s contains multiple shares", ErrNetDKGMalformed, path)
	}
	if _, ok := fields["share"]; !ok {
		return nil, fmt.Errorf("%w: %s has no share field", ErrNetDKGMalformed, path)
	}
	var s NetDKGShare
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrNetDKGMalformed, path, err)
	}
	if err := s.validateShape(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(s.ConfigHash) != 2*sha256.Size || len(s.TranscriptHash) != 2*sha256.Size {
		return nil, fmt.Errorf("%w: %s has malformed config/transcript hash", ErrNetDKGMalformed, path)
	}
	if _, err := hex.DecodeString(s.ConfigHash); err != nil {
		return nil, fmt.Errorf("%w: %s config hash: %v", ErrNetDKGMalformed, path, err)
	}
	if _, err := hex.DecodeString(s.TranscriptHash); err != nil {
		return nil, fmt.Errorf("%w: %s transcript hash: %v", ErrNetDKGMalformed, path, err)
	}
	commits, err := unmarshalPoints(suite, s.Commits)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	pub, err := unmarshalPoint(suite, s.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if !pub.Equal(commits[0]) {
		return nil, fmt.Errorf("%w: %s public key != commits[0]", ErrNetDKGMalformed, path)
	}
	v := suite.Scalar()
	if err := v.UnmarshalBinary(s.Share); err != nil {
		return nil, fmt.Errorf("%w: %s scalar: %v", ErrNetDKGMalformed, path, err)
	}
	if err := CheckShare(suite, commits, s.Index, v); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &s, nil
}

// VerifyForTranscript checks that a share file is bound to exactly this
// public transcript and that its scalar is the Feldman share for its index.
func (s *NetDKGShare) VerifyForTranscript(suite *edwards25519.SuiteEd25519, t *NetDKGTranscript) error {
	if suite == nil {
		return fmt.Errorf("%w: nil suite", ErrNetDKGMalformed)
	}
	if err := s.validateShape(); err != nil {
		return err
	}
	if err := t.Validate(); err != nil {
		return err
	}
	hash, err := t.HashHex()
	if err != nil {
		return err
	}
	if !strings.EqualFold(s.TranscriptHash, hash) {
		return fmt.Errorf("%w: share transcript hash %s does not match %s", ErrNetDKGSession, s.TranscriptHash, hash)
	}
	if !strings.EqualFold(s.SessionID, t.SessionID) || !strings.EqualFold(s.ConfigHash, t.ConfigHash) {
		return fmt.Errorf("%w: share session/config does not match transcript", ErrNetDKGSession)
	}
	if s.Threshold != t.Threshold || s.NumNodes != uint32(len(t.Nodes)) {
		return fmt.Errorf("%w: share t%d/n%d does not match transcript t%d/n%d", ErrNetDKGSession, s.Threshold, s.NumNodes, t.Threshold, len(t.Nodes))
	}
	seen := false
	for _, n := range t.Nodes {
		if n.Index == s.Index {
			seen = true
			break
		}
	}
	if !seen {
		return fmt.Errorf("%w: share index %d is not a transcript node", ErrNetDKGSession, s.Index)
	}
	if !pointsEqualBytes(s.Commits, t.Commits) {
		return fmt.Errorf("%w: share commitments differ from transcript", ErrNetDKGSession)
	}
	if !equalBytes(s.PublicKey, t.PublicKey) {
		return fmt.Errorf("%w: share public key differs from transcript", ErrNetDKGSession)
	}
	commits, err := t.CommitsPoints()
	if err != nil {
		return err
	}
	v := suite.Scalar()
	if err := v.UnmarshalBinary(s.Share); err != nil {
		return err
	}
	return CheckShare(suite, commits, s.Index, v)
}

func pointsEqualBytes(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !equalBytes(a[i], b[i]) {
			return false
		}
	}
	return true
}

// SaveNetDKGTranscript writes the public transcript (mode 0644). It validates
// first so a malformed result can never be published.
func SaveNetDKGTranscript(path string, t *NetDKGTranscript) error {
	if err := t.Validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// LoadNetDKGTranscript reads a public transcript and rejects any document with
// private share fields.
func LoadNetDKGTranscript(path string) (*NetDKGTranscript, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrNetDKGMalformed, path, err)
	}
	for _, key := range []string{"shares", "share", "private_share", "v", "secret"} {
		if _, ok := fields[key]; ok {
			return nil, fmt.Errorf("%w: %s is not a public transcript: contains private field %q", ErrNetDKGMalformed, path, key)
		}
	}
	var t NetDKGTranscript
	if err := json.Unmarshal(b, &t); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrNetDKGMalformed, path, err)
	}
	if err := t.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &t, nil
}

func writePrivateFile(path string, b []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".netdkg-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
