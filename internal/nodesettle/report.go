package nodesettle

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"dvpn-sim/internal/linkmeter"
)

// Version is the node settlement report schema version.
const Version = 1

// Domain is the signature domain separator for the report. It is deliberately
// distinct from linkmeter's audit domains: a node report signature can never be
// replayed as a path-level audit report (or any other document).
const Domain = "dvpn-node-settlement-report-v1"

// ReceiptDomain is the domain separator for the receipt hashes listed in a
// report. Receipt hashes are an audit trail, not a second signature.
const ReceiptDomain = linkmeter.ReceiptHashDomain

// Direction values are the canonical linkmeter spellings.
const (
	DirectionForward = "FORWARD"
	DirectionReverse = "REVERSE"
)

// Link roles describe which endpoint of the link the report's node is.
const (
	RoleSender   = "sender"
	RoleReceiver = "receiver"
)

// ScopeText is copied into every report. It keeps the measurement boundary
// explicit: it describes downstream-confirmed bytes, not destination receipt.
// For an Exit FORWARD report the confirmation point is a successful write to
// the exit's local TUN device (or the non-TUN echo path in tests), which still
// does not attest that any public destination application received the data.
const ScopeText = "auditor-measured downstream-confirmed service volume for one node and one direction on one dVPN path; for Exit FORWARD this confirms only a successful local TUN write (or non-TUN echo send in tests), not that any public destination received the data"

// Link is one directed link that contributed to the node's verified service
// volume. Sender/Receiver are lowercase hex Ed25519 receipt public keys.
// AcceptedBytes/AcceptedFrames are the sums over the valid receipts on this
// link, so CheckConsistency can enforce VerifiedBytes <= sum(AcceptedBytes)
// without the raw ledger.
type Link struct {
	LinkID         string   `json:"link_id"`
	Sender         string   `json:"sender"`
	Receiver       string   `json:"receiver"`
	AcceptedBytes  uint64   `json:"accepted_bytes"`
	AcceptedFrames uint64   `json:"accepted_frames"`
	ReceiptHashes  []string `json:"receipt_hashes"`
}

// Report is the signed node-scoped settlement claim.
//
// The requested minimum fields are all present. GrantHash/ClaimHash and
// Role/Links are additional bindings required to make the fail-closed checks
// meaningful: GrantHash/ClaimHash stop a report from being paired with a
// different authorization/claim, Role makes "node is the sender or receiver"
// checkable, and Links makes "verified <= sum of receipt accepted bytes"
// checkable without handing chaind the raw ledger.
type Report struct {
	Version   int    `json:"version"`
	Session   string `json:"session"`
	Client    string `json:"client"`
	Node      string `json:"node"`
	Epoch     int64  `json:"epoch"`
	Direction string `json:"direction"`
	Role      string `json:"role"`

	VerifiedBytes   uint64 `json:"verified_bytes"`
	VerifiedPackets uint64 `json:"verified_packets"`

	// HeldBytes/HeldPackets are the part of the relay's claim that has no
	// confirmed receipt. They are never paid and never refunded here: they are
	// a HELD accounting marker, not escrow. Empty state means no held amount.
	HeldBytes   uint64 `json:"held_bytes,omitempty"`
	HeldPackets uint64 `json:"held_packets,omitempty"`
	HeldReason  string `json:"held_reason,omitempty"`

	LinkIDs       []string `json:"link_ids"`
	ReceiptHashes []string `json:"receipt_hashes"`
	Links         []Link   `json:"links"`

	CoverageBPS uint32 `json:"coverage_bps"`

	GrantHash string `json:"grant_hash"`
	ClaimHash string `json:"claim_hash"`

	CreatedAt  string `json:"created_at"`
	AuditorPub []byte `json:"auditor_pub"`
	Sig        []byte `json:"signature,omitempty"`

	// Scope is informational and covered by the signature. It is filled by
	// Build; a caller that constructs a Report directly may leave it empty.
	Scope string `json:"scope,omitempty"`
}

// message returns the exact byte string covered by Sig.
func (r Report) message() ([]byte, error) {
	c := r
	c.Sig = nil
	b, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("nodesettle: encode report: %w", err)
	}
	out := make([]byte, 0, len(Domain)+1+len(b))
	out = append(out, Domain...)
	out = append(out, '\n')
	out = append(out, b...)
	return out, nil
}

// Hash is the stable report id: lowercase hex SHA-256 of the canonical message
// (domain plus JSON without Sig). chaind stores only this hash.
func (r Report) Hash() (string, error) {
	msg, err := r.message()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(msg)
	return hex.EncodeToString(sum[:]), nil
}

// Sign fills AuditorPub from priv, validates the report, and signs it. A
// structurally inconsistent report is never signed.
func (r *Report) Sign(priv ed25519.PrivateKey) error {
	if r == nil {
		return fmt.Errorf("nodesettle: nil report")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("nodesettle: signing key is %d bytes, want %d", len(priv), ed25519.PrivateKeySize)
	}
	r.AuditorPub = append([]byte(nil), priv.Public().(ed25519.PublicKey)...)
	r.Sig = nil
	if err := r.CheckConsistency(); err != nil {
		return err
	}
	msg, err := r.message()
	if err != nil {
		return err
	}
	r.Sig = ed25519.Sign(priv, msg)
	return nil
}

// Verify checks the report structure and the signature under the pinned
// auditor key. The caller supplies the trust anchor; a report is never trusted
// merely because it names its own auditor key.
func (r Report) Verify(pub ed25519.PublicKey) error {
	if err := r.CheckConsistency(); err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("nodesettle: auditor public key is %d bytes, want %d", len(pub), ed25519.PublicKeySize)
	}
	if !bytes.Equal(r.AuditorPub, pub) {
		return fmt.Errorf("nodesettle: report auditor_pub %x does not match the pinned key %x", r.AuditorPub, pub)
	}
	if len(r.Sig) != ed25519.SignatureSize {
		return fmt.Errorf("nodesettle: report signature is %d bytes, want %d", len(r.Sig), ed25519.SignatureSize)
	}
	msg, err := r.message()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, msg, r.Sig) {
		return fmt.Errorf("nodesettle: report signature invalid")
	}
	return nil
}

// CheckConsistency validates everything that can be checked from the report
// alone. It deliberately does not and cannot re-verify the raw receipts: chaind
// has no ledger. The auditor's Build step verifies the receipts and hashes;
// this function makes the signed document internally strict so a malformed or
// over-claiming report is rejected before it reaches settlement.
func (r Report) CheckConsistency() error {
	if r.Version != Version {
		return fmt.Errorf("nodesettle: report version %d, want %d", r.Version, Version)
	}
	if r.Session == "" || r.Client == "" {
		return fmt.Errorf("nodesettle: report needs a session and client")
	}
	if r.Node == "" {
		return fmt.Errorf("nodesettle: report needs a node")
	}
	nodeKey, err := decodeKey(r.Node)
	if err != nil {
		return fmt.Errorf("nodesettle: report node: %w", err)
	}
	if r.Epoch <= 0 {
		return fmt.Errorf("nodesettle: report epoch %d must be positive", r.Epoch)
	}
	switch r.Direction {
	case DirectionForward, DirectionReverse:
	default:
		return fmt.Errorf("nodesettle: report direction %q is not FORWARD/REVERSE", r.Direction)
	}
	switch r.Role {
	case RoleSender, RoleReceiver:
	default:
		return fmt.Errorf("nodesettle: report role %q is not sender/receiver", r.Role)
	}
	if _, err := time.Parse(time.RFC3339Nano, r.CreatedAt); err != nil {
		return fmt.Errorf("nodesettle: report created_at %q: %w", r.CreatedAt, err)
	}
	if len(r.AuditorPub) != ed25519.PublicKeySize {
		return fmt.Errorf("nodesettle: report auditor_pub is %d bytes, want %d", len(r.AuditorPub), ed25519.PublicKeySize)
	}
	if !linkmeter.IsAuditHash(r.GrantHash) || !linkmeter.IsAuditHash(r.ClaimHash) {
		return fmt.Errorf("nodesettle: report grant_hash/claim_hash must be 64 lowercase hex characters")
	}
	if r.CoverageBPS > 10000 {
		return fmt.Errorf("nodesettle: report coverage_bps %d exceeds 10000", r.CoverageBPS)
	}
	if len(r.Links) == 0 {
		return fmt.Errorf("nodesettle: report has no links")
	}
	if len(r.Links) != 1 || len(r.LinkIDs) != 1 {
		return fmt.Errorf("nodesettle: report must cover exactly one link (grant scope); got %d links and %d link_ids", len(r.Links), len(r.LinkIDs))
	}
	if len(r.ReceiptHashes) == 0 {
		return fmt.Errorf("nodesettle: report has no receipt hashes")
	}
	if err := checkSortedUniqueHashes(r.ReceiptHashes); err != nil {
		return fmt.Errorf("nodesettle: report receipt hashes: %w", err)
	}

	seenLink := map[string]bool{}
	var union []string
	var sumBytes, sumFrames uint64
	for i, l := range r.Links {
		if l.LinkID == "" {
			return fmt.Errorf("nodesettle: link %d has no link_id", i)
		}
		if l.LinkID != r.LinkIDs[i] {
			return fmt.Errorf("nodesettle: link_ids[%d]=%q does not match links[%d]=%q", i, r.LinkIDs[i], i, l.LinkID)
		}
		if seenLink[l.LinkID] {
			return fmt.Errorf("nodesettle: report repeats link %q", l.LinkID)
		}
		seenLink[l.LinkID] = true
		if err := checkLinkID(r.Session, l.LinkID, r.Direction); err != nil {
			return err
		}
		sender, err := decodeKey(l.Sender)
		if err != nil {
			return fmt.Errorf("nodesettle: link %s sender: %w", l.LinkID, err)
		}
		receiver, err := decodeKey(l.Receiver)
		if err != nil {
			return fmt.Errorf("nodesettle: link %s receiver: %w", l.LinkID, err)
		}
		switch r.Role {
		case RoleSender:
			if !bytes.Equal(sender, nodeKey) {
				return fmt.Errorf("nodesettle: report node %s is not the sender on link %s", r.Node, l.LinkID)
			}
		case RoleReceiver:
			if !bytes.Equal(receiver, nodeKey) {
				return fmt.Errorf("nodesettle: report node %s is not the receiver on link %s", r.Node, l.LinkID)
			}
		}
		if l.AcceptedBytes == 0 || l.AcceptedFrames == 0 {
			return fmt.Errorf("nodesettle: link %s has accepted_bytes=%d accepted_frames=%d", l.LinkID, l.AcceptedBytes, l.AcceptedFrames)
		}
		if err := checkSortedUniqueHashes(l.ReceiptHashes); err != nil {
			return fmt.Errorf("nodesettle: link %s receipt hashes: %w", l.LinkID, err)
		}
		if err := addUint64(&sumBytes, l.AcceptedBytes); err != nil {
			return fmt.Errorf("nodesettle: link %s accepted bytes: %w", l.LinkID, err)
		}
		if err := addUint64(&sumFrames, l.AcceptedFrames); err != nil {
			return fmt.Errorf("nodesettle: link %s accepted frames: %w", l.LinkID, err)
		}
		union = append(union, l.ReceiptHashes...)
	}
	sort.Strings(union)
	union = dedupeSorted(union)
	if len(union) != len(r.ReceiptHashes) {
		return fmt.Errorf("nodesettle: report receipt_hashes do not equal the union of per-link hashes")
	}
	for i := range union {
		if union[i] != r.ReceiptHashes[i] {
			return fmt.Errorf("nodesettle: report receipt_hashes do not equal the union of per-link hashes")
		}
	}
	if r.VerifiedBytes == 0 || r.VerifiedBytes > sumBytes {
		return fmt.Errorf("nodesettle: verified_bytes=%d is not in (0,%d] = sum of receipt accepted bytes", r.VerifiedBytes, sumBytes)
	}
	if r.VerifiedPackets == 0 || r.VerifiedPackets > sumFrames {
		return fmt.Errorf("nodesettle: verified_packets=%d is not in (0,%d] = sum of receipt accepted frames", r.VerifiedPackets, sumFrames)
	}
	if r.HeldBytes == 0 && r.HeldPackets == 0 {
		if r.HeldReason != "" {
			return fmt.Errorf("nodesettle: held reason %q without held bytes/packets", r.HeldReason)
		}
	} else if r.HeldReason == "" {
		return fmt.Errorf("nodesettle: held bytes=%d packets=%d without a reason", r.HeldBytes, r.HeldPackets)
	}
	if r.VerifiedBytes > ^uint64(0)-r.HeldBytes || r.VerifiedPackets > ^uint64(0)-r.HeldPackets {
		return fmt.Errorf("nodesettle: verified + held bytes/packets overflow uint64")
	}
	return nil
}

// SummaryLine is a compact CLI summary.
func (r Report) SummaryLine() string {
	h, _ := r.Hash()
	return fmt.Sprintf("node_report session=%s client=%s node=%s epoch=%d direction=%s role=%s bytes=%d packets=%d held_bytes=%d held_packets=%d held_reason=%q links=%d coverage_bps=%d grant_hash=%s claim_hash=%s hash=%s",
		r.Session, r.Client, r.Node, r.Epoch, r.Direction, r.Role,
		r.VerifiedBytes, r.VerifiedPackets, r.HeldBytes, r.HeldPackets, r.HeldReason,
		len(r.Links), r.CoverageBPS, r.GrantHash, r.ClaimHash, h)
}

// ReceiptHash is the canonical audit-trail hash of one dual-signed receipt. It
// is domain-separated so a receipt hash cannot be confused with a report hash.
// The implementation is shared with Coverage provenance via linkmeter so the
// exact same canonical receipt bytes/hashes bind Coverage and NodeReport.
func ReceiptHash(r linkmeter.BatchReceipt) (string, error) {
	h, err := linkmeter.ReceiptHash(r)
	if err != nil {
		return "", fmt.Errorf("nodesettle: %w", err)
	}
	return h, nil
}

func checkLinkID(session, linkID, direction string) error {
	for pos := 0; pos < 3; pos++ {
		want := linkmeter.LinkID(session, pos)
		if direction == DirectionReverse {
			want = linkmeter.ReverseLinkID(session, pos)
		}
		if linkID == want {
			return nil
		}
	}
	return fmt.Errorf("nodesettle: link %q is not a %s link of session %q", linkID, direction, session)
}

func decodeKey(s string) (ed25519.PublicKey, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("key is not hex: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("key is %d bytes, want %d", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

func checkSortedUniqueHashes(hashes []string) error {
	if len(hashes) == 0 {
		return fmt.Errorf("empty hash list")
	}
	for i, h := range hashes {
		if !linkmeter.IsAuditHash(h) {
			return fmt.Errorf("hash %q is not 64 lowercase hex characters", h)
		}
		if i > 0 && hashes[i-1] >= h {
			return fmt.Errorf("hashes are not strictly increasing at index %d", i)
		}
	}
	return nil
}

func dedupeSorted(in []string) []string {
	out := in[:0]
	for _, s := range in {
		if len(out) == 0 || out[len(out)-1] != s {
			out = append(out, s)
		}
	}
	return out
}

func addUint64(dst *uint64, v uint64) error {
	if *dst > ^uint64(0)-v {
		return fmt.Errorf("uint64 overflow")
	}
	*dst += v
	return nil
}
