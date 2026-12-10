package linkmeter

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// This file defines the independent audit report consumed by the simulated
// chain. The auditor is deliberately a separate process with its own Ed25519
// key: it reads the three sender-written per-link ledgers and signs what it
// verified. It never receives a sender's or a receiver's private key and it
// does not participate in the data plane.
//
// The report is anchored to the client-signed usage grant and the exit-signed
// usage claim: the first link's sender key must be the client's receipt key
// named inside the grant, the third link's receiver key must be the exit's
// receipt key named inside the claim, and the ledger totals must equal the
// grant/claim paid bytes and packets. The report itself cannot prove that a
// packet physically traversed a link, and it cannot distinguish network loss
// from a receiver that simply refuses to sign a receipt. Those are limits of
// any receipt-only audit without a trusted in-path observer.

const (
	// AuditVersion is the report schema version.
	AuditVersion = 2
	// AuditPass is the PASS status used by a report and by each link entry.
	AuditPass = "PASS"
	// AuditFail is the FAIL status used by a report and by each link entry.
	AuditFail = "FAIL"

	auditDomain = "dvpn-link-audit-v2"
)

// AuditAnchors is the signed-usage context the auditor must bind the three
// receipt ledgers to. It is derived from a client-signed Grant and an
// exit-signed Claim; the auditor verifies those documents and their
// signatures before calling VerifyLedgers.
type AuditAnchors struct {
	Session string
	Client  string
	Node    string
	Epoch   int64

	GrantHash string
	ClaimHash string

	// GrantReceiptPub is Grant.ReceiptPub: the client receipt key that must
	// appear as L0.sender_pub.
	GrantReceiptPub []byte
	// ClaimReceiptPub is Claim.ReceiptPub: the exit receipt key that must
	// appear as L2.receiver_pub.
	ClaimReceiptPub []byte

	// PaidBytes/PaidPackets are the settled totals from usage.Settle. The
	// audit only passes when all three receipt ledgers report exactly these
	// totals, which is what makes a common-prefix truncation visible.
	PaidBytes   int64
	PaidPackets int64
}

// AuditLink is one checked link inside an audit report. Path is the ledger
// file the auditor read; it is diagnostic metadata, not a chain input. The
// chain persists only the report hash, never this record or the ledger.
type AuditLink struct {
	Position    int    `json:"position"`
	LinkID      string `json:"link_id"`
	Path        string `json:"path,omitempty"`
	Status      string `json:"status"`
	Error       string `json:"error,omitempty"`
	Count       int    `json:"count"`
	FirstSeq    uint64 `json:"first_seq,omitempty"`
	LastSeq     uint64 `json:"last_seq,omitempty"`
	Bytes       int64  `json:"bytes"`
	Packets     int64  `json:"packets"`
	SenderPub   []byte `json:"sender_pub,omitempty"`
	ReceiverPub []byte `json:"receiver_pub,omitempty"`
}

// AuditTotals is the cross-link aggregate. Match is true only when every link
// individually passed, all three links report the same bytes, packets and
// receipt count, and that common value equals the anchored paid totals. In
// this closed loop every data frame traverses all three links exactly once, so
// the totals must be identical.
type AuditTotals struct {
	Bytes   int64 `json:"bytes"`
	Packets int64 `json:"packets"`
	Count   int64 `json:"count"`
	Match   bool  `json:"match"`
}

// AuditReport is the signed document written by cmd/auditor and verified by
// cmd/chaind / cmd/chainclient. AuditorSig covers exactly the canonical JSON
// of every field except AuditorSig itself, prefixed by auditDomain.
//
// Client, Node, Epoch, GrantHash and ClaimHash bind the report to the exact
// signed grant/claim pair. PaidBytes/PaidPackets are the settled totals and
// must equal Totals.Bytes/Totals.Packets.
type AuditReport struct {
	Version     int         `json:"version"`
	Session     string      `json:"session"`
	Client      string      `json:"client"`
	Node        string      `json:"node"`
	Epoch       int64       `json:"epoch"`
	GrantHash   string      `json:"grant_hash"`
	ClaimHash   string      `json:"claim_hash"`
	Timestamp   string      `json:"timestamp"`
	Status      string      `json:"status"`
	Error       string      `json:"error,omitempty"`
	Links       []AuditLink `json:"links"`
	Totals      AuditTotals `json:"totals"`
	PaidBytes   int64       `json:"paid_bytes"`
	PaidPackets int64       `json:"paid_packets"`
	AuditorPub  []byte      `json:"auditor_pub"`
	AuditorSig  []byte      `json:"auditor_sig,omitempty"`
}

// Passed reports whether the signed statement says the run passed.
func (r AuditReport) Passed() bool { return r.Status == AuditPass }

// VerifyLedgers checks the three per-link receipt ledgers and returns an
// unsigned report anchored to the signed usage grant/claim context.
//
// It verifies every receipt signature, session, link_id (session/position),
// strict seq 1..N with no duplicate or gap, the per-frame packet count and the
// per-receipt byte cap. It pins L0.sender_pub to the grant's receipt key,
// pins L2.receiver_pub to the claim's receipt key, pins each downstream link
// to the previous link's receiver, and requires all three links to report the
// same positive bytes/packets/count equal to PaidBytes/PaidPackets.
//
// It does not know which physical machine wrote a ledger. Continuity proves
// the receipt chain is consistent and anchored to the signed grant/claim, not
// that those keys belong to distinct real positions.
func VerifyLedgers(anchors AuditAnchors, paths [3]string, timestamp time.Time) AuditReport {
	if timestamp.IsZero() {
		timestamp = time.Now()
	}
	rep := AuditReport{
		Version:     AuditVersion,
		Session:     anchors.Session,
		Client:      anchors.Client,
		Node:        anchors.Node,
		Epoch:       anchors.Epoch,
		GrantHash:   anchors.GrantHash,
		ClaimHash:   anchors.ClaimHash,
		Timestamp:   timestamp.UTC().Format(time.RFC3339),
		Status:      AuditPass,
		Links:       make([]AuditLink, 0, 3),
		PaidBytes:   anchors.PaidBytes,
		PaidPackets: anchors.PaidPackets,
	}
	if anchors.Session == "" {
		rep.Status = AuditFail
		rep.Error = "empty session"
		return rep
	}
	if len(anchors.GrantReceiptPub) != ed25519.PublicKeySize {
		rep.Status = AuditFail
		rep.Error = fmt.Sprintf("grant receipt_pub is %d bytes, want %d",
			len(anchors.GrantReceiptPub), ed25519.PublicKeySize)
	}
	if len(anchors.ClaimReceiptPub) != ed25519.PublicKeySize {
		rep.Status = AuditFail
		rep.Error = fmt.Sprintf("claim receipt_pub is %d bytes, want %d",
			len(anchors.ClaimReceiptPub), ed25519.PublicKeySize)
	}
	if anchors.Epoch <= 0 {
		rep.Status = AuditFail
		rep.Error = fmt.Sprintf("anchor epoch %d must be positive", anchors.Epoch)
	}
	if anchors.PaidBytes <= 0 || anchors.PaidPackets <= 0 {
		rep.Status = AuditFail
		rep.Error = fmt.Sprintf("anchored paid totals bytes=%d packets=%d",
			anchors.PaidBytes, anchors.PaidPackets)
	}
	if rep.Status != AuditPass {
		return rep
	}

	var stats [3]LinkStats
	var verified [3]bool
	for i := 0; i < 3; i++ {
		link := AuditLink{
			Position: i,
			LinkID:   LinkID(anchors.Session, i),
			Path:     paths[i],
			Status:   AuditPass,
		}
		fe := FileExpect{Session: anchors.Session, Epoch: anchors.Epoch, Position: i}
		switch i {
		case 0:
			// The client that signed the grant is the only allowed sender on L0.
			fe.SenderPub = anchors.GrantReceiptPub
		case 2:
			// The exit that signed the claim is the only allowed receiver on L2.
			fe.ReceiverPub = anchors.ClaimReceiptPub
		}
		if i > 0 && verified[i-1] {
			// The receiver of the previous link is the only sender allowed to
			// continue this path. Pinning it is what makes the three ledgers
			// one run instead of three unrelated receipt files.
			fe.SenderPub = stats[i-1].ReceiverPub
		}
		st, err := VerifyReceiptFile(paths[i], fe)
		if err != nil {
			link.Status = AuditFail
			link.Error = err.Error()
			rep.Status = AuditFail
			rep.Links = append(rep.Links, link)
			continue
		}
		stats[i] = st
		verified[i] = true
		link.Count = st.Count
		link.FirstSeq = st.FirstSeq
		link.LastSeq = st.LastSeq
		link.Bytes = st.Bytes
		link.Packets = st.Packets
		link.SenderPub = append([]byte(nil), st.SenderPub...)
		link.ReceiverPub = append([]byte(nil), st.ReceiverPub...)
		if st.Bytes <= 0 || st.Packets <= 0 {
			link.Status = AuditFail
			link.Error = "no confirmed bytes/packets"
			rep.Status = AuditFail
		}
		if int64(st.Count) != st.Packets {
			link.Status = AuditFail
			link.Error = fmt.Sprintf("receipt count %d does not equal packet total %d",
				st.Count, st.Packets)
			rep.Status = AuditFail
		}
		rep.Links = append(rep.Links, link)
	}

	// Cross-link sender/receiver continuity. The per-file verification above
	// already pinned it where possible; this makes the result explicit in the
	// report even if a caller later inspects only the report fields.
	for i := 1; i < 3; i++ {
		if !verified[i-1] || !verified[i] {
			continue
		}
		if !bytes.Equal(stats[i].SenderPub, stats[i-1].ReceiverPub) {
			rep.Status = AuditFail
			rep.Links[i].Status = AuditFail
			rep.Links[i].Error = fmt.Sprintf(
				"sender_pub %x does not continue %s receiver_pub %x",
				stats[i].SenderPub, stats[i-1].LinkID, stats[i-1].ReceiverPub)
		}
	}

	if !verified[0] || !verified[1] || !verified[2] {
		return rep
	}
	rep.Totals = AuditTotals{
		Bytes:   stats[0].Bytes,
		Packets: stats[0].Packets,
		Count:   int64(stats[0].Count),
		Match:   false,
	}
	linksMatch := true
	for i := 1; i < 3; i++ {
		if stats[i].Bytes != stats[0].Bytes ||
			stats[i].Packets != stats[0].Packets ||
			stats[i].Count != stats[0].Count {
			linksMatch = false
			rep.Status = AuditFail
			rep.Links[i].Status = AuditFail
			rep.Links[i].Error = fmt.Sprintf(
				"totals mismatch: link bytes=%d packets=%d count=%d, L0 bytes=%d packets=%d count=%d",
				stats[i].Bytes, stats[i].Packets, stats[i].Count,
				stats[0].Bytes, stats[0].Packets, stats[0].Count)
		}
	}
	if stats[0].Bytes <= 0 || stats[0].Packets <= 0 {
		linksMatch = false
		rep.Status = AuditFail
	}
	if !linksMatch {
		return rep
	}

	// The decisive anti-truncation check: the ledgers may be internally
	// consistent and mutually equal while still describing only a prefix of
	// the client-authorized/exit-claimed run. Totals must equal the paid
	// grant/claim totals exactly.
	if rep.Totals.Bytes != anchors.PaidBytes || rep.Totals.Packets != anchors.PaidPackets {
		rep.Status = AuditFail
		rep.Error = fmt.Sprintf(
			"ledger totals bytes=%d packets=%d do not equal anchored paid bytes=%d packets=%d (truncated or inflated run)",
			rep.Totals.Bytes, rep.Totals.Packets, anchors.PaidBytes, anchors.PaidPackets)
		return rep
	}
	rep.Totals.Match = true
	return rep
}

// unsignedMessage is the exact byte string covered by AuditorSig. It is the
// domain tag followed by canonical JSON with AuditorSig omitted. Struct field
// order makes encoding/json deterministic; no maps are signed.
func (r AuditReport) unsignedMessage() ([]byte, error) {
	c := r
	c.AuditorSig = nil
	b, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("linkmeter: encode audit report: %w", err)
	}
	out := make([]byte, 0, len(auditDomain)+1+len(b))
	out = append(out, auditDomain...)
	out = append(out, '\n')
	out = append(out, b...)
	return out, nil
}

// Sign fills AuditorPub from priv and signs the report. A FAIL report can be
// signed too: the chain rejects it, but the signed diagnostic is still useful.
func (r *AuditReport) Sign(priv ed25519.PrivateKey) error {
	if r == nil {
		return errors.New("linkmeter: nil audit report")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("linkmeter: auditor signing key is %d bytes, want %d",
			len(priv), ed25519.PrivateKeySize)
	}
	if r.Version != AuditVersion {
		return fmt.Errorf("linkmeter: audit report version %d, want %d", r.Version, AuditVersion)
	}
	if r.Session == "" {
		return errors.New("linkmeter: audit report has no session")
	}
	if r.Timestamp == "" {
		return errors.New("linkmeter: audit report has no timestamp")
	}
	r.AuditorPub = append([]byte(nil), priv.Public().(ed25519.PublicKey)...)
	msg, err := r.unsignedMessage()
	if err != nil {
		return err
	}
	r.AuditorSig = ed25519.Sign(priv, msg)
	return nil
}

// Verify checks the report signature under pub. It does not decide whether the
// report content is acceptable for a settlement; use CheckConsistency and the
// caller's grant/claim comparison for that. Requiring the caller to pass the
// trust anchor prevents a report from being accepted merely because it names
// its own auditor key.
func (r AuditReport) Verify(pub ed25519.PublicKey) error {
	if r.Version != AuditVersion {
		return fmt.Errorf("linkmeter: audit report version %d, want %d", r.Version, AuditVersion)
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("linkmeter: auditor public key is %d bytes, want %d",
			len(pub), ed25519.PublicKeySize)
	}
	if !bytes.Equal(r.AuditorPub, pub) {
		return fmt.Errorf("linkmeter: audit report auditor_pub %x, want %x", r.AuditorPub, pub)
	}
	if len(r.AuditorSig) != ed25519.SignatureSize {
		return fmt.Errorf("linkmeter: audit signature is %d bytes, want %d",
			len(r.AuditorSig), ed25519.SignatureSize)
	}
	msg, err := r.unsignedMessage()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, msg, r.AuditorSig) {
		return errors.New("linkmeter: audit signature invalid")
	}
	return nil
}

// CheckConsistency validates the report's own structure: PASS status, exactly
// three PASS links in positions 0..2 with the expected link ids, a continuous
// sender/receiver chain, matching positive totals, a non-empty client/node/
// epoch identity, well-formed grant/claim hashes, and paid totals equal to the
// report totals. It does not check the signature; call Verify first (or let
// chaind/chainclient do both).
func (r AuditReport) CheckConsistency() error {
	if r.Version != AuditVersion {
		return fmt.Errorf("audit report version %d, want %d", r.Version, AuditVersion)
	}
	if r.Session == "" {
		return errors.New("audit report has no session")
	}
	if r.Client == "" || r.Node == "" {
		return errors.New("audit report has no client/node")
	}
	if r.Epoch <= 0 {
		return fmt.Errorf("audit report epoch %d is not positive", r.Epoch)
	}
	if !IsAuditHash(r.GrantHash) || !IsAuditHash(r.ClaimHash) {
		return errors.New("audit report has malformed grant/claim hash")
	}
	if _, err := time.Parse(time.RFC3339, r.Timestamp); err != nil {
		return fmt.Errorf("audit report timestamp %q: %w", r.Timestamp, err)
	}
	if len(r.AuditorPub) != ed25519.PublicKeySize {
		return fmt.Errorf("audit report auditor_pub is %d bytes", len(r.AuditorPub))
	}
	if r.Status != AuditPass {
		return fmt.Errorf("audit report status %q, want %q", r.Status, AuditPass)
	}
	if r.Error != "" {
		return fmt.Errorf("audit report carries error %q", r.Error)
	}
	if len(r.Links) != 3 {
		return fmt.Errorf("audit report has %d links, want 3", len(r.Links))
	}
	for i := range r.Links {
		l := r.Links[i]
		if l.Position != i {
			return fmt.Errorf("audit report link %d has position %d", i, l.Position)
		}
		wantID := LinkID(r.Session, i)
		if l.LinkID != wantID {
			return fmt.Errorf("audit report link %d has link_id %q, want %q", i, l.LinkID, wantID)
		}
		if l.Status != AuditPass {
			return fmt.Errorf("audit report link %s status %q: %s", l.LinkID, l.Status, l.Error)
		}
		if l.Bytes <= 0 || l.Packets <= 0 {
			return fmt.Errorf("audit report link %s has bytes=%d packets=%d", l.LinkID, l.Bytes, l.Packets)
		}
		if len(l.SenderPub) != ed25519.PublicKeySize || len(l.ReceiverPub) != ed25519.PublicKeySize {
			return fmt.Errorf("audit report link %s has malformed sender/receiver keys", l.LinkID)
		}
		if l.Count <= 0 || l.FirstSeq != 1 || l.LastSeq != uint64(l.Count) {
			return fmt.Errorf("audit report link %s has inconsistent count/seq %d/%d..%d",
				l.LinkID, l.Count, l.FirstSeq, l.LastSeq)
		}
		if int64(l.Count) != l.Packets {
			return fmt.Errorf("audit report link %s count %d != packets %d", l.LinkID, l.Count, l.Packets)
		}
		if l.Bytes > MaxReceiptBytes*int64(l.Count) {
			return fmt.Errorf("audit report link %s bytes %d exceed per-receipt maximum", l.LinkID, l.Bytes)
		}
		if i > 0 && !bytes.Equal(l.SenderPub, r.Links[i-1].ReceiverPub) {
			return fmt.Errorf("audit report link %s sender does not continue %s receiver",
				l.LinkID, r.Links[i-1].LinkID)
		}
	}
	if !r.Totals.Match {
		return errors.New("audit report totals do not match across links")
	}
	if r.Totals.Bytes <= 0 || r.Totals.Packets <= 0 {
		return fmt.Errorf("audit report totals bytes=%d packets=%d", r.Totals.Bytes, r.Totals.Packets)
	}
	if r.PaidBytes != r.Totals.Bytes || r.PaidPackets != r.Totals.Packets {
		return fmt.Errorf("audit report paid bytes=%d packets=%d do not equal totals bytes=%d packets=%d",
			r.PaidBytes, r.PaidPackets, r.Totals.Bytes, r.Totals.Packets)
	}
	for i := range r.Links {
		l := r.Links[i]
		if l.Bytes != r.Totals.Bytes || l.Packets != r.Totals.Packets || int64(l.Count) != r.Totals.Count {
			return fmt.Errorf("audit report link %s totals do not match report totals", l.LinkID)
		}
	}
	return nil
}

// Hash is the stable report id stored by the chain: lowercase hex SHA-256 of
// the canonical signed message (the domain-tagged report without its
// signature). It binds session, client, node, epoch, grant/claim hashes,
// status, per-link stats, totals, timestamp and auditor public key. Raw
// ledgers are never part of the hash or the chain.
func (r AuditReport) Hash() (string, error) {
	msg, err := r.unsignedMessage()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(msg)
	return hex.EncodeToString(sum[:]), nil
}

// IsAuditHash reports whether s is a well-formed lowercase hex SHA-256.
func IsAuditHash(s string) bool {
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
