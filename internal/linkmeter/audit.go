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

	"dvpn-sim/internal/exitmeter"
)

// This file defines the independent audit report consumed by the simulated
// chain. The auditor is deliberately a separate process with its own Ed25519
// key: it reads the sender-written batch ledgers and signs what it verified. It
// never receives a sender's or a receiver's private key and it does not
// participate in the data plane.
//
// Forward and reverse are verified separately, with separate link entries and
// separate totals. The forward direction is anchored to the client-signed usage
// grant and the exit-signed usage claim (which describe the settled forward
// WireBytes). The reverse direction is anchored to the same two receipt keys
// but is not part of the paid grant/claim totals in this stage: reverse service
// accounting is recorded, not settled.
//
// Exit evidence is a third, separate body of evidence: signed exit-local
// counters stored in ExitEvidence. It is never added to, compared for equality
// with, or min()-ed against L1 totals. The settlement amount uses verified L1
// paid bytes only; exit counters are diagnostic evidence with different units
// and a different measurement boundary.
//
// The report cannot prove that a packet physically traversed a link, and it
// cannot distinguish network loss from a receiver that refuses to sign. Those
// are limits of any receipt-only audit without a trusted in-path observer.

const (
	// AuditVersion is the report schema version.
	AuditVersion = 4
	// AuditPass is the PASS status used by a report and by each link entry.
	AuditPass = "PASS"
	// AuditFail is the FAIL status used by a report and by each link entry.
	AuditFail = "FAIL"

	auditDomain = "dvpn-link-audit-v4"
)

// AuditAnchors is the signed-usage context the auditor must bind the batch
// ledgers to. GrantHash is the session authorization reference: it names the
// signed grant that authorizes this session/flow/epoch. ClaimHash names the
// exit claim. The auditor verifies those documents and their signatures before
// calling VerifyLedgers.
type AuditAnchors struct {
	Session string
	FlowID  string
	Client  string
	Node    string
	Epoch   int64

	GrantHash string
	ClaimHash string

	// GrantReceiptPub is Grant.ReceiptPub: the client receipt key that must
	// appear as the L0 forward sender and L0 reverse receiver.
	GrantReceiptPub []byte
	// ClaimReceiptPub is Claim.ReceiptPub: the exit receipt key that must
	// appear as the L2 forward receiver and L2 reverse sender.
	ClaimReceiptPub []byte

	// PaidBytes/PaidPackets are the settled forward totals from usage.Settle.
	// The audit only passes when all three forward batch ledgers report exactly
	// these totals, which is what makes a common-prefix truncation visible.
	PaidBytes   int64
	PaidPackets int64
}

// AuditLink is one checked directed link inside an audit report. Path is the
// ledger file the auditor read; it is diagnostic metadata, not a chain input.
// The chain persists only the report hash, never this record or the ledger.
//
// Legacy reports (Batches == 0) describe a per-frame ledger: Count is the
// number of receipts and LastSeq == Count. Batch reports set Batches > 0 and
// Count is the number of accepted frames, so Count == Packets in both forms.
type AuditLink struct {
	Position    int    `json:"position"`
	LinkID      string `json:"link_id"`
	Direction   string `json:"direction,omitempty"`
	Path        string `json:"path,omitempty"`
	Status      string `json:"status"`
	Error       string `json:"error,omitempty"`
	Batches     int    `json:"batches,omitempty"`
	Count       int    `json:"count"`
	FirstSeq    uint64 `json:"first_seq,omitempty"`
	LastSeq     uint64 `json:"last_seq,omitempty"`
	Bytes       int64  `json:"bytes"`
	Packets     int64  `json:"packets"`
	SenderPub   []byte `json:"sender_pub,omitempty"`
	ReceiverPub []byte `json:"receiver_pub,omitempty"`
}

// AuditTotals is the directed cross-link aggregate. Match is true only when
// every link of that direction individually passed and all links report the
// same bytes, packets and accepted-frame count. For the forward direction the
// common value must also equal the anchored paid totals.
type AuditTotals struct {
	Bytes   int64 `json:"bytes"`
	Packets int64 `json:"packets"`
	Count   int64 `json:"count"`
	Match   bool  `json:"match"`
}

// ExitEvidence is one verified exit-meter record copied into the audit report
// as separate evidence. It is never part of Totals, PaidBytes, a settlement
// amount, or any min()/sum() expression: the units and measurement boundary
// differ from L1 WireBytes.
//
// Status is PASS only when the record structure, signature, session, flow,
// epoch and counter relations verify. An inconsistent record makes the whole
// report FAIL, but it still never changes the L1 totals.
type ExitEvidence struct {
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`

	Session string `json:"session"`
	FlowID  string `json:"flow_id"`
	Epoch   int64  `json:"epoch"`

	MeterPub   []byte   `json:"meter_pub"`
	RecordHash string   `json:"record_hash"`
	Directions []string `json:"directions"`

	Units    exitmeter.Units    `json:"units"`
	Counters exitmeter.Counters `json:"counters"`

	// Notes records cross-check observations. They never modify a counter or a
	// settlement amount.
	Notes []string `json:"notes,omitempty"`
}

// LedgerPaths names the forward and reverse batch ledgers. Reverse paths are
// optional for a forward-only diagnostic report; when RequireReverse is true
// all three must be present and valid, and the report records them.
type LedgerPaths struct {
	Forward        [3]string
	Reverse        [3]string
	RequireReverse bool
}

// AuditReport is the signed document written by cmd/auditor and verified by
// cmd/chaind / cmd/chainclient. AuditorSig covers exactly the canonical JSON
// of every field except AuditorSig itself, prefixed by auditDomain.
//
// Links/Totals are forward-direction data (the settled direction). ReverseLinks
// and ReverseTotals are the independently verified reverse direction and are
// omitted for legacy/forward-only reports.
type AuditReport struct {
	Version       int          `json:"version"`
	Session       string       `json:"session"`
	FlowID        string       `json:"flow_id,omitempty"`
	Client        string       `json:"client"`
	Node          string       `json:"node"`
	Epoch         int64        `json:"epoch"`
	GrantHash     string       `json:"grant_hash"`
	ClaimHash     string       `json:"claim_hash"`
	Timestamp     string       `json:"timestamp"`
	Status        string       `json:"status"`
	Error         string       `json:"error,omitempty"`
	Links         []AuditLink  `json:"links"`
	Totals        AuditTotals  `json:"totals"`
	ReverseLinks  []AuditLink  `json:"reverse_links,omitempty"`
	ReverseTotals *AuditTotals `json:"reverse_totals,omitempty"`
	PaidBytes     int64        `json:"paid_bytes"`
	PaidPackets   int64        `json:"paid_packets"`
	// ExitEvidence is separate evidence, never a settlement input. It is
	// omitted for legacy/forward-only audits that did not supply exit meters.
	ExitEvidence []ExitEvidence `json:"exit_evidence,omitempty"`
	AuditorPub   []byte         `json:"auditor_pub"`
	AuditorSig   []byte         `json:"auditor_sig,omitempty"`
}

// Passed reports whether the signed statement says the run passed.
func (r AuditReport) Passed() bool { return r.Status == AuditPass }

// VerifyLedgers checks the forward batch ledgers and, when requested, the
// reverse batch ledgers. It returns an unsigned report anchored to the signed
// usage grant/claim context.
//
// Forward verification pins L0.sender to the grant's receipt key, pins L2
// receiver to the claim's receipt key, pins each downstream link to the previous
// link's receiver, and requires all three links to report the same positive
// bytes/packets/count equal to PaidBytes/PaidPackets.
//
// Reverse verification walks the same three links in the opposite direction:
// L2 reverse sender is the claim's exit key, every next upstream sender is the
// previous receiver, and L0 reverse receiver is the grant's client key. Reverse
// totals must agree across the three links but are not compared with the paid
// forward totals (different service direction).
//
// It does not know which physical machine wrote a ledger. Continuity proves the
// receipt chain is consistent and anchored to the signed grant/claim, not that
// those keys belong to distinct real positions.
func VerifyLedgers(anchors AuditAnchors, paths LedgerPaths, timestamp time.Time) AuditReport {
	return VerifyLedgersWithExit(anchors, paths, nil, timestamp)
}

// VerifyLedgersWithExit verifies the L1 ledgers exactly like VerifyLedgers and
// then verifies zero or more exit-meter records as separate evidence. Exit
// evidence never changes the L1 totals or the amount that the chain may settle;
// an invalid record only turns the report's status to FAIL so the inconsistency
// is visible.
func VerifyLedgersWithExit(anchors AuditAnchors, paths LedgerPaths, exitRecords []exitmeter.Record, timestamp time.Time) AuditReport {
	rep := verifyLedgers(anchors, paths, timestamp)
	if len(exitRecords) == 0 {
		return rep
	}
	reverseBytes := int64(0)
	if rep.ReverseTotals != nil {
		reverseBytes = rep.ReverseTotals.Bytes
	}
	rep.ExitEvidence = VerifyExitEvidence(anchors, exitRecords, rep.Totals.Bytes, reverseBytes, rep.ReverseTotals != nil)
	for _, ev := range rep.ExitEvidence {
		if ev.Status != AuditPass {
			rep.Status = AuditFail
			if rep.Error == "" {
				rep.Error = "exit evidence: " + ev.Error
			}
		}
	}
	return rep
}

func verifyLedgers(anchors AuditAnchors, paths LedgerPaths, timestamp time.Time) AuditReport {
	if timestamp.IsZero() {
		timestamp = time.Now()
	}
	flowID := anchors.FlowID
	if flowID == "" {
		flowID = anchors.Session
	}
	rep := AuditReport{
		Version:     AuditVersion,
		Session:     anchors.Session,
		FlowID:      flowID,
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

	// ---- forward direction ----
	var stats [3]LinkStats
	var verified [3]bool
	for i := 0; i < 3; i++ {
		link := AuditLink{
			Position:  i,
			LinkID:    LinkID(anchors.Session, i),
			Direction: "FORWARD",
			Path:      paths.Forward[i],
			Status:    AuditPass,
		}
		fe := FileExpect{
			Session: anchors.Session, FlowID: flowID, Epoch: anchors.Epoch,
			Position: i, Direction: Forward,
		}
		switch i {
		case 0:
			fe.SenderPub = anchors.GrantReceiptPub
		case 2:
			fe.ReceiverPub = anchors.ClaimReceiptPub
		}
		if i > 0 && verified[i-1] {
			fe.SenderPub = stats[i-1].ReceiverPub
		}
		st, err := VerifyBatchFile(paths.Forward[i], fe)
		if err != nil {
			link.Status = AuditFail
			link.Error = err.Error()
			rep.Status = AuditFail
			rep.Links = append(rep.Links, link)
			continue
		}
		stats[i] = st
		verified[i] = true
		fillAuditLink(&link, st)
		if st.Bytes <= 0 || st.Packets <= 0 {
			link.Status = AuditFail
			link.Error = "no confirmed bytes/packets"
			rep.Status = AuditFail
		}
		rep.Links = append(rep.Links, link)
	}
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
		Count:   stats[0].Packets,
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
	if rep.Totals.Bytes != anchors.PaidBytes || rep.Totals.Packets != anchors.PaidPackets {
		rep.Status = AuditFail
		rep.Error = fmt.Sprintf(
			"forward ledger totals bytes=%d packets=%d do not equal anchored paid bytes=%d packets=%d (truncated or inflated run)",
			rep.Totals.Bytes, rep.Totals.Packets, anchors.PaidBytes, anchors.PaidPackets)
		return rep
	}
	rep.Totals.Match = true

	// ---- reverse direction (independent) ----
	reverseRequested := paths.RequireReverse
	for _, p := range paths.Reverse {
		if p != "" {
			reverseRequested = true
		}
	}
	if !reverseRequested {
		return rep
	}
	if paths.RequireReverse {
		for i, p := range paths.Reverse {
			if p == "" {
				rep.Status = AuditFail
				rep.Error = fmt.Sprintf("reverse ledger L%d is required but missing", i)
				return rep
			}
		}
	}
	var rev [3]LinkStats
	var revOK [3]bool
	for i := 2; i >= 0; i-- {
		link := AuditLink{
			Position:  i,
			LinkID:    ReverseLinkID(anchors.Session, i),
			Direction: "REVERSE",
			Path:      paths.Reverse[i],
			Status:    AuditPass,
		}
		fe := FileExpect{
			Session: anchors.Session, FlowID: flowID, Epoch: anchors.Epoch,
			Position: i, Direction: Reverse,
		}
		switch {
		case i == 2:
			fe.SenderPub = anchors.ClaimReceiptPub
		case revOK[i+1]:
			fe.SenderPub = rev[i+1].ReceiverPub
		}
		if i == 0 {
			fe.ReceiverPub = anchors.GrantReceiptPub
		}
		st, err := VerifyBatchFile(paths.Reverse[i], fe)
		if err != nil {
			link.Status = AuditFail
			link.Error = err.Error()
			rep.Status = AuditFail
			insertReverseLink(&rep, link)
			continue
		}
		rev[i] = st
		revOK[i] = true
		fillAuditLink(&link, st)
		rep.ReverseLinks = append(rep.ReverseLinks, link)
	}
	// Keep reverse links in ascending position order for readability.
	sortAuditLinks(rep.ReverseLinks)
	if !revOK[0] || !revOK[1] || !revOK[2] {
		return rep
	}
	for i := 1; i < 3; i++ {
		if !bytes.Equal(rev[i-1].SenderPub, rev[i].ReceiverPub) {
			rep.Status = AuditFail
			markLinkError(rep.ReverseLinks, i, fmt.Sprintf(
				"reverse sender_pub %x does not continue %s receiver_pub %x",
				rev[i-1].SenderPub, rev[i].LinkID, rev[i].ReceiverPub))
		}
	}
	revTotals := AuditTotals{
		Bytes:   rev[0].Bytes,
		Packets: rev[0].Packets,
		Count:   rev[0].Packets,
		Match:   false,
	}
	revMatch := true
	for i := 1; i < 3; i++ {
		if rev[i].Bytes != rev[0].Bytes ||
			rev[i].Packets != rev[0].Packets ||
			rev[i].Count != rev[0].Count {
			revMatch = false
			rep.Status = AuditFail
			markLinkError(rep.ReverseLinks, i, fmt.Sprintf(
				"reverse totals mismatch: link bytes=%d packets=%d, L0-reverse bytes=%d packets=%d",
				rev[i].Bytes, rev[i].Packets, rev[0].Bytes, rev[0].Packets))
		}
	}
	if rev[0].Bytes <= 0 || rev[0].Packets <= 0 {
		revMatch = false
		rep.Status = AuditFail
		rep.Error = "reverse ledgers contain no confirmed bytes/packets"
	}
	if rep.Status == AuditPass && !revMatch {
		rep.Status = AuditFail
	}
	revTotals.Match = revMatch
	rep.ReverseTotals = &revTotals
	return rep
}

// VerifyExitEvidence checks each exit-meter record independently: structure,
// exit signature pinned to the claim's receipt key, session/flow/epoch,
// declared directions, unit strings, duplicate records, and a small set of
// cross-boundary plausibility rules. It never makes an exit counter equal to an
// L1 total and it never returns a combined number. Cross-checks only detect
// contradictions (for example egress larger than accepted IP); they do not
// claim the two measurements should otherwise agree.
func VerifyExitEvidence(anchors AuditAnchors, records []exitmeter.Record, forwardL1Bytes, reverseL1Bytes int64, reverseChecked bool) []ExitEvidence {
	if len(records) == 0 {
		return nil
	}
	flowID := anchors.FlowID
	if flowID == "" {
		flowID = anchors.Session
	}
	out := make([]ExitEvidence, 0, len(records))
	seen := map[string]bool{}
	for _, rec := range records {
		ev := ExitEvidence{
			Status:     AuditPass,
			Session:    rec.Session,
			FlowID:     rec.FlowID,
			Epoch:      rec.Epoch,
			MeterPub:   append([]byte(nil), rec.MeterPub...),
			Directions: append([]string(nil), rec.Directions...),
			Units:      rec.Units,
			Counters:   rec.Counters,
		}
		fail := func(format string, a ...any) {
			if ev.Status == AuditPass {
				ev.Status = AuditFail
				ev.Error = fmt.Sprintf(format, a...)
			}
		}
		if err := rec.Validate(); err != nil {
			fail("invalid exit record: %v", err)
		}
		if hash, err := rec.Hash(); err != nil {
			fail("hash exit record: %v", err)
		} else {
			ev.RecordHash = hash
			key := rec.Session + "\x00" + rec.FlowID + "\x00" + hash
			if seen[key] {
				fail("duplicate exit record %s", hash)
			}
			seen[key] = true
		}
		if err := rec.Verify(anchors.ClaimReceiptPub); err != nil {
			fail("exit signature/identity: %v", err)
		}
		if rec.Session != anchors.Session {
			fail("exit session %q, want %q", rec.Session, anchors.Session)
		}
		if rec.FlowID != flowID {
			fail("exit flow_id %q, want %q", rec.FlowID, flowID)
		}
		if rec.Epoch != anchors.Epoch {
			fail("exit epoch %d, want %d", rec.Epoch, anchors.Epoch)
		}
		if rec.Counters.GrantedCredits == 0 && rec.Counters.AuthorizedBytes == 0 {
			ev.Notes = append(ev.Notes, "no credits or explicit byte authorization bound to this exit record")
		}
		if forwardL1Bytes > 0 {
			if rec.Counters.AcceptedIPForward == 0 {
				fail("exit accepted no forward IP bytes while L1 forward bytes=%d", forwardL1Bytes)
			}
			if int64(rec.Counters.AcceptedIPForward) > forwardL1Bytes {
				fail("exit accepted IP forward=%d exceeds L1 forward wire bytes=%d (different units; impossible for genuine data)",
					rec.Counters.AcceptedIPForward, forwardL1Bytes)
			}
		}
		if reverseChecked && reverseL1Bytes > 0 {
			if rec.Counters.IngressBytes == 0 {
				fail("exit ingress=0 while reverse L1 bytes=%d", reverseL1Bytes)
			}
			if int64(rec.Counters.AcceptedIPReverse) > reverseL1Bytes {
				fail("exit accepted IP reverse=%d exceeds L1 reverse wire bytes=%d (different units; impossible for genuine data)",
					rec.Counters.AcceptedIPReverse, reverseL1Bytes)
			}
		}
		out = append(out, ev)
	}
	return out
}

func fillAuditLink(link *AuditLink, st LinkStats) {
	link.Count = st.Count
	link.Batches = st.Batches
	link.FirstSeq = st.FirstSeq
	link.LastSeq = st.LastSeq
	link.Bytes = st.Bytes
	link.Packets = st.Packets
	link.SenderPub = append([]byte(nil), st.SenderPub...)
	link.ReceiverPub = append([]byte(nil), st.ReceiverPub...)
}

func markLinkError(links []AuditLink, position int, msg string) {
	for i := range links {
		if links[i].Position == position {
			links[i].Status = AuditFail
			links[i].Error = msg
			return
		}
	}
}

func sortAuditLinks(links []AuditLink) {
	for i := 1; i < len(links); i++ {
		for j := i; j > 0 && links[j].Position < links[j-1].Position; j-- {
			links[j], links[j-1] = links[j-1], links[j]
		}
	}
}

// insertReverseLink adds a failed reverse link entry (used by the out-of-order
// reverse walk, where failures can arrive before earlier links are verified).
func insertReverseLink(rep *AuditReport, link AuditLink) {
	rep.ReverseLinks = append(rep.ReverseLinks, link)
}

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
// three PASS forward links in positions 0..2 with the expected link ids, a
// continuous sender/receiver chain, matching positive totals, a non-empty
// client/node/epoch identity, well-formed grant/claim hashes, and paid totals
// equal to the report totals. When reverse links are present it validates them
// as a separate, equally strict direction.
//
// It accepts both legacy per-frame links (Batches == 0) and batch links
// (Batches > 0) so existing signed reports remain parseable; a batch report is
// marked by its non-zero Batches field.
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
	if err := checkDirectionLinks(r.Links, r.Session, "FORWARD", false); err != nil {
		return err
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

	if len(r.ReverseLinks) == 0 && r.ReverseTotals == nil {
		return r.checkExitEvidence()
	}
	if r.ReverseTotals == nil {
		return errors.New("audit report has reverse links but no reverse totals")
	}
	if err := checkDirectionLinks(r.ReverseLinks, r.Session, "REVERSE", true); err != nil {
		return err
	}
	if !r.ReverseTotals.Match {
		return errors.New("audit report reverse totals do not match across links")
	}
	if r.ReverseTotals.Bytes <= 0 || r.ReverseTotals.Packets <= 0 {
		return fmt.Errorf("audit report reverse totals bytes=%d packets=%d",
			r.ReverseTotals.Bytes, r.ReverseTotals.Packets)
	}
	for i := range r.ReverseLinks {
		l := r.ReverseLinks[i]
		if l.Bytes != r.ReverseTotals.Bytes || l.Packets != r.ReverseTotals.Packets ||
			int64(l.Count) != r.ReverseTotals.Count {
			return fmt.Errorf("audit report reverse link %s totals do not match reverse totals", l.LinkID)
		}
	}
	return r.checkExitEvidence()
}

// checkExitEvidence validates the optional third body of evidence. It only
// checks that the evidence is well formed and internally plausible; it never
// compares an exit counter for equality with an L1 total or folds it into one.
func (r AuditReport) checkExitEvidence() error {
	if len(r.ExitEvidence) == 0 {
		return nil
	}
	seen := map[string]bool{}
	for i, ev := range r.ExitEvidence {
		if ev.Status != AuditPass {
			return fmt.Errorf("exit evidence %d status %q: %s", i, ev.Status, ev.Error)
		}
		if ev.Error != "" {
			return fmt.Errorf("exit evidence %d carries error %q", i, ev.Error)
		}
		if ev.Session != r.Session {
			return fmt.Errorf("exit evidence %d session %q, want %q", i, ev.Session, r.Session)
		}
		if r.FlowID != "" && ev.FlowID != r.FlowID {
			return fmt.Errorf("exit evidence %d flow_id %q, want %q", i, ev.FlowID, r.FlowID)
		}
		if ev.Epoch != r.Epoch {
			return fmt.Errorf("exit evidence %d epoch %d, want %d", i, ev.Epoch, r.Epoch)
		}
		if len(ev.MeterPub) != ed25519.PublicKeySize {
			return fmt.Errorf("exit evidence %d meter_pub is %d bytes", i, len(ev.MeterPub))
		}
		if !IsAuditHash(ev.RecordHash) {
			return fmt.Errorf("exit evidence %d has malformed record_hash", i)
		}
		if seen[ev.RecordHash] {
			return fmt.Errorf("exit evidence %d repeats record_hash %s", i, ev.RecordHash)
		}
		seen[ev.RecordHash] = true
		if err := ev.Units.Validate(); err != nil {
			return fmt.Errorf("exit evidence %d: %w", i, err)
		}
		if len(ev.Directions) != 2 {
			return fmt.Errorf("exit evidence %d declares %d directions", i, len(ev.Directions))
		}
		have := map[string]bool{}
		for _, d := range ev.Directions {
			have[d] = true
		}
		if !have["FORWARD"] || !have["REVERSE"] {
			return fmt.Errorf("exit evidence %d does not declare both directions", i)
		}
		if ev.Counters.EgressBytes > ev.Counters.AcceptedIPForward {
			return fmt.Errorf("exit evidence %d egress %d > accepted forward IP %d",
				i, ev.Counters.EgressBytes, ev.Counters.AcceptedIPForward)
		}
		if ev.Counters.AcceptedIPReverse > ev.Counters.IngressBytes {
			return fmt.Errorf("exit evidence %d accepted reverse IP %d > ingress %d",
				i, ev.Counters.AcceptedIPReverse, ev.Counters.IngressBytes)
		}
		if ev.Counters.GrantedCredits > 0 && ev.Counters.ConsumedCredits > ev.Counters.GrantedCredits {
			return fmt.Errorf("exit evidence %d consumed credits exceed granted", i)
		}
		if int64(ev.Counters.AcceptedIPForward) > r.Totals.Bytes {
			return fmt.Errorf("exit evidence %d accepted forward IP %d exceeds L1 forward bytes %d",
				i, ev.Counters.AcceptedIPForward, r.Totals.Bytes)
		}
		if r.ReverseTotals != nil && r.ReverseTotals.Bytes > 0 {
			if int64(ev.Counters.AcceptedIPReverse) > r.ReverseTotals.Bytes {
				return fmt.Errorf("exit evidence %d accepted reverse IP %d exceeds L1 reverse bytes %d",
					i, ev.Counters.AcceptedIPReverse, r.ReverseTotals.Bytes)
			}
		}
	}
	return nil
}

// checkDirectionLinks validates one direction's three link entries. For the
// forward direction the chain runs 0->1->2 (link i's sender is link i-1's
// receiver); the reverse direction runs from the exit upstream, so link i-1's
// sender is link i's receiver.
func checkDirectionLinks(links []AuditLink, session, direction string, reverse bool) error {
	if len(links) != 3 {
		return fmt.Errorf("audit report has %d %s links, want 3", len(links), direction)
	}
	for i := range links {
		l := links[i]
		if l.Position != i {
			return fmt.Errorf("audit report %s link %d has position %d", direction, i, l.Position)
		}
		wantID := LinkID(session, i)
		if reverse {
			wantID = ReverseLinkID(session, i)
		}
		if l.LinkID != wantID {
			return fmt.Errorf("audit report %s link %d has link_id %q, want %q",
				direction, i, l.LinkID, wantID)
		}
		if l.Status != AuditPass {
			return fmt.Errorf("audit report %s link %s status %q: %s", direction, l.LinkID, l.Status, l.Error)
		}
		if l.Direction != "" && l.Direction != direction {
			return fmt.Errorf("audit report %s link %s carries direction %q",
				direction, l.LinkID, l.Direction)
		}
		if l.Bytes <= 0 || l.Packets <= 0 {
			return fmt.Errorf("audit report %s link %s has bytes=%d packets=%d",
				direction, l.LinkID, l.Bytes, l.Packets)
		}
		if len(l.SenderPub) != ed25519.PublicKeySize || len(l.ReceiverPub) != ed25519.PublicKeySize {
			return fmt.Errorf("audit report %s link %s has malformed sender/receiver keys",
				direction, l.LinkID)
		}
		if l.Count <= 0 || int64(l.Count) != l.Packets {
			return fmt.Errorf("audit report %s link %s count %d != packets %d",
				direction, l.LinkID, l.Count, l.Packets)
		}
		if l.Batches > 0 {
			if l.FirstSeq == 0 || l.LastSeq < l.FirstSeq || l.LastSeq < uint64(l.Count) {
				return fmt.Errorf("audit report %s link %s has inconsistent batch seq range %d..%d count=%d",
					direction, l.LinkID, l.FirstSeq, l.LastSeq, l.Count)
			}
			if l.Bytes > MaxReceiptBytes*int64(l.Count) {
				return fmt.Errorf("audit report %s link %s bytes %d exceed per-frame maximum",
					direction, l.LinkID, l.Bytes)
			}
		} else {
			// Legacy per-frame ledger shape.
			if l.FirstSeq != 1 || l.LastSeq != uint64(l.Count) {
				return fmt.Errorf("audit report %s link %s has inconsistent per-frame seq %d..%d",
					direction, l.LinkID, l.FirstSeq, l.LastSeq)
			}
			if l.Bytes > MaxReceiptBytes*int64(l.Count) {
				return fmt.Errorf("audit report %s link %s bytes %d exceed per-receipt maximum",
					direction, l.LinkID, l.Bytes)
			}
		}
	}
	for i := 0; i < 3; i++ {
		var prev, cur AuditLink
		if reverse {
			if i == 0 {
				continue
			}
			// reverse continuity: links[i-1].Sender == links[i].Receiver
			prev, cur = links[i-1], links[i]
			if !bytes.Equal(prev.SenderPub, cur.ReceiverPub) {
				return fmt.Errorf("audit report %s link %s receiver does not continue %s sender",
					direction, cur.LinkID, prev.LinkID)
			}
			continue
		}
		if i == 0 {
			continue
		}
		prev, cur = links[i-1], links[i]
		if !bytes.Equal(cur.SenderPub, prev.ReceiverPub) {
			return fmt.Errorf("audit report %s link %s sender does not continue %s receiver",
				direction, cur.LinkID, prev.LinkID)
		}
	}
	return nil
}

// Hash is the stable report id stored by the chain: lowercase hex SHA-256 of
// the canonical signed message (the domain-tagged report without its
// signature). It binds session, client, node, epoch, grant/claim hashes,
// status, per-direction links, totals, timestamp and auditor public key. Raw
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
