package nodesettle

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"dvpn-sim/internal/coverage"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/usage"
)

// BuildInput is the offline evidence the auditor uses to build one node report.
//
// Coverage is the Phase-1 measurement (it fixes the expected sequence range,
// the valid receipt set and the per-link cells). Grant and Claim are the signed
// authorization and the relay's signed statement. Receipts are parsed from the
// local JSONL ledgers; Build independently verifies their dual signatures and
// re-sums the accepted bytes/frames for Grant.Link before signing anything.
type BuildInput struct {
	Coverage coverage.Report
	Grant    usage.Grant
	Claim    usage.Claim
	Receipts []linkmeter.BatchReceipt

	// Submissions optionally carries the same input receipts with their
	// submission-time metadata (Collector ReceivedAt or raw-ledger zero). When
	// non-empty, Build cross-checks every provenance receipt's TimeSource and
	// SubmittedAt against this metadata, so a raw sender/receiver ledger cannot
	// masquerade as a Collector submission.
	Submissions []coverage.Submission

	// Session is an optional filter/validation. Node and Direction are
	// required.
	Session   string
	Node      string
	Direction string

	// Now is the report creation time. Zero means time.Now.
	Now time.Time

	// SettlementGrace is the protocol settlement window after the grant's
	// expiry. It must match the chain's configured SettlementGrace; zero keeps
	// the strict "expired at Expiry" rule. It never extends data-plane
	// authorization (relays still use VerifyGrantAt).
	SettlementGrace time.Duration
}

// Build validates the evidence and returns an unsigned Report. The caller signs
// it with the auditor key; Sign re-runs CheckConsistency after filling
// AuditorPub.
//
// Build is Grant.Link-scoped: it selects the coverage cell and pair provenance
// for (Grant.Node, Grant.Direction, Grant.Link), derives the node's role from
// that cell, and consumes exactly the receipt hashes listed in v2 provenance.
// Other links for the same node/direction neither contribute to nor gate this
// report. Build fails closed on a v1/missing/incomplete provenance, missing or
// duplicate listed receipt hashes, wrong endpoint identity, out-of-range
// sequences, time-source mismatches, or when the ledger does not reproduce the
// cell's expected/valid counts; the relay claim/client grant checks remain.
func Build(in BuildInput) (Report, error) {
	dir, err := normalizeDirection(in.Direction)
	if err != nil {
		return Report{}, err
	}
	cov := in.Coverage
	if cov.Version != coverage.Version {
		return Report{}, fmt.Errorf("nodesettle: coverage report version %d, want %d (v1 coverage has no provenance; regenerate it with auditor coverage)", cov.Version, coverage.Version)
	}
	if cov.Session == "" {
		return Report{}, fmt.Errorf("nodesettle: coverage report has no session")
	}
	if cov.GraceSeconds < 0 {
		return Report{}, fmt.Errorf("nodesettle: coverage report grace_seconds %d is negative", cov.GraceSeconds)
	}
	if cov.Epoch <= 0 {
		return Report{}, fmt.Errorf("nodesettle: coverage report epoch %d is not positive", cov.Epoch)
	}
	if in.Session != "" && in.Session != cov.Session {
		return Report{}, fmt.Errorf("nodesettle: session filter %q does not match coverage session %q", in.Session, cov.Session)
	}
	if in.Node == "" {
		return Report{}, fmt.Errorf("nodesettle: node is required")
	}
	if _, err := decodeKey(in.Node); err != nil {
		return Report{}, fmt.Errorf("nodesettle: node: %w", err)
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	if in.SettlementGrace < 0 {
		return Report{}, fmt.Errorf("nodesettle: settlement grace %s is negative", in.SettlementGrace)
	}
	if err := validateGrantClaim(in, dir, now); err != nil {
		return Report{}, err
	}

	if _, err := findNode(cov, in.Node); err != nil {
		return Report{}, err
	}
	cell, role, err := grantCell(cov, in.Node, dir, in.Grant.Link)
	if err != nil {
		return Report{}, err
	}
	if cov.Deadline == "" {
		return Report{}, fmt.Errorf("nodesettle: coverage report has no evidence deadline")
	}
	provenance, err := coverageProvenanceMap(cov)
	if err != nil {
		return Report{}, err
	}
	pair, ok := provenance[provenanceKey(in.Grant.Link, dir)]
	if !ok {
		return Report{}, fmt.Errorf("nodesettle: coverage provenance has no pair for link %q direction %s", in.Grant.Link, dir)
	}
	if err := validatePairSelection(cell, role, in.Node, pair); err != nil {
		return Report{}, err
	}
	expectedSeqs := uint64(pair.ExpectedCount)
	validSeqs := uint64(cell.ValidCount)

	deadline, err := coverageDeadline(cov)
	if err != nil {
		return Report{}, err
	}
	link, acceptedBytes, acceptedFrames, err := scanProvenanceReceipts(in, cov, pair, deadline)
	if err != nil {
		return Report{}, err
	}
	links := []Link{link}
	if acceptedFrames != validSeqs {
		return Report{}, fmt.Errorf("nodesettle: ledger accepted frames=%d do not reproduce coverage cell valid count=%d for node %s direction %s link %q",
			acceptedFrames, validSeqs, in.Node, dir, in.Grant.Link)
	}
	if acceptedFrames == 0 || acceptedBytes == 0 {
		return Report{}, fmt.Errorf("nodesettle: no valid receipts for node %s direction %s link %q", in.Node, dir, in.Grant.Link)
	}

	// The client grant is a cap; the relay claim must not understate the
	// verified volume. Both checks are fail closed rather than silent min().
	// Verified bytes/frames are independently recomputed from the dual-signed
	// receipts on Grant.Link; NodeCoverage aggregates are not settlement input.
	const maxInt64 = uint64(1)<<63 - 1
	if acceptedBytes > maxInt64 || acceptedFrames > maxInt64 {
		return Report{}, fmt.Errorf("nodesettle: verified bytes/packets exceed int64")
	}
	verifiedBytes := acceptedBytes
	verifiedPackets := acceptedFrames
	if in.Claim.Bytes < int64(verifiedBytes) {
		return Report{}, fmt.Errorf("nodesettle: relay claim bytes=%d is below verified bytes=%d", in.Claim.Bytes, verifiedBytes)
	}
	if in.Claim.Packets < int64(verifiedPackets) {
		return Report{}, fmt.Errorf("nodesettle: relay claim packets=%d is below verified packets=%d", in.Claim.Packets, verifiedPackets)
	}
	if in.Grant.MaxBytes < int64(verifiedBytes) {
		return Report{}, fmt.Errorf("nodesettle: client grant max_bytes=%d is below verified bytes=%d", in.Grant.MaxBytes, verifiedBytes)
	}
	if in.Grant.MaxPackets < int64(verifiedPackets) {
		return Report{}, fmt.Errorf("nodesettle: client grant max_packets=%d is below verified packets=%d", in.Grant.MaxPackets, verifiedPackets)
	}
	if in.Claim.Bytes > in.Grant.MaxBytes {
		return Report{}, fmt.Errorf("nodesettle: relay claim bytes=%d exceeds client grant max_bytes=%d", in.Claim.Bytes, in.Grant.MaxBytes)
	}
	if in.Claim.Packets > in.Grant.MaxPackets {
		return Report{}, fmt.Errorf("nodesettle: relay claim packets=%d exceeds client grant max_packets=%d", in.Claim.Packets, in.Grant.MaxPackets)
	}
	// Held is the claimed-but-unconfirmed remainder. It is not verified, not
	// paid and not refunded; it only makes the evidence gap visible.
	heldBytes := in.Claim.Bytes - int64(verifiedBytes)
	heldPackets := in.Claim.Packets - int64(verifiedPackets)
	heldReason := ""
	if heldBytes > 0 || heldPackets > 0 {
		heldReason = "UNCONFIRMED_RECEIPTS"
	}

	grantHash, err := usage.GrantHash(in.Grant)
	if err != nil {
		return Report{}, err
	}
	claimHash, err := usage.ClaimHash(in.Claim)
	if err != nil {
		return Report{}, err
	}
	grantLinkFound := false
	for _, l := range links {
		if l.LinkID == in.Grant.Link {
			grantLinkFound = true
			break
		}
	}
	if !grantLinkFound {
		return Report{}, fmt.Errorf("nodesettle: grant link %q is not one of the node's contributing links", in.Grant.Link)
	}
	bps := coverageBPS(validSeqs, expectedSeqs)

	report := Report{
		Version:         Version,
		Session:         cov.Session,
		Client:          in.Grant.Client,
		Node:            in.Node,
		Epoch:           cov.Epoch,
		Direction:       dir,
		Role:            role,
		VerifiedBytes:   verifiedBytes,
		VerifiedPackets: verifiedPackets,
		HeldBytes:       uint64(heldBytes),
		HeldPackets:     uint64(heldPackets),
		HeldReason:      heldReason,
		LinkIDs:         make([]string, 0, len(links)),
		ReceiptHashes:   nil,
		Links:           links,
		CoverageBPS:     bps,
		GrantHash:       grantHash,
		ClaimHash:       claimHash,
		CreatedAt:       now.Format(time.RFC3339Nano),
		Scope:           ScopeText,
	}
	union := make([]string, 0)
	for _, l := range links {
		report.LinkIDs = append(report.LinkIDs, l.LinkID)
		union = append(union, l.ReceiptHashes...)
	}
	sort.Strings(union)
	report.ReceiptHashes = dedupeSorted(union)
	return report, nil
}

func normalizeDirection(s string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "", DirectionForward:
		return DirectionForward, nil
	case DirectionReverse:
		return DirectionReverse, nil
	default:
		return "", fmt.Errorf("nodesettle: direction %q is not FORWARD/REVERSE", s)
	}
}

func validateGrantClaim(in BuildInput, dir string, now time.Time) error {
	g, c := in.Grant, in.Claim
	if !usage.VerifyGrant(g) {
		return fmt.Errorf("nodesettle: client grant signature/shape is invalid")
	}
	if !usage.VerifyGrantForSettlementAt(g, now, in.SettlementGrace) {
		return fmt.Errorf("nodesettle: client grant expired at %d (now %s, grace %s)",
			g.Expiry, now.Format(time.RFC3339Nano), in.SettlementGrace)
	}
	if !usage.VerifyClaim(c) {
		return fmt.Errorf("nodesettle: relay claim signature is invalid")
	}
	if g.Session != in.Coverage.Session || g.Epoch != in.Coverage.Epoch || g.Node != in.Node {
		return fmt.Errorf("nodesettle: grant session=%q epoch=%d node=%q does not match coverage session=%q epoch=%d node=%q",
			g.Session, g.Epoch, g.Node, in.Coverage.Session, in.Coverage.Epoch, in.Node)
	}
	if g.Direction != dir {
		return fmt.Errorf("nodesettle: grant direction=%q does not match report direction=%q", g.Direction, dir)
	}
	if g.Link == "" || c.Link != g.Link {
		return fmt.Errorf("nodesettle: grant link=%q and claim link=%q must name the same non-empty link", g.Link, c.Link)
	}
	if c.Direction != dir {
		return fmt.Errorf("nodesettle: claim direction=%q does not match report direction=%q", c.Direction, dir)
	}
	grantHash, err := usage.GrantHash(g)
	if err != nil {
		return err
	}
	if c.GrantHash != grantHash {
		return fmt.Errorf("nodesettle: claim grant_hash=%q does not bind the supplied grant %q", c.GrantHash, grantHash)
	}
	if c.Session != in.Coverage.Session || c.Epoch != in.Coverage.Epoch || c.Node != in.Node {
		return fmt.Errorf("nodesettle: claim session=%q epoch=%d node=%q does not match coverage session=%q epoch=%d node=%q",
			c.Session, c.Epoch, c.Node, in.Coverage.Session, in.Coverage.Epoch, in.Node)
	}
	if hex.EncodeToString(c.ReceiptPub) != in.Node {
		return fmt.Errorf("nodesettle: claim receipt_pub %x does not match node %s", c.ReceiptPub, in.Node)
	}
	if !bytes.Equal(c.Pub, c.ReceiptPub) {
		return fmt.Errorf("nodesettle: claim signer pub %x != claim receipt_pub %x", c.Pub, c.ReceiptPub)
	}
	// Bind the grant's receipt key to the manifest's client role. This is the
	// same receipt key the client uses on L0.
	clientPub := ""
	for _, n := range in.Coverage.Nodes {
		if n.Role == "client" {
			clientPub = n.NodePub
			break
		}
	}
	if clientPub == "" {
		return fmt.Errorf("nodesettle: coverage report has no client node to anchor the grant receipt key")
	}
	if hex.EncodeToString(g.ReceiptPub) != clientPub {
		return fmt.Errorf("nodesettle: grant receipt_pub %x is not the coverage client %s", g.ReceiptPub, clientPub)
	}
	return nil
}

func findNode(cov coverage.Report, nodeID string) (coverage.NodeCoverage, error) {
	for _, n := range cov.Nodes {
		if n.NodeID == nodeID {
			return n, nil
		}
	}
	return coverage.NodeCoverage{}, fmt.Errorf("nodesettle: node %s is not in the coverage report", nodeID)
}

// grantCell selects the single authoritative coverage cell for one
// Grant-scoped (node, direction, link) scope. NodeCoverage.Forward/Reverse are
// node-direction aggregates and are intentionally not consulted here. Multiple
// matching cells are ambiguous and fail closed; the role is derived from the
// selected cell, never guessed from another link or from VolumeBasis.
func grantCell(cov coverage.Report, nodeID, dir, linkID string) (coverage.Cell, string, error) {
	if linkID == "" {
		return coverage.Cell{}, "", fmt.Errorf("nodesettle: grant has an empty link")
	}
	var matches []coverage.Cell
	for _, c := range cov.Cells {
		if c.NodeID != nodeID || c.Direction != dir || c.LinkID != linkID {
			continue
		}
		matches = append(matches, c)
	}
	if len(matches) == 0 {
		return coverage.Cell{}, "", fmt.Errorf("nodesettle: coverage has no cell for node %s direction %s link %q", nodeID, dir, linkID)
	}
	if len(matches) > 1 {
		return coverage.Cell{}, "", fmt.Errorf("nodesettle: ambiguous coverage cells for node %s direction %s link %q: %d cells", nodeID, dir, linkID, len(matches))
	}
	c := matches[0]
	role := c.Role
	switch role {
	case RoleSender, RoleReceiver:
	default:
		return coverage.Cell{}, "", fmt.Errorf("nodesettle: coverage cell %s/%s for node %s has invalid role %q", linkID, dir, nodeID, role)
	}
	switch c.Status {
	case coverage.StatusComplete, coverage.StatusInsufficient, coverage.StatusInvalid, coverage.StatusMissing:
	default:
		return coverage.Cell{}, "", fmt.Errorf("nodesettle: coverage cell for node %s direction %s link %q is %s; refusing to build a settlement report", nodeID, dir, linkID, c.Status)
	}
	if c.ExpectedCount <= 0 {
		return coverage.Cell{}, "", fmt.Errorf("nodesettle: coverage cell %s/%s has no expected count", c.LinkID, c.Direction)
	}
	if c.ValidCount <= 0 {
		return coverage.Cell{}, "", fmt.Errorf("nodesettle: coverage cell %s/%s has no valid count", c.LinkID, c.Direction)
	}
	if c.ValidCount > c.ExpectedCount {
		return coverage.Cell{}, "", fmt.Errorf("nodesettle: coverage cell %s/%s valid count %d exceeds expected count %d", c.LinkID, c.Direction, c.ValidCount, c.ExpectedCount)
	}
	return c, role, nil
}

func coverageDeadline(cov coverage.Report) (time.Time, error) {
	if cov.Deadline == "" {
		return time.Time{}, nil
	}
	deadline, err := time.Parse(time.RFC3339Nano, cov.Deadline)
	if err != nil {
		return time.Time{}, fmt.Errorf("nodesettle: coverage deadline %q: %w", cov.Deadline, err)
	}
	return deadline.Add(time.Duration(cov.GraceSeconds) * time.Second), nil
}

// provenanceKey is the canonical map key for a directed pair.
func provenanceKey(linkID, direction string) string {
	return linkID + "\x00" + direction
}

// coverageProvenanceMap validates the report's complete pair-level provenance
// set and returns it indexed by (LinkID,Direction). Duplicate pairs, malformed
// hashes/times/ranges, or oversized provenance fail closed.
func coverageProvenanceMap(cov coverage.Report) (map[string]coverage.PairProvenance, error) {
	if err := coverage.ValidateProvenanceLimits(cov.Provenance); err != nil {
		return nil, fmt.Errorf("nodesettle: coverage provenance: %w", err)
	}
	if len(cov.Provenance) == 0 {
		return nil, fmt.Errorf("nodesettle: coverage report has no provenance (regenerate coverage)")
	}
	out := make(map[string]coverage.PairProvenance, len(cov.Provenance))
	for i, p := range cov.Provenance {
		if _, err := validatePairProvenance(p); err != nil {
			return nil, fmt.Errorf("nodesettle: coverage provenance[%d]: %w", i, err)
		}
		k := provenanceKey(p.LinkID, p.Direction)
		if _, exists := out[k]; exists {
			return nil, fmt.Errorf("nodesettle: coverage provenance repeats pair %q direction %s", p.LinkID, p.Direction)
		}
		out[k] = p
	}
	return out, nil
}

func validateMergedRanges(ranges []coverage.SeqRange) (uint64, error) {
	var total uint64
	var prevLast uint64
	for i, r := range ranges {
		if r.First == 0 || r.Last < r.First {
			return 0, fmt.Errorf("invalid expected range %d..%d", r.First, r.Last)
		}
		if i > 0 {
			if prevLast == ^uint64(0) || r.First <= prevLast+1 {
				return 0, fmt.Errorf("expected ranges are not strictly merged at %d..%d", r.First, r.Last)
			}
		}
		n := r.Last - r.First + 1
		if n > coverage.MaxCoverageScan || total > coverage.MaxCoverageScan-n {
			return 0, fmt.Errorf("expected range %d..%d exceeds %d-sequence limit", r.First, r.Last, coverage.MaxCoverageScan)
		}
		total += n
		prevLast = r.Last
	}
	return total, nil
}

func validatePairProvenance(p coverage.PairProvenance) (uint64, error) {
	if p.LinkID == "" || p.Direction == "" {
		return 0, fmt.Errorf("pair provenance needs link_id and direction")
	}
	if p.Direction != DirectionForward && p.Direction != DirectionReverse {
		return 0, fmt.Errorf("pair provenance %q has invalid direction %q", p.LinkID, p.Direction)
	}
	if p.SenderNodeID == "" || p.ReceiverNodeID == "" || p.SenderPub == "" || p.ReceiverPub == "" {
		return 0, fmt.Errorf("pair provenance %q/%s has incomplete endpoint identity", p.LinkID, p.Direction)
	}
	if _, err := decodeKey(p.SenderPub); err != nil {
		return 0, fmt.Errorf("pair provenance %q/%s sender_pub: %w", p.LinkID, p.Direction, err)
	}
	if _, err := decodeKey(p.ReceiverPub); err != nil {
		return 0, fmt.Errorf("pair provenance %q/%s receiver_pub: %w", p.LinkID, p.Direction, err)
	}
	if p.SenderPub == p.ReceiverPub {
		return 0, fmt.Errorf("pair provenance %q/%s maps a node to itself", p.LinkID, p.Direction)
	}
	total, err := validateMergedRanges(p.ExpectedRanges)
	if err != nil {
		return 0, fmt.Errorf("pair provenance %q/%s: %w", p.LinkID, p.Direction, err)
	}
	if total != uint64(p.ExpectedCount) {
		return 0, fmt.Errorf("pair provenance %q/%s expected_count=%d does not equal range total %d", p.LinkID, p.Direction, p.ExpectedCount, total)
	}
	var lastHash string
	for i, rp := range p.Receipts {
		if !linkmeter.IsAuditHash(rp.Hash) {
			return 0, fmt.Errorf("pair provenance %q/%s receipt hash %q is not 64 lowercase hex", p.LinkID, p.Direction, rp.Hash)
		}
		if i > 0 && lastHash >= rp.Hash {
			return 0, fmt.Errorf("pair provenance %q/%s receipt hashes are not strictly sorted/unique", p.LinkID, p.Direction)
		}
		lastHash = rp.Hash
		switch rp.TimeSource {
		case coverage.TimeSourceReceiptCreatedAt:
			if rp.SubmittedAt != "" {
				return 0, fmt.Errorf("pair provenance %q/%s receipt %s has submitted_at with receipt_created_at source", p.LinkID, p.Direction, rp.Hash)
			}
		case coverage.TimeSourceCollectorReceivedAt:
			if rp.SubmittedAt == "" {
				return 0, fmt.Errorf("pair provenance %q/%s receipt %s has collector_received_at source without submitted_at", p.LinkID, p.Direction, rp.Hash)
			}
			at, err := time.Parse(time.RFC3339Nano, rp.SubmittedAt)
			if err != nil || at.IsZero() {
				return 0, fmt.Errorf("pair provenance %q/%s receipt %s has invalid submitted_at %q", p.LinkID, p.Direction, rp.Hash, rp.SubmittedAt)
			}
		default:
			return 0, fmt.Errorf("pair provenance %q/%s receipt %s has invalid time_source %q", p.LinkID, p.Direction, rp.Hash, rp.TimeSource)
		}
	}
	return total, nil
}

func validatePairSelection(cell coverage.Cell, role, node string, pair coverage.PairProvenance) error {
	if pair.LinkID != cell.LinkID || pair.Direction != cell.Direction {
		return fmt.Errorf("nodesettle: coverage provenance pair %q/%s does not match cell %q/%s", pair.LinkID, pair.Direction, cell.LinkID, cell.Direction)
	}
	if pair.ExpectedCount != cell.ExpectedCount {
		return fmt.Errorf("nodesettle: coverage provenance expected_count=%d != cell expected_count=%d for %s/%s", pair.ExpectedCount, cell.ExpectedCount, cell.LinkID, cell.Direction)
	}
	switch role {
	case RoleSender:
		if node != pair.SenderNodeID || cell.NodeID != pair.SenderNodeID || cell.NodePub != pair.SenderPub {
			return fmt.Errorf("nodesettle: cell node=%s/%s role=sender does not match provenance sender=%s/%s", cell.NodeID, cell.NodePub, pair.SenderNodeID, pair.SenderPub)
		}
	case RoleReceiver:
		if node != pair.ReceiverNodeID || cell.NodeID != pair.ReceiverNodeID || cell.NodePub != pair.ReceiverPub {
			return fmt.Errorf("nodesettle: cell node=%s/%s role=receiver does not match provenance receiver=%s/%s", cell.NodeID, cell.NodePub, pair.ReceiverNodeID, pair.ReceiverPub)
		}
	default:
		return fmt.Errorf("nodesettle: invalid role %q", role)
	}
	if len(pair.Receipts) == 0 {
		return fmt.Errorf("nodesettle: coverage provenance for %q/%s has no receipts", pair.LinkID, pair.Direction)
	}
	return nil
}

func provenanceReceiptTime(r linkmeter.BatchReceipt, rp coverage.ReceiptProvenance) (time.Time, error) {
	switch rp.TimeSource {
	case coverage.TimeSourceReceiptCreatedAt:
		if rp.SubmittedAt != "" {
			return time.Time{}, fmt.Errorf("receipt %s has submitted_at with receipt_created_at source", rp.Hash)
		}
		at := r.CreatedAtTime()
		if at.IsZero() {
			return time.Time{}, fmt.Errorf("receipt %s has no usable signed created_at", rp.Hash)
		}
		return at.UTC(), nil
	case coverage.TimeSourceCollectorReceivedAt:
		if rp.SubmittedAt == "" {
			return time.Time{}, fmt.Errorf("receipt %s has collector_received_at source without submitted_at", rp.Hash)
		}
		at, err := time.Parse(time.RFC3339Nano, rp.SubmittedAt)
		if err != nil || at.IsZero() {
			return time.Time{}, fmt.Errorf("receipt %s has invalid submitted_at %q", rp.Hash, rp.SubmittedAt)
		}
		return at.UTC(), nil
	default:
		return time.Time{}, fmt.Errorf("receipt %s has invalid time_source %q", rp.Hash, rp.TimeSource)
	}
}

func inExpectedRanges(ranges []coverage.SeqRange, seq uint64) bool {
	i := sort.Search(len(ranges), func(i int) bool { return ranges[i].Last >= seq })
	return i < len(ranges) && ranges[i].First <= seq
}

type ledgerBatchKey struct {
	session   string
	flowID    string
	epoch     int64
	linkID    string
	direction string
	batchID   uint64
}

// scanProvenanceReceipts consumes exactly the receipt hashes listed in one
// pair's provenance. Every listed hash must occur exactly once in the input
// receipts; its signed receipt is revalidated and its endpoints, accepted
// sequence bitmap, time source/deadline and batch conflicts are checked again.
// Unlisted receipts never contribute bytes/frames.
func scanProvenanceReceipts(in BuildInput, cov coverage.Report, pair coverage.PairProvenance, deadline time.Time) (Link, uint64, uint64, error) {
	provByHash := make(map[string]coverage.ReceiptProvenance, len(pair.Receipts))
	for _, rp := range pair.Receipts {
		if _, exists := provByHash[rp.Hash]; exists {
			return Link{}, 0, 0, fmt.Errorf("nodesettle: provenance repeats receipt %s", rp.Hash)
		}
		provByHash[rp.Hash] = rp
	}

	type submissionInfo struct {
		count       int
		submittedAt time.Time
	}
	subByHash := make(map[string]submissionInfo)
	for _, sub := range in.Submissions {
		h, err := linkmeter.ReceiptHash(sub.Receipt)
		if err != nil {
			return Link{}, 0, 0, fmt.Errorf("nodesettle: hash submission receipt: %w", err)
		}
		if _, wanted := provByHash[h]; !wanted {
			continue
		}
		info := subByHash[h]
		info.count++
		if info.count == 1 {
			if !sub.SubmittedAt.IsZero() {
				info.submittedAt = sub.SubmittedAt.UTC()
			}
		}
		subByHash[h] = info
	}

	counts := make(map[string]int, len(provByHash))
	hits := make(map[string]linkmeter.BatchReceipt, len(provByHash))
	batchHashes := make(map[ledgerBatchKey]map[string]bool)
	for _, raw := range in.Receipts {
		r := raw
		h, err := linkmeter.ReceiptHash(r)
		if err != nil {
			continue
		}
		if _, wanted := provByHash[h]; wanted {
			counts[h]++
			hits[h] = r
		}
		if err := r.Validate(); err != nil {
			continue
		}
		if err := linkmeter.VerifyBatchBoth(r); err != nil {
			continue
		}
		bk := ledgerBatchKey{
			session: r.Session, flowID: r.FlowID, epoch: r.Epoch,
			linkID: r.LinkID, direction: linkmeter.DirectionName(r.Direction), batchID: r.BatchID,
		}
		if batchHashes[bk] == nil {
			batchHashes[bk] = map[string]bool{}
		}
		batchHashes[bk][h] = true
	}

	hashes := make([]string, 0, len(pair.Receipts))
	seenSeq := make(map[uint64]string)
	seenBatch := make(map[uint64]string)
	var acceptedBytes, acceptedFrames uint64
	for _, rp := range pair.Receipts {
		count := counts[rp.Hash]
		if count == 0 {
			return Link{}, 0, 0, fmt.Errorf("nodesettle: coverage provenance receipt %s is missing from the input ledger", rp.Hash)
		}
		if count != 1 {
			return Link{}, 0, 0, fmt.Errorf("nodesettle: coverage provenance receipt %s appears %d times in the input ledger, want exactly once", rp.Hash, count)
		}
		r := hits[rp.Hash]
		if err := r.Validate(); err != nil {
			return Link{}, 0, 0, fmt.Errorf("nodesettle: provenance receipt %s invalid: %w", rp.Hash, err)
		}
		if err := linkmeter.VerifyBatchBoth(r); err != nil {
			return Link{}, 0, 0, fmt.Errorf("nodesettle: provenance receipt %s signatures: %w", rp.Hash, err)
		}
		if r.Session != cov.Session || r.FlowID != cov.FlowID || r.Epoch != cov.Epoch {
			return Link{}, 0, 0, fmt.Errorf("nodesettle: provenance receipt %s session/flow/epoch does not match coverage", rp.Hash)
		}
		if r.LinkID != pair.LinkID || linkmeter.DirectionName(r.Direction) != pair.Direction {
			return Link{}, 0, 0, fmt.Errorf("nodesettle: provenance receipt %s link/direction %s/%s does not match pair %s/%s", rp.Hash, r.LinkID, linkmeter.DirectionName(r.Direction), pair.LinkID, pair.Direction)
		}
		senderHex := hex.EncodeToString(r.Sender)
		receiverHex := hex.EncodeToString(r.Receiver)
		if senderHex != pair.SenderPub || receiverHex != pair.ReceiverPub {
			return Link{}, 0, 0, fmt.Errorf("nodesettle: provenance receipt %s endpoints %s/%s do not match expected %s/%s", rp.Hash, senderHex, receiverHex, pair.SenderPub, pair.ReceiverPub)
		}
		bk := ledgerBatchKey{
			session: r.Session, flowID: r.FlowID, epoch: r.Epoch,
			linkID: r.LinkID, direction: linkmeter.DirectionName(r.Direction), batchID: r.BatchID,
		}
		if hashesAtBatch := batchHashes[bk]; len(hashesAtBatch) != 1 || !hashesAtBatch[rp.Hash] {
			return Link{}, 0, 0, fmt.Errorf("nodesettle: batch_id %d on %s/%s has conflicting signed bodies", r.BatchID, r.LinkID, linkmeter.DirectionName(r.Direction))
		}
		if prev, ok := seenBatch[r.BatchID]; ok {
			return Link{}, 0, 0, fmt.Errorf("nodesettle: batch_id %d appears in receipts %s and %s", r.BatchID, prev, rp.Hash)
		}
		seenBatch[r.BatchID] = rp.Hash

		at, err := provenanceReceiptTime(r, rp)
		if err != nil {
			return Link{}, 0, 0, fmt.Errorf("nodesettle: %w", err)
		}
		if deadline.IsZero() {
			return Link{}, 0, 0, fmt.Errorf("nodesettle: coverage report has no usable evidence deadline")
		}
		if at.After(deadline) {
			return Link{}, 0, 0, fmt.Errorf("nodesettle: provenance receipt %s effective time %s is after deadline+grace %s", rp.Hash, at.Format(time.RFC3339Nano), deadline.Format(time.RFC3339Nano))
		}
		if len(in.Submissions) > 0 {
			info, ok := subByHash[rp.Hash]
			if !ok || info.count != 1 {
				return Link{}, 0, 0, fmt.Errorf("nodesettle: provenance receipt %s is missing/duplicated in submission metadata", rp.Hash)
			}
			actualSource := coverage.TimeSourceReceiptCreatedAt
			if !info.submittedAt.IsZero() {
				actualSource = coverage.TimeSourceCollectorReceivedAt
			}
			if actualSource != rp.TimeSource {
				return Link{}, 0, 0, fmt.Errorf("nodesettle: provenance receipt %s time_source=%s does not match input metadata %s", rp.Hash, rp.TimeSource, actualSource)
			}
			if rp.TimeSource == coverage.TimeSourceCollectorReceivedAt && !info.submittedAt.Equal(at) {
				return Link{}, 0, 0, fmt.Errorf("nodesettle: provenance receipt %s submitted_at do not match collector received_at", rp.Hash)
			}
			if rp.TimeSource == coverage.TimeSourceReceiptCreatedAt && !info.submittedAt.IsZero() {
				return Link{}, 0, 0, fmt.Errorf("nodesettle: provenance receipt %s claims receipt_created_at but input metadata has SubmittedAt", rp.Hash)
			}
		}

		seqCount := 0
		if err := linkmeter.BitmapForeach(r.AcceptedBitmap, r.FirstSeq, func(seq uint64) error {
			if !inExpectedRanges(pair.ExpectedRanges, seq) {
				return fmt.Errorf("accepted sequence %d is outside the registered range", seq)
			}
			if other, ok := seenSeq[seq]; ok {
				return fmt.Errorf("sequence %d already covered by receipt %s", seq, other)
			}
			seenSeq[seq] = rp.Hash
			seqCount++
			return nil
		}); err != nil {
			return Link{}, 0, 0, fmt.Errorf("nodesettle: provenance receipt %s: %w", rp.Hash, err)
		}
		if uint64(seqCount) != r.AcceptedFrames || seqCount == 0 {
			return Link{}, 0, 0, fmt.Errorf("nodesettle: provenance receipt %s accepted frames mismatch", rp.Hash)
		}
		if acceptedBytes > ^uint64(0)-r.AcceptedBytes || acceptedFrames > ^uint64(0)-r.AcceptedFrames {
			return Link{}, 0, 0, fmt.Errorf("nodesettle: receipt totals overflow uint64")
		}
		acceptedBytes += r.AcceptedBytes
		acceptedFrames += r.AcceptedFrames
		hashes = append(hashes, rp.Hash)
	}
	if uint64(len(seenSeq)) != acceptedFrames {
		return Link{}, 0, 0, fmt.Errorf("nodesettle: receipt accepted frame count does not match unique sequencing")
	}
	if acceptedBytes == 0 || acceptedFrames == 0 {
		return Link{}, 0, 0, fmt.Errorf("nodesettle: provenance receipts have no accepted bytes/frames")
	}
	return Link{
		LinkID:         pair.LinkID,
		Sender:         pair.SenderPub,
		Receiver:       pair.ReceiverPub,
		AcceptedBytes:  acceptedBytes,
		AcceptedFrames: acceptedFrames,
		ReceiptHashes:  hashes,
	}, acceptedBytes, acceptedFrames, nil
}

func coverageBPS(valid, expected uint64) uint32 {
	if expected == 0 || valid == 0 {
		return 0
	}
	if valid > expected {
		valid = expected
	}
	return uint32(valid * 10000 / expected)
}
