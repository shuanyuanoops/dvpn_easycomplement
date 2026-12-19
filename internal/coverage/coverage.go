package coverage

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"time"

	"dvpn-sim/internal/evidence"
	"dvpn-sim/internal/linkmeter"
)

// Version is the coverage report schema version. Version 2 adds pair-level
// receipt provenance so NodeReport Build can bind its ledger inputs to exactly
// the receipts Coverage validated under the manifest mapping/ranges/deadline.
const Version = 2

// Per-receipt time sources recorded in provenance.
const (
	TimeSourceReceiptCreatedAt    = "receipt_created_at"
	TimeSourceCollectorReceivedAt = "collector_received_at"
)

// Cell, node and report statuses.
const (
	StatusComplete      = "EVIDENCE_COMPLETE"
	StatusPending       = "EVIDENCE_PENDING"
	StatusMissing       = "MISSING_EVIDENCE"
	StatusInvalid       = "INVALID_EVIDENCE"
	StatusInsufficient  = "INSUFFICIENT_COVERAGE"
	StatusIncomplete    = "AUDIT_INCOMPLETE"
	StatusNotApplicable = "NOT_APPLICABLE"
)

// VolumeBasis names how VerifiedServiceVolume was obtained.
const (
	VolumeBasisDownstream       = "downstream_receipt"
	VolumeBasisTerminalReceiver = "terminal_receiver_receipt"
	VolumeBasisNone             = "none"
)

// ScopeText is copied into every report so a reader cannot mistake a coverage
// number for a slashing verdict or a settlement amount.
const ScopeText = "advisory evidence-coverage measurement from Open/Final manifests and submitted batch receipts; not a slashing verdict, not a settlement amount, not proof of physical delivery"

// Limits are the honest boundaries of this measurement.
var Limits = []string{
	"low coverage is not proof of fraud and must not be used as a slashing verdict",
	"the denominator is the union of the supplied signed ranges; a caller that supplies only one party's registration keeps that party's ability to shrink its own denominator",
	"missing evidence can mean withholding, loss, or a protocol failure; this layer does not attribute a cause",
	"coverage measures submitted receipts, not whether a packet physically reached the destination",
	"coverage covers BatchReceipt evidence only; SessionEvent and manifest completeness are audited separately by audit-evidence",
	"verified service volume is a measurement of downstream-confirmed wire bytes, not a payment authorization",
}

// maxCoverageScan bounds the expected-sequence count per (link, direction) so a
// hostile registered range cannot make the auditor allocate or iterate without
// bound. It matches the evidence audit's own ceiling.
const MaxCoverageScan = uint64(1) << 20

const maxCoverageScan = MaxCoverageScan

// Provenance size limits. They are deliberately explicit: Coverage must fail
// closed rather than silently truncate or emit an unbounded report when a
// hostile manifest/ledger supplies many pairs, ranges or receipts.
const (
	MaxCoverageProvenancePairs    = 256
	MaxCoverageProvenanceRanges   = 65536
	MaxCoverageProvenanceReceipts = 65536
	MaxCoverageProvenanceBytes    = 8 << 20
)

// Policy controls the non-cryptographic parts of the measurement.
//
// The zero value means: full coverage is required (MinCoverageBPS 10000), no
// deadline grace, and a final manifest is not mandatory (an open manifest plus
// no ranges simply yields AUDIT_INCOMPLETE cells).
type Policy struct {
	// MinCoverageBPS is the policy floor for the aggregate
	// INSUFFICIENT_COVERAGE status. 0 means the default 10000.
	MinCoverageBPS uint32 `json:"min_coverage_bps"`
	// GraceSeconds extends EvidenceDeadline. A receipt submitted during the
	// grace period still counts as on time.
	GraceSeconds int64 `json:"grace_seconds"`
	// RequireFinal asks the measurement to note when no usable final manifest
	// was supplied. Ranges are only available from final manifests either way.
	RequireFinal bool `json:"require_final"`
}

// Normalized applies the documented zero-value default.
func (p Policy) Normalized() Policy {
	if p.MinCoverageBPS == 0 {
		p.MinCoverageBPS = 10000
	}
	return p
}

// Validate rejects impossible policy values.
func (p Policy) Validate() error {
	if p.MinCoverageBPS > 10000 {
		return fmt.Errorf("coverage: min_coverage_bps %d exceeds 10000", p.MinCoverageBPS)
	}
	if p.GraceSeconds < 0 {
		return fmt.Errorf("coverage: grace_seconds %d is negative", p.GraceSeconds)
	}
	return nil
}

// Submission is one receipt presented for measurement.
//
// SubmittedAt is the collector-side acceptance time when it is known (for
// example when loaded from an Evidence Collector Record.ReceivedAt). The
// lateness rule uses this time first; per-receipt provenance records that basis
// as collector_received_at and stores SubmittedAt. When SubmittedAt is zero
// (for example an offline raw JSONL ledger), Compute falls back to
// Receipt.CreatedAtTime() (the receiver's signed local creation time, Unix
// nanoseconds in v1) and provenance records receipt_created_at. Source is
// diagnostic metadata (a ledger path/record id) and never becomes part of a
// signed document.
type Submission struct {
	Receipt     linkmeter.BatchReceipt
	SubmittedAt time.Time
	Source      string
}

// Input is the complete, offline input set. Compute never reads the network or
// the filesystem.
type Input struct {
	// Open is the signed OpenManifest that defines expected nodes and links.
	Open evidence.Manifest
	// Finals are signed FinalManifests that register actual sequence ranges.
	// Ranges for the same (link, direction) across all manifests are unioned.
	Finals []evidence.Manifest
	// Receipts are the submitted batch receipts; forward and reverse are
	// distinguished by the receipt's own Direction field.
	Receipts []Submission
	// Policy controls grace and the aggregate coverage floor.
	Policy Policy
	// Now is the measurement time. Zero means time.Now.
	Now time.Time
	// Session and Epoch optionally filter/validate the input; zero values mean
	// no filter.
	Session string
	Epoch   int64
	// OpenProducerPub optionally pins the OpenManifest producer key. When nil,
	// the manifest is only checked against its own self-signature and the report
	// says so.
	OpenProducerPub ed25519.PublicKey
}

// Metrics is the shared coverage arithmetic for one cell, direction or report.
type Metrics struct {
	ExpectedCount int    `json:"expected_count"`
	ValidCount    int    `json:"valid_count"`
	MissingCount  int    `json:"missing_count"`
	InvalidCount  int    `json:"invalid_count"`
	PendingCount  int    `json:"pending_count"`
	LateCount     int    `json:"late_count"`
	CoverageBPS   uint32 `json:"coverage_bps"`
	Status        string `json:"status"`
}

// Cell is one (node, link, direction) measurement. A dual-signed receipt is
// evidence for both endpoints, so the same link appears once under the sender
// role and once under the receiver role. The arithmetic is identical for both;
// Role says whose obligation/observation the row describes.
type Cell struct {
	NodeID    string `json:"node_id"`
	NodePub   string `json:"node_pub"`
	Role      string `json:"role"`
	LinkID    string `json:"link_id"`
	Direction string `json:"direction"`
	Metrics
	Notes []string `json:"notes,omitempty"`
}

// SeqRange is one merged registered sequence interval in provenance.
type SeqRange struct {
	First uint64 `json:"first_seq"`
	Last  uint64 `json:"last_seq"`
}

// ReceiptProvenance binds one receipt that Coverage fully validated. Hash is
// linkmeter.ReceiptHash over the typed BatchReceipt. TimeSource is the exact
// time basis Coverage used for the deadline decision: receipt_created_at uses
// the signed Receipt.CreatedAtTime; collector_received_at uses SubmittedAt.
type ReceiptProvenance struct {
	Hash        string `json:"hash"`
	TimeSource  string `json:"time_source"`
	SubmittedAt string `json:"submitted_at,omitempty"`
}

// PairProvenance is the single canonical provenance for one directed
// (LinkID,Direction) pair. Both endpoint Cells (sender/receiver) refer to this
// same pair; the receipt set is stored once, not duplicated per Cell.
type PairProvenance struct {
	LinkID         string              `json:"link_id"`
	Direction      string              `json:"direction"`
	SenderNodeID   string              `json:"sender_node_id"`
	SenderPub      string              `json:"sender_pub"`
	ReceiverNodeID string              `json:"receiver_node_id"`
	ReceiverPub    string              `json:"receiver_pub"`
	ExpectedRanges []SeqRange          `json:"expected_ranges"`
	ExpectedCount  int                 `json:"expected_count"`
	Receipts       []ReceiptProvenance `json:"receipts"`
}

// DirectionCoverage is one node's aggregate for one direction.
type DirectionCoverage struct {
	Metrics
	SenderVerifiedBytes   uint64 `json:"sender_verified_bytes"`
	ReceiverVerifiedBytes uint64 `json:"receiver_verified_bytes"`
	VerifiedServiceVolume uint64 `json:"verified_service_volume"`
	VolumeBasis           string `json:"volume_basis"`
}

// NodeCoverage is one expected node's per-direction aggregate view. It sums
// cells across all incident links and roles in that direction (with
// VerifiedServiceVolume preferring sender bytes when present); it is a
// summary only and must not be used as the per-Link/per-Grant settlement
// input. Settlement scoping uses the individual Cell for (Node, Link,
// Direction, Role).
type NodeCoverage struct {
	NodeID  string            `json:"node_id"`
	NodePub string            `json:"node_pub"`
	Role    string            `json:"role"`
	Forward DirectionCoverage `json:"forward"`
	Reverse DirectionCoverage `json:"reverse"`
}

// Report is the deterministic output document.
type Report struct {
	Version              int              `json:"version"`
	Session              string           `json:"session"`
	FlowID               string           `json:"flow_id,omitempty"`
	Epoch                int64            `json:"epoch"`
	Deadline             string           `json:"deadline,omitempty"`
	PastDeadline         bool             `json:"past_deadline"`
	GraceSeconds         int64            `json:"grace_seconds"`
	Now                  string           `json:"now"`
	MinCoverageBPS       uint32           `json:"min_coverage_bps"`
	Status               string           `json:"status"`
	ManifestTrust        string           `json:"manifest_trust"`
	OpenManifestID       string           `json:"open_manifest_id,omitempty"`
	OpenManifestHash     string           `json:"open_manifest_hash,omitempty"`
	FinalManifestHashes  []string         `json:"final_manifest_hashes,omitempty"`
	RegisteredRangeCount int              `json:"registered_range_count"`
	Overall              Metrics          `json:"overall"`
	Cells                []Cell           `json:"cells"`
	Nodes                []NodeCoverage   `json:"nodes"`
	Provenance           []PairProvenance `json:"provenance,omitempty"`
	UnattributedReceipts int              `json:"unattributed_receipts"`
	FilteredReceipts     int              `json:"filtered_receipts"`
	DuplicateReceipts    int              `json:"duplicate_receipts"`
	ConflictingReceipts  int              `json:"conflicting_receipts"`
	TimeSource           string           `json:"time_source"`
	Notes                []string         `json:"notes,omitempty"`
	Scope                string           `json:"scope"`
	Limits               []string         `json:"limits"`
}

type interval struct {
	first uint64
	last  uint64
}

type pairState struct {
	mapping     evidence.LinkMapping
	senderKey   ed25519.PublicKey
	receiverKey ed25519.PublicKey
	intervals   []interval
	expected    int

	// covered maps one accepted sequence to the body hash of the receipt that
	// owns it, so duplicate/overlapping submissions cannot inflate coverage.
	covered    map[uint64]string
	seenBatch  map[uint64]string
	receipts   []ReceiptProvenance
	validBytes uint64
	invalid    int
	late       int
	notes      []string

	// incomplete is non-empty when this pair cannot be measured at all.
	incomplete string

	missing  int
	pending  int
	coverage uint32
	status   string
}

func (p *pairState) addNote(s string) {
	const maxNotes = 8
	if len(p.notes) >= maxNotes {
		return
	}
	for _, existing := range p.notes {
		if existing == s {
			return
		}
	}
	p.notes = append(p.notes, s)
}

func (p *pairState) addInvalid(s string) {
	p.invalid++
	p.addNote(s)
}

type dirAgg struct {
	expected int
	valid    int
	missing  int
	invalid  int
	pending  int
	late     int

	hasSender     bool
	hasReceiver   bool
	hasCell       bool
	anyIncomplete bool
	anyPending    bool
	anyMissing    bool

	senderBytes   uint64
	receiverBytes uint64
}

// Compute runs the deterministic measurement.
func Compute(in Input) (rep Report) {
	defer func() {
		if rep.Overall.Status == "" {
			rep.Overall.Status = rep.Status
		}
	}()

	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	pol := in.Policy.Normalized()

	rep = Report{
		Version:        Version,
		Session:        in.Session,
		Epoch:          in.Epoch,
		Now:            evidence.FormatTime(now),
		GraceSeconds:   pol.GraceSeconds,
		MinCoverageBPS: pol.MinCoverageBPS,
		Status:         StatusIncomplete,
		ManifestTrust:  "self-signed-unpinned",
		TimeSource:     timeSource(in.Receipts),
		Scope:          ScopeText,
		Limits:         append([]string(nil), Limits...),
		Cells:          []Cell{},
		Nodes:          []NodeCoverage{},
		Provenance:     []PairProvenance{},
	}

	// ---- policy ----
	if err := pol.Validate(); err != nil {
		rep.Notes = append(rep.Notes, err.Error())
		return rep
	}

	// ---- open manifest ----
	m := in.Open
	if in.Session != "" && m.SessionID != in.Session {
		rep.Notes = append(rep.Notes, fmt.Sprintf("open manifest session %q does not match filter %q", m.SessionID, in.Session))
		return rep
	}
	if in.Epoch > 0 && m.Epoch != in.Epoch {
		rep.Notes = append(rep.Notes, fmt.Sprintf("open manifest epoch %d does not match filter %d", m.Epoch, in.Epoch))
		return rep
	}
	if m.Final {
		rep.Notes = append(rep.Notes, "the open manifest is a final manifest; expected evidence cannot be derived")
		return rep
	}
	if err := m.Validate(); err != nil {
		rep.Notes = append(rep.Notes, "open manifest is invalid: "+err.Error())
		return rep
	}
	anchor := m.ProducerPub
	if len(in.OpenProducerPub) > 0 {
		if !bytes.Equal(m.ProducerPub, in.OpenProducerPub) {
			rep.Notes = append(rep.Notes, "open manifest producer does not match the pinned producer key")
			return rep
		}
		anchor = in.OpenProducerPub
		rep.ManifestTrust = "pinned"
	}
	if err := m.Verify(anchor); err != nil {
		rep.Notes = append(rep.Notes, "open manifest signature/hash does not verify: "+err.Error())
		return rep
	}
	deadline, err := m.Deadline()
	if err != nil {
		rep.Notes = append(rep.Notes, "open manifest evidence_deadline is invalid: "+err.Error())
		return rep
	}
	effectiveDeadline := deadline.Add(time.Duration(pol.GraceSeconds) * time.Second)

	rep.Session = m.SessionID
	rep.FlowID = m.FlowID
	rep.Epoch = m.Epoch
	rep.OpenManifestID = m.ManifestID
	rep.OpenManifestHash = m.ManifestHash
	rep.Deadline = m.EvidenceDeadline
	rep.PastDeadline = now.After(effectiveDeadline)

	// ---- expected pairs ----
	pairs := buildPairs(m)
	if len(pairs) == 0 {
		rep.Notes = append(rep.Notes, "open manifest declares no sender/receiver pairs")
		return rep
	}
	if len(pairs) > MaxCoverageProvenancePairs {
		failProvenanceLimit(&rep, fmt.Sprintf("manifest declares %d link/direction pairs, exceeding provenance limit %d", len(pairs), MaxCoverageProvenancePairs))
		return rep
	}
	pairIndex := make(map[string]*pairState, len(pairs))
	mappedLinks := make(map[string]bool, len(pairs))
	mappedDirs := make(map[string]bool, len(pairs))
	for _, ps := range pairs {
		pairIndex[pairKey(ps.mapping.LinkID, ps.mapping.Direction)] = ps
		mappedLinks[ps.mapping.LinkID] = true
		mappedDirs[ps.mapping.Direction] = true
	}
	// The explicit mapping is authoritative, but an expectation it does not
	// cover cannot be measured. Report that as AUDIT_INCOMPLETE rather than
	// silently dropping the link/direction.
	mappingIncomplete := false
	for _, link := range m.ExpectedLinks {
		if !mappedLinks[link] {
			mappingIncomplete = true
			rep.Notes = append(rep.Notes, fmt.Sprintf("expected link %s has no sender/receiver mapping", link))
		}
	}
	for _, dir := range m.ExpectedDirections {
		if !mappedDirs[dir] {
			mappingIncomplete = true
			rep.Notes = append(rep.Notes, fmt.Sprintf("expected direction %s has no sender/receiver mapping", dir))
		}
	}

	// ---- final manifests and range union ----
	acceptedFinals := 0
	inputIncomplete := false
	for _, f := range in.Finals {
		if err := validateFinal(m, f); err != nil {
			inputIncomplete = true
			rep.Notes = append(rep.Notes, "final manifest ignored: "+err.Error())
			continue
		}
		acceptedFinals++
		rep.FinalManifestHashes = append(rep.FinalManifestHashes, f.ManifestHash)
		for _, r := range f.ActualRanges {
			ps := pairIndex[pairKey(r.LinkID, r.Direction)]
			if ps == nil {
				rep.Notes = append(rep.Notes, fmt.Sprintf("final manifest registers an unexpected range %s/%s", r.LinkID, r.Direction))
				continue
			}
			ps.intervals = append(ps.intervals, interval{first: r.FirstSeq, last: r.LastSeq})
			rep.RegisteredRangeCount++
		}
	}
	if acceptedFinals == 0 {
		note := "no usable final manifest: expected evidence counts are unknown"
		if pol.RequireFinal {
			note = "a final manifest is required but none is usable"
		}
		rep.Notes = append(rep.Notes, note)
	}
	sort.Strings(rep.FinalManifestHashes)

	// The denominator is the UNION of every accepted FinalManifest range for the
	// same (link, direction). Using only one party's registration would let that
	// party shrink its own registered range after the fact and raise its own
	// coverage; merging both (or all) registrations removes that incentive as
	// long as the caller supplies both parties' manifests.
	totalProvenanceRanges := 0
	for _, ps := range pairs {
		if ps.incomplete != "" {
			continue
		}
		if len(ps.intervals) == 0 {
			ps.incomplete = "no registered range for this link/direction"
			continue
		}
		merged, total, err := mergeIntervals(ps.intervals)
		if err != nil {
			ps.incomplete = err.Error()
			ps.intervals = nil
			ps.expected = 0
			continue
		}
		ps.intervals = merged
		ps.expected = total
		totalProvenanceRanges += len(merged)
		if totalProvenanceRanges > MaxCoverageProvenanceRanges {
			failProvenanceLimit(&rep, fmt.Sprintf("merged registered ranges exceed provenance limit %d", MaxCoverageProvenanceRanges))
			return rep
		}
	}

	// ---- receipts ----
	// A receipt is counted only if it is structurally valid, both signatures
	// verify, it binds to the manifest's session/flow/epoch/link/direction and
	// sender/receiver keys, it does not reuse a batch id or a sequence, it was
	// submitted inside deadline+grace, and every accepted sequence is inside the
	// union of registered ranges. Anything else is invalid or unattributed.
	subs := append([]Submission(nil), in.Receipts...)
	// Session/epoch scoping is a filter, not an accusation: a ledger may hold
	// receipts from earlier sessions/epochs, and those must be ignored rather
	// than counted as invalid for the audited session.
	kept := subs[:0]
	for _, s := range subs {
		if s.Receipt.Session != "" && s.Receipt.Session != m.SessionID {
			rep.FilteredReceipts++
			continue
		}
		if s.Receipt.Epoch > 0 && s.Receipt.Epoch != m.Epoch {
			rep.FilteredReceipts++
			continue
		}
		kept = append(kept, s)
	}
	subs = kept
	rep.TimeSource = timeSource(subs)
	sortSubmissions(subs)
	// A batch ID must name exactly one signed body. Detect every conflicting ID
	// up front so the result cannot depend on which conflicting body happens to
	// sort first: all bodies of a conflicted ID are excluded from coverage.
	conflicts := conflictingBatches(subs, pairIndex, m.SessionID, m.FlowID, m.Epoch)
	rep.ConflictingReceipts = len(conflicts)
	totalProvenanceReceipts := 0
	for _, sub := range subs {
		r := sub.Receipt
		dirName := linkmeter.DirectionName(r.Direction)
		ps := pairIndex[pairKey(r.LinkID, dirName)]

		if err := r.Validate(); err != nil {
			if ps != nil {
				ps.addInvalid("invalid receipt: " + err.Error())
			} else {
				rep.UnattributedReceipts++
			}
			continue
		}
		if err := linkmeter.VerifyBatchBoth(r); err != nil {
			if ps != nil {
				ps.addInvalid("receipt signature: " + err.Error())
			} else {
				rep.UnattributedReceipts++
			}
			continue
		}
		if ps == nil {
			// Evidence the manifest never asked for is ignored, not counted as
			// an invalid submission for an expected cell.
			rep.UnattributedReceipts++
			continue
		}
		if ps.incomplete != "" {
			ps.addNote("receipt not assessed: " + ps.incomplete)
			continue
		}
		if r.Session != m.SessionID || r.FlowID != m.FlowID || r.Epoch != m.Epoch {
			ps.addInvalid("binding: session/flow/epoch does not match the open manifest")
			continue
		}
		if !bytes.Equal(r.Sender, ps.senderKey) {
			ps.addInvalid("binding: sender does not match sender_receiver_mapping")
			continue
		}
		if !bytes.Equal(r.Receiver, ps.receiverKey) {
			ps.addInvalid("binding: receiver does not match sender_receiver_mapping")
			continue
		}
		at := submissionTime(sub)
		if at.IsZero() {
			ps.addInvalid("receipt has no usable submission time")
			continue
		}
		if at.After(effectiveDeadline) {
			ps.invalid++
			ps.late++
			ps.addNote("submitted after the evidence deadline")
			continue
		}
		var seqs []uint64
		if err := linkmeter.BitmapForeach(r.AcceptedBitmap, r.FirstSeq, func(seq uint64) error {
			if !inIntervals(ps.intervals, seq) {
				return fmt.Errorf("accepted sequence %d is outside the registered range", seq)
			}
			seqs = append(seqs, seq)
			return nil
		}); err != nil {
			ps.addInvalid(err.Error())
			continue
		}
		if len(seqs) == 0 {
			ps.addInvalid("receipt covers no registered sequence")
			continue
		}
		h := receiptBodyHash(r)
		if h == "" {
			ps.addInvalid("receipt canonical hash unavailable")
			continue
		}
		if conflicts[batchKey{pair: pairKey(r.LinkID, dirName), id: r.BatchID}] {
			ps.addInvalid("batch_id is reused by different signed bodies; every copy is excluded")
			continue
		}
		if _, ok := ps.seenBatch[r.BatchID]; ok {
			// Conflicts were removed in the pre-pass, so a repeated batch id here
			// is the same document submitted twice.
			rep.DuplicateReceipts++
			continue
		}
		overlap := false
		for _, seq := range seqs {
			if _, ok := ps.covered[seq]; ok {
				overlap = true
				break
			}
		}
		if overlap {
			ps.addInvalid("sequence already covered by a different batch")
			continue
		}
		if totalProvenanceReceipts >= MaxCoverageProvenanceReceipts {
			failProvenanceLimit(&rep, fmt.Sprintf("valid receipts exceed provenance limit %d", MaxCoverageProvenanceReceipts))
			return rep
		}
		timeSource := TimeSourceReceiptCreatedAt
		submittedAt := ""
		if !sub.SubmittedAt.IsZero() {
			timeSource = TimeSourceCollectorReceivedAt
			submittedAt = sub.SubmittedAt.UTC().Format(time.RFC3339Nano)
		}
		ps.seenBatch[r.BatchID] = h
		for _, seq := range seqs {
			ps.covered[seq] = h
		}
		ps.receipts = append(ps.receipts, ReceiptProvenance{
			Hash: h, TimeSource: timeSource, SubmittedAt: submittedAt,
		})
		totalProvenanceReceipts++
		ps.validBytes += r.AcceptedBytes
	}

	// ---- per-pair metrics and cells ----
	past := rep.PastDeadline
	cells := make([]Cell, 0, len(pairs)*2)
	for _, ps := range pairs {
		ps.finalize(past, pol)
		for _, role := range []string{"sender", "receiver"} {
			nodeID, nodePub := ps.endpoint(role)
			cells = append(cells, Cell{
				NodeID:    nodeID,
				NodePub:   nodePub,
				Role:      role,
				LinkID:    ps.mapping.LinkID,
				Direction: ps.mapping.Direction,
				Metrics: Metrics{
					ExpectedCount: ps.expected,
					ValidCount:    len(ps.covered),
					MissingCount:  ps.missing,
					InvalidCount:  ps.invalid,
					PendingCount:  ps.pending,
					LateCount:     ps.late,
					CoverageBPS:   ps.coverage,
					Status:        ps.status,
				},
				Notes: append([]string(nil), ps.notes...),
			})
		}
	}
	sort.SliceStable(cells, func(i, j int) bool {
		if cells[i].NodeID != cells[j].NodeID {
			return cells[i].NodeID < cells[j].NodeID
		}
		if cells[i].Direction != cells[j].Direction {
			return cells[i].Direction < cells[j].Direction
		}
		if cells[i].LinkID != cells[j].LinkID {
			return cells[i].LinkID < cells[j].LinkID
		}
		return cells[i].Role < cells[j].Role
	})
	rep.Cells = cells

	// ---- per-node aggregates ----
	rep.Nodes = buildNodes(m, pairs, past, pol)

	// ---- overall ----
	anyCellIncomplete := inputIncomplete || mappingIncomplete
	var anyPending, anyMissing bool
	overall := Metrics{}
	for _, ps := range pairs {
		if ps.incomplete != "" {
			anyCellIncomplete = true
		}
		overall.ExpectedCount += ps.expected
		overall.ValidCount += len(ps.covered)
		overall.MissingCount += ps.missing
		overall.InvalidCount += ps.invalid
		overall.PendingCount += ps.pending
		overall.LateCount += ps.late
		if ps.status == StatusPending {
			anyPending = true
		}
		if ps.status == StatusMissing {
			anyMissing = true
		}
	}
	overall.CoverageBPS = coverageBPS(overall.ValidCount, overall.ExpectedCount)
	overall.Status = aggregateStatus(overall, past, pol, anyCellIncomplete, anyPending, anyMissing)
	rep.Overall = overall
	rep.Status = overall.Status

	// ---- pair-level provenance ----
	prov := make([]PairProvenance, 0, len(pairs))
	for _, ps := range pairs {
		// Provenance is emitted only for measurable pairs: incomplete pairs
		// (unresolved endpoint mapping, self-link, missing/unmergeable ranges)
		// never emit unmerged/partial intervals or empty endpoint identities.
		// Their Cells keep StatusIncomplete and Builder fails closed if such a
		// link is actually selected; unrelated incomplete links must not block a
		// complete Grant.Link.
		if ps.incomplete != "" {
			continue
		}
		senderID, senderPub := ps.endpoint("sender")
		receiverID, receiverPub := ps.endpoint("receiver")
		if senderID == "" || senderPub == "" || receiverID == "" || receiverPub == "" || senderPub == receiverPub {
			continue
		}
		if len(ps.intervals) == 0 || ps.expected <= 0 {
			continue
		}
		ranges := make([]SeqRange, 0, len(ps.intervals))
		var rangeTotal uint64
		for _, iv := range ps.intervals {
			if iv.last < iv.first {
				continue
			}
			n := iv.last - iv.first + 1
			if rangeTotal > MaxCoverageScan-n {
				rangeTotal = MaxCoverageScan + 1
				break
			}
			rangeTotal += n
			ranges = append(ranges, SeqRange{First: iv.first, Last: iv.last})
		}
		if uint64(ps.expected) != rangeTotal || len(ranges) == 0 {
			continue
		}
		receipts := make([]ReceiptProvenance, len(ps.receipts))
		copy(receipts, ps.receipts)
		sort.SliceStable(receipts, func(i, j int) bool {
			if receipts[i].Hash != receipts[j].Hash {
				return receipts[i].Hash < receipts[j].Hash
			}
			if receipts[i].TimeSource != receipts[j].TimeSource {
				return receipts[i].TimeSource < receipts[j].TimeSource
			}
			return receipts[i].SubmittedAt < receipts[j].SubmittedAt
		})
		prov = append(prov, PairProvenance{
			LinkID:         ps.mapping.LinkID,
			Direction:      ps.mapping.Direction,
			SenderNodeID:   senderID,
			SenderPub:      senderPub,
			ReceiverNodeID: receiverID,
			ReceiverPub:    receiverPub,
			ExpectedRanges: ranges,
			ExpectedCount:  ps.expected,
			Receipts:       receipts,
		})
	}
	sort.SliceStable(prov, func(i, j int) bool {
		if prov[i].LinkID != prov[j].LinkID {
			return prov[i].LinkID < prov[j].LinkID
		}
		return prov[i].Direction < prov[j].Direction
	})
	if err := ValidateProvenanceLimits(prov); err != nil {
		failProvenanceLimit(&rep, err.Error())
		return rep
	}
	rep.Provenance = prov
	return rep
}

// failProvenanceLimit makes every report-level and cell/node status reflect
// that provenance could not be produced within limits. It is used for all
// provenance-cap failures so no previously computed COMPLETE Cell/Node status
// remains visible as settlement-eligible in the report. Builder also rejects
// because Provenance is nil / missing.
func failProvenanceLimit(rep *Report, note string) {
	rep.Status = StatusIncomplete
	rep.Overall.Status = StatusIncomplete
	rep.Notes = append(rep.Notes, note)
	rep.Provenance = nil
	for i := range rep.Cells {
		rep.Cells[i].Status = StatusIncomplete
	}
	for i := range rep.Nodes {
		rep.Nodes[i].Forward.Status = StatusIncomplete
		rep.Nodes[i].Reverse.Status = StatusIncomplete
	}
}

// ValidateProvenanceLimits enforces the explicit pair/range/receipt/report-size
// bounds. A caller must fail closed on error rather than truncating provenance.
func ValidateProvenanceLimits(prov []PairProvenance) error {
	if len(prov) > MaxCoverageProvenancePairs {
		return fmt.Errorf("coverage: provenance has %d pairs, maximum %d", len(prov), MaxCoverageProvenancePairs)
	}
	ranges, receipts := 0, 0
	for _, p := range prov {
		ranges += len(p.ExpectedRanges)
		receipts += len(p.Receipts)
	}
	if ranges > MaxCoverageProvenanceRanges {
		return fmt.Errorf("coverage: provenance has %d ranges, maximum %d", ranges, MaxCoverageProvenanceRanges)
	}
	if receipts > MaxCoverageProvenanceReceipts {
		return fmt.Errorf("coverage: provenance has %d receipts, maximum %d", receipts, MaxCoverageProvenanceReceipts)
	}
	b, err := json.Marshal(prov)
	if err != nil {
		return fmt.Errorf("coverage: encode provenance: %w", err)
	}
	if len(b) > MaxCoverageProvenanceBytes {
		return fmt.Errorf("coverage: provenance size %d bytes exceeds maximum %d", len(b), MaxCoverageProvenanceBytes)
	}
	return nil
}

// finalize computes the per-pair metrics. It is only meaningful after receipts
// have been attributed.
func (p *pairState) finalize(past bool, pol Policy) {
	valid := len(p.covered)
	p.pending = p.expected - valid
	if p.pending < 0 {
		p.pending = 0
	}
	p.missing = 0
	if past {
		p.missing = p.pending
	}
	p.coverage = coverageBPS(valid, p.expected)

	switch {
	case p.incomplete != "":
		p.status = StatusIncomplete
	case p.invalid > 0:
		p.status = StatusInvalid
	case !past && valid < p.expected:
		p.status = StatusPending
	case past && valid < p.expected:
		p.status = StatusMissing
	default:
		p.status = StatusComplete
	}
}

func (p *pairState) endpoint(role string) (nodeID, nodePub string) {
	if role == "sender" {
		if len(p.senderKey) > 0 {
			nodePub = evidence.EncodeKey(p.senderKey)
		}
		return p.mapping.SenderNodeID, nodePub
	}
	if len(p.receiverKey) > 0 {
		nodePub = evidence.EncodeKey(p.receiverKey)
	}
	return p.mapping.ReceiverNodeID, nodePub
}

func buildPairs(m evidence.Manifest) []*pairState {
	pairs := m.ExpectedPairs()
	out := make([]*pairState, 0, len(pairs))
	for _, mp := range pairs {
		ps := &pairState{
			mapping:   mp,
			covered:   map[uint64]string{},
			seenBatch: map[uint64]string{},
		}
		senderKey, ok := m.NodeKey(mp.SenderNodeID)
		if !ok {
			ps.incomplete = fmt.Sprintf("manifest sender %q does not resolve to a key", mp.SenderNodeID)
		} else {
			ps.senderKey = senderKey
		}
		receiverKey, ok := m.NodeKey(mp.ReceiverNodeID)
		if !ok {
			if ps.incomplete == "" {
				ps.incomplete = fmt.Sprintf("manifest receiver %q does not resolve to a key", mp.ReceiverNodeID)
			}
		} else {
			ps.receiverKey = receiverKey
		}
		// A link must connect two endpoints. A self-link would otherwise be
		// counted twice in the node aggregate (once as sender, once as receiver).
		if ps.incomplete == "" && mp.SenderNodeID == mp.ReceiverNodeID {
			ps.incomplete = "manifest link maps a node to itself"
		}
		out = append(out, ps)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].mapping.LinkID != out[j].mapping.LinkID {
			return out[i].mapping.LinkID < out[j].mapping.LinkID
		}
		return out[i].mapping.Direction < out[j].mapping.Direction
	})
	return out
}

func buildNodes(m evidence.Manifest, pairs []*pairState, past bool, pol Policy) []NodeCoverage {
	type nodeState struct {
		id   string
		pub  string
		role string
		fwd  dirAgg
		rev  dirAgg
	}
	states := map[string]*nodeState{}
	order := make([]string, 0, len(m.ExpectedNodes))
	for _, n := range m.ExpectedNodes {
		if _, ok := states[n.NodeID]; ok {
			continue
		}
		pub := n.Pub
		if key, err := n.NodeKey(); err == nil {
			pub = evidence.EncodeKey(key)
		}
		states[n.NodeID] = &nodeState{id: n.NodeID, pub: pub, role: n.Role}
		order = append(order, n.NodeID)
	}
	sort.Strings(order)

	for _, ps := range pairs {
		add := func(nodeID, role string) {
			st := states[nodeID]
			if st == nil {
				return
			}
			agg := &st.fwd
			if ps.mapping.Direction == evidence.DirectionReverse {
				agg = &st.rev
			}
			agg.hasCell = true
			agg.expected += ps.expected
			agg.valid += len(ps.covered)
			agg.missing += ps.missing
			agg.invalid += ps.invalid
			agg.pending += ps.pending
			agg.late += ps.late
			if ps.status == StatusPending {
				agg.anyPending = true
			}
			if ps.status == StatusMissing {
				agg.anyMissing = true
			}
			if ps.incomplete != "" || ps.status == StatusIncomplete {
				agg.anyIncomplete = true
			}
			if role == "sender" {
				agg.hasSender = true
				agg.senderBytes += ps.validBytes
			} else {
				agg.hasReceiver = true
				agg.receiverBytes += ps.validBytes
			}
		}
		add(ps.mapping.SenderNodeID, "sender")
		add(ps.mapping.ReceiverNodeID, "receiver")
	}

	out := make([]NodeCoverage, 0, len(order))
	for _, id := range order {
		st := states[id]
		out = append(out, NodeCoverage{
			NodeID:  st.id,
			NodePub: st.pub,
			Role:    st.role,
			Forward: finishDirection(st.fwd, past, pol),
			Reverse: finishDirection(st.rev, past, pol),
		})
	}
	return out
}

func finishDirection(a dirAgg, past bool, pol Policy) DirectionCoverage {
	dc := DirectionCoverage{
		Metrics: Metrics{
			ExpectedCount: a.expected,
			ValidCount:    a.valid,
			MissingCount:  a.missing,
			InvalidCount:  a.invalid,
			PendingCount:  a.pending,
			LateCount:     a.late,
			CoverageBPS:   coverageBPS(a.valid, a.expected),
		},
		SenderVerifiedBytes:   a.senderBytes,
		ReceiverVerifiedBytes: a.receiverBytes,
		VolumeBasis:           VolumeBasisNone,
	}
	if !a.hasCell {
		dc.Status = StatusNotApplicable
		return dc
	}
	dc.Status = aggregateStatus(dc.Metrics, past, pol, a.anyIncomplete, a.anyPending, a.anyMissing)
	switch {
	case a.hasSender:
		dc.VerifiedServiceVolume = a.senderBytes
		dc.VolumeBasis = VolumeBasisDownstream
	case a.hasReceiver:
		dc.VerifiedServiceVolume = a.receiverBytes
		dc.VolumeBasis = VolumeBasisTerminalReceiver
	}
	return dc
}

func aggregateStatus(m Metrics, past bool, pol Policy, incomplete, anyPending, anyMissing bool) string {
	switch {
	case incomplete:
		return StatusIncomplete
	case m.InvalidCount > 0:
		return StatusInvalid
	case anyPending:
		return StatusPending
	case m.ExpectedCount > 0 && m.ValidCount == 0 && past:
		return StatusMissing
	case m.CoverageBPS < pol.MinCoverageBPS:
		return StatusInsufficient
	case anyMissing || m.MissingCount > 0:
		return StatusMissing
	default:
		return StatusComplete
	}
}

func coverageBPS(valid, expected int) uint32 {
	if expected <= 0 || valid <= 0 {
		return 0
	}
	if valid > expected {
		valid = expected
	}
	return uint32(uint64(valid) * 10000 / uint64(expected))
}

func pairKey(linkID, direction string) string { return linkID + "\x00" + direction }

// batchKey scopes a batch id to one directed link: the same numeric id is
// allowed on different links/epochs.
type batchKey struct {
	pair string
	id   uint64
}

// conflictingBatches returns every batch id for which structurally valid,
// correctly signed receipts disagree about the body. Duplicates of one body are
// not conflicts. Invalid signatures are left to the main pass so they are
// reported as invalid submissions rather than as batch conflicts.
func conflictingBatches(subs []Submission, pairIndex map[string]*pairState, session, flow string, epoch int64) map[batchKey]bool {
	bodies := map[batchKey]string{}
	conflicts := map[batchKey]bool{}
	for _, sub := range subs {
		r := sub.Receipt
		if err := r.Validate(); err != nil {
			continue
		}
		if err := linkmeter.VerifyBatchBoth(r); err != nil {
			continue
		}
		// Conflict detection is scoped to the audited Session/Flow/Epoch: a
		// foreign receipt, or a same-session wrong-FlowID receipt, must not
		// pollute a valid pair's BatchID conflict result. The main pass still
		// classifies a wrong-FlowID receipt as invalid via its binding check.
		if r.Session != session || r.FlowID != flow || r.Epoch != epoch {
			continue
		}
		key := pairKey(r.LinkID, linkmeter.DirectionName(r.Direction))
		if _, ok := pairIndex[key]; !ok {
			continue
		}
		bk := batchKey{pair: key, id: r.BatchID}
		h := receiptBodyHash(r)
		if h == "" {
			continue
		}
		if prev, ok := bodies[bk]; ok {
			if prev != h {
				conflicts[bk] = true
			}
			continue
		}
		bodies[bk] = h
	}
	return conflicts
}

func receiptBodyHash(r linkmeter.BatchReceipt) string {
	h, err := linkmeter.ReceiptHash(r)
	if err != nil {
		return ""
	}
	return h
}

func submissionTime(s Submission) time.Time {
	if !s.SubmittedAt.IsZero() {
		return s.SubmittedAt.UTC()
	}
	return s.Receipt.CreatedAtTime()
}

func timeSource(subs []Submission) string {
	if len(subs) == 0 {
		return "none"
	}
	var with, without int
	for _, s := range subs {
		if s.SubmittedAt.IsZero() {
			without++
		} else {
			with++
		}
	}
	switch {
	case with > 0 && without > 0:
		return "mixed"
	case with > 0:
		return "collector_received_at"
	default:
		return "receipt_created_at"
	}
}

func sortSubmissions(subs []Submission) {
	sort.SliceStable(subs, func(i, j int) bool {
		a, b := subs[i], subs[j]
		if a.Receipt.LinkID != b.Receipt.LinkID {
			return a.Receipt.LinkID < b.Receipt.LinkID
		}
		da, db := linkmeter.DirectionName(a.Receipt.Direction), linkmeter.DirectionName(b.Receipt.Direction)
		if da != db {
			return da < db
		}
		if a.Receipt.BatchID != b.Receipt.BatchID {
			return a.Receipt.BatchID < b.Receipt.BatchID
		}
		ta, tb := submissionTime(a), submissionTime(b)
		if !ta.Equal(tb) {
			return ta.Before(tb)
		}
		if c := bytes.Compare(a.Receipt.Signature, b.Receipt.Signature); c != 0 {
			return c < 0
		}
		return bytes.Compare(a.Receipt.Sender, b.Receipt.Sender) < 0
	})
}

// validateFinal checks that a final manifest is signed, belongs to this session,
// and was produced by an expected node (or by the open manifest's producer).
func validateFinal(open evidence.Manifest, f evidence.Manifest) error {
	if err := f.Validate(); err != nil {
		return fmt.Errorf("invalid manifest: %w", err)
	}
	if err := f.Verify(f.ProducerPub); err != nil {
		return fmt.Errorf("signature/hash does not verify: %w", err)
	}
	if !f.Final {
		return fmt.Errorf("manifest %s is an open manifest, not a final one", f.ManifestID)
	}
	if f.SessionID != open.SessionID {
		return fmt.Errorf("manifest session %q does not match %q", f.SessionID, open.SessionID)
	}
	if f.Epoch != open.Epoch {
		return fmt.Errorf("manifest epoch %d does not match %d", f.Epoch, open.Epoch)
	}
	if f.FlowID != open.FlowID {
		return fmt.Errorf("manifest flow %q does not match %q", f.FlowID, open.FlowID)
	}
	if bytes.Equal(f.ProducerPub, open.ProducerPub) {
		return nil
	}
	for _, n := range open.ExpectedNodes {
		key, err := n.NodeKey()
		if err == nil && bytes.Equal(key, f.ProducerPub) {
			return nil
		}
	}
	return fmt.Errorf("manifest producer %x is not an expected node of the open manifest", f.ProducerPub)
}

func mergeIntervals(in []interval) ([]interval, int, error) {
	if len(in) == 0 {
		return nil, 0, fmt.Errorf("no registered range")
	}
	sorted := append([]interval(nil), in...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].first != sorted[j].first {
			return sorted[i].first < sorted[j].first
		}
		return sorted[i].last < sorted[j].last
	})
	merged := make([]interval, 0, len(sorted))
	for _, iv := range sorted {
		if iv.last < iv.first {
			continue
		}
		if len(merged) == 0 {
			merged = append(merged, iv)
			continue
		}
		last := &merged[len(merged)-1]
		adjacent := last.last == math.MaxUint64 || iv.first <= last.last+1
		if adjacent {
			if iv.last > last.last {
				last.last = iv.last
			}
			continue
		}
		merged = append(merged, iv)
	}
	var total uint64
	for _, iv := range merged {
		n := iv.last - iv.first + 1
		if n > maxCoverageScan || total > maxCoverageScan-n {
			return nil, 0, fmt.Errorf("registered range %d..%d exceeds the %d-sequence audit bound", iv.first, iv.last, maxCoverageScan)
		}
		total += n
	}
	return merged, int(total), nil
}

func inIntervals(intervals []interval, seq uint64) bool {
	i := sort.Search(len(intervals), func(i int) bool { return intervals[i].last >= seq })
	return i < len(intervals) && intervals[i].first <= seq
}
