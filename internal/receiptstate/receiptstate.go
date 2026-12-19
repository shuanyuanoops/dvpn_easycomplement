package receiptstate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"dvpn-sim/internal/evidence"
	"dvpn-sim/internal/linkmeter"
)

// Version is the receipt-state report schema version.
const Version = 1

// Report statuses. They summarize the sequence states; they are not verdicts.
const (
	// StatusComplete means every expected sequence was CONFIRMED.
	StatusComplete = "RECEIPT_STATE_COMPLETE"
	// StatusHeld means some expected sequences are EXPECTED, MISSING_RECEIVER,
	// UNCOUNTERSIGNED or LATE. Their volume is held: neither paid nor returned.
	StatusHeld = "RECEIPT_STATE_HELD"
	// StatusConflict means at least one sequence has contradicting signed
	// evidence. Conflict wins over every other state for that sequence.
	StatusConflict = "RECEIPT_STATE_CONFLICT"
	// StatusIncomplete means the input cannot support a complete audit: an
	// expected pair has no registered actual range, a manifest mapping does not
	// resolve to a key, or a range exceeds the audit bound.
	StatusIncomplete = "RECEIPT_STATE_INCOMPLETE"
)

// State is the state of one expected data sequence. A sequence has exactly one.
type State string

const (
	// StateExpected: no evidence yet and the deadline+grace window is still
	// open. This is not yet a missing receipt.
	StateExpected State = "EXPECTED"
	// StateConfirmed: a valid dual-signed receipt accepts this sequence, is
	// bound to the expected session/epoch/link/direction, lies inside the
	// registered ranges and was created at or before deadline+grace.
	StateConfirmed State = "CONFIRMED"
	// StateMissingReceiver: no receiver-signed receipt accepts this sequence.
	StateMissingReceiver State = "MISSING_RECEIVER"
	// StateUncountersigned: the receiver signed this sequence but the sender
	// did not countersign it. This is a different party from MISSING_RECEIVER.
	StateUncountersigned State = "UNCOUNTERSIGNED"
	// StateConflict: two different signed bodies claim this sequence by reusing
	// a batch id or by overlapping declared sequence ranges.
	StateConflict State = "CONFLICT"
	// StateLate: valid receiver or dual evidence exists but was created after
	// deadline+grace. It is not verified.
	StateLate State = "LATE"
)

// States lists every state in report order.
func States() []State {
	return []State{
		StateExpected, StateConfirmed, StateMissingReceiver,
		StateUncountersigned, StateConflict, StateLate,
	}
}

// Limits are copied into every report so a reader cannot mistake it for a
// slashing verdict or a payment authorization.
var Limits = []string{
	"this report describes receipt-evidence gaps only; it is not a slashing verdict",
	"missing or unconfirmed evidence produces zero verified bytes and must not be turned into a proportional payment",
	"unverified volume is HELD: it is neither paid nor returned, and this report is not escrow",
	"an on-time dual-signed batch receipt confirms the receiver's accepted wire bytes; it does not prove physical delivery to the destination",
	"a receiver-signed half receipt is never verified service, even when the receiver's bitmap accepts the sequence",
	"per-sequence bytes are an allocation of the receipt's signed accepted_bytes across its accepted sequences; a batch receipt has no per-frame byte field",
	"the expected sequence set is the union of the supplied FinalManifest actual_ranges; a pair without a range is reported as a gap, never inferred",
	"CONFLICT records contradicting signed evidence; it does not identify which party is at fault",
}

// Input is the complete offline input set. Build never reads the network or the
// filesystem.
type Input struct {
	// Session, FlowID and Epoch identify the audited session. Session and Epoch
	// are required; FlowID is checked against a receipt only when non-empty.
	Session string
	FlowID  string
	Epoch   int64

	// Expected is the directed link expectation, normally
	// evidence.Manifest.ExpectedPairs(). LinkID/Direction are authoritative.
	// SenderNodeID/ReceiverNodeID are resolved to keys through Nodes, or through
	// evidence.DecodeKey when the id is itself the hex public key.
	Expected []evidence.LinkMapping
	// Nodes supplies the expected node public keys. It is normally the
	// OpenManifest's ExpectedNodes (and/or a FinalManifest's ExpectedNodes).
	// Without a resolvable key for both endpoints the pair is an audit gap,
	// because a receipt's embedded keys cannot pin themselves.
	Nodes []evidence.NodeRef

	// Ranges is the union of FinalManifest actual_ranges. A pair without one is
	// an audit gap: Build never invents a range from a batch count.
	Ranges []evidence.EvidenceRange

	// Receipts are dual-signed batch receipts; HalfReceipts are receiver-signed
	// receipts with no sender countersignature. Build re-checks each document by
	// its own SenderSignature presence, so a half receipt filed as dual is still
	// treated as half evidence and is never verified.
	Receipts     []linkmeter.BatchReceipt
	HalfReceipts []linkmeter.BatchReceipt

	// Deadline is the manifest evidence_deadline. Grace extends it; a receipt
	// created after Deadline+Grace is LATE. Now is the snapshot time; zero means
	// time.Now.
	Deadline time.Time
	Grace    time.Duration
	Now      time.Time
}

// RangeState is one contiguous run of expected sequences with the same state and
// reason. FirstSeq..LastSeq is inclusive and non-empty.
type RangeState struct {
	LinkID    string `json:"link_id"`
	Direction string `json:"direction"`
	FirstSeq  uint64 `json:"first_seq"`
	LastSeq   uint64 `json:"last_seq"`
	Status    State  `json:"status"`
	Reason    string `json:"reason"`

	// VerifiedBytes/VerifiedFrames exist only for CONFIRMED sequences.
	VerifiedBytes  uint64 `json:"verified_bytes"`
	VerifiedFrames uint64 `json:"verified_frames"`
	// UnconfirmedBytes/UnconfirmedFrames are signed claims that are not
	// verified (half, late, or disputed per-sequence allocations). For CONFLICT
	// they are the sum over the conflicting claims, i.e. an upper bound. A
	// MISSING_RECEIVER sequence has no signed claim and therefore contributes
	// zero bytes; Counts still records it.
	UnconfirmedBytes  uint64 `json:"unconfirmed_bytes"`
	UnconfirmedFrames uint64 `json:"unconfirmed_frames"`
}

// Report is the deterministic output document. Counts maps each state to the
// number of expected sequences in that state, so MISSING_RECEIVER and
// UNCOUNTERSIGNED are visible side by side. ExpectedSequences is the sum of all
// counts.
type Report struct {
	Version           int    `json:"version"`
	Session           string `json:"session"`
	FlowID            string `json:"flow_id,omitempty"`
	Epoch             int64  `json:"epoch"`
	GeneratedAt       string `json:"generated_at"`
	Deadline          string `json:"deadline"`
	EffectiveDeadline string `json:"effective_deadline"`
	GraceSeconds      int64  `json:"grace_seconds"`
	Status            string `json:"status"`

	Ranges []RangeState `json:"ranges"`

	Counts            map[State]int `json:"counts"`
	ExpectedSequences int           `json:"expected_sequences"`

	VerifiedBytes  uint64 `json:"verified_bytes"`
	VerifiedFrames uint64 `json:"verified_frames"`
	// UnconfirmedBytes/Frames are HELD, never settled and never slashed.
	UnconfirmedBytes  uint64 `json:"unconfirmed_bytes"`
	UnconfirmedFrames uint64 `json:"unconfirmed_frames"`

	InvalidReceipts      int `json:"invalid_receipts"`
	FilteredReceipts     int `json:"filtered_receipts"`
	UnattributedReceipts int `json:"unattributed_receipts"`
	DuplicateReceipts    int `json:"duplicate_receipts"`

	// Gaps lists expected pairs that could not be audited at all (no actual
	// range, unresolved keys, or too many claims).
	Gaps []string `json:"gaps,omitempty"`
	// ManifestTrust records how the manifest was authenticated by the caller
	// ("pinned", "self-signed-unpinned", or empty when Build is used directly).
	ManifestTrust string   `json:"manifest_trust,omitempty"`
	Notes         []string `json:"notes,omitempty"`
	Limits        []string `json:"limits"`
}

// Count returns the number of expected sequences in state s.
func (r Report) Count(s State) int { return r.Counts[s] }

// SummaryLine is the stable one-line CLI summary. It intentionally reports
// missing and uncountersigned counts separately.
func (r Report) SummaryLine() string {
	return fmt.Sprintf("status=%s session=%s epoch=%d deadline=%s expected=%d confirmed=%d missing_receiver=%d uncountersigned=%d conflict=%d late=%d state_expected=%d verified_bytes=%d verified_frames=%d unconfirmed_bytes=%d unconfirmed_frames=%d invalid=%d gaps=%d",
		r.Status, r.Session, r.Epoch, r.Deadline, r.ExpectedSequences,
		r.Count(StateConfirmed), r.Count(StateMissingReceiver),
		r.Count(StateUncountersigned), r.Count(StateConflict), r.Count(StateLate),
		r.Count(StateExpected), r.VerifiedBytes, r.VerifiedFrames,
		r.UnconfirmedBytes, r.UnconfirmedFrames, r.InvalidReceipts, len(r.Gaps))
}

// maxExpectedSequences bounds one pair's expected sequence count so a hostile
// registered range cannot make the auditor iterate without bound. It matches
// internal/coverage's audit bound.
const maxExpectedSequences = uint64(1) << 20

// maxClaimsPerPair bounds the O(n^2) conflict detection pass. A pair above the
// bound becomes an audit gap instead of silently dropping claims: holding the
// volume is the safe answer.
const maxClaimsPerPair = 4096

// maxNotes bounds report noise while keeping the first (deterministic) notes.
const maxNotes = 24

const (
	reasonConfirmed       = "dual-signed receipt inside actual_ranges, created within deadline+grace"
	reasonExpected        = "no evidence yet and the deadline+grace window is still open"
	reasonMissing         = "no receiver-signed receipt covers this expected sequence"
	reasonNotAccepted     = "the covering receiver-signed batch does not accept this sequence"
	reasonLateNotAccepted = "only late batch evidence covers this sequence and it does not accept it"
	reasonUncountersigned = "receiver signed this sequence but the sender countersignature is missing"
	reasonLateDual        = "dual-signed evidence was created after deadline+grace"
	reasonLateHalf        = "receiver-signed evidence was created after deadline+grace"
	reasonConflictBatch   = "different signed bodies reuse the same batch_id"
	reasonConflictOverlap = "overlapping sequence ranges from different signed receipts"
)

type interval struct {
	first uint64
	last  uint64
}

type pairPlan struct {
	mapping   evidence.LinkMapping
	sender    ed25519.PublicKey
	receiver  ed25519.PublicKey
	intervals []interval
	expected  uint64
	gap       string
	claims    []*claim
}

type claim struct {
	r         linkmeter.BatchReceipt
	dual      bool
	onTime    bool
	first     uint64
	last      uint64
	accepted  map[uint64]bool
	bytes     map[uint64]uint64
	claimHash string
}

type ledgerStats struct {
	invalid      int
	filtered     int
	unattributed int
	duplicates   int
	notes        []string
}

func (s *ledgerStats) note(format string, a ...any) {
	s.notes = appendNote(s.notes, fmt.Sprintf(format, a...))
}

// conflicts records the sequence windows claimed by contradicting signed
// bodies. The whole declared window participates: two batches that claim the
// same window are a double claim even when their bitmaps accept different
// frames. Same-batch-id reuse takes precedence over plain range overlap when
// both describe the same sequence.
type conflicts struct {
	sameBatch []interval
	overlap   []interval
}

func (c *conflicts) finalize() {
	c.sameBatch = mergeIntervals(c.sameBatch)
	c.overlap = mergeIntervals(c.overlap)
}

func (c *conflicts) reason(seq uint64) (string, bool) {
	if inIntervals(c.sameBatch, seq) {
		return reasonConflictBatch, true
	}
	if inIntervals(c.overlap, seq) {
		return reasonConflictOverlap, true
	}
	return "", false
}

// Build classifies every expected sequence. Structural problems in the input
// that make classification impossible are returned as errors; evidence problems
// (bad signatures, wrong bindings, contradictions) are reported in the Report so
// a run always leaves a diagnosable document.
func Build(in Input) (Report, error) {
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	if in.Session == "" {
		return Report{}, errors.New("receiptstate: session is required")
	}
	if in.Epoch <= 0 {
		return Report{}, fmt.Errorf("receiptstate: epoch %d must be positive", in.Epoch)
	}
	if in.Deadline.IsZero() {
		return Report{}, errors.New("receiptstate: deadline is required")
	}
	if in.Grace < 0 {
		return Report{}, fmt.Errorf("receiptstate: grace %s is negative", in.Grace)
	}
	deadline := in.Deadline.UTC()
	effective := deadline.Add(in.Grace)
	closed := now.After(effective)

	rep := Report{
		Version:           Version,
		Session:           in.Session,
		FlowID:            in.FlowID,
		Epoch:             in.Epoch,
		GeneratedAt:       evidence.FormatTime(now),
		Deadline:          evidence.FormatTime(deadline),
		EffectiveDeadline: evidence.FormatTime(effective),
		GraceSeconds:      int64(in.Grace / time.Second),
		Counts:            map[State]int{},
		Ranges:            []RangeState{},
		Gaps:              []string{},
		Limits:            append([]string(nil), Limits...),
	}
	for _, s := range States() {
		rep.Counts[s] = 0
	}

	nodes := map[string]ed25519.PublicKey{}
	for _, n := range in.Nodes {
		key, err := n.NodeKey()
		if err != nil {
			// A malformed node reference cannot pin anything; its pairs become
			// gaps through key resolution below.
			continue
		}
		nodes[n.NodeID] = key
	}

	pairs, err := preparePairs(in.Expected, nodes)
	if err != nil {
		return Report{}, err
	}
	if len(pairs) == 0 {
		return Report{}, errors.New("receiptstate: no expected link/direction pairs")
	}
	pairIndex := make(map[string]*pairPlan, len(pairs))
	for _, p := range pairs {
		pairIndex[pairKey(p.mapping.LinkID, p.mapping.Direction)] = p
	}

	// Ranges are the only source of the expected sequence set. A range for a
	// pair the manifest never declared is ignored with a note, not merged into
	// some other pair's denominator.
	for _, r := range in.Ranges {
		if r.FirstSeq == 0 || r.LastSeq < r.FirstSeq {
			return Report{}, fmt.Errorf("receiptstate: range %s/%s %d..%d is invalid",
				r.LinkID, r.Direction, r.FirstSeq, r.LastSeq)
		}
		p := pairIndex[pairKey(r.LinkID, r.Direction)]
		if p == nil {
			rep.Notes = appendNote(rep.Notes, fmt.Sprintf("range %s/%s is not an expected pair and was ignored", r.LinkID, r.Direction))
			continue
		}
		p.intervals = append(p.intervals, interval{first: r.FirstSeq, last: r.LastSeq})
	}
	if len(in.Ranges) == 0 {
		rep.Notes = appendNote(rep.Notes, "no actual_ranges supplied: every expected pair is an audit gap, not a zero")
	}
	for _, p := range pairs {
		if p.gap != "" {
			continue
		}
		if len(p.intervals) == 0 {
			p.gap = "no actual range registered"
			continue
		}
		merged, total, err := mergeRanges(p.intervals)
		if err != nil {
			p.gap = err.Error()
			continue
		}
		p.intervals = merged
		p.expected = total
	}

	// Classification needs the merged ranges so it can reject a receipt that
	// crosses an unregistered hole before any sequence is assessed.
	claims, stats := classifyReceipts(in, pairIndex)
	rep.InvalidReceipts = stats.invalid
	rep.FilteredReceipts = stats.filtered
	rep.UnattributedReceipts = stats.unattributed
	rep.DuplicateReceipts = stats.duplicates
	for _, note := range stats.notes {
		rep.Notes = appendNote(rep.Notes, note)
	}
	if stats.filtered > 0 {
		rep.Notes = appendNote(rep.Notes, fmt.Sprintf("%d receipts belong to another session/epoch and were filtered out", stats.filtered))
	}
	if stats.unattributed > 0 {
		rep.Notes = appendNote(rep.Notes, fmt.Sprintf("%d receipts are not attributable to an expected link/direction", stats.unattributed))
	}
	if stats.duplicates > 0 {
		rep.Notes = appendNote(rep.Notes, fmt.Sprintf("%d duplicate receipt documents were ignored", stats.duplicates))
	}
	if stats.invalid > 0 {
		rep.Notes = appendNote(rep.Notes, fmt.Sprintf("%d receipts failed validation and were skipped", stats.invalid))
	}

	for _, p := range pairs {
		line := fmt.Sprintf("%s/%s", p.mapping.LinkID, p.mapping.Direction)
		if p.gap != "" {
			rep.Gaps = append(rep.Gaps, line+": "+p.gap)
			continue
		}
		p.claims = claims[p]
		if len(p.claims) > maxClaimsPerPair {
			p.gap = fmt.Sprintf("more than %d signed receipts for one pair; held as an audit gap", maxClaimsPerPair)
			rep.Gaps = append(rep.Gaps, line+": "+p.gap)
			continue
		}
		// Only pairs that can actually be assessed contribute to the expected
		// denominator, so ExpectedSequences always equals the sum of Counts.
		rep.ExpectedSequences += int(p.expected)
		sortClaims(p.claims)
		conf := detectConflicts(p.claims)
		conf.finalize()
		assessPair(&rep, p, conf, closed)
	}

	switch {
	case rep.Counts[StateConflict] > 0:
		rep.Status = StatusConflict
	case len(rep.Gaps) > 0 || rep.ExpectedSequences == 0:
		rep.Status = StatusIncomplete
	case rep.Counts[StateConfirmed] < rep.ExpectedSequences:
		rep.Status = StatusHeld
	default:
		rep.Status = StatusComplete
	}
	// Make the zero-byte behavior of absent evidence explicit in the document:
	// Counts is where a missing receipt shows up, not UnconfirmedBytes.
	if n := rep.Counts[StateExpected]; n > 0 {
		rep.Notes = append(rep.Notes, fmt.Sprintf(
			"%d sequences are still inside the evidence window (EXPECTED); they carry no verified or unconfirmed bytes yet", n))
	}
	if n := rep.Counts[StateMissingReceiver]; n > 0 {
		rep.Notes = append(rep.Notes, fmt.Sprintf(
			"%d sequences have no receiver-signed acceptance (MISSING_RECEIVER); they carry no signed claim and therefore no unconfirmed bytes", n))
	}
	return rep, nil
}

// preparePairs resolves each expectation to concrete sender/receiver keys and
// sorts the pairs deterministically. A pair whose keys cannot be resolved is
// kept (so it becomes a visible gap) but is never assessed.
func preparePairs(expected []evidence.LinkMapping, nodes map[string]ed25519.PublicKey) ([]*pairPlan, error) {
	if len(expected) == 0 {
		return nil, errors.New("receiptstate: expected pairs are required")
	}
	out := make([]*pairPlan, 0, len(expected))
	seen := map[string]bool{}
	for _, m := range expected {
		if m.LinkID == "" {
			return nil, errors.New("receiptstate: expected pair has no link_id")
		}
		if !evidence.ValidDirection(m.Direction) {
			return nil, fmt.Errorf("receiptstate: expected pair %s has invalid direction %q", m.LinkID, m.Direction)
		}
		key := pairKey(m.LinkID, m.Direction)
		if seen[key] {
			return nil, fmt.Errorf("receiptstate: duplicate expected pair %s/%s", m.LinkID, m.Direction)
		}
		seen[key] = true
		p := &pairPlan{mapping: m}
		var ok bool
		if p.sender, ok = resolveNodeKey(m.SenderNodeID, nodes); !ok {
			p.gap = fmt.Sprintf("expected sender %q does not resolve to a public key", m.SenderNodeID)
		}
		if p.receiver, ok = resolveNodeKey(m.ReceiverNodeID, nodes); !ok && p.gap == "" {
			p.gap = fmt.Sprintf("expected receiver %q does not resolve to a public key", m.ReceiverNodeID)
		}
		if p.gap == "" && bytes.Equal(p.sender, p.receiver) {
			p.gap = "expected pair maps one node to itself"
		}
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].mapping.LinkID != out[j].mapping.LinkID {
			return out[i].mapping.LinkID < out[j].mapping.LinkID
		}
		return out[i].mapping.Direction < out[j].mapping.Direction
	})
	return out, nil
}

// resolveNodeKey prefers an explicit manifest node key and falls back to the
// node id when it is itself a hex Ed25519 key (the common case).
func resolveNodeKey(id string, nodes map[string]ed25519.PublicKey) (ed25519.PublicKey, bool) {
	if id == "" {
		return nil, false
	}
	if key, ok := nodes[id]; ok {
		return key, true
	}
	key, err := evidence.DecodeKey(id)
	if err != nil {
		return nil, false
	}
	return key, true
}

// classifyReceipts validates every submitted document once and attributes the
// usable ones to their expected pair. Session/epoch mismatches are a scope
// filter (a shared ledger may hold other runs), not an accusation.
func classifyReceipts(in Input, pairIndex map[string]*pairPlan) (map[*pairPlan][]*claim, ledgerStats) {
	out := map[*pairPlan][]*claim{}
	var st ledgerStats
	seenDoc := map[string]bool{}
	effective := in.Deadline.UTC().Add(in.Grace)

	add := func(r linkmeter.BatchReceipt) {
		if err := r.Validate(); err != nil {
			st.invalid++
			st.note("invalid receipt structure: %v", err)
			return
		}
		dual := len(r.SenderSignature) > 0
		if dual {
			if err := linkmeter.VerifyBatchBoth(r); err != nil {
				st.invalid++
				st.note("receipt signature: %v", err)
				return
			}
		} else if err := linkmeter.VerifyBatchReceipt(r); err != nil {
			st.invalid++
			st.note("half receipt signature: %v", err)
			return
		}
		if r.Session != in.Session || r.Epoch != in.Epoch {
			st.filtered++
			return
		}
		p := pairIndex[pairKey(r.LinkID, linkmeter.DirectionName(r.Direction))]
		if p == nil {
			st.unattributed++
			return
		}
		if p.gap != "" {
			// The pair is unauditable, so this document cannot be assessed.
			st.note("receipt for %s/%s not assessed: %s", r.LinkID, linkmeter.DirectionName(r.Direction), p.gap)
			return
		}
		if in.FlowID != "" && r.FlowID != in.FlowID {
			st.invalid++
			st.note("binding: receipt flow_id %q does not match %q", r.FlowID, in.FlowID)
			return
		}
		if !bytes.Equal(r.Sender, p.sender) {
			st.invalid++
			st.note("binding: receipt sender %x does not match the expected sender", r.Sender)
			return
		}
		if !bytes.Equal(r.Receiver, p.receiver) {
			st.invalid++
			st.note("binding: receipt receiver %x does not match the expected receiver", r.Receiver)
			return
		}
		// The whole declared window must be registered, not merely its endpoints:
		// a receipt that spans an unregistered hole would otherwise claim
		// sequences the manifest never expected. Validate bounds the window to
		// MaxBatchBitmapBytes, so this loop is small.
		for seq := r.FirstSeq; ; seq++ {
			if !inIntervals(p.intervals, seq) {
				st.invalid++
				st.note("range: receipt %s/%s seq %d is outside actual_ranges", r.LinkID, linkmeter.DirectionName(r.Direction), seq)
				return
			}
			if seq == r.LastSeq {
				break
			}
		}
		accepted := make([]uint64, 0, r.AcceptedFrames)
		if err := linkmeter.BitmapForeach(r.AcceptedBitmap, r.FirstSeq, func(seq uint64) error {
			accepted = append(accepted, seq)
			return nil
		}); err != nil {
			st.invalid++
			st.note("receipt bitmap: %v", err)
			return
		}
		docHash, err := receiptHash(r, false)
		if err != nil {
			st.invalid++
			st.note("receipt encoding: %v", err)
			return
		}
		if seenDoc[docHash] {
			st.duplicates++
			return
		}
		seenDoc[docHash] = true
		idHash, err := receiptHash(r, true)
		if err != nil {
			st.invalid++
			st.note("receipt encoding: %v", err)
			return
		}
		c := &claim{
			r:         r,
			dual:      dual,
			onTime:    !r.CreatedAtTime().After(effective),
			first:     r.FirstSeq,
			last:      r.LastSeq,
			accepted:  make(map[uint64]bool, len(accepted)),
			bytes:     allocateBytes(r, accepted),
			claimHash: idHash,
		}
		for _, seq := range accepted {
			c.accepted[seq] = true
		}
		out[p] = append(out[p], c)
	}

	for _, r := range in.Receipts {
		add(r)
	}
	for _, r := range in.HalfReceipts {
		add(r)
	}
	return out, st
}

// allocateBytes splits the receipt's signed AcceptedBytes over its accepted
// sequences. See the package documentation for why this allocation exists.
func allocateBytes(r linkmeter.BatchReceipt, accepted []uint64) map[uint64]uint64 {
	out := make(map[uint64]uint64, len(accepted))
	if len(accepted) == 0 {
		return out
	}
	n := uint64(len(accepted))
	base := r.AcceptedBytes / n
	extra := r.AcceptedBytes % n
	for i, seq := range accepted {
		v := base
		if uint64(i) < extra {
			v++
		}
		out[seq] = v
	}
	return out
}

// receiptHash hashes a receipt document. When claimOnly is true the sender
// countersignature is cleared, so a half receipt and the same batch's
// countersigned dual share one claim identity; a countersignature never turns
// agreement into a conflict.
func receiptHash(r linkmeter.BatchReceipt, claimOnly bool) (string, error) {
	c := r
	if claimOnly {
		c.SenderSignature = nil
	}
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// sortClaims orders claims so evidence selection and notes never depend on
// ledger order.
func sortClaims(claims []*claim) {
	sort.SliceStable(claims, func(i, j int) bool {
		a, b := claims[i], claims[j]
		if a.first != b.first {
			return a.first < b.first
		}
		if a.last != b.last {
			return a.last < b.last
		}
		if a.r.BatchID != b.r.BatchID {
			return a.r.BatchID < b.r.BatchID
		}
		if a.dual != b.dual {
			return a.dual
		}
		return a.claimHash < b.claimHash
	})
}

// detectConflicts finds sequence windows claimed by two different signed
// bodies. Copies of one claim identity never conflict.
func detectConflicts(claims []*claim) *conflicts {
	c := &conflicts{}
	for i := 0; i < len(claims); i++ {
		for j := i + 1; j < len(claims); j++ {
			a, b := claims[i], claims[j]
			if a.claimHash == b.claimHash {
				continue
			}
			if a.r.BatchID == b.r.BatchID {
				// The same batch id must name one body. Mark the whole window
				// claimed by either body: sequences only one copy lists are
				// equally unreliable.
				c.sameBatch = append(c.sameBatch, interval{
					first: minUint64(a.first, b.first),
					last:  maxUint64(a.last, b.last),
				})
				continue
			}
			first := maxUint64(a.first, b.first)
			last := minUint64(a.last, b.last)
			if first <= last {
				c.overlap = append(c.overlap, interval{first: first, last: last})
			}
		}
	}
	return c
}

// assessPair walks the expected sequences in ascending order and groups
// contiguous equal states into RangeStates.
func assessPair(rep *Report, p *pairPlan, conf *conflicts, closed bool) {
	var cur *RangeState
	flush := func() {
		if cur == nil {
			return
		}
		rep.Ranges = append(rep.Ranges, *cur)
		rep.VerifiedBytes += cur.VerifiedBytes
		rep.VerifiedFrames += cur.VerifiedFrames
		rep.UnconfirmedBytes += cur.UnconfirmedBytes
		rep.UnconfirmedFrames += cur.UnconfirmedFrames
		cur = nil
	}
	for _, iv := range p.intervals {
		for seq := iv.first; ; seq++ {
			state, reason, vb, vf, ub, uf := classifySequence(seq, p.claims, conf, closed)
			rep.Counts[state]++
			if cur == nil || cur.Status != state || cur.Reason != reason || seq != cur.LastSeq+1 {
				flush()
				cur = &RangeState{
					LinkID:    p.mapping.LinkID,
					Direction: p.mapping.Direction,
					FirstSeq:  seq,
					LastSeq:   seq,
					Status:    state,
					Reason:    reason,
				}
			}
			cur.LastSeq = seq
			cur.VerifiedBytes += vb
			cur.VerifiedFrames += vf
			cur.UnconfirmedBytes += ub
			cur.UnconfirmedFrames += uf
			if seq == iv.last {
				break
			}
		}
	}
	flush()
}

// classifySequence returns the single state for one sequence. Precedence is
// conflict, confirmed, late, uncountersigned, then missing/expected. Time never
// turns a non-dual receipt into verified evidence.
func classifySequence(seq uint64, claims []*claim, conf *conflicts, closed bool) (State, string, uint64, uint64, uint64, uint64) {
	if reason, ok := conf.reason(seq); ok {
		bytes, frames := disputedClaim(seq, claims)
		return StateConflict, reason, 0, 0, bytes, frames
	}
	var onTimeDual, lateDual, onTimeHalf, lateHalf *claim
	covering, coveringOnTime := false, false
	for _, c := range claims {
		if seq < c.first || seq > c.last {
			continue
		}
		covering = true
		if c.onTime {
			coveringOnTime = true
		}
		if !c.accepted[seq] {
			continue
		}
		switch {
		case c.dual && c.onTime && onTimeDual == nil:
			onTimeDual = c
		case c.dual && !c.onTime && lateDual == nil:
			lateDual = c
		case !c.dual && c.onTime && onTimeHalf == nil:
			onTimeHalf = c
		case !c.dual && !c.onTime && lateHalf == nil:
			lateHalf = c
		}
	}
	switch {
	case onTimeDual != nil:
		return StateConfirmed, reasonConfirmed, onTimeDual.bytes[seq], 1, 0, 0
	case lateDual != nil:
		return StateLate, reasonLateDual, 0, 0, lateDual.bytes[seq], 1
	case onTimeHalf != nil:
		return StateUncountersigned, reasonUncountersigned, 0, 0, onTimeHalf.bytes[seq], 1
	case lateHalf != nil:
		return StateLate, reasonLateHalf, 0, 0, lateHalf.bytes[seq], 1
	case covering && coveringOnTime:
		// A closed batch covers the window but did not accept the frame. This is
		// a missing receiver acceptance, not a still-open window.
		return StateMissingReceiver, reasonNotAccepted, 0, 0, 0, 0
	case covering:
		return StateMissingReceiver, reasonLateNotAccepted, 0, 0, 0, 0
	case !closed:
		return StateExpected, reasonExpected, 0, 0, 0, 0
	default:
		return StateMissingReceiver, reasonMissing, 0, 0, 0, 0
	}
}

// disputedClaim sums the accepted-bytes allocation of every distinct signed
// claim that accepts seq. More than one claim here means CONFLICT, so the sum is
// an upper bound on the disputed volume, not a settlement amount.
func disputedClaim(seq uint64, claims []*claim) (uint64, uint64) {
	var bytes uint64
	seen := map[string]bool{}
	frames := uint64(0)
	for _, c := range claims {
		if seq < c.first || seq > c.last || !c.accepted[seq] {
			continue
		}
		frames = 1
		if seen[c.claimHash] {
			continue
		}
		seen[c.claimHash] = true
		bytes += c.bytes[seq]
	}
	return bytes, frames
}

func pairKey(linkID, direction string) string { return linkID + "\x00" + direction }

func minUint64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}

func maxUint64(a, b uint64) uint64 {
	if a > b {
		return a
	}
	return b
}

// mergeIntervals sorts and unions overlapping or adjacent intervals.
func mergeIntervals(in []interval) []interval {
	if len(in) == 0 {
		return nil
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
		if iv.first <= last.last || (last.last != ^uint64(0) && iv.first == last.last+1) {
			if iv.last > last.last {
				last.last = iv.last
			}
			continue
		}
		merged = append(merged, iv)
	}
	return merged
}

// mergeRanges merges a pair's registered ranges and enforces the audit bound.
func mergeRanges(in []interval) ([]interval, uint64, error) {
	merged := mergeIntervals(in)
	var total uint64
	for _, iv := range merged {
		n := iv.last - iv.first + 1
		if n > maxExpectedSequences || total > maxExpectedSequences-n {
			return nil, 0, fmt.Errorf("registered range %d..%d exceeds the %d-sequence audit bound",
				iv.first, iv.last, maxExpectedSequences)
		}
		total += n
	}
	return merged, total, nil
}

func inIntervals(intervals []interval, seq uint64) bool {
	i := sort.Search(len(intervals), func(i int) bool { return intervals[i].last >= seq })
	return i < len(intervals) && intervals[i].first <= seq
}

// appendNote appends a note unless it is a duplicate or the cap is reached.
func appendNote(notes []string, note string) []string {
	if len(notes) >= maxNotes {
		return notes
	}
	for _, existing := range notes {
		if existing == note {
			return notes
		}
	}
	return append(notes, note)
}
