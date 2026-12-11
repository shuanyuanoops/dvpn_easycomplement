package evidence

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"dvpn-sim/internal/exitmeter"
	"dvpn-sim/internal/linkmeter"
)

// Audit statuses. PASS is deliberately not used: an auditor can establish that
// the collected evidence is internally consistent with the manifest, not that
// packets physically reached a website.
const (
	StatusConsistent = "CONSISTENT"
	StatusIncomplete = "INCOMPLETE"
	StatusConflict   = "CONFLICT"
	StatusUnverified = "UNVERIFIED"
)

// AuditVersion is the evidence-audit report schema version.
const AuditVersion = 1

const auditDomain = "dvpn-evidence-audit-v1"

// ScopeText is copied into every report so a reader cannot mistake CONSISTENT
// for a physical-delivery proof.
const ScopeText = "collector-submitted evidence only; manifest completeness and receipt/meter signature checks; not proof of physical delivery, not a settlement amount"

// SettlementEligible is always false: this report never changes a settlement
// amount or the existing PASS/FAIL linkmeter audit.
const SettlementEligible = false

// Finding is one audit observation.
type Finding struct {
	Code       string `json:"code"`
	Severity   string `json:"severity"`
	Message    string `json:"message"`
	LinkID     string `json:"link_id,omitempty"`
	Direction  string `json:"direction,omitempty"`
	EvidenceID string `json:"evidence_id,omitempty"`
}

// EvidenceKey names one expected evidence unit.
type EvidenceKey struct {
	Kind      string `json:"kind"`
	LinkID    string `json:"link_id,omitempty"`
	Direction string `json:"direction,omitempty"`
}

// Observer status labels used in the evidence audit. They mirror the signed
// observer report statuses and add NOT_PROVIDED / INVALID / INTERFACE_ONLY.
const (
	ObserverStatusNotProvided   = "NOT_PROVIDED"
	ObserverStatusObserved      = "OBSERVED"
	ObserverStatusIncomplete    = "INCOMPLETE"
	ObserverStatusUnavailable   = "UNAVAILABLE"
	ObserverStatusInvalid       = "INVALID"
	ObserverStatusEvaluated     = "EVALUATED"
	ObserverStatusInterfaceOnly = "INTERFACE_ONLY"
)

// ObserverReportEvidence is one independently signed observer report after the
// Auditor has verified its structure, hash and signature under a caller-pinned
// key. It is advisory evidence only: it is never compared to L1/interface-byte
// totals, never used with min(), and never changes a settlement amount or the
// PASS/FAIL linkmeter audit. Valid is false when verification failed; Status is
// then INVALID and Reason explains why.
type ObserverReportEvidence struct {
	ReportHash       string `json:"report_hash,omitempty"`
	ObserverID       string `json:"observer_id,omitempty"`
	ObservationPoint string `json:"observation_point,omitempty"`
	Direction        string `json:"direction,omitempty"`
	EvidenceLevel    string `json:"evidence_level,omitempty"`
	WindowStart      int64  `json:"window_start_unix_nano,omitempty"`
	WindowEnd        int64  `json:"window_end_unix_nano,omitempty"`
	Status           string `json:"status"`
	Valid            bool   `json:"valid"`
	Reason           string `json:"reason,omitempty"`
}

// ObserverEvaluation is the interface another workstream can implement. The
// collector/auditor never captures observer data itself.
type ObserverEvaluation struct {
	ReportHashes []string  `json:"report_hashes,omitempty"`
	Findings     []Finding `json:"findings,omitempty"`
	// Status is advisory, for example OBSERVED/INCOMPLETE/UNAVAILABLE.
	Status string `json:"status,omitempty"`
}

// ObserverReportEvaluator is the reserved integration point for ObserverReport
// verification. A nil evaluator means interface-only: report hashes are
// recorded and no observer claim is made.
type ObserverReportEvaluator interface {
	EvaluateObserverReports(session string, epoch int64) (ObserverEvaluation, error)
}

// ObserverInput carries verified observer evidence and optional evaluator
// results. Evaluator is the legacy reserved interface; Reports is the concrete
// auditor-side verification result. The collector never captures observer data
// itself and the two sources are merely recorded.
type ObserverInput struct {
	ReportHashes []string
	Reports      []ObserverReportEvidence
	Evaluation   *ObserverEvaluation
	Evaluator    ObserverReportEvaluator
}

// AuditInput is everything the evidence audit is allowed to look at.
type AuditInput struct {
	Session string
	FlowID  string
	Epoch   int64

	// Manifest is the authoritative manifest. When nil, RunAudit tries to
	// select one from Records; with no manifest the status is UNVERIFIED.
	Manifest *Manifest

	Records   []Record
	Conflicts []Conflict

	// Anchors from the existing usage grant/claim. Empty anchors make the
	// manifest trust unverifiable.
	GrantHash string
	ClaimHash string
	ClientKey ed25519.PublicKey // grant receipt key = trusted manifest producer
	ExitKey   ed25519.PublicKey // claim receipt key = expected exit meter key

	// Existing L1 totals, used only for the existing plausibility cross-check
	// inside linkmeter.VerifyExitEvidence. They are never added to or compared
	// for equality with exit counters.
	ForwardL1Bytes int64
	ReverseL1Bytes int64
	ReverseChecked bool

	RequireFinal bool
	Observer     ObserverInput
	Now          func() time.Time
}

// AuditReport is the signed evidence-audit output. It is separate from the
// existing linkmeter.AuditReport and is not a settlement input.
type AuditReport struct {
	Version int    `json:"version"`
	Session string `json:"session"`
	FlowID  string `json:"flow_id,omitempty"`
	Epoch   int64  `json:"epoch"`

	ManifestID     string   `json:"manifest_id,omitempty"`
	ManifestHash   string   `json:"manifest_hash,omitempty"`
	ManifestHashes []string `json:"manifest_hashes,omitempty"`
	ManifestSource string   `json:"manifest_source,omitempty"`

	GrantHash string `json:"grant_hash,omitempty"`
	ClaimHash string `json:"claim_hash,omitempty"`

	Status   string    `json:"status"`
	Findings []Finding `json:"findings,omitempty"`

	ExpectedEvidenceCount   int           `json:"expected_evidence_count"`
	ReceivedEvidenceCount   int           `json:"received_evidence_count"`
	MissingEvidenceCount    int           `json:"missing_evidence_count"`
	LateEvidenceCount       int           `json:"late_evidence_count"`
	DuplicateEvidenceCount  int           `json:"duplicate_evidence_count"`
	ConflictCount           int           `json:"conflict_count"`
	UnexpectedEvidenceCount int           `json:"unexpected_evidence_count"`
	Expected                []EvidenceKey `json:"expected,omitempty"`
	Missing                 []EvidenceKey `json:"missing,omitempty"`

	ReceiptEvidenceHashes []string `json:"receipt_evidence_hashes,omitempty"`
	ExitMeterHashes       []string `json:"exit_meter_hashes,omitempty"`
	ExitMeterHash         string   `json:"exit_meter_hash,omitempty"`
	SessionEventHashes    []string `json:"session_event_hashes,omitempty"`

	ReceiptBatches int `json:"receipt_batches"`
	ExitMeters     int `json:"exit_meters"`
	SessionEvents  int `json:"session_events"`
	Manifests      int `json:"manifests"`

	ObserverReportHashes      []string                 `json:"observer_report_hashes,omitempty"`
	ObserverReports           []ObserverReportEvidence `json:"observer_reports,omitempty"`
	ObserverIDs               []string                 `json:"observer_ids,omitempty"`
	ObserverObservationPoints []string                 `json:"observer_observation_points,omitempty"`
	ObserverStatus            string                   `json:"observer_status,omitempty"`

	Scope              string   `json:"scope"`
	Limits             []string `json:"limits,omitempty"`
	SettlementEligible bool     `json:"settlement_eligible"`

	AuditTimestamp string `json:"audit_timestamp"`
	AuditorPub     []byte `json:"auditor_pub"`
	AuditorSig     []byte `json:"auditor_sig,omitempty"`
}

type pairState struct {
	mapping     LinkMapping
	sender      ed25519.PublicKey
	receiver    ed25519.PublicKey
	batches     int
	seqs        map[uint64]string
	evidenceIDs map[string]bool
	bytes       int64
	packets     int64
	minSeq      uint64
	maxSeq      uint64
}

// RunAudit verifies collected evidence against a manifest. It reuses the
// existing linkmeter batch and exit-meter validators; it does not implement a
// second receipt verifier.
func RunAudit(in AuditInput) AuditReport {
	now := time.Now
	if in.Now != nil {
		now = in.Now
	}
	at := now().UTC()
	rep := AuditReport{
		Version:            AuditVersion,
		Session:            in.Session,
		FlowID:             in.FlowID,
		Epoch:              in.Epoch,
		GrantHash:          in.GrantHash,
		ClaimHash:          in.ClaimHash,
		Status:             StatusUnverified,
		AuditTimestamp:     FormatTime(at),
		Scope:              ScopeText,
		SettlementEligible: SettlementEligible,
		ObserverStatus:     ObserverStatusNotProvided,
		Limits: []string{
			"evidence is submitted by participants and can be withheld or fabricated by colluding parties",
			"independent observer reports are advisory only and never a settlement input",
			"missing evidence or missing observer reports are not proof of fraud and do not change any settlement amount",
		},
	}

	conflict := false
	unverified := false
	incomplete := false
	find := func(code, severity, msg string) {
		rep.Findings = append(rep.Findings, Finding{Code: code, Severity: severity, Message: msg})
	}
	findLink := func(code, severity, msg, link, dir, evID string) {
		rep.Findings = append(rep.Findings, Finding{Code: code, Severity: severity, Message: msg,
			LinkID: link, Direction: dir, EvidenceID: evID})
	}

	// Observer reports are advisory. A valid OBSERVED report is INFO, an
	// INCOMPLETE/UNAVAILABLE report is WARN, and a report that does not verify
	// under a pinned key is an ERROR finding (CONFLICT). None of these paths
	// touches L1 totals, an amount, a price or settlement eligibility.
	if len(in.Observer.ReportHashes) > 0 {
		rep.ObserverReportHashes = append([]string(nil), in.Observer.ReportHashes...)
		rep.ObserverStatus = ObserverStatusInterfaceOnly
		rep.Findings = append(rep.Findings, Finding{
			Code: "observer_interface_only", Severity: "INFO",
			Message: "observer report hashes recorded without verification; this path is legacy",
		})
	}
	if o := in.Observer.Evaluation; o != nil {
		rep.ObserverReportHashes = append(rep.ObserverReportHashes, o.ReportHashes...)
		rep.Findings = append(rep.Findings, o.Findings...)
		if o.Status != "" {
			rep.ObserverStatus = o.Status
		} else {
			rep.ObserverStatus = ObserverStatusEvaluated
		}
	}
	if ev := in.Observer.Evaluator; ev != nil {
		eval, err := ev.EvaluateObserverReports(in.Session, in.Epoch)
		if err != nil {
			rep.Findings = append(rep.Findings, Finding{Code: "observer_evaluation_failed", Severity: "WARN", Message: err.Error()})
		} else {
			rep.ObserverReportHashes = append(rep.ObserverReportHashes, eval.ReportHashes...)
			rep.Findings = append(rep.Findings, eval.Findings...)
			if eval.Status != "" {
				rep.ObserverStatus = eval.Status
			} else {
				rep.ObserverStatus = ObserverStatusEvaluated
			}
		}
	}
	if len(in.Observer.Reports) > 0 {
		if applyObserverReports(&rep, in.Observer.Reports) {
			conflict = true
		}
	}

	if in.Session == "" {
		rep.Findings = append(rep.Findings, Finding{Code: "session_missing", Severity: "ERROR", Message: "audit has no session"})
		rep.ConflictCount = countConflictFindings(rep.Findings)
		if conflict || rep.ConflictCount > 0 {
			rep.Status = StatusConflict
		} else {
			rep.Status = StatusUnverified
		}
		rep.finishHashes()
		return rep
	}

	// ---- manifest ----
	m, source, ok := selectInputManifest(in)
	if !ok {
		find("manifest_missing", "ERROR", "no signed session evidence manifest: expected links/directions cannot be verified")
		rep.ConflictCount = countConflictFindings(rep.Findings)
		if conflict || rep.ConflictCount > 0 {
			rep.Status = StatusConflict
		} else {
			rep.Status = StatusUnverified
		}
		rep.finishHashes()
		return rep
	}
	rep.ManifestID = m.ManifestID
	rep.ManifestHash = m.ManifestHash
	rep.ManifestSource = source
	if in.FlowID == "" {
		rep.FlowID = m.FlowID
	}
	if m.SessionID != in.Session {
		conflict = true
		find("manifest_session_mismatch", "ERROR", fmt.Sprintf("manifest session %q, audit session %q", m.SessionID, in.Session))
	}
	if m.Epoch != in.Epoch {
		conflict = true
		find("manifest_epoch_mismatch", "ERROR", fmt.Sprintf("manifest epoch %d, audit epoch %d", m.Epoch, in.Epoch))
	}
	if in.FlowID != "" && m.FlowID != in.FlowID {
		conflict = true
		find("manifest_flow_mismatch", "ERROR", fmt.Sprintf("manifest flow %q, audit flow %q", m.FlowID, in.FlowID))
	}
	structureOK := true
	if err := m.Validate(); err != nil {
		structureOK = false
		unverified = true
		find("manifest_invalid", "ERROR", err.Error())
	}
	// Signature and producer trust. A structurally invalid document is already
	// UNVERIFIED; only a well-formed document whose hash/signature fails is a
	// CONFLICT (tampering), not merely unverifiable.
	if structureOK {
		if selfErr := m.Verify(m.ProducerPub); selfErr != nil {
			conflict = true
			find("manifest_invalid_signature", "ERROR", selfErr.Error())
		}
	}
	if len(in.ClientKey) != ed25519.PublicKeySize {
		unverified = true
		find("manifest_producer_unverified", "ERROR", "no grant receipt key available to anchor the manifest producer")
	} else if !bytes.Equal(m.ProducerPub, in.ClientKey) {
		unverified = true
		find("manifest_untrusted_producer", "ERROR",
			fmt.Sprintf("manifest producer %x is not the grant client %x", m.ProducerPub, in.ClientKey))
	}
	if in.RequireFinal && !m.Final {
		incomplete = true
		find("manifest_not_final", "ERROR", "a final manifest was required but the selected manifest is open")
	}
	deadline, derr := m.Deadline()
	if derr != nil {
		unverified = true
		find("manifest_deadline_invalid", "ERROR", derr.Error())
		deadline = at
	} else if at.After(deadline) {
		find("manifest_deadline_passed", "WARN", fmt.Sprintf("evidence deadline %s has passed", m.EvidenceDeadline))
	}

	// Grant/claim anchors.
	if in.GrantHash == "" || in.ClaimHash == "" {
		unverified = true
		find("grant_claim_anchor_missing", "ERROR", "no grant/claim hash available to bind the manifest")
	} else {
		if m.GrantHash != in.GrantHash {
			conflict = true
			find("manifest_grant_mismatch", "ERROR", fmt.Sprintf("manifest grant_hash %s, expected %s", m.GrantHash, in.GrantHash))
		}
		if m.ClaimHash != in.ClaimHash {
			conflict = true
			find("manifest_claim_mismatch", "ERROR", fmt.Sprintf("manifest claim_hash %s, expected %s", m.ClaimHash, in.ClaimHash))
		}
	}

	expectedTypes := m.ExpectedTypes()
	pairs := m.ExpectedPairs()
	pairMap := make(map[string]*pairState, len(pairs))
	expectedKeys := make([]EvidenceKey, 0, len(pairs)+2)
	for _, p := range pairs {
		ps := &pairState{
			mapping:     p,
			seqs:        map[uint64]string{},
			evidenceIDs: map[string]bool{},
		}
		if k, ok := m.NodeKey(p.SenderNodeID); ok {
			ps.sender = k
		}
		if k, ok := m.NodeKey(p.ReceiverNodeID); ok {
			ps.receiver = k
		}
		pairMap[pairKey(p.LinkID, p.Direction)] = ps
		expectedKeys = append(expectedKeys, EvidenceKey{Kind: string(TypeBatchReceipt), LinkID: p.LinkID, Direction: p.Direction})
	}
	expectExit := expectedTypes[TypeExitMeter]
	if expectExit {
		expectedKeys = append(expectedKeys, EvidenceKey{Kind: string(TypeExitMeter)})
	}
	expectEvents := expectedTypes[TypeSessionEvent]
	if expectEvents {
		expectedKeys = append(expectedKeys, EvidenceKey{Kind: string(TypeSessionEvent)})
	}
	rep.Expected = expectedKeys
	rep.ExpectedEvidenceCount = len(expectedKeys)

	// ---- stored conflicts ----
	for _, c := range in.Conflicts {
		if c.Session != "" && c.Session != in.Session {
			continue
		}
		conflict = true
		find("evidence_conflict", "ERROR", fmt.Sprintf("collector conflict %s: %s", c.Kind, c.Detail))
	}

	// ---- records ----
	seenEvidence := map[string]string{} // evidence id -> body hash
	seenBatch := map[string]string{}    // link/direction/batch id -> evidence id
	seenMeterHash := map[string]bool{}
	validReceipts := 0
	var meters []exitmeter.Record
	var startEvent, closeEvent bool
	var exitKeySet = len(in.ExitKey) == ed25519.PublicKeySize

	sorted := append([]Record(nil), in.Records...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].ReceivedAt != sorted[j].ReceivedAt {
			return sorted[i].ReceivedAt < sorted[j].ReceivedAt
		}
		return sorted[i].EvidenceID < sorted[j].EvidenceID
	})

	for _, rec := range sorted {
		if rec.Session != in.Session {
			continue
		}
		if rec.Epoch != in.Epoch {
			conflict = true
			findLink("evidence_epoch_mismatch", "ERROR",
				fmt.Sprintf("evidence epoch %d, audit epoch %d", rec.Epoch, in.Epoch), rec.LinkID, rec.Direction, rec.EvidenceID)
			continue
		}
		if rec.BodyHash == "" || HashBytes(rec.Body) != rec.BodyHash {
			conflict = true
			findLink("evidence_body_hash_mismatch", "ERROR", "stored body does not match its body hash",
				rec.LinkID, rec.Direction, rec.EvidenceID)
			continue
		}
		if prev, ok := seenEvidence[rec.EvidenceID]; ok {
			if prev != rec.BodyHash {
				conflict = true
				findLink("evidence_id_collision", "ERROR", "same evidence id with two body hashes",
					rec.LinkID, rec.Direction, rec.EvidenceID)
			}
			rep.DuplicateEvidenceCount++
			continue
		}
		seenEvidence[rec.EvidenceID] = rec.BodyHash

		if got, err := ParseTime(rec.ReceivedAt); err == nil && !deadline.IsZero() && got.After(deadline) {
			rep.LateEvidenceCount++
		}

		switch rec.Type {
		case TypeManifest:
			rep.Manifests++
			rep.ManifestHashes = append(rep.ManifestHashes, rec.EvidenceID)
		case TypeBatchReceipt:
			var probe linkmeter.BatchReceipt
			if err := json.Unmarshal(rec.Body, &probe); err != nil {
				conflict = true
				findLink("receipt_invalid", "ERROR", "decode BatchReceipt: "+err.Error(), rec.LinkID, rec.Direction, rec.EvidenceID)
				continue
			}
			pk := pairKey(probe.LinkID, linkmeter.DirectionName(probe.Direction))
			ps, expected := pairMap[pk]
			if !expected {
				// Extra evidence is recorded as unexpected, not a conflict, and
				// is never allowed to satisfy an expected link.
				rep.UnexpectedEvidenceCount++
				findLink("receipt_unexpected", "WARN",
					fmt.Sprintf("evidence for link %s/%s is not expected by the manifest", probe.LinkID, linkmeter.DirectionName(probe.Direction)),
					probe.LinkID, linkmeter.DirectionName(probe.Direction), rec.EvidenceID)
				continue
			}
			b, err := decodeReceipt(rec)
			if err != nil {
				conflict = true
				findLink("receipt_invalid", "ERROR", err.Error(), rec.LinkID, rec.Direction, rec.EvidenceID)
				continue
			}
			batchKey := pk + "\x00" + fmt.Sprintf("%d", b.BatchID)
			if prev, ok := seenBatch[batchKey]; ok && prev != rec.EvidenceID {
				conflict = true
				findLink("receipt_batch_conflict", "ERROR",
					fmt.Sprintf("batch_id %d appears in two different evidence documents", b.BatchID),
					b.LinkID, linkmeter.DirectionName(b.Direction), rec.EvidenceID)
				continue
			}
			seenBatch[batchKey] = rec.EvidenceID
			if len(ps.sender) > 0 && !bytes.Equal(ps.sender, b.Sender) {
				conflict = true
				findLink("receipt_sender_mismatch", "ERROR",
					fmt.Sprintf("batch sender %x, manifest expects %x", b.Sender, ps.sender),
					b.LinkID, linkmeter.DirectionName(b.Direction), rec.EvidenceID)
			}
			if len(ps.receiver) > 0 && !bytes.Equal(ps.receiver, b.Receiver) {
				conflict = true
				findLink("receipt_receiver_mismatch", "ERROR",
					fmt.Sprintf("batch receiver %x, manifest expects %x", b.Receiver, ps.receiver),
					b.LinkID, linkmeter.DirectionName(b.Direction), rec.EvidenceID)
			}
			if err := linkmeter.BitmapForeach(b.AcceptedBitmap, b.FirstSeq, func(seq uint64) error {
				if other, ok := ps.seqs[seq]; ok && other != rec.EvidenceID {
					return fmt.Errorf("seq %d already covered by %s", seq, other)
				}
				ps.seqs[seq] = rec.EvidenceID
				return nil
			}); err != nil {
				conflict = true
				findLink("receipt_sequence_conflict", "ERROR", err.Error(), b.LinkID, linkmeter.DirectionName(b.Direction), rec.EvidenceID)
				continue
			}
			ps.batches++
			ps.bytes += int64(b.AcceptedBytes)
			ps.packets += int64(b.AcceptedFrames)
			ps.evidenceIDs[rec.EvidenceID] = true
			if ps.minSeq == 0 || b.FirstSeq < ps.minSeq {
				ps.minSeq = b.FirstSeq
			}
			if b.LastSeq > ps.maxSeq {
				ps.maxSeq = b.LastSeq
			}
			validReceipts++
			rep.ReceiptEvidenceHashes = append(rep.ReceiptEvidenceHashes, rec.EvidenceID)
			if b.Epoch != m.Epoch {
				conflict = true
				findLink("receipt_epoch_mismatch", "ERROR", "receipt epoch differs from manifest", b.LinkID, linkmeter.DirectionName(b.Direction), rec.EvidenceID)
			}
			if m.SequencePolicy.EpochBoundBatchIDs && b.BatchID>>32 != uint64(m.Epoch) {
				conflict = true
				findLink("receipt_batch_epoch_mismatch", "ERROR", "batch id does not embed the manifest epoch", b.LinkID, linkmeter.DirectionName(b.Direction), rec.EvidenceID)
			}
		case TypeExitMeter:
			recMeter, err := decodeExitMeter(rec)
			if err != nil {
				conflict = true
				findLink("exit_meter_invalid", "ERROR", err.Error(), "", "", rec.EvidenceID)
				continue
			}
			hash, _ := recMeter.Hash()
			if seenMeterHash[hash] {
				rep.DuplicateEvidenceCount++
				continue
			}
			seenMeterHash[hash] = true
			if !exitKeySet {
				unverified = true
				find("exit_meter_key_unverified", "ERROR", "no claim receipt key available to verify the exit meter")
			} else if err := recMeter.Verify(in.ExitKey); err != nil {
				conflict = true
				findLink("exit_meter_bad_signature", "ERROR", err.Error(), "", "", rec.EvidenceID)
				continue
			}
			meters = append(meters, recMeter)
			rep.ExitMeterHashes = append(rep.ExitMeterHashes, rec.EvidenceID)
			rep.ExitMeters++
		case TypeSessionEvent:
			ev, err := decodeEvent(rec)
			if err != nil {
				conflict = true
				findLink("session_event_invalid", "ERROR", err.Error(), "", "", rec.EvidenceID)
				continue
			}
			if _, ok := m.NodeKey(ev.NodeID); !ok {
				conflict = true
				findLink("session_event_unexpected_signer", "ERROR",
					fmt.Sprintf("session event signer %s is not an expected node", ev.NodeID), "", "", rec.EvidenceID)
			}
			switch ev.Event {
			case EventStart:
				startEvent = true
			case EventClose:
				closeEvent = true
			case EventError:
				rep.Findings = append(rep.Findings, Finding{Code: "session_error_event", Severity: "WARN",
					Message: "session reported an ERROR event", EvidenceID: rec.EvidenceID})
			}
			rep.SessionEventHashes = append(rep.SessionEventHashes, rec.EvidenceID)
			rep.SessionEvents++
		}
	}
	// Exit-meter monotonicity across snapshots.
	if len(meters) > 1 {
		sort.SliceStable(meters, func(i, j int) bool {
			if meters[i].CreatedAt != meters[j].CreatedAt {
				return meters[i].CreatedAt < meters[j].CreatedAt
			}
			hi, _ := meters[i].Hash()
			hj, _ := meters[j].Hash()
			return hi < hj
		})
		for i := 1; i < len(meters); i++ {
			// CreatedAt has second granularity in the signed exit-meter schema.
			// Two snapshots inside the same second cannot be ordered reliably,
			// so monotonicity is only enforced across distinct timestamps.
			if meters[i].CreatedAt == meters[i-1].CreatedAt {
				continue
			}
			if counterRegression(meters[i-1].Counters, meters[i].Counters) {
				conflict = true
				find("exit_meter_regression", "ERROR", "exit meter counters decreased between snapshots")
			}
		}
	}
	if exitKeySet && len(meters) > 0 {
		anchors := linkmeter.AuditAnchors{
			Session: in.Session, FlowID: rep.FlowID, Epoch: in.Epoch,
			ClaimReceiptPub: in.ExitKey,
		}
		evs := linkmeter.VerifyExitEvidence(anchors, meters, in.ForwardL1Bytes, in.ReverseL1Bytes, in.ReverseChecked)
		for _, ev := range evs {
			if ev.Status != linkmeter.AuditPass {
				conflict = true
				find("exit_meter_cross_check", "ERROR", ev.Error)
			}
			for _, note := range ev.Notes {
				rep.Findings = append(rep.Findings, Finding{Code: "exit_meter_note", Severity: "INFO", Message: note})
			}
		}
	}

	// ---- expected ranges and per-pair completeness ----
	rangeMap := map[string]EvidenceRange{}
	for _, r := range m.ActualRanges {
		rangeMap[pairKey(r.LinkID, r.Direction)] = r
	}
	var missing []EvidenceKey
	received := 0
	for _, p := range pairs {
		ps := pairMap[pairKey(p.LinkID, p.Direction)]
		if ps == nil {
			continue
		}
		if ps.batches == 0 {
			missing = append(missing, EvidenceKey{Kind: string(TypeBatchReceipt), LinkID: p.LinkID, Direction: p.Direction})
			continue
		}
		received++
		if r, ok := rangeMap[pairKey(p.LinkID, p.Direction)]; ok {
			if r.LastSeq-r.FirstSeq > maxCoverageScan {
				conflict = true
				findLink("receipt_range_too_large", "ERROR",
					fmt.Sprintf("registered range %d..%d exceeds the %d-sequence audit bound", r.FirstSeq, r.LastSeq, maxCoverageScan),
					p.LinkID, p.Direction, "")
				continue
			}
			var gaps int
			for seq := r.FirstSeq; seq <= r.LastSeq; seq++ {
				if _, ok := ps.seqs[seq]; !ok {
					gaps++
				}
				if seq == ^uint64(0) {
					break
				}
			}
			if gaps > 0 {
				incomplete = true
				findLink("receipt_range_incomplete", "ERROR",
					fmt.Sprintf("registered range %d..%d has %d missing sequences", r.FirstSeq, r.LastSeq, gaps),
					p.LinkID, p.Direction, "")
			}
			for seq := range ps.seqs {
				if seq < r.FirstSeq || seq > r.LastSeq {
					conflict = true
					findLink("receipt_outside_range", "ERROR",
						fmt.Sprintf("evidence sequence %d is outside the registered range %d..%d", seq, r.FirstSeq, r.LastSeq),
						p.LinkID, p.Direction, "")
					break
				}
			}
			if ps.minSeq > r.FirstSeq || ps.maxSeq < r.LastSeq {
				incomplete = true
				findLink("receipt_range_not_covered", "ERROR",
					fmt.Sprintf("evidence covers %d..%d, registered range is %d..%d", ps.minSeq, ps.maxSeq, r.FirstSeq, r.LastSeq),
					p.LinkID, p.Direction, "")
			}
		} else if m.SequencePolicy.RequireNoGaps {
			if ps.maxSeq-ps.minSeq > maxCoverageScan {
				conflict = true
				findLink("receipt_range_too_large", "ERROR", "evidence sequence span exceeds the audit bound", p.LinkID, p.Direction, "")
				continue
			}
			for seq := ps.minSeq; seq <= ps.maxSeq; seq++ {
				if _, ok := ps.seqs[seq]; !ok {
					incomplete = true
					findLink("receipt_gap", "ERROR",
						fmt.Sprintf("sequence %d is missing from the evidence", seq), p.LinkID, p.Direction, "")
					break
				}
			}
		}
	}
	if expectExit {
		if rep.ExitMeters == 0 {
			missing = append(missing, EvidenceKey{Kind: string(TypeExitMeter)})
		} else {
			received++
		}
	}
	if expectEvents {
		if !startEvent {
			missing = append(missing, EvidenceKey{Kind: string(TypeSessionEvent)})
		} else if m.Final && !closeEvent {
			missing = append(missing, EvidenceKey{Kind: string(TypeSessionEvent) + ":CLOSE"})
		} else {
			received++
		}
	}
	rep.Missing = missing
	rep.MissingEvidenceCount = len(missing)
	rep.ReceivedEvidenceCount = received
	if len(missing) > 0 {
		incomplete = true
	}
	if rep.LateEvidenceCount > 0 {
		incomplete = true
		find("evidence_late", "ERROR", fmt.Sprintf("%d evidence record(s) arrived after the deadline", rep.LateEvidenceCount))
	}

	// Cross-link totals in the same direction must agree. They are not compared
	// across directions and are never turned into a settlement amount.
	for _, dir := range m.ExpectedDirections {
		var states []*pairState
		for _, p := range pairs {
			if p.Direction != dir {
				continue
			}
			if ps := pairMap[pairKey(p.LinkID, p.Direction)]; ps != nil && ps.batches > 0 {
				states = append(states, ps)
			}
		}
		if len(states) < 2 {
			continue
		}
		for i := 1; i < len(states); i++ {
			if states[i].bytes != states[0].bytes || states[i].packets != states[0].packets {
				conflict = true
				findLink("cross_link_totals_mismatch", "ERROR",
					fmt.Sprintf("link totals bytes=%d packets=%d differ from %s bytes=%d packets=%d",
						states[i].bytes, states[i].packets, states[0].mapping.LinkID, states[0].bytes, states[0].packets),
					states[i].mapping.LinkID, dir, "")
			}
		}
	}
	rep.ReceiptBatches = validReceipts

	rep.ConflictCount = countConflictFindings(rep.Findings)
	rep.finishHashes()
	if len(rep.ExitMeterHashes) > 0 {
		rep.ExitMeterHash = rep.ExitMeterHashes[0]
	}

	switch {
	case conflict || rep.ConflictCount > 0:
		rep.Status = StatusConflict
	case unverified:
		rep.Status = StatusUnverified
	case incomplete:
		rep.Status = StatusIncomplete
	default:
		rep.Status = StatusConsistent
	}
	return rep
}

// applyObserverReports records verified observer evidence and maps its status
// to an audit finding. It returns true only for a report that failed
// verification (tampered/malformed/wrong key), which is the only observer
// condition that becomes a CONFLICT. INCOMPLETE/UNAVAILABLE are WARN and never
// change the overall evidence status by themselves. The function never reads
// or compares interface/L1 byte totals.
func applyObserverReports(rep *AuditReport, reports []ObserverReportEvidence) (conflict bool) {
	seenHash := map[string]bool{}
	ids := map[string]bool{}
	points := map[string]bool{}
	anyInvalid, anyIncomplete, anyUnavailable := false, false, false

	for _, o := range reports {
		if o.ReportHash != "" {
			if seenHash[o.ReportHash] {
				continue
			}
			seenHash[o.ReportHash] = true
			rep.ObserverReportHashes = append(rep.ObserverReportHashes, o.ReportHash)
		}
		rep.ObserverReports = append(rep.ObserverReports, o)
		if o.ObserverID != "" {
			ids[o.ObserverID] = true
		}
		if o.ObservationPoint != "" {
			points[o.ObservationPoint] = true
		}
		label := o.ObserverID
		if label == "" {
			label = "unknown-observer"
		}
		where := o.ObservationPoint
		if where == "" {
			where = "unknown-point"
		}
		if o.Direction != "" {
			where += "/" + o.Direction
		}
		switch {
		case !o.Valid:
			anyInvalid = true
			conflict = true
			rep.Findings = append(rep.Findings, Finding{
				Code: "observer_report_invalid", Severity: "ERROR",
				Message:   fmt.Sprintf("observer report %s at %s is not trusted: %s", label, where, o.Reason),
				Direction: o.Direction, EvidenceID: o.ReportHash,
			})
		case o.Status == ObserverStatusObserved:
			rep.Findings = append(rep.Findings, Finding{
				Code: "observer_report_observed", Severity: "INFO",
				Message:   fmt.Sprintf("observer %s reported OBSERVED at %s; advisory only, not a settlement input", label, where),
				Direction: o.Direction, EvidenceID: o.ReportHash,
			})
		case o.Status == ObserverStatusIncomplete:
			anyIncomplete = true
			rep.Findings = append(rep.Findings, Finding{
				Code: "observer_report_incomplete", Severity: "WARN",
				Message: fmt.Sprintf("observer %s reported INCOMPLETE at %s: %s; advisory only, not a settlement input",
					label, where, o.Reason),
				Direction: o.Direction, EvidenceID: o.ReportHash,
			})
		case o.Status == ObserverStatusUnavailable:
			anyUnavailable = true
			rep.Findings = append(rep.Findings, Finding{
				Code: "observer_report_unavailable", Severity: "WARN",
				Message: fmt.Sprintf("observer %s reported UNAVAILABLE at %s: %s; advisory only, not a settlement input",
					label, where, o.Reason),
				Direction: o.Direction, EvidenceID: o.ReportHash,
			})
		default:
			anyInvalid = true
			conflict = true
			rep.Findings = append(rep.Findings, Finding{
				Code: "observer_report_invalid", Severity: "ERROR",
				Message: fmt.Sprintf("observer report %s at %s has unknown status %q; advisory only, not a settlement input",
					label, where, o.Status),
				Direction: o.Direction, EvidenceID: o.ReportHash,
			})
		}
	}

	switch {
	case anyInvalid:
		rep.ObserverStatus = ObserverStatusInvalid
	case anyIncomplete:
		rep.ObserverStatus = ObserverStatusIncomplete
	case anyUnavailable:
		rep.ObserverStatus = ObserverStatusUnavailable
	default:
		rep.ObserverStatus = ObserverStatusObserved
	}
	for id := range ids {
		rep.ObserverIDs = append(rep.ObserverIDs, id)
	}
	for p := range points {
		rep.ObserverObservationPoints = append(rep.ObserverObservationPoints, p)
	}
	sort.Strings(rep.ObserverIDs)
	sort.Strings(rep.ObserverObservationPoints)
	sort.SliceStable(rep.ObserverReports, func(i, j int) bool {
		a, b := rep.ObserverReports[i], rep.ObserverReports[j]
		if a.ObserverID != b.ObserverID {
			return a.ObserverID < b.ObserverID
		}
		if a.ObservationPoint != b.ObservationPoint {
			return a.ObservationPoint < b.ObservationPoint
		}
		if a.Direction != b.Direction {
			return a.Direction < b.Direction
		}
		return a.ReportHash < b.ReportHash
	})
	return conflict
}

// maxCoverageScan bounds the sequence-by-sequence coverage loop so a hostile
// manifest range cannot make the auditor allocate/iterate unboundedly. It is
// far above the MVP batch window (256 frames) but still a hard ceiling.
const maxCoverageScan = uint64(1) << 20

// countConflictFindings reports how many ERROR findings describe contradictory
// or invalid evidence. Incomplete and unverified findings are counted by their
// own status, not as conflicts.
func countConflictFindings(fs []Finding) int {
	nonConflict := map[string]bool{
		"manifest_missing":             true,
		"manifest_invalid":             true,
		"manifest_producer_unverified": true,
		"manifest_untrusted_producer":  true,
		"manifest_deadline_invalid":    true,
		"grant_claim_anchor_missing":   true,
		"exit_meter_key_unverified":    true,
		"manifest_not_final":           true,
		"receipt_range_incomplete":     true,
		"receipt_range_not_covered":    true,
		"receipt_gap":                  true,
		"evidence_late":                true,
		"session_missing":              true,
	}
	n := 0
	for _, f := range fs {
		if f.Severity == "ERROR" && !nonConflict[f.Code] {
			n++
		}
	}
	return n
}

func selectInputManifest(in AuditInput) (Manifest, string, bool) {
	if in.Manifest != nil {
		return *in.Manifest, "provided", true
	}
	return SelectManifest(in.Records, in.Session, in.Epoch)
}

func pairKey(linkID, direction string) string { return linkID + "\x00" + direction }

func decodeReceipt(rec Record) (linkmeter.BatchReceipt, error) {
	var b linkmeter.BatchReceipt
	if err := json.Unmarshal(rec.Body, &b); err != nil {
		return b, fmt.Errorf("decode BatchReceipt: %w", err)
	}
	if err := b.Validate(); err != nil {
		return b, fmt.Errorf("invalid BatchReceipt: %w", err)
	}
	if err := linkmeter.VerifyBatchBoth(b); err != nil {
		return b, fmt.Errorf("BatchReceipt signatures: %w", err)
	}
	if b.Session != rec.Session || b.FlowID != rec.FlowID || b.LinkID != rec.LinkID ||
		linkmeter.DirectionName(b.Direction) != rec.Direction || b.Epoch != rec.Epoch || b.BatchID != rec.BatchID {
		return b, fmt.Errorf("stored record summary does not match the BatchReceipt body")
	}
	return b, nil
}

func decodeExitMeter(rec Record) (exitmeter.Record, error) {
	r, err := exitmeter.Unmarshal(rec.Body)
	if err != nil {
		return r, err
	}
	if err := r.Validate(); err != nil {
		return r, fmt.Errorf("invalid ExitMeter: %w", err)
	}
	if r.Session != rec.Session || r.Epoch != rec.Epoch || r.FlowID != rec.FlowID {
		return r, fmt.Errorf("stored record summary does not match the ExitMeter body")
	}
	return r, nil
}

func decodeEvent(rec Record) (SessionEvent, error) {
	var ev SessionEvent
	if err := json.Unmarshal(rec.Body, &ev); err != nil {
		return ev, fmt.Errorf("decode SessionEvent: %w", err)
	}
	if err := ev.Validate(); err != nil {
		return ev, fmt.Errorf("invalid SessionEvent: %w", err)
	}
	pub, err := ev.NodeKey()
	if err != nil {
		return ev, err
	}
	if err := ev.Verify(pub); err != nil {
		return ev, err
	}
	if ev.Session != rec.Session || ev.Epoch != rec.Epoch || ev.FlowID != rec.FlowID {
		return ev, fmt.Errorf("stored record summary does not match the SessionEvent body")
	}
	return ev, nil
}

func counterRegression(prev, cur exitmeter.Counters) bool {
	return cur.AcceptedIPForward < prev.AcceptedIPForward ||
		cur.AcceptedIPReverse < prev.AcceptedIPReverse ||
		cur.EgressBytes < prev.EgressBytes ||
		cur.IngressBytes < prev.IngressBytes ||
		cur.ConsumedCredits < prev.ConsumedCredits
}

func (r *AuditReport) finishHashes() {
	sort.Strings(r.ReceiptEvidenceHashes)
	sort.Strings(r.ExitMeterHashes)
	sort.Strings(r.SessionEventHashes)
	sort.Strings(r.ManifestHashes)
	r.ObserverReportHashes = dedupeSorted(r.ObserverReportHashes)
	r.ObserverIDs = dedupeSorted(r.ObserverIDs)
	r.ObserverObservationPoints = dedupeSorted(r.ObserverObservationPoints)
}

// dedupeSorted sorts and removes duplicate strings in place.
func dedupeSorted(in []string) []string {
	if len(in) == 0 {
		return in
	}
	sort.Strings(in)
	out := in[:1]
	for _, s := range in[1:] {
		if s != out[len(out)-1] {
			out = append(out, s)
		}
	}
	return out
}

func (r AuditReport) message() []byte {
	c := r
	c.AuditorSig = nil
	b, _ := json.Marshal(c)
	out := make([]byte, 0, len(auditDomain)+1+len(b))
	out = append(out, auditDomain...)
	out = append(out, '\n')
	out = append(out, b...)
	return out
}

// Sign signs the report with the auditor key. An INCOMPLETE/CONFLICT/
// UNVERIFIED report is signed too: the diagnostic stays verifiable.
func (r *AuditReport) Sign(priv ed25519.PrivateKey) error {
	if r == nil {
		return fmt.Errorf("evidence: nil audit report")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("evidence: auditor key is %d bytes", len(priv))
	}
	r.AuditorPub = append([]byte(nil), priv.Public().(ed25519.PublicKey)...)
	r.AuditorSig = ed25519.Sign(priv, r.message())
	return nil
}

// Verify checks the auditor signature under pub.
func (r AuditReport) Verify(pub ed25519.PublicKey) error {
	if r.Version != AuditVersion {
		return fmt.Errorf("evidence: audit report version %d, want %d", r.Version, AuditVersion)
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("evidence: auditor key is %d bytes", len(pub))
	}
	if !bytes.Equal(r.AuditorPub, pub) {
		return fmt.Errorf("evidence: report auditor_pub does not match the expected key")
	}
	if len(r.AuditorSig) != ed25519.SignatureSize {
		return fmt.Errorf("evidence: audit report has no signature")
	}
	if !ed25519.Verify(pub, r.message(), r.AuditorSig) {
		return fmt.Errorf("evidence: audit report signature invalid")
	}
	return nil
}

// Hash returns the stable report id.
func (r AuditReport) Hash() (string, error) { return HashBytes(r.message()), nil }

// StatusLine is a compact one-line summary for CLI output.
func (r AuditReport) StatusLine() string {
	h, _ := r.Hash()
	return fmt.Sprintf("status=%s session=%s flow=%s epoch=%d manifest=%s source=%s expected=%d received=%d missing=%d late=%d duplicates=%d conflicts=%d batches=%d exit_meters=%d events=%d observer=%s observer_reports=%d hash=%s",
		r.Status, r.Session, r.FlowID, r.Epoch, r.ManifestID, r.ManifestSource,
		r.ExpectedEvidenceCount, r.ReceivedEvidenceCount, r.MissingEvidenceCount,
		r.LateEvidenceCount, r.DuplicateEvidenceCount, r.ConflictCount,
		r.ReceiptBatches, r.ExitMeters, r.SessionEvents,
		r.ObserverStatus, len(r.ObserverReports), h)
}

// FindingLines returns printable finding lines, most severe first.
func (r AuditReport) FindingLines() []string {
	order := map[string]int{"ERROR": 0, "WARN": 1, "INFO": 2}
	fs := append([]Finding(nil), r.Findings...)
	sort.SliceStable(fs, func(i, j int) bool {
		if order[fs[i].Severity] != order[fs[j].Severity] {
			return order[fs[i].Severity] < order[fs[j].Severity]
		}
		return fs[i].Code < fs[j].Code
	})
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		var b strings.Builder
		b.WriteString("finding severity=")
		b.WriteString(f.Severity)
		b.WriteString(" code=")
		b.WriteString(f.Code)
		if f.LinkID != "" {
			b.WriteString(" link=")
			b.WriteString(f.LinkID)
		}
		if f.Direction != "" {
			b.WriteString(" direction=")
			b.WriteString(f.Direction)
		}
		if f.EvidenceID != "" {
			b.WriteString(" evidence=")
			b.WriteString(f.EvidenceID)
		}
		b.WriteString(" message=")
		b.WriteString(f.Message)
		out = append(out, b.String())
	}
	return out
}
