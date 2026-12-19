package nodesettle_test

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/coverage"
	"dvpn-sim/internal/evidence"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/nodesettle"
	"dvpn-sim/internal/usage"
)

func setSingleProvenanceReceipt(f *buildFixture, t *testing.T, r linkmeter.BatchReceipt, source, submitted string) {
	t.Helper()
	h, err := linkmeter.ReceiptHash(r)
	if err != nil {
		t.Fatal(err)
	}
	f.coverage.Provenance[0].Receipts = []coverage.ReceiptProvenance{{
		Hash: h, TimeSource: source, SubmittedAt: submitted,
	}}
}

func TestBuildProvenanceConsumesOnlyListedReceipts(t *testing.T) {
	f := newBuildFixture(t)
	linkID := linkmeter.LinkID(f.session, 1)
	original := f.receipts[0]
	replacement := makeBuildReceipt(t, f.session, f.flow, f.epoch, linkID, linkmeter.Forward,
		f.nodeKey, f.peerKey, 2, 1, 6, seqs(1, 6), 600, buildBase.Add(2*time.Minute))

	// Same counts/bytes/endpoints but a different receipt must not satisfy the
	// provenance hash for the original receipt.
	f.receipts = []linkmeter.BatchReceipt{replacement}
	if _, err := f.build(buildBase.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "missing from the input ledger") {
		t.Fatalf("replacement-only ledger err=%v, want missing provenance receipt", err)
	}

	// With both present, only the listed receipt is consumed; the unlisted
	// replacement does not add bytes/frames or hashes to the report.
	f.receipts = []linkmeter.BatchReceipt{original, replacement}
	rep, err := f.build(buildBase.Add(time.Hour))
	if err != nil {
		t.Fatalf("listed receipt with extra unlisted receipt rejected: %v", err)
	}
	origHash, err := nodesettle.ReceiptHash(original)
	if err != nil {
		t.Fatal(err)
	}
	replHash, err := nodesettle.ReceiptHash(replacement)
	if err != nil {
		t.Fatal(err)
	}
	if rep.VerifiedBytes != 600 || rep.VerifiedPackets != 6 || len(rep.ReceiptHashes) != 1 || rep.ReceiptHashes[0] != origHash {
		t.Fatalf("report used unlisted receipt: verified=%d/%d hashes=%v want %s", rep.VerifiedBytes, rep.VerifiedPackets, rep.ReceiptHashes, origHash)
	}
	for _, h := range rep.ReceiptHashes {
		if h == replHash {
			t.Fatal("report included unlisted replacement receipt hash")
		}
	}
}

func TestBuildRejectsWrongPeerAndOutOfRangeProvenanceReceipt(t *testing.T) {
	// Wrong peer: provenance lists a validly signed receipt whose receiver is
	// not the manifest's expected receiver peer.
	f := newBuildFixture(t)
	thirdKey := usageKey(t)
	linkID := linkmeter.LinkID(f.session, 1)
	wrongPeer := makeBuildReceipt(t, f.session, f.flow, f.epoch, linkID, linkmeter.Forward,
		f.nodeKey, thirdKey, 1, 1, 6, seqs(1, 6), 600, buildBase.Add(2*time.Minute))
	f.receipts = []linkmeter.BatchReceipt{wrongPeer}
	setSingleProvenanceReceipt(f, t, wrongPeer, coverage.TimeSourceReceiptCreatedAt, "")
	if _, err := f.build(buildBase.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "endpoints") {
		t.Fatalf("wrong peer err=%v, want endpoint mismatch", err)
	}

	// Out-of-range sequence: provenance lists a valid receipt whose accepted
	// sequence 7 is outside the registered range 1..6.
	f2 := newBuildFixture(t)
	outOfRange := makeBuildReceipt(t, f.session, f.flow, f.epoch, linkID, linkmeter.Forward,
		f2.nodeKey, f2.peerKey, 1, 1, 7, []uint64{1, 2, 3, 4, 5, 7}, 600, buildBase.Add(2*time.Minute))
	f2.receipts = []linkmeter.BatchReceipt{outOfRange}
	setSingleProvenanceReceipt(f2, t, outOfRange, coverage.TimeSourceReceiptCreatedAt, "")
	if _, err := f2.build(buildBase.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "outside the registered range") {
		t.Fatalf("out-of-range err=%v, want registered range rejection", err)
	}
}

func TestBuildProvenanceTimeSourceAndDeadline(t *testing.T) {
	// Collector time inside deadline must win over late signed CreatedAt.
	f := newBuildFixture(t)
	linkID := linkmeter.LinkID(f.session, 1)
	lateCreated := makeBuildReceipt(t, f.session, f.flow, f.epoch, linkID, linkmeter.Forward,
		f.nodeKey, f.peerKey, 1, 1, 6, seqs(1, 6), 600, buildBase.Add(31*time.Minute))
	f.receipts = []linkmeter.BatchReceipt{lateCreated}
	setSingleProvenanceReceipt(f, t, lateCreated, coverage.TimeSourceCollectorReceivedAt,
		buildBase.Add(2*time.Minute).UTC().Format(time.RFC3339Nano))
	rep, err := f.build(buildBase.Add(time.Hour))
	if err != nil {
		t.Fatalf("collector-time receipt rejected by CreatedAt: %v", err)
	}
	if rep.VerifiedBytes != 600 || rep.VerifiedPackets != 6 {
		t.Fatalf("verified=%d/%d", rep.VerifiedBytes, rep.VerifiedPackets)
	}

	// Collector time after deadline must reject even with on-time CreatedAt.
	f2 := newBuildFixture(t)
	receipt := f2.receipts[0]
	setSingleProvenanceReceipt(f2, t, receipt, coverage.TimeSourceCollectorReceivedAt,
		buildBase.Add(31*time.Minute).UTC().Format(time.RFC3339Nano))
	if _, err := f2.build(buildBase.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "after deadline+grace") {
		t.Fatalf("late collector time err=%v, want deadline rejection", err)
	}

	// Raw receipt_created_at uses signed CreatedAt; an inconsistent SubmittedAt
	// field is rejected by provenance validation.
	f3 := newBuildFixture(t)
	setSingleProvenanceReceipt(f3, t, f3.receipts[0], coverage.TimeSourceReceiptCreatedAt,
		buildBase.Add(2*time.Minute).UTC().Format(time.RFC3339Nano))
	if _, err := f3.build(buildBase.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "receipt_created_at") {
		t.Fatalf("receipt_created_at with submitted_at err=%v", err)
	}

	// When submission metadata is supplied, it must agree with provenance:
	// raw ledger metadata (zero SubmittedAt) cannot satisfy collector provenance.
	f4 := newBuildFixture(t)
	setSingleProvenanceReceipt(f4, t, f4.receipts[0], coverage.TimeSourceCollectorReceivedAt,
		buildBase.Add(2*time.Minute).UTC().Format(time.RFC3339Nano))
	buildWith := func(subs []coverage.Submission) error {
		_, err := nodesettle.Build(nodesettle.BuildInput{
			Coverage: f4.coverage, Grant: f4.grant, Claim: f4.claim,
			Receipts: f4.receipts, Submissions: subs,
			Session: f4.session, Node: f4.node,
			Direction: nodesettle.DirectionForward, Now: buildBase.Add(time.Hour),
		})
		return err
	}
	if err := buildWith([]coverage.Submission{{Receipt: f4.receipts[0]}}); err == nil || !strings.Contains(err.Error(), "time_source") {
		t.Fatalf("raw metadata vs collector provenance err=%v, want time_source mismatch", err)
	}
	if err := buildWith([]coverage.Submission{{Receipt: f4.receipts[0], SubmittedAt: buildBase.Add(2 * time.Minute)}}); err != nil {
		t.Fatalf("matching collector metadata rejected: %v", err)
	}
}

func TestBuildProvenanceFailsClosed(t *testing.T) {
	linkID := linkmeter.LinkID("matrix", 1)

	// Coverage v1 / missing provenance.
	f := newBuildFixture(t)
	f.coverage.Version = 1
	if _, err := f.build(buildBase.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "version") {
		t.Fatalf("v1 coverage err=%v", err)
	}
	f = newBuildFixture(t)
	f.coverage.Provenance = nil
	if _, err := f.build(buildBase.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "no provenance") {
		t.Fatalf("missing provenance err=%v", err)
	}

	// Missing ledger hash.
	f = newBuildFixture(t)
	f.receipts = nil
	if _, err := f.build(buildBase.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "missing from the input ledger") {
		t.Fatalf("missing ledger err=%v", err)
	}

	// Duplicate ledger hash (same receipt twice) is not exactly once.
	f = newBuildFixture(t)
	f.receipts = []linkmeter.BatchReceipt{f.receipts[0], f.receipts[0]}
	if _, err := f.build(buildBase.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "appears 2 times") {
		t.Fatalf("duplicate ledger receipt err=%v", err)
	}

	// Duplicate provenance hash.
	f = newBuildFixture(t)
	f.coverage.Provenance[0].Receipts = append(f.coverage.Provenance[0].Receipts, f.coverage.Provenance[0].Receipts[0])
	if _, err := f.build(buildBase.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "sorted/unique") {
		t.Fatalf("duplicate provenance hash err=%v", err)
	}

	// Unsorted provenance hashes with two valid receipts covering 1..6.
	f = newBuildFixture(t)
	r1 := makeBuildReceipt(t, f.session, f.flow, f.epoch, linkID, linkmeter.Forward,
		f.nodeKey, f.peerKey, 2, 1, 3, seqs(1, 3), 300, buildBase.Add(2*time.Minute))
	r2 := makeBuildReceipt(t, f.session, f.flow, f.epoch, linkID, linkmeter.Forward,
		f.nodeKey, f.peerKey, 3, 4, 6, seqs(4, 6), 300, buildBase.Add(2*time.Minute))
	f.receipts = []linkmeter.BatchReceipt{r1, r2}
	h1, _ := nodesettle.ReceiptHash(r1)
	h2, _ := nodesettle.ReceiptHash(r2)
	first, second := h1, h2
	if first < second {
		first, second = second, first
	}
	f.coverage.Provenance[0].Receipts = []coverage.ReceiptProvenance{
		{Hash: first, TimeSource: coverage.TimeSourceReceiptCreatedAt},
		{Hash: second, TimeSource: coverage.TimeSourceReceiptCreatedAt},
	}
	if _, err := f.build(buildBase.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "sorted/unique") {
		t.Fatalf("unsorted provenance hashes err=%v", err)
	}

	// Cell expected count must agree with provenance expected count.
	f = newBuildFixture(t)
	f.coverage.Cells[0].ExpectedCount = 7
	if _, err := f.build(buildBase.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "expected_count") {
		t.Fatalf("expected_count mismatch err=%v", err)
	}

	// Half receipt listed in provenance cannot satisfy dual-signature checks.
	f = newBuildFixture(t)
	half := f.receipts[0]
	half.SenderSignature = nil
	f.receipts = []linkmeter.BatchReceipt{half}
	setSingleProvenanceReceipt(f, t, half, coverage.TimeSourceReceiptCreatedAt, "")
	if _, err := f.build(buildBase.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "signatures") {
		t.Fatalf("half receipt err=%v", err)
	}

	// Cell endpoint identity must agree with pair provenance identity.
	f = newBuildFixture(t)
	f.coverage.Provenance[0].SenderPub = strings.Repeat("a", 64)
	if _, err := f.build(buildBase.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "does not match provenance") {
		t.Fatalf("endpoint identity mismatch err=%v", err)
	}
}

func TestBuildProvenanceClaimCapAndHeldStillApply(t *testing.T) {
	f := newBuildFixture(t)
	f.grant.MaxBytes = 599
	f.grant.MaxPackets = 6
	f.claim.Bytes = 600
	f.claim.Packets = 6
	usage.SignGrant(&f.grant, f.clientKey.Priv)
	f.claim.GrantHash, _ = usage.GrantHash(f.grant)
	usage.SignClaim(&f.claim, f.nodeKey.Priv)
	if _, err := f.build(buildBase.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "grant max_bytes") {
		t.Fatalf("grant cap err=%v", err)
	}

	// High coverage + Claim>Verified/within cap still records Held.
	f = newBuildFixture(t)
	f.grant.MaxBytes = 1000
	f.grant.MaxPackets = 10
	f.claim.Bytes = 650
	f.claim.Packets = 6
	usage.SignGrant(&f.grant, f.clientKey.Priv)
	f.claim.GrantHash, _ = usage.GrantHash(f.grant)
	usage.SignClaim(&f.claim, f.nodeKey.Priv)
	rep, err := f.build(buildBase.Add(time.Hour))
	if err != nil {
		t.Fatalf("held report err=%v", err)
	}
	if rep.VerifiedBytes != 600 || rep.HeldBytes != 50 || rep.HeldReason != "UNCONFIRMED_RECEIPTS" {
		t.Fatalf("verified=%d held=%d/%d reason=%q", rep.VerifiedBytes, rep.HeldBytes, rep.HeldPackets, rep.HeldReason)
	}
}

func TestBuildConflictScopeIsolation(t *testing.T) {
	f := newBuildFixture(t)
	linkID := linkmeter.LinkID(f.session, 1)
	original := f.receipts[0]
	// Same Link/Direction/BatchID but another session (BatchID counter is
	// epoch-bound, not session-bound) and another FlowID; both validly signed
	// unlisted receipts must not make the listed original a "conflict".
	foreignSession := makeBuildReceipt(t, "other-session", f.flow, f.epoch, linkID, linkmeter.Forward,
		f.nodeKey, f.peerKey, 1, 1, 6, seqs(1, 6), 900, buildBase.Add(2*time.Minute))
	wrongFlow := makeBuildReceipt(t, f.session, "other-flow", f.epoch, linkID, linkmeter.Forward,
		f.nodeKey, f.peerKey, 1, 1, 6, seqs(1, 6), 900, buildBase.Add(2*time.Minute))
	f.receipts = []linkmeter.BatchReceipt{original, foreignSession, wrongFlow}
	rep, err := f.build(buildBase.Add(time.Hour))
	if err != nil {
		t.Fatalf("unlisted foreign-session/wrong-flow receipts polluted conflict detection: %v", err)
	}
	origHash, err := nodesettle.ReceiptHash(original)
	if err != nil {
		t.Fatal(err)
	}
	if rep.VerifiedBytes != 600 || rep.VerifiedPackets != 6 || len(rep.ReceiptHashes) != 1 || rep.ReceiptHashes[0] != origHash {
		t.Fatalf("report verified=%d/%d hashes=%v want %s", rep.VerifiedBytes, rep.VerifiedPackets, rep.ReceiptHashes, origHash)
	}

	// A second valid signed body in the exact same Session/Flow/Epoch/Link/
	// Direction/BatchID scope must still be treated as a conflict.
	conflict := makeBuildReceipt(t, f.session, f.flow, f.epoch, linkID, linkmeter.Forward,
		f.nodeKey, f.peerKey, 1, 1, 3, seqs(1, 3), 300, buildBase.Add(2*time.Minute))
	f.receipts = []linkmeter.BatchReceipt{original, conflict}
	if _, err := f.build(buildBase.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "conflicting signed bodies") {
		t.Fatalf("same-scope conflict err=%v, want conflicting signed bodies rejection", err)
	}
}

func TestBuildIncompleteOtherLinkDoesNotBlockCompleteGrant(t *testing.T) {
	cases := []struct {
		name     string
		selfLink bool
		wantBErr string
	}{
		{name: "self-link incomplete pair with range", selfLink: true, wantBErr: "ambiguous coverage cells"},
		{name: "no registered range incomplete pair", selfLink: false, wantBErr: "AUDIT_INCOMPLETE"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newBuildFixture(t)
			linkA := linkmeter.LinkID(f.session, 1)
			linkB := linkmeter.LinkID(f.session, 0)
			peerID := hex.EncodeToString(f.peerKey.Pub)
			clientID := hex.EncodeToString(f.clientKey.Pub)

			buildManifest := func(final bool, id string, ranges []evidence.EvidenceRange) evidence.Manifest {
				claim := ""
				created := buildBase.Add(-time.Hour)
				if final {
					claim = strings.Repeat("b", 64)
					created = buildBase.Add(time.Minute)
				}
				receiverB := peerID
				if tc.selfLink {
					receiverB = f.node
				}
				m := evidence.Manifest{
					Version:    evidence.ManifestVersion,
					ManifestID: id,
					SessionID:  f.session,
					FlowID:     f.flow,
					Epoch:      f.epoch,
					Final:      final,
					ExpectedNodes: []evidence.NodeRef{
						{NodeID: clientID, Role: "client", Pub: clientID},
						{NodeID: f.node, Role: "relay", Pub: f.node},
						{NodeID: peerID, Role: "relay", Pub: peerID},
					},
					ExpectedLinks:      []string{linkA, linkB},
					ExpectedDirections: []string{evidence.DirectionForward},
					SenderReceiverMapping: []evidence.LinkMapping{
						{LinkID: linkA, Direction: evidence.DirectionForward, SenderNodeID: f.node, ReceiverNodeID: peerID},
						{LinkID: linkB, Direction: evidence.DirectionForward, SenderNodeID: f.node, ReceiverNodeID: receiverB},
					},
					SequencePolicy:        evidence.SequencePolicy{StartSeq: 1, EpochBoundBatchIDs: true},
					ExpectedEvidenceTypes: []evidence.EvidenceType{evidence.TypeBatchReceipt},
					GrantHash:             strings.Repeat("a", 64),
					ClaimHash:             claim,
					EvidenceDeadline:      evidence.FormatTime(buildBase.Add(30 * time.Minute)),
					ActualRanges:          ranges,
					ProducerNodeID:        clientID,
					CreatedAt:             evidence.FormatTime(created),
				}
				if err := m.Sign(f.clientKey.Priv); err != nil {
					t.Fatalf("sign manifest %s: %v", id, err)
				}
				return m
			}
			open := buildManifest(false, strings.Repeat("1", 64), nil)
			ranges := []evidence.EvidenceRange{{LinkID: linkA, Direction: "FORWARD", FirstSeq: 1, LastSeq: 6}}
			if tc.selfLink {
				ranges = append(ranges, evidence.EvidenceRange{LinkID: linkB, Direction: "FORWARD", FirstSeq: 1, LastSeq: 6})
			}
			final := buildManifest(true, strings.Repeat("2", 64), ranges)
			subs := []coverage.Submission{{Receipt: f.receipts[0], SubmittedAt: buildBase.Add(2 * time.Minute)}}
			cov := coverage.Compute(coverage.Input{
				Open: open, Finals: []evidence.Manifest{final}, Receipts: subs,
				Now: buildBase.Add(time.Hour), OpenProducerPub: f.clientKey.Pub,
			})
			if len(cov.Provenance) != 1 || cov.Provenance[0].LinkID != linkA {
				t.Fatalf("provenance=%+v, want only measurable Link A %s", cov.Provenance, linkA)
			}
			p := cov.Provenance[0]
			if p.ExpectedCount != 6 || len(p.ExpectedRanges) != 1 ||
				p.ExpectedRanges[0].First != 1 || p.ExpectedRanges[0].Last != 6 {
				t.Fatalf("Link A provenance=%+v", p)
			}
			for _, c := range cov.Cells {
				if c.LinkID == linkB && c.Status != coverage.StatusIncomplete {
					t.Fatalf("incomplete Link B cell=%+v, want AUDIT_INCOMPLETE", c)
				}
			}

			// Complete Link A must still build despite incomplete Link B in the
			// same Open/Open/Final manifest set and overall report status.
			rep, err := nodesettle.Build(nodesettle.BuildInput{
				Coverage: cov, Grant: f.grant, Claim: f.claim,
				Receipts: f.receipts, Submissions: subs,
				Session: f.session, Node: f.node,
				Direction: nodesettle.DirectionForward, Now: buildBase.Add(time.Hour),
			})
			if err != nil {
				t.Fatalf("Link A Build blocked by incomplete Link B provenance: %v", err)
			}
			if rep.VerifiedBytes != 600 || rep.VerifiedPackets != 6 || len(rep.Links) != 1 || rep.LinkIDs[0] != linkA {
				t.Fatalf("Link A report=%+v", rep)
			}

			// Selecting incomplete Link B must fail closed.
			f.grant.Link = linkB
			f.claim.Link = linkB
			f.resignGrantAndClaim(t)
			if _, err := nodesettle.Build(nodesettle.BuildInput{
				Coverage: cov, Grant: f.grant, Claim: f.claim,
				Receipts: f.receipts, Submissions: subs,
				Session: f.session, Node: f.node,
				Direction: nodesettle.DirectionForward, Now: buildBase.Add(time.Hour),
			}); err == nil || !strings.Contains(err.Error(), tc.wantBErr) {
				t.Fatalf("Link B Build err=%v, want substring %q", err, tc.wantBErr)
			}
		})
	}
}
