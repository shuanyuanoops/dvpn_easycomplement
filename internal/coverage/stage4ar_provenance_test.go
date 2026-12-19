package coverage_test

import (
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/coverage"
	"dvpn-sim/internal/evidence"
	"dvpn-sim/internal/linkmeter"
)

func provenanceForPair(t *testing.T, rep coverage.Report, linkID, dir string) coverage.PairProvenance {
	t.Helper()
	var matches []coverage.PairProvenance
	for _, p := range rep.Provenance {
		if p.LinkID == linkID && p.Direction == dir {
			matches = append(matches, p)
		}
	}
	if len(matches) != 1 {
		t.Fatalf("provenance for %s/%s count=%d, want 1: %+v", linkID, dir, len(matches), rep.Provenance)
	}
	return matches[0]
}

func TestProvenanceV2PairLevelAndCellsSharePair(t *testing.T) {
	f := newFullFixture(t)
	rep := f.compute(base.Add(10 * time.Minute))
	if rep.Version != coverage.Version || coverage.Version != 2 {
		t.Fatalf("version=%d coverage.Version=%d, want 2", rep.Version, coverage.Version)
	}
	if len(rep.Cells) != 12 {
		t.Fatalf("cells=%d, want 12 (6 pairs x 2 endpoint views)", len(rep.Cells))
	}
	if len(rep.Provenance) != len(f.defs) {
		t.Fatalf("provenance pairs=%d, want %d (one per pair, not per endpoint cell)", len(rep.Provenance), len(f.defs))
	}
	for i, d := range f.defs {
		p := provenanceForPair(t, rep, d.link, linkmeter.DirectionName(d.dir))
		if p.SenderNodeID != d.senderID || p.SenderPub != evidence.EncodeKey(d.sender.Pub) ||
			p.ReceiverNodeID != d.receiverID || p.ReceiverPub != evidence.EncodeKey(d.receiver.Pub) {
			t.Fatalf("pair %s identity=%+v, want sender=%s/%s receiver=%s/%s", d.link,
				p, d.senderID, evidence.EncodeKey(d.sender.Pub), d.receiverID, evidence.EncodeKey(d.receiver.Pub))
		}
		if len(p.ExpectedRanges) != 1 || p.ExpectedRanges[0].First != 1 || p.ExpectedRanges[0].Last != 6 || p.ExpectedCount != 6 {
			t.Fatalf("pair %s ranges=%+v count=%d", d.link, p.ExpectedRanges, p.ExpectedCount)
		}
		if len(p.Receipts) != 1 {
			t.Fatalf("pair %s receipts=%+v", d.link, p.Receipts)
		}
		h, err := linkmeter.ReceiptHash(f.receipts[i][0].Receipt)
		if err != nil {
			t.Fatal(err)
		}
		if p.Receipts[0].Hash != h || p.Receipts[0].TimeSource != coverage.TimeSourceCollectorReceivedAt ||
			p.Receipts[0].SubmittedAt != base.Add(2*time.Minute).UTC().Format(time.RFC3339Nano) {
			t.Fatalf("pair %s receipt provenance=%+v, want hash=%s", d.link, p.Receipts[0], h)
		}
		// Both endpoint cells still exist for this same pair, but the
		// provenance is stored once at pair level.
		_ = findCell(t, rep, d.senderID, d.link, linkmeter.DirectionName(d.dir), "sender")
		_ = findCell(t, rep, d.receiverID, d.link, linkmeter.DirectionName(d.dir), "receiver")
	}
}

func TestProvenanceMergedRegisteredRangesUnion(t *testing.T) {
	m := newMiniFixture(t)
	rep := coverage.Compute(coverage.Input{
		Open: m.open, Finals: []evidence.Manifest{m.final1, m.final2},
		Receipts: []coverage.Submission{
			{Receipt: m.receipt1, SubmittedAt: base.Add(2 * time.Minute)},
			{Receipt: m.receipt2, SubmittedAt: base.Add(2 * time.Minute)},
		},
		Now: base.Add(time.Hour),
	})
	p := provenanceForPair(t, rep, "sess/0", "FORWARD")
	if len(p.ExpectedRanges) != 1 || p.ExpectedRanges[0].First != 1 || p.ExpectedRanges[0].Last != 6 || p.ExpectedCount != 6 {
		t.Fatalf("merged ranges=%+v expected=%d, want [1..6]/6", p.ExpectedRanges, p.ExpectedCount)
	}
	if len(p.Receipts) != 2 {
		t.Fatalf("receipts=%+v, want 2", p.Receipts)
	}
	h1, _ := linkmeter.ReceiptHash(m.receipt1)
	h2, _ := linkmeter.ReceiptHash(m.receipt2)
	hashes := []string{p.Receipts[0].Hash, p.Receipts[1].Hash}
	want := []string{h1, h2}
	sort.Strings(want)
	if hashes[0] != want[0] || hashes[1] != want[1] {
		t.Fatalf("hashes=%v want sorted %v", hashes, want)
	}
	for _, rp := range p.Receipts {
		if rp.TimeSource != coverage.TimeSourceCollectorReceivedAt || rp.SubmittedAt != base.Add(2*time.Minute).UTC().Format(time.RFC3339Nano) {
			t.Fatalf("receipt time provenance=%+v", rp)
		}
	}
}

func TestProvenanceDeadlineTimeSourceConflicts(t *testing.T) {
	// Case A: Collector SubmittedAt is inside the deadline while signed
	// CreatedAt is after it. Coverage must accept and record collector time;
	// Builder must use the provenance time rather than raw CreatedAt.
	f := newFullFixture(t)
	d := f.defs[0]
	lateCreated := makeReceipt(t, d, f.session, f.flow, f.epoch, 1, 1, 6, allSeqs(1, 6), 600, base.Add(31*time.Minute))
	f.receipts[0] = []coverage.Submission{{Receipt: lateCreated, SubmittedAt: base.Add(2 * time.Minute)}}
	rep := f.compute(base.Add(time.Hour))
	cell := findCell(t, rep, d.senderID, d.link, "FORWARD", "sender")
	if cell.Status != coverage.StatusComplete || cell.ValidCount != 6 {
		t.Fatalf("collector-time case cell=%+v", cell)
	}
	p := provenanceForPair(t, rep, d.link, "FORWARD")
	if len(p.Receipts) != 1 || p.Receipts[0].TimeSource != coverage.TimeSourceCollectorReceivedAt ||
		p.Receipts[0].SubmittedAt != base.Add(2*time.Minute).UTC().Format(time.RFC3339Nano) {
		t.Fatalf("collector-time provenance=%+v", p.Receipts)
	}

	// Case B: CreatedAt is inside the deadline but Collector SubmittedAt is
	// after it. Coverage must exclude the receipt entirely from provenance.
	f2 := newFullFixture(t)
	createdOnTime := f2.receipts[0][0].Receipt
	f2.receipts[0] = []coverage.Submission{{Receipt: createdOnTime, SubmittedAt: base.Add(31 * time.Minute)}}
	rep2 := f2.compute(base.Add(time.Hour))
	d2 := f2.defs[0]
	cell2 := findCell(t, rep2, d2.senderID, d2.link, "FORWARD", "sender")
	if cell2.Status != coverage.StatusInvalid || cell2.LateCount != 1 || cell2.ValidCount != 0 {
		t.Fatalf("late-collector case cell=%+v", cell2)
	}
	p2 := provenanceForPair(t, rep2, d2.link, "FORWARD")
	if len(p2.Receipts) != 0 {
		t.Fatalf("late collector receipt leaked into provenance: %+v", p2.Receipts)
	}

	// Case C: raw ledger path (no SubmittedAt) records receipt_created_at and
	// uses signed CreatedAt.
	f3 := newFullFixture(t)
	f3.receipts[0] = []coverage.Submission{{Receipt: f3.receipts[0][0].Receipt}}
	rep3 := f3.compute(base.Add(time.Hour))
	d3 := f3.defs[0]
	p3 := provenanceForPair(t, rep3, d3.link, "FORWARD")
	if len(p3.Receipts) != 1 || p3.Receipts[0].TimeSource != coverage.TimeSourceReceiptCreatedAt || p3.Receipts[0].SubmittedAt != "" {
		t.Fatalf("raw time provenance=%+v", p3.Receipts)
	}
}

func TestProvenanceLimitsFailClosed(t *testing.T) {
	// Pair count limit.
	if err := coverage.ValidateProvenanceLimits(make([]coverage.PairProvenance, coverage.MaxCoverageProvenancePairs+1)); err == nil {
		t.Fatal("provenance pair limit not enforced")
	}
	// Range count limit.
	tooManyRanges := make([]coverage.SeqRange, coverage.MaxCoverageProvenanceRanges+1)
	for i := range tooManyRanges {
		tooManyRanges[i] = coverage.SeqRange{First: uint64(i) + 1, Last: uint64(i) + 1}
	}
	if err := coverage.ValidateProvenanceLimits([]coverage.PairProvenance{{LinkID: "l", Direction: "FORWARD", ExpectedRanges: tooManyRanges}}); err == nil {
		t.Fatal("provenance range limit not enforced")
	}
	// Receipt count limit.
	tooManyReceipts := make([]coverage.ReceiptProvenance, coverage.MaxCoverageProvenanceReceipts+1)
	if err := coverage.ValidateProvenanceLimits([]coverage.PairProvenance{{LinkID: "l", Direction: "FORWARD", Receipts: tooManyReceipts}}); err == nil {
		t.Fatal("provenance receipt limit not enforced")
	}
	// Report-size limit: fewer than count caps but > byte cap.
	huge := make([]coverage.ReceiptProvenance, 1000)
	for i := range huge {
		huge[i] = coverage.ReceiptProvenance{Hash: strings.Repeat("a", 64), TimeSource: coverage.TimeSourceReceiptCreatedAt, SubmittedAt: strings.Repeat("x", 9000)}
	}
	if err := coverage.ValidateProvenanceLimits([]coverage.PairProvenance{{LinkID: "l", Direction: "FORWARD", Receipts: huge}}); err == nil || !strings.Contains(err.Error(), "size") {
		t.Fatalf("provenance byte limit err=%v", err)
	}
}

func TestComputePairLimitFailClosed(t *testing.T) {
	client := genKey(t)
	relay := genKey(t)
	cid := evidence.EncodeKey(client.Pub)
	rid := evidence.EncodeKey(relay.Pub)
	links := make([]string, 0, coverage.MaxCoverageProvenancePairs+1)
	mapping := make([]evidence.LinkMapping, 0, coverage.MaxCoverageProvenancePairs+1)
	for i := 0; i < coverage.MaxCoverageProvenancePairs+1; i++ {
		id := fmt.Sprintf("sess/link-%03d", i)
		links = append(links, id)
		mapping = append(mapping, evidence.LinkMapping{LinkID: id, Direction: evidence.DirectionForward, SenderNodeID: cid, ReceiverNodeID: rid})
	}
	m := evidence.Manifest{
		Version:               evidence.ManifestVersion,
		ManifestID:            hashHex("too-many-pairs"),
		SessionID:             "sess",
		FlowID:                "flow",
		Epoch:                 1,
		ExpectedNodes:         []evidence.NodeRef{{NodeID: cid, Role: "client", Pub: cid}, {NodeID: rid, Role: "relay", Pub: rid}},
		ExpectedLinks:         links,
		ExpectedDirections:    []string{evidence.DirectionForward},
		SenderReceiverMapping: mapping,
		SequencePolicy:        evidence.SequencePolicy{StartSeq: 1, EpochBoundBatchIDs: true},
		ExpectedEvidenceTypes: []evidence.EvidenceType{evidence.TypeBatchReceipt},
		GrantHash:             strings.Repeat("a", 64),
		EvidenceDeadline:      evidence.FormatTime(base.Add(30 * time.Minute)),
		ProducerNodeID:        cid,
		CreatedAt:             evidence.FormatTime(base.Add(-time.Hour)),
	}
	if err := m.Sign(client.Priv); err != nil {
		t.Fatalf("sign manifest: %v", err)
	}
	rep := coverage.Compute(coverage.Input{Open: m, OpenProducerPub: client.Pub, Now: base.Add(time.Hour)})
	if rep.Version != coverage.Version || rep.Status != coverage.StatusIncomplete || len(rep.Provenance) != 0 {
		t.Fatalf("pair limit report version=%d status=%s provenance=%v notes=%v", rep.Version, rep.Status, rep.Provenance, rep.Notes)
	}
	if len(rep.Notes) == 0 || !strings.Contains(strings.Join(rep.Notes, " "), "exceeding provenance limit") {
		t.Fatalf("pair limit notes=%v", rep.Notes)
	}
}

func TestComputeProvenanceExcludesIncompletePairs(t *testing.T) {
	type linkCase struct {
		name     string
		mappingB evidence.LinkMapping
		rangesB  []evidence.EvidenceRange
	}
	client := genKey(t)
	relay := genKey(t)
	cid := evidence.EncodeKey(client.Pub)
	rid := evidence.EncodeKey(relay.Pub)
	cases := []linkCase{
		{
			name: "self link with registered range",
			mappingB: evidence.LinkMapping{
				LinkID: "sess/b", Direction: evidence.DirectionForward,
				SenderNodeID: cid, ReceiverNodeID: cid,
			},
			rangesB: []evidence.EvidenceRange{{LinkID: "sess/b", Direction: "FORWARD", FirstSeq: 1, LastSeq: 6}},
		},
		{
			name: "no registered range",
			mappingB: evidence.LinkMapping{
				LinkID: "sess/b", Direction: evidence.DirectionForward,
				SenderNodeID: cid, ReceiverNodeID: rid,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			buildManifest := func(final bool, id string, ranges []evidence.EvidenceRange) evidence.Manifest {
				claim := ""
				created := base.Add(-time.Hour)
				if final {
					claim = strings.Repeat("b", 64)
					created = base.Add(time.Minute)
				}
				m := evidence.Manifest{
					Version:            evidence.ManifestVersion,
					ManifestID:         id,
					SessionID:          "sess",
					FlowID:             "flow",
					Epoch:              1,
					Final:              final,
					ExpectedNodes:      []evidence.NodeRef{{NodeID: cid, Role: "client", Pub: cid}, {NodeID: rid, Role: "relay", Pub: rid}},
					ExpectedLinks:      []string{"sess/a", "sess/b"},
					ExpectedDirections: []string{evidence.DirectionForward},
					SenderReceiverMapping: []evidence.LinkMapping{
						{LinkID: "sess/a", Direction: evidence.DirectionForward, SenderNodeID: cid, ReceiverNodeID: rid},
						tc.mappingB,
					},
					SequencePolicy:        evidence.SequencePolicy{StartSeq: 1, EpochBoundBatchIDs: true},
					ExpectedEvidenceTypes: []evidence.EvidenceType{evidence.TypeBatchReceipt},
					GrantHash:             strings.Repeat("a", 64),
					ClaimHash:             claim,
					EvidenceDeadline:      evidence.FormatTime(base.Add(30 * time.Minute)),
					ActualRanges:          ranges,
					ProducerNodeID:        cid,
					CreatedAt:             evidence.FormatTime(created),
				}
				if err := m.Sign(client.Priv); err != nil {
					t.Fatalf("sign %s manifest: %v", id, err)
				}
				return m
			}
			open := buildManifest(false, hashHex("incomplete/"+tc.name+"/open"), nil)
			finalRanges := []evidence.EvidenceRange{{LinkID: "sess/a", Direction: "FORWARD", FirstSeq: 1, LastSeq: 6}}
			finalRanges = append(finalRanges, tc.rangesB...)
			final := buildManifest(true, hashHex("incomplete/"+tc.name+"/final"), finalRanges)
			d := linkDef{link: "sess/a", dir: linkmeter.Forward, sender: client, receiver: relay, senderID: cid, receiverID: rid}
			receiptA := makeReceipt(t, d, "sess", "flow", 1, 1, 1, 6, allSeqs(1, 6), 600, base.Add(2*time.Minute))
			rep := coverage.Compute(coverage.Input{
				Open: open, Finals: []evidence.Manifest{final},
				Receipts: []coverage.Submission{{Receipt: receiptA, SubmittedAt: base.Add(2 * time.Minute)}},
				Now:      base.Add(time.Hour), OpenProducerPub: client.Pub,
			})
			if len(rep.Provenance) != 1 {
				t.Fatalf("provenance=%+v, want only measurable sess/a pair", rep.Provenance)
			}
			p := rep.Provenance[0]
			if p.LinkID != "sess/a" || p.ExpectedCount != 6 ||
				len(p.ExpectedRanges) != 1 || p.ExpectedRanges[0].First != 1 || p.ExpectedRanges[0].Last != 6 {
				t.Fatalf("measurable provenance=%+v", p)
			}
			var total uint64
			for _, r := range p.ExpectedRanges {
				if r.First == 0 || r.Last < r.First {
					t.Fatalf("invalid provenance range %+v", r)
				}
				total += r.Last - r.First + 1
			}
			if total != uint64(p.ExpectedCount) || p.SenderPub == "" || p.ReceiverPub == "" {
				t.Fatalf("inconsistent provenance=%+v total=%d", p, total)
			}
			for _, c := range rep.Cells {
				if c.LinkID == "sess/b" && c.Status != coverage.StatusIncomplete {
					t.Fatalf("incomplete Link B cell=%+v, want AUDIT_INCOMPLETE", c)
				}
			}
		})
	}
}

func TestConflictingBatchesScopedBySessionFlowEpoch(t *testing.T) {
	m := newMiniFixture(t)
	d := linkDef{
		link: "sess/0", dir: linkmeter.Forward,
		sender: m.client, receiver: m.relay,
		senderID: evidence.EncodeKey(m.client.Pub), receiverID: evidence.EncodeKey(m.relay.Pub),
	}
	valid := m.receipt1 // session=sess, flow=flow, epoch=1, batch counter=1
	wrongFlow := makeReceipt(t, d, "sess", "other-flow", 1, 1, 1, 2, allSeqs(1, 2), 300, base.Add(2*time.Minute))
	foreignSession := makeReceipt(t, d, "other-sess", "flow", 1, 1, 1, 2, allSeqs(1, 2), 400, base.Add(2*time.Minute))
	rep := coverage.Compute(coverage.Input{
		Open: m.open, Finals: []evidence.Manifest{m.final1, m.final2},
		Receipts: []coverage.Submission{
			{Receipt: valid, SubmittedAt: base.Add(2 * time.Minute)},
			{Receipt: wrongFlow, SubmittedAt: base.Add(2 * time.Minute)},
			{Receipt: foreignSession, SubmittedAt: base.Add(2 * time.Minute)},
		},
		Now: base.Add(time.Hour),
	})
	if rep.ConflictingReceipts != 0 {
		t.Fatalf("foreign-session/wrong-flow receipts polluted conflict prepass: %+v", rep)
	}
	cell := findCell(t, rep, d.senderID, "sess/0", "FORWARD", "sender")
	if cell.ValidCount != 2 || cell.InvalidCount != 1 {
		t.Fatalf("cell valid=%d invalid=%d, want valid=2 invalid=1 (wrong flow invalid, not conflict)", cell.ValidCount, cell.InvalidCount)
	}
	p := provenanceForPair(t, rep, "sess/0", "FORWARD")
	validHash, err := linkmeter.ReceiptHash(valid)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Receipts) != 1 || p.Receipts[0].Hash != validHash {
		t.Fatalf("provenance receipts=%+v, want only valid scope receipt %s", p.Receipts, validHash)
	}
}
