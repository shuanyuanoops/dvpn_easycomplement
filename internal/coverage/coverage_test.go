package coverage_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/coverage"
	"dvpn-sim/internal/evidence"
	"dvpn-sim/internal/linkmeter"
)

// base is a fixed wall clock so every test is deterministic.
var base = time.Unix(1765000000, 0).UTC()

func hashHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func genKey(t *testing.T) linkmeter.Key {
	t.Helper()
	key, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

type linkDef struct {
	link         string
	dir          linkmeter.Direction
	senderName   string
	receiverName string
	sender       linkmeter.Key
	receiver     linkmeter.Key
	senderID     string
	receiverID   string
}

type fixture struct {
	session  string
	flow     string
	epoch    int64
	deadline time.Time
	keys     map[string]linkmeter.Key
	defs     []linkDef
	open     evidence.Manifest
	final    evidence.Manifest
	receipts [][]coverage.Submission
}

func newFullFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{
		session:  "matrix",
		flow:     "matrix",
		epoch:    1,
		deadline: base.Add(30 * time.Minute),
		keys:     map[string]linkmeter.Key{},
	}
	for _, name := range []string{"client", "pos0", "pos1", "exit"} {
		f.keys[name] = genKey(t)
	}
	f.defs = []linkDef{
		{link: "matrix/0", dir: linkmeter.Forward, senderName: "client", receiverName: "pos0"},
		{link: "matrix/1", dir: linkmeter.Forward, senderName: "pos0", receiverName: "pos1"},
		{link: "matrix/2", dir: linkmeter.Forward, senderName: "pos1", receiverName: "exit"},
		{link: "matrix/2/reverse", dir: linkmeter.Reverse, senderName: "exit", receiverName: "pos1"},
		{link: "matrix/1/reverse", dir: linkmeter.Reverse, senderName: "pos1", receiverName: "pos0"},
		{link: "matrix/0/reverse", dir: linkmeter.Reverse, senderName: "pos0", receiverName: "client"},
	}
	for i := range f.defs {
		d := &f.defs[i]
		d.sender = f.keys[d.senderName]
		d.receiver = f.keys[d.receiverName]
		d.senderID = evidence.EncodeKey(d.sender.Pub)
		d.receiverID = evidence.EncodeKey(d.receiver.Pub)
	}
	f.open = f.buildManifest(t, false, nil, "client")
	f.final = f.buildManifest(t, true, f.defaultRanges(), "client")
	f.receipts = make([][]coverage.Submission, len(f.defs))
	for i, d := range f.defs {
		r := makeReceipt(t, d, f.session, f.flow, f.epoch, 1, 1, 6, allSeqs(1, 6), 600, base.Add(2*time.Minute))
		f.receipts[i] = []coverage.Submission{{Receipt: r, SubmittedAt: base.Add(2 * time.Minute), Source: "mem"}}
	}
	return f
}

func (f *fixture) defaultRanges() []evidence.EvidenceRange {
	out := make([]evidence.EvidenceRange, 0, len(f.defs))
	for _, d := range f.defs {
		out = append(out, evidence.EvidenceRange{LinkID: d.link, Direction: linkmeter.DirectionName(d.dir), FirstSeq: 1, LastSeq: 6})
	}
	return out
}

func (f *fixture) buildManifest(t *testing.T, final bool, ranges []evidence.EvidenceRange, producer string) evidence.Manifest {
	t.Helper()
	nodes := []evidence.NodeRef{
		{NodeID: evidence.EncodeKey(f.keys["client"].Pub), Role: "client", Pub: evidence.EncodeKey(f.keys["client"].Pub)},
		{NodeID: evidence.EncodeKey(f.keys["pos0"].Pub), Role: "relay", Pub: evidence.EncodeKey(f.keys["pos0"].Pub)},
		{NodeID: evidence.EncodeKey(f.keys["pos1"].Pub), Role: "relay", Pub: evidence.EncodeKey(f.keys["pos1"].Pub)},
		{NodeID: evidence.EncodeKey(f.keys["exit"].Pub), Role: "exit", Pub: evidence.EncodeKey(f.keys["exit"].Pub)},
	}
	links := make([]string, 0, len(f.defs))
	mapping := make([]evidence.LinkMapping, 0, len(f.defs))
	for _, d := range f.defs {
		links = append(links, d.link)
		mapping = append(mapping, evidence.LinkMapping{
			LinkID: d.link, Direction: linkmeter.DirectionName(d.dir),
			SenderNodeID: d.senderID, ReceiverNodeID: d.receiverID,
		})
	}
	phase := "open"
	created := base.Add(-time.Hour)
	claim := ""
	if final {
		phase = "final"
		created = base.Add(time.Minute)
		claim = strings.Repeat("b", 64)
	}
	m := evidence.Manifest{
		Version:               evidence.ManifestVersion,
		ManifestID:            hashHex(f.session + "/" + phase),
		SessionID:             f.session,
		FlowID:                f.flow,
		Epoch:                 f.epoch,
		Final:                 final,
		ExpectedNodes:         nodes,
		ExpectedLinks:         links,
		ExpectedDirections:    []string{evidence.DirectionForward, evidence.DirectionReverse},
		SenderReceiverMapping: mapping,
		SequencePolicy:        evidence.SequencePolicy{StartSeq: 1, EpochBoundBatchIDs: true},
		ExpectedEvidenceTypes: []evidence.EvidenceType{evidence.TypeBatchReceipt},
		GrantHash:             strings.Repeat("a", 64),
		ClaimHash:             claim,
		EvidenceDeadline:      evidence.FormatTime(f.deadline),
		ActualRanges:          ranges,
		ProducerNodeID:        evidence.EncodeKey(f.keys[producer].Pub),
		CreatedAt:             evidence.FormatTime(created),
	}
	if err := m.Sign(f.keys[producer].Priv); err != nil {
		t.Fatalf("sign %s manifest: %v", phase, err)
	}
	return m
}

func (f *fixture) allSubmissions() []coverage.Submission {
	var out []coverage.Submission
	for _, group := range f.receipts {
		out = append(out, group...)
	}
	return out
}

func (f *fixture) compute(now time.Time) coverage.Report {
	return f.computeWith(f.allSubmissions(), []evidence.Manifest{f.final}, coverage.Policy{}, now)
}

func (f *fixture) computeWith(subs []coverage.Submission, finals []evidence.Manifest, pol coverage.Policy, now time.Time) coverage.Report {
	return coverage.Compute(coverage.Input{
		Open:            f.open,
		Finals:          finals,
		Receipts:        subs,
		Policy:          pol,
		Now:             now,
		OpenProducerPub: f.keys["client"].Pub,
	})
}

func allSeqs(first, last uint64) []uint64 {
	out := make([]uint64, 0, last-first+1)
	for s := first; s <= last; s++ {
		out = append(out, s)
	}
	return out
}

func makeReceipt(t *testing.T, d linkDef, session, flow string, epoch int64, counter, first, last uint64, accepted []uint64, bytes uint64, createdAt time.Time) linkmeter.BatchReceipt {
	t.Helper()
	span := last - first + 1
	bitmap := make([]byte, (span+7)/8)
	for _, seq := range accepted {
		if err := linkmeter.BitmapSet(bitmap, first, seq); err != nil {
			t.Fatalf("set bitmap seq %d: %v", seq, err)
		}
	}
	batchID, err := linkmeter.MakeBatchID(epoch, counter)
	if err != nil {
		t.Fatalf("batch id: %v", err)
	}
	payload := sha256.Sum256([]byte("payload"))
	r := linkmeter.BatchReceipt{
		Version:        linkmeter.BatchVersion,
		Tag:            []byte{1, 2, 3, 4, 5, 6, 7, 8},
		Epoch:          epoch,
		BatchID:        batchID,
		Direction:      d.dir,
		Session:        session,
		FlowID:         flow,
		LinkID:         d.link,
		Sender:         append([]byte(nil), d.sender.Pub...),
		Receiver:       append([]byte(nil), d.receiver.Pub...),
		FirstSeq:       first,
		LastSeq:        last,
		AcceptedFrames: uint64(len(accepted)),
		AcceptedBytes:  bytes,
		AcceptedBitmap: bitmap,
		PayloadHash:    append([]byte(nil), payload[:]...),
		CreatedAt:      createdAt.UnixNano(),
	}
	if err := linkmeter.SignBatchReceipt(&r, d.receiver.Priv); err != nil {
		t.Fatalf("sign receipt: %v", err)
	}
	if err := linkmeter.SignBatchSender(&r, d.sender.Priv); err != nil {
		t.Fatalf("countersign receipt: %v", err)
	}
	return r
}

func findCell(t *testing.T, r coverage.Report, nodeID, linkID, direction, role string) coverage.Cell {
	t.Helper()
	for _, c := range r.Cells {
		if c.NodeID == nodeID && c.LinkID == linkID && c.Direction == direction && c.Role == role {
			return c
		}
	}
	t.Fatalf("cell not found: node=%s link=%s dir=%s role=%s", nodeID, linkID, direction, role)
	return coverage.Cell{}
}

func findNode(t *testing.T, r coverage.Report, nodeID string) coverage.NodeCoverage {
	t.Helper()
	for _, n := range r.Nodes {
		if n.NodeID == nodeID {
			return n
		}
	}
	t.Fatalf("node not found: %s", nodeID)
	return coverage.NodeCoverage{}
}

func TestFullCoverageAndVolumes(t *testing.T) {
	f := newFullFixture(t)
	rep := f.compute(base.Add(10 * time.Minute))

	if rep.Status != coverage.StatusComplete {
		t.Fatalf("status=%s notes=%v", rep.Status, rep.Notes)
	}
	if rep.ManifestTrust != "pinned" {
		t.Fatalf("manifest trust=%q", rep.ManifestTrust)
	}
	if rep.Overall.ExpectedCount != 36 || rep.Overall.ValidCount != 36 {
		t.Fatalf("overall expected=%d valid=%d", rep.Overall.ExpectedCount, rep.Overall.ValidCount)
	}
	if rep.Overall.CoverageBPS != 10000 {
		t.Fatalf("overall coverage=%d", rep.Overall.CoverageBPS)
	}
	if len(rep.Cells) != 12 {
		t.Fatalf("cells=%d want 12", len(rep.Cells))
	}
	for _, c := range rep.Cells {
		if c.ExpectedCount != 6 || c.ValidCount != 6 || c.CoverageBPS != 10000 || c.Status != coverage.StatusComplete {
			t.Fatalf("cell %+v", c)
		}
	}

	clientID := f.defs[0].senderID
	pos0ID := f.defs[1].senderID
	pos1ID := f.defs[2].senderID
	exitID := f.defs[2].receiverID

	pos0 := findNode(t, rep, pos0ID)
	if pos0.Forward.SenderVerifiedBytes != 600 || pos0.Forward.VerifiedServiceVolume != 600 ||
		pos0.Forward.VolumeBasis != coverage.VolumeBasisDownstream {
		t.Fatalf("pos0 forward volume: %+v", pos0.Forward)
	}
	if pos0.Reverse.SenderVerifiedBytes != 600 || pos0.Reverse.ReceiverVerifiedBytes != 600 ||
		pos0.Reverse.VerifiedServiceVolume != 600 {
		t.Fatalf("pos0 reverse volume: %+v", pos0.Reverse)
	}
	pos1 := findNode(t, rep, pos1ID)
	if pos1.Forward.VerifiedServiceVolume != 600 || pos1.Reverse.VerifiedServiceVolume != 600 {
		t.Fatalf("pos1 volumes: %+v %+v", pos1.Forward, pos1.Reverse)
	}
	exit := findNode(t, rep, exitID)
	if exit.Forward.VolumeBasis != coverage.VolumeBasisTerminalReceiver || exit.Forward.VerifiedServiceVolume != 600 {
		t.Fatalf("exit forward volume: %+v", exit.Forward)
	}
	if exit.Reverse.VolumeBasis != coverage.VolumeBasisDownstream || exit.Reverse.VerifiedServiceVolume != 600 {
		t.Fatalf("exit reverse volume: %+v", exit.Reverse)
	}
	client := findNode(t, rep, clientID)
	if client.Forward.VerifiedServiceVolume != 600 || client.Reverse.VolumeBasis != coverage.VolumeBasisTerminalReceiver {
		t.Fatalf("client volumes: %+v %+v", client.Forward, client.Reverse)
	}
}

func TestMissingReceiptPendingThenMissing(t *testing.T) {
	f := newFullFixture(t)
	f.receipts[1] = nil // L1 FORWARD pos0 -> pos1

	before := f.compute(base.Add(10 * time.Minute))
	cell := findCell(t, before, f.defs[1].senderID, f.defs[1].link, "FORWARD", "sender")
	if cell.Status != coverage.StatusPending {
		t.Fatalf("before deadline status=%s", cell.Status)
	}
	if cell.MissingCount != 0 || cell.PendingCount != 6 || cell.ValidCount != 0 {
		t.Fatalf("before deadline cell=%+v", cell)
	}

	after := f.compute(base.Add(time.Hour))
	cell = findCell(t, after, f.defs[1].senderID, f.defs[1].link, "FORWARD", "sender")
	if cell.Status != coverage.StatusMissing || cell.MissingCount != 6 || cell.CoverageBPS != 0 {
		t.Fatalf("after deadline cell=%+v", cell)
	}
	recv := findCell(t, after, f.defs[1].receiverID, f.defs[1].link, "FORWARD", "receiver")
	if recv.Status != coverage.StatusMissing {
		t.Fatalf("receiver cell=%+v", recv)
	}
	if after.Status != coverage.StatusInsufficient {
		t.Fatalf("report status=%s", after.Status)
	}
	if after.Overall.ValidCount != 30 || after.Overall.MissingCount != 6 {
		t.Fatalf("overall=%+v", after.Overall)
	}
	// The node has one complete and one missing incident link.
	pos0 := findNode(t, after, f.defs[1].senderID)
	if pos0.Forward.CoverageBPS != 5000 || pos0.Forward.Status != coverage.StatusInsufficient {
		t.Fatalf("pos0 forward=%+v", pos0.Forward)
	}
	if pos0.Forward.VerifiedServiceVolume != 0 {
		t.Fatalf("pos0 forward volume=%d, want 0", pos0.Forward.VerifiedServiceVolume)
	}
}

func TestDuplicateReceiptDoesNotInflateCoverage(t *testing.T) {
	f := newFullFixture(t)
	f.receipts[0] = append(f.receipts[0], f.receipts[0][0])
	rep := f.compute(base.Add(time.Hour))
	if rep.DuplicateReceipts != 1 {
		t.Fatalf("duplicates=%d", rep.DuplicateReceipts)
	}
	if rep.Overall.ValidCount != 36 || rep.Overall.InvalidCount != 0 {
		t.Fatalf("overall=%+v", rep.Overall)
	}
	cell := findCell(t, rep, f.defs[0].senderID, f.defs[0].link, "FORWARD", "sender")
	if cell.ValidCount != 6 || cell.CoverageBPS != 10000 || cell.Status != coverage.StatusComplete {
		t.Fatalf("cell=%+v", cell)
	}
}

func TestInvalidSignatureIsInvalidEvidence(t *testing.T) {
	f := newFullFixture(t)
	r := f.receipts[0][0].Receipt
	r.Signature[0] ^= 0xff
	f.receipts[0] = []coverage.Submission{{Receipt: r, SubmittedAt: base.Add(2 * time.Minute)}}

	rep := f.compute(base.Add(time.Hour))
	cell := findCell(t, rep, f.defs[0].senderID, f.defs[0].link, "FORWARD", "sender")
	if cell.Status != coverage.StatusInvalid || cell.InvalidCount != 1 || cell.ValidCount != 0 {
		t.Fatalf("cell=%+v", cell)
	}
	if rep.Status != coverage.StatusInvalid {
		t.Fatalf("report status=%s", rep.Status)
	}
}

func TestBindingMismatchIsInvalidEvidence(t *testing.T) {
	f := newFullFixture(t)
	bad := f.defs[1]
	bad.receiver = f.keys["exit"] // wrong receiver key for matrix/1
	r := makeReceipt(t, bad, f.session, f.flow, f.epoch, 1, 1, 6, allSeqs(1, 6), 600, base.Add(2*time.Minute))
	f.receipts[1] = []coverage.Submission{{Receipt: r, SubmittedAt: base.Add(2 * time.Minute)}}

	rep := f.compute(base.Add(time.Hour))
	cell := findCell(t, rep, f.defs[1].senderID, f.defs[1].link, "FORWARD", "sender")
	if cell.Status != coverage.StatusInvalid || cell.InvalidCount != 1 {
		t.Fatalf("cell=%+v", cell)
	}
}

func TestLateSubmissionUsesCollectorTimeAndGrace(t *testing.T) {
	f := newFullFixture(t)
	// CreatedAt is inside the deadline, but the collector accepted it late:
	// only SubmittedAt may decide lateness.
	late := f.receipts[0][0]
	late.SubmittedAt = base.Add(31 * time.Minute)
	f.receipts[0] = []coverage.Submission{late}

	rep := f.compute(base.Add(time.Hour))
	cell := findCell(t, rep, f.defs[0].senderID, f.defs[0].link, "FORWARD", "sender")
	if cell.Status != coverage.StatusInvalid || cell.LateCount != 1 || cell.ValidCount != 0 {
		t.Fatalf("late cell=%+v", cell)
	}
	if rep.TimeSource != "collector_received_at" {
		t.Fatalf("time source=%q", rep.TimeSource)
	}

	// A grace period makes the same submission on time.
	ok := f.computeWith(f.allSubmissions(), []evidence.Manifest{f.final},
		coverage.Policy{GraceSeconds: 600}, base.Add(time.Hour))
	cell = findCell(t, ok, f.defs[0].senderID, f.defs[0].link, "FORWARD", "sender")
	if cell.Status != coverage.StatusComplete || cell.ValidCount != 6 {
		t.Fatalf("grace cell=%+v", cell)
	}
}

func TestForwardAndReverseAreSeparate(t *testing.T) {
	f := newFullFixture(t)
	f.receipts[3] = nil
	f.receipts[4] = nil
	f.receipts[5] = nil
	rep := f.compute(base.Add(time.Hour))

	if rep.Overall.ExpectedCount != 36 || rep.Overall.ValidCount != 18 || rep.Overall.CoverageBPS != 5000 {
		t.Fatalf("overall=%+v", rep.Overall)
	}
	for _, d := range f.defs[:3] {
		c := findCell(t, rep, d.senderID, d.link, "FORWARD", "sender")
		if c.Status != coverage.StatusComplete || c.ValidCount != 6 {
			t.Fatalf("forward cell %s=%+v", d.link, c)
		}
	}
	for _, d := range f.defs[3:] {
		c := findCell(t, rep, d.senderID, d.link, "REVERSE", "sender")
		if c.Status != coverage.StatusMissing || c.ValidCount != 0 {
			t.Fatalf("reverse cell %s=%+v", d.link, c)
		}
	}
	pos1 := findNode(t, rep, f.defs[2].senderID)
	if pos1.Forward.VerifiedServiceVolume != 600 || pos1.Reverse.VerifiedServiceVolume != 0 {
		t.Fatalf("pos1 volumes forward=%d reverse=%d",
			pos1.Forward.VerifiedServiceVolume, pos1.Reverse.VerifiedServiceVolume)
	}
}

func TestConflictingBatchIDIsInvalid(t *testing.T) {
	f := newFullFixture(t)
	d := f.defs[0]
	// Same epoch-bound batch id, different accepted set/bytes.
	conflict := makeReceipt(t, d, f.session, f.flow, f.epoch, 1, 1, 6, []uint64{1, 2, 3}, 300, base.Add(2*time.Minute))
	f.receipts[0] = append(f.receipts[0], coverage.Submission{Receipt: conflict, SubmittedAt: base.Add(2 * time.Minute)})

	rep := f.compute(base.Add(time.Hour))
	if rep.ConflictingReceipts != 1 {
		t.Fatalf("conflicts=%d", rep.ConflictingReceipts)
	}
	cell := findCell(t, rep, d.senderID, d.link, "FORWARD", "sender")
	// Both bodies of the conflicted batch id are excluded; neither may win just
	// because it sorted first.
	if cell.Status != coverage.StatusInvalid || cell.InvalidCount != 2 || cell.ValidCount != 0 {
		t.Fatalf("cell=%+v", cell)
	}
}

func TestNoFinalManifestIsAuditIncomplete(t *testing.T) {
	f := newFullFixture(t)
	rep := f.computeWith(f.allSubmissions(), nil, coverage.Policy{RequireFinal: true}, base.Add(time.Hour))
	if rep.Status != coverage.StatusIncomplete {
		t.Fatalf("status=%s", rep.Status)
	}
	for _, c := range rep.Cells {
		if c.Status != coverage.StatusIncomplete {
			t.Fatalf("cell=%+v", c)
		}
	}
}

func TestTamperedFinalManifestIsAuditIncomplete(t *testing.T) {
	f := newFullFixture(t)
	bad := f.final
	bad.Signature[0] ^= 0xff
	rep := f.computeWith(f.allSubmissions(), []evidence.Manifest{bad}, coverage.Policy{}, base.Add(time.Hour))
	if rep.Status != coverage.StatusIncomplete {
		t.Fatalf("status=%s notes=%v", rep.Status, rep.Notes)
	}
}

func TestOpenManifestPinMismatchIsAuditIncomplete(t *testing.T) {
	f := newFullFixture(t)
	other := genKey(t)
	rep := coverage.Compute(coverage.Input{
		Open:            f.open,
		Finals:          []evidence.Manifest{f.final},
		Receipts:        f.allSubmissions(),
		Now:             base.Add(time.Hour),
		OpenProducerPub: other.Pub,
	})
	if rep.Status != coverage.StatusIncomplete {
		t.Fatalf("status=%s", rep.Status)
	}
}

// miniFixture is a two-node, one-forward-link session used for the union
// denominator test. The two final manifests are signed by different expected
// nodes (client and relay), so the union really is "both parties' ranges".
type miniFixture struct {
	client, relay  linkmeter.Key
	open           evidence.Manifest
	final1, final2 evidence.Manifest
	receipt1       linkmeter.BatchReceipt
	receipt2       linkmeter.BatchReceipt
}

func newMiniFixture(t *testing.T) *miniFixture {
	t.Helper()
	client := genKey(t)
	relay := genKey(t)
	cid := evidence.EncodeKey(client.Pub)
	rid := evidence.EncodeKey(relay.Pub)
	d := linkDef{link: "sess/0", dir: linkmeter.Forward, sender: client, receiver: relay, senderID: cid, receiverID: rid}
	m := miniFixture{client: client, relay: relay}

	build := func(final bool, producer linkmeter.Key, producerID string, ranges []evidence.EvidenceRange) evidence.Manifest {
		phase := "open"
		created := base.Add(-time.Hour)
		claim := ""
		if final {
			phase = "final"
			created = base.Add(time.Minute)
			claim = strings.Repeat("b", 64)
		}
		em := evidence.Manifest{
			Version:               evidence.ManifestVersion,
			ManifestID:            hashHex("mini/" + phase),
			SessionID:             "sess",
			FlowID:                "flow",
			Epoch:                 1,
			Final:                 final,
			ExpectedNodes:         []evidence.NodeRef{{NodeID: cid, Role: "client", Pub: cid}, {NodeID: rid, Role: "relay", Pub: rid}},
			ExpectedLinks:         []string{"sess/0"},
			ExpectedDirections:    []string{evidence.DirectionForward},
			SenderReceiverMapping: []evidence.LinkMapping{{LinkID: "sess/0", Direction: evidence.DirectionForward, SenderNodeID: cid, ReceiverNodeID: rid}},
			SequencePolicy:        evidence.SequencePolicy{StartSeq: 1, EpochBoundBatchIDs: true},
			ExpectedEvidenceTypes: []evidence.EvidenceType{evidence.TypeBatchReceipt},
			GrantHash:             strings.Repeat("a", 64),
			ClaimHash:             claim,
			EvidenceDeadline:      evidence.FormatTime(base.Add(30 * time.Minute)),
			ActualRanges:          ranges,
			ProducerNodeID:        producerID,
			CreatedAt:             evidence.FormatTime(created),
		}
		if err := em.Sign(producer.Priv); err != nil {
			t.Fatalf("sign mini manifest: %v", err)
		}
		return em
	}

	m.open = build(false, client, cid, nil)
	m.final1 = build(true, client, cid, []evidence.EvidenceRange{{LinkID: "sess/0", Direction: "FORWARD", FirstSeq: 1, LastSeq: 4}})
	m.final2 = build(true, relay, rid, []evidence.EvidenceRange{{LinkID: "sess/0", Direction: "FORWARD", FirstSeq: 3, LastSeq: 6}})
	m.receipt1 = makeReceipt(t, d, "sess", "flow", 1, 1, 1, 2, []uint64{1, 2}, 200, base.Add(2*time.Minute))
	m.receipt2 = makeReceipt(t, d, "sess", "flow", 1, 2, 5, 6, []uint64{5, 6}, 200, base.Add(2*time.Minute))
	return &m
}

func TestUnionDenominator(t *testing.T) {
	m := newMiniFixture(t)
	subs := []coverage.Submission{
		{Receipt: m.receipt1, SubmittedAt: base.Add(2 * time.Minute)},
		{Receipt: m.receipt2, SubmittedAt: base.Add(2 * time.Minute)},
	}
	rep := coverage.Compute(coverage.Input{
		Open: m.open, Finals: []evidence.Manifest{m.final1, m.final2},
		Receipts: subs, Now: base.Add(time.Hour),
	})
	cell := findCell(t, rep, m.open.ExpectedNodes[0].NodeID, "sess/0", "FORWARD", "sender")
	if cell.ExpectedCount != 6 {
		t.Fatalf("union expected=%d want 6", cell.ExpectedCount)
	}
	if cell.ValidCount != 4 || cell.CoverageBPS != 6666 || cell.MissingCount != 2 {
		t.Fatalf("union cell=%+v", cell)
	}
	if cell.Status != coverage.StatusMissing {
		t.Fatalf("union status=%s", cell.Status)
	}

	// With only one party's range the denominator shrinks, which is exactly the
	// failure mode the union rule exists to prevent.
	rep = coverage.Compute(coverage.Input{
		Open: m.open, Finals: []evidence.Manifest{m.final1},
		Receipts: []coverage.Submission{{Receipt: m.receipt1, SubmittedAt: base.Add(2 * time.Minute)}},
		Now:      base.Add(time.Hour),
	})
	cell = findCell(t, rep, m.open.ExpectedNodes[0].NodeID, "sess/0", "FORWARD", "sender")
	if cell.ExpectedCount != 4 || cell.ValidCount != 2 {
		t.Fatalf("single-range cell=%+v", cell)
	}
}

func TestOutOfRangeReceiptIsInvalid(t *testing.T) {
	m := newMiniFixture(t)
	// A receipt whose accepted sequence is outside every registered range.
	d := linkDef{link: "sess/0", dir: linkmeter.Forward, sender: m.client, receiver: m.relay,
		senderID: evidence.EncodeKey(m.client.Pub), receiverID: evidence.EncodeKey(m.relay.Pub)}
	r := makeReceipt(t, d, "sess", "flow", 1, 1, 7, 7, []uint64{7}, 100, base.Add(2*time.Minute))
	rep := coverage.Compute(coverage.Input{
		Open: m.open, Finals: []evidence.Manifest{m.final1},
		Receipts: []coverage.Submission{{Receipt: r, SubmittedAt: base.Add(2 * time.Minute)}},
		Now:      base.Add(time.Hour),
	})
	cell := findCell(t, rep, m.open.ExpectedNodes[0].NodeID, "sess/0", "FORWARD", "sender")
	if cell.Status != coverage.StatusInvalid || cell.InvalidCount != 1 || cell.ValidCount != 0 {
		t.Fatalf("cell=%+v", cell)
	}
}

func TestForeignEpochReceiptIsFilteredNotInvalid(t *testing.T) {
	f := newFullFixture(t)
	d := f.defs[0]
	// A signed receipt for the same link from a different epoch. It must be
	// ignored by the epoch scope, not reported as invalid evidence for epoch 1.
	foreign := makeReceipt(t, d, f.session, f.flow, 2, 1, 1, 6, allSeqs(1, 6), 600, base.Add(2*time.Minute))
	f.receipts[0] = []coverage.Submission{{Receipt: foreign, SubmittedAt: base.Add(2 * time.Minute)}}

	rep := f.compute(base.Add(time.Hour))
	if rep.FilteredReceipts != 1 {
		t.Fatalf("filtered=%d", rep.FilteredReceipts)
	}
	cell := findCell(t, rep, d.senderID, d.link, "FORWARD", "sender")
	if cell.InvalidCount != 0 || cell.ValidCount != 0 || cell.Status != coverage.StatusMissing {
		t.Fatalf("cell=%+v", cell)
	}
}

func TestExpectedLinkWithoutMappingIsAuditIncomplete(t *testing.T) {
	f := newFullFixture(t)
	open := f.open
	open.SenderReceiverMapping = open.SenderReceiverMapping[:len(open.SenderReceiverMapping)-1]
	open.ManifestHash = ""
	open.Signature = nil
	if err := open.Sign(f.keys["client"].Priv); err != nil {
		t.Fatalf("resign open manifest: %v", err)
	}
	rep := coverage.Compute(coverage.Input{
		Open:            open,
		Finals:          []evidence.Manifest{f.final},
		Receipts:        f.allSubmissions(),
		Now:             base.Add(time.Hour),
		OpenProducerPub: f.keys["client"].Pub,
	})
	if rep.Status != coverage.StatusIncomplete {
		t.Fatalf("status=%s notes=%v", rep.Status, rep.Notes)
	}
}

func TestDeterministicOutput(t *testing.T) {
	f := newFullFixture(t)
	f.receipts[2] = nil
	a := f.compute(base.Add(time.Hour))
	b := f.compute(base.Add(time.Hour))
	aj, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	bj, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if string(aj) != string(bj) {
		t.Fatalf("non-deterministic report:\n%s\n%s", aj, bj)
	}
}
