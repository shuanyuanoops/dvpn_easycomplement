package evidence

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/exitmeter"
	"dvpn-sim/internal/linkmeter"
)

const (
	testSession = "matrix"
	testFlow    = "matrix"
	testEpoch   = int64(1)
)

func newKey(t *testing.T) linkmeter.Key {
	t.Helper()
	k, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func fixedNow() time.Time {
	return time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
}

func testBatch(t *testing.T, session, flow string, epoch int64, pos int, dir linkmeter.Direction,
	first, last uint64, sender, receiver linkmeter.Key, bytesPerFrame uint64, counter uint64) linkmeter.BatchReceipt {
	t.Helper()
	span := last - first + 1
	bitmap := make([]byte, (span+7)/8)
	for seq := first; seq <= last; seq++ {
		if err := linkmeter.BitmapSet(bitmap, first, seq); err != nil {
			t.Fatal(err)
		}
	}
	id, err := linkmeter.MakeBatchID(epoch, counter)
	if err != nil {
		t.Fatal(err)
	}
	payloadHash := make([]byte, 32)
	copy(payloadHash, "payload-hash")
	b := linkmeter.BatchReceipt{
		Version:        linkmeter.BatchVersion,
		Tag:            linkmeter.TagBytes(7),
		Epoch:          epoch,
		BatchID:        id,
		Direction:      dir,
		Session:        session,
		FlowID:         flow,
		LinkID:         linkmeter.LinkSpec{Session: session, FlowID: flow, Epoch: epoch, Position: pos, Direction: dir}.LinkID(),
		Sender:         sender.Pub,
		Receiver:       receiver.Pub,
		FirstSeq:       first,
		LastSeq:        last,
		AcceptedFrames: span,
		AcceptedBytes:  span * bytesPerFrame,
		AcceptedBitmap: bitmap,
		PayloadHash:    payloadHash,
		CreatedAt:      fixedNow().Unix(),
	}
	if err := linkmeter.SignBatchReceipt(&b, receiver.Priv); err != nil {
		t.Fatal(err)
	}
	if err := linkmeter.SignBatchSender(&b, sender.Priv); err != nil {
		t.Fatal(err)
	}
	return b
}

type fixture struct {
	client, pos0, pos1, exit linkmeter.Key
	manifest                 Manifest
	records                  []Record
	meters                   exitmeter.Record
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{
		client: newKey(t),
		pos0:   newKey(t),
		pos1:   newKey(t),
		exit:   newKey(t),
	}
	deadline := fixedNow().Add(30 * time.Minute)
	f.manifest = buildManifest(t, f.client, f.pos0, f.pos1, f.exit, false, nil, deadline)

	// One batch per directed link, same 3 frames / 300 bytes per direction.
	type spec struct {
		pos              int
		dir              linkmeter.Direction
		sender, receiver linkmeter.Key
	}
	specs := []spec{
		{0, linkmeter.Forward, f.client, f.pos0},
		{1, linkmeter.Forward, f.pos0, f.pos1},
		{2, linkmeter.Forward, f.pos1, f.exit},
		{2, linkmeter.Reverse, f.exit, f.pos1},
		{1, linkmeter.Reverse, f.pos1, f.pos0},
		{0, linkmeter.Reverse, f.pos0, f.client},
	}
	for _, sp := range specs {
		b := testBatch(t, testSession, testFlow, testEpoch, sp.pos, sp.dir, 1, 3, sp.sender, sp.receiver, 100, 1)
		f.records = append(f.records, parsedRecord(t, TypeBatchReceipt, b))
	}

	meter, err := exitmeter.NewMeter(testSession, testFlow, testEpoch, 10_000)
	if err != nil {
		t.Fatal(err)
	}
	if err := meter.AddAcceptedIPForward(300); err != nil {
		t.Fatal(err)
	}
	if err := meter.AddEgress(300); err != nil {
		t.Fatal(err)
	}
	if err := meter.AddAcceptedIPReverse(300); err != nil {
		t.Fatal(err)
	}
	if err := meter.AddIngress(300); err != nil {
		t.Fatal(err)
	}
	m := meter.Record()
	if err := m.Sign(f.exit.Priv); err != nil {
		t.Fatal(err)
	}
	f.meters = m
	f.records = append(f.records, parsedRecord(t, TypeExitMeter, m))

	f.records = append(f.records, eventRecord(t, f.client, EventStart, fixedNow().Add(-time.Minute)))
	f.records = append(f.records, eventRecord(t, f.client, EventClose, fixedNow().Add(time.Minute)))
	f.records = append(f.records, parsedRecord(t, TypeManifest, f.manifest))
	return f
}

func buildManifest(t *testing.T, client, pos0, pos1, exit linkmeter.Key, final bool,
	ranges []EvidenceRange, deadline time.Time) Manifest {
	t.Helper()
	links := []string{
		linkmeter.LinkID(testSession, 0),
		linkmeter.LinkID(testSession, 1),
		linkmeter.LinkID(testSession, 2),
		linkmeter.ReverseLinkID(testSession, 0),
		linkmeter.ReverseLinkID(testSession, 1),
		linkmeter.ReverseLinkID(testSession, 2),
	}
	clientID := EncodeKey(client.Pub)
	pos0ID := EncodeKey(pos0.Pub)
	pos1ID := EncodeKey(pos1.Pub)
	exitID := EncodeKey(exit.Pub)
	mapping := []LinkMapping{
		{LinkID: linkmeter.LinkID(testSession, 0), Direction: DirectionForward, SenderNodeID: clientID, ReceiverNodeID: pos0ID},
		{LinkID: linkmeter.LinkID(testSession, 1), Direction: DirectionForward, SenderNodeID: pos0ID, ReceiverNodeID: pos1ID},
		{LinkID: linkmeter.LinkID(testSession, 2), Direction: DirectionForward, SenderNodeID: pos1ID, ReceiverNodeID: exitID},
		{LinkID: linkmeter.ReverseLinkID(testSession, 2), Direction: DirectionReverse, SenderNodeID: exitID, ReceiverNodeID: pos1ID},
		{LinkID: linkmeter.ReverseLinkID(testSession, 1), Direction: DirectionReverse, SenderNodeID: pos1ID, ReceiverNodeID: pos0ID},
		{LinkID: linkmeter.ReverseLinkID(testSession, 0), Direction: DirectionReverse, SenderNodeID: pos0ID, ReceiverNodeID: clientID},
	}
	m := Manifest{
		Version:    ManifestVersion,
		ManifestID: fmt.Sprintf("%s-%d-%v", testSession, testEpoch, final),
		SessionID:  testSession,
		FlowID:     testFlow,
		Epoch:      testEpoch,
		Final:      final,
		ExpectedNodes: []NodeRef{
			{NodeID: clientID, Role: "client", Pub: clientID},
			{NodeID: pos0ID, Role: "relay", Pub: pos0ID},
			{NodeID: pos1ID, Role: "relay", Pub: pos1ID},
			{NodeID: exitID, Role: "exit", Pub: exitID},
		},
		ExpectedLinks:         links,
		ExpectedDirections:    []string{DirectionForward, DirectionReverse},
		SenderReceiverMapping: mapping,
		SequencePolicy:        SequencePolicy{StartSeq: 1, EpochBoundBatchIDs: true},
		ExpectedEvidenceTypes: []EvidenceType{TypeBatchReceipt, TypeExitMeter, TypeSessionEvent},
		GrantHash:             strings.Repeat("a", 64),
		ClaimHash:             strings.Repeat("b", 64),
		EvidenceDeadline:      FormatTime(deadline),
		ActualRanges:          ranges,
		ProducerNodeID:        clientID,
		CreatedAt:             FormatTime(fixedNow().Add(-time.Hour)),
	}
	if err := m.Sign(client.Priv); err != nil {
		t.Fatal(err)
	}
	return m
}

func parsedRecord(t *testing.T, typ EvidenceType, v any) Record {
	t.Helper()
	body, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParseEvidence(typ, body)
	if err != nil {
		t.Fatal(err)
	}
	return Record{
		Version:      Version,
		EvidenceID:   EvidenceID(evidenceIdentity(p), p.BodyHash),
		Identity:     evidenceIdentity(p),
		Type:         p.Type,
		SourceNodeID: "test-node",
		Session:      p.Session,
		FlowID:       p.FlowID,
		LinkID:       p.LinkID,
		Direction:    p.Direction,
		Epoch:        p.Epoch,
		BatchID:      p.BatchID,
		BodyHash:     p.BodyHash,
		ReceivedAt:   FormatTime(fixedNow()),
		Signature:    p.Signature,
		RequestID:    "req-" + p.BodyHash[:16],
		Body:         p.Body,
	}
}

func eventRecord(t *testing.T, k linkmeter.Key, event string, at time.Time) Record {
	t.Helper()
	ev := SessionEvent{
		Version: Version,
		EventID: fmt.Sprintf("%s-%s-%d", testSession, event, at.UnixNano()),
		Session: testSession,
		FlowID:  testFlow,
		Epoch:   testEpoch,
		Event:   event,
		At:      FormatTime(at),
	}
	if err := ev.Sign(k.Priv); err != nil {
		t.Fatal(err)
	}
	return parsedRecord(t, TypeSessionEvent, ev)
}

func validInput(f *fixture) AuditInput {
	return AuditInput{
		Session:        testSession,
		FlowID:         testFlow,
		Epoch:          testEpoch,
		Manifest:       &f.manifest,
		Records:        f.records,
		GrantHash:      strings.Repeat("a", 64),
		ClaimHash:      strings.Repeat("b", 64),
		ClientKey:      f.client.Pub,
		ExitKey:        f.exit.Pub,
		ForwardL1Bytes: 300,
		ReverseL1Bytes: 300,
		ReverseChecked: true,
		Now:            fixedNow,
	}
}

func hasCode(rep AuditReport, code string) bool {
	for _, f := range rep.Findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

func TestAuditConsistent(t *testing.T) {
	f := newFixture(t)
	rep := RunAudit(validInput(f))
	if rep.Status != StatusConsistent {
		t.Fatalf("status=%s findings=%v", rep.Status, rep.FindingLines())
	}
	if rep.ExpectedEvidenceCount != 8 || rep.ReceivedEvidenceCount != 8 {
		t.Fatalf("expected=%d received=%d, want 8/8", rep.ExpectedEvidenceCount, rep.ReceivedEvidenceCount)
	}
	if rep.MissingEvidenceCount != 0 || rep.LateEvidenceCount != 0 {
		t.Fatalf("missing=%d late=%d", rep.MissingEvidenceCount, rep.LateEvidenceCount)
	}
	if rep.ReceiptBatches != 6 || rep.ExitMeters != 1 || rep.SessionEvents != 2 {
		t.Fatalf("batches=%d meters=%d events=%d", rep.ReceiptBatches, rep.ExitMeters, rep.SessionEvents)
	}
	if rep.SettlementEligible {
		t.Fatal("evidence audit must never be settlement eligible")
	}
	if rep.ObserverStatus != ObserverStatusNotProvided {
		t.Fatalf("observer status=%q", rep.ObserverStatus)
	}
	if err := rep.Sign(f.client.Priv); err != nil {
		t.Fatal(err)
	}
	if err := rep.Verify(f.client.Pub); err != nil {
		t.Fatalf("signed report does not verify: %v", err)
	}
}

func TestAuditMissingReverseIsIncomplete(t *testing.T) {
	f := newFixture(t)
	in := validInput(f)
	var kept []Record
	for _, r := range f.records {
		if r.Type == TypeBatchReceipt && r.Direction == DirectionReverse {
			continue
		}
		kept = append(kept, r)
	}
	in.Records = kept
	rep := RunAudit(in)
	if rep.Status != StatusIncomplete {
		t.Fatalf("status=%s, want INCOMPLETE; %v", rep.Status, rep.FindingLines())
	}
	if rep.MissingEvidenceCount != 3 {
		t.Fatalf("missing=%d, want 3", rep.MissingEvidenceCount)
	}
	want := map[string]bool{
		linkmeter.ReverseLinkID(testSession, 0): true,
		linkmeter.ReverseLinkID(testSession, 1): true,
		linkmeter.ReverseLinkID(testSession, 2): true,
	}
	for _, m := range rep.Missing {
		if m.Kind == string(TypeBatchReceipt) {
			delete(want, m.LinkID)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing reverse links not reported: %v", want)
	}
}

func TestAuditMissingLinkIsIncomplete(t *testing.T) {
	f := newFixture(t)
	in := validInput(f)
	var kept []Record
	for _, r := range f.records {
		if r.Type == TypeBatchReceipt && r.LinkID == linkmeter.LinkID(testSession, 1) && r.Direction == DirectionForward {
			continue
		}
		kept = append(kept, r)
	}
	in.Records = kept
	rep := RunAudit(in)
	if rep.Status != StatusIncomplete {
		t.Fatalf("status=%s, want INCOMPLETE", rep.Status)
	}
	if rep.MissingEvidenceCount != 1 {
		t.Fatalf("missing=%d, want 1: %v", rep.MissingEvidenceCount, rep.Missing)
	}
}

func TestAuditLateEvidenceIsIncomplete(t *testing.T) {
	f := newFixture(t)
	in := validInput(f)
	deadline, err := f.manifest.Deadline()
	if err != nil {
		t.Fatal(err)
	}
	in.Records = append([]Record(nil), in.Records...)
	in.Records[0].ReceivedAt = FormatTime(deadline.Add(time.Hour))
	rep := RunAudit(in)
	if rep.Status != StatusIncomplete {
		t.Fatalf("status=%s, want INCOMPLETE", rep.Status)
	}
	if rep.LateEvidenceCount != 1 || !hasCode(rep, "evidence_late") {
		t.Fatalf("late=%d findings=%v", rep.LateEvidenceCount, rep.FindingLines())
	}
}

func TestAuditTamperedReceiptIsConflict(t *testing.T) {
	f := newFixture(t)
	in := validInput(f)
	for i, r := range in.Records {
		if r.Type != TypeBatchReceipt {
			continue
		}
		var b linkmeter.BatchReceipt
		if err := json.Unmarshal(r.Body, &b); err != nil {
			t.Fatal(err)
		}
		b.AcceptedBytes++
		body, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		p, err := ParseEvidenceNoVerify(TypeBatchReceipt, body)
		if err != nil {
			t.Fatal(err)
		}
		r.Body = body
		r.BodyHash = p.BodyHash
		r.EvidenceID = EvidenceID(r.Identity, p.BodyHash)
		in.Records[i] = r
		break
	}
	rep := RunAudit(in)
	if rep.Status != StatusConflict {
		t.Fatalf("status=%s, want CONFLICT; %v", rep.Status, rep.FindingLines())
	}
	if !hasCode(rep, "receipt_invalid") {
		t.Fatalf("expected receipt_invalid finding, got %v", rep.FindingLines())
	}
}

// ParseEvidenceNoVerify is a test-only helper that normalizes a tampered body
// without rejecting the invalid signature. It exists so the audit test can
// exercise the auditor's own signature check, not the collector's.
func ParseEvidenceNoVerify(typ EvidenceType, raw []byte) (ParsedEvidence, error) {
	// ParseEvidence verifies batch signatures; reuse its decoder by temporarily
	// bypassing only the signature error is not possible, so decode here.
	var b linkmeter.BatchReceipt
	if err := json.Unmarshal(raw, &b); err != nil {
		return ParsedEvidence{}, err
	}
	return newParsed(typ, raw, b.Session, b.FlowID, b.LinkID,
		linkmeter.DirectionName(b.Direction), b.Epoch, b.BatchID, b.Signature)
}

func TestAuditDuplicateEvidenceIsIdempotent(t *testing.T) {
	f := newFixture(t)
	in := validInput(f)
	in.Records = append(in.Records, in.Records[0])
	rep := RunAudit(in)
	if rep.Status != StatusConsistent {
		t.Fatalf("status=%s, want CONSISTENT", rep.Status)
	}
	if rep.DuplicateEvidenceCount != 1 {
		t.Fatalf("duplicates=%d, want 1", rep.DuplicateEvidenceCount)
	}
	if rep.ReceiptBatches != 6 {
		t.Fatalf("batches=%d, want 6", rep.ReceiptBatches)
	}
}

func TestAuditSameBatchIDDifferentContentIsConflict(t *testing.T) {
	f := newFixture(t)
	in := validInput(f)
	// Replace L0 forward with a different valid batch that reuses batch id 1.
	b := testBatch(t, testSession, testFlow, testEpoch, 0, linkmeter.Forward, 4, 6, f.client, f.pos0, 50, 1)
	in.Records = append(in.Records, parsedRecord(t, TypeBatchReceipt, b))
	rep := RunAudit(in)
	if rep.Status != StatusConflict {
		t.Fatalf("status=%s, want CONFLICT; %v", rep.Status, rep.FindingLines())
	}
	if !hasCode(rep, "receipt_batch_conflict") {
		t.Fatalf("expected batch conflict, got %v", rep.FindingLines())
	}
}

func TestAuditEpochMismatchIsConflict(t *testing.T) {
	f := newFixture(t)
	bad := f.manifest
	bad.Epoch = 2
	if err := bad.Sign(f.client.Priv); err != nil {
		t.Fatal(err)
	}
	in := validInput(f)
	in.Manifest = &bad
	rep := RunAudit(in)
	if rep.Status != StatusConflict {
		t.Fatalf("status=%s, want CONFLICT; %v", rep.Status, rep.FindingLines())
	}
	if !hasCode(rep, "manifest_epoch_mismatch") {
		t.Fatalf("expected epoch mismatch, got %v", rep.FindingLines())
	}
}

func TestAuditNoManifestIsUnverified(t *testing.T) {
	f := newFixture(t)
	in := validInput(f)
	in.Manifest = nil
	var kept []Record
	for _, r := range f.records {
		if r.Type != TypeManifest {
			kept = append(kept, r)
		}
	}
	in.Records = kept
	rep := RunAudit(in)
	if rep.Status != StatusUnverified {
		t.Fatalf("status=%s, want UNVERIFIED; %v", rep.Status, rep.FindingLines())
	}
	if !hasCode(rep, "manifest_missing") {
		t.Fatalf("expected manifest_missing, got %v", rep.FindingLines())
	}
}

func TestAuditUntrustedProducerIsUnverified(t *testing.T) {
	f := newFixture(t)
	other := newKey(t)
	in := validInput(f)
	in.ClientKey = other.Pub
	rep := RunAudit(in)
	if rep.Status != StatusUnverified {
		t.Fatalf("status=%s, want UNVERIFIED; %v", rep.Status, rep.FindingLines())
	}
	if !hasCode(rep, "manifest_untrusted_producer") {
		t.Fatalf("expected untrusted producer, got %v", rep.FindingLines())
	}
}

func TestAuditMissingExitMeterIsIncomplete(t *testing.T) {
	f := newFixture(t)
	in := validInput(f)
	var kept []Record
	for _, r := range f.records {
		if r.Type != TypeExitMeter {
			kept = append(kept, r)
		}
	}
	in.Records = kept
	rep := RunAudit(in)
	if rep.Status != StatusIncomplete {
		t.Fatalf("status=%s, want INCOMPLETE; %v", rep.Status, rep.FindingLines())
	}
	if rep.MissingEvidenceCount != 1 {
		t.Fatalf("missing=%d, want 1", rep.MissingEvidenceCount)
	}
}

func TestAuditFinalRangeCoverage(t *testing.T) {
	f := newFixture(t)
	ranges := make([]EvidenceRange, 0)
	for _, p := range f.manifest.ExpectedPairs() {
		ranges = append(ranges, EvidenceRange{LinkID: p.LinkID, Direction: p.Direction, FirstSeq: 1, LastSeq: 3})
	}
	final := buildManifest(t, f.client, f.pos0, f.pos1, f.exit, true, ranges, fixedNow().Add(30*time.Minute))
	in := validInput(f)
	in.Manifest = &final
	in.RequireFinal = true
	rep := RunAudit(in)
	if rep.Status != StatusConsistent {
		t.Fatalf("status=%s, want CONSISTENT; %v", rep.Status, rep.FindingLines())
	}

	// A registered range that the evidence does not cover is INCOMPLETE.
	ranges[0].LastSeq = 9
	final = buildManifest(t, f.client, f.pos0, f.pos1, f.exit, true, ranges, fixedNow().Add(30*time.Minute))
	in.Manifest = &final
	rep = RunAudit(in)
	if rep.Status != StatusIncomplete {
		t.Fatalf("status=%s, want INCOMPLETE; %v", rep.Status, rep.FindingLines())
	}
}

func TestStorePersistenceAndConflict(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t)
	rec := f.records[0]
	res, err := st.Append(rec, RequestMeta{RequestID: "r1", NodeID: "n1", BodyHash: rec.BodyHash})
	if err != nil || res.Duplicate || res.Conflict {
		t.Fatalf("append: res=%+v err=%v", res, err)
	}
	// Idempotent retry with the same body.
	res, err = st.Append(rec, RequestMeta{RequestID: "r2", NodeID: "n1", BodyHash: rec.BodyHash})
	if err != nil || !res.Duplicate {
		t.Fatalf("expected duplicate, res=%+v err=%v", res, err)
	}
	// Same request id, different body.
	res, err = st.Append(f.records[1], RequestMeta{RequestID: "r1", NodeID: "n1", BodyHash: f.records[1].BodyHash})
	if err != nil || !res.Conflict {
		t.Fatalf("expected request-id conflict, res=%+v err=%v", res, err)
	}
	if len(st.Conflicts()) != 1 {
		t.Fatalf("conflicts=%d", len(st.Conflicts()))
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	// Restart and query.
	st2, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	got := st2.BySession(testSession)
	if len(got) != 1 || got[0].EvidenceID != rec.EvidenceID {
		t.Fatalf("after restart: %+v", got)
	}
	if _, ok := st2.RequestEntry("r1"); !ok {
		t.Fatal("request id did not survive restart")
	}
	if len(st2.Conflicts()) != 1 {
		t.Fatalf("conflict log did not survive restart")
	}
}

func TestStoreRejectsConflictWithoutOverwrite(t *testing.T) {
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	f := newFixture(t)
	rec := f.records[0]
	if _, err := st.Append(rec, RequestMeta{RequestID: "r1", NodeID: "n1", BodyHash: rec.BodyHash}); err != nil {
		t.Fatal(err)
	}
	// Same identity (same batch), different body hash.
	bad := rec
	bad.BodyHash = strings.Repeat("c", 64)
	bad.EvidenceID = EvidenceID(bad.Identity, bad.BodyHash)
	res, err := st.Append(bad, RequestMeta{RequestID: "r3", NodeID: "n1", BodyHash: bad.BodyHash})
	if err != nil || !res.Conflict {
		t.Fatalf("expected evidence conflict, res=%+v err=%v", res, err)
	}
	if st.Count() != 1 {
		t.Fatalf("conflicting evidence was stored: count=%d", st.Count())
	}
}

// --- HTTP collector tests ---

type testCollector struct {
	server *Server
	http   *httptest.Server
	store  *Store
	nodes  *Registry
	dir    string
}

func newTestCollector(t *testing.T, keys ...linkmeter.Key) *testCollector {
	t.Helper()
	var nodes []Node
	for i, k := range keys {
		role := "relay"
		if i == 0 {
			role = "client"
		}
		nodes = append(nodes, Node{NodeID: EncodeKey(k.Pub), Pub: EncodeKey(k.Pub), Roles: []string{role}})
	}
	reg, err := NewRegistry(nodes)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerConfig{Registry: reg, Store: st, Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		ts.Close()
		st.Close()
	})
	return &testCollector{server: srv, http: ts, store: st, nodes: reg, dir: dir}
}

func postEvidence(t *testing.T, c *testCollector, k linkmeter.Key, typ EvidenceType, body []byte) (*http.Response, []byte) {
	t.Helper()
	path, err := uploadPath(typ)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, c.http.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	headers, err := SignHeaders(k.Priv, http.MethodPost, path, body, "", fixedNow())
	if err != nil {
		t.Fatal(err)
	}
	for h, v := range headers {
		req.Header.Set(h, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := new(bytes.Buffer)
	buf.ReadFrom(resp.Body)
	return resp, buf.Bytes()
}

func TestHTTPValidReceiptAndQuery(t *testing.T) {
	f := newFixture(t)
	c := newTestCollector(t, f.client, f.pos0, f.pos1, f.exit)
	var b linkmeter.BatchReceipt
	if err := json.Unmarshal(f.records[0].Body, &b); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(b)
	resp, out := postEvidence(t, c, f.client, TypeBatchReceipt, body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, out)
	}
	if c.store.Count() != 1 {
		t.Fatalf("store count=%d", c.store.Count())
	}

	// Signed GET of the session view.
	path := pathSessionBase + testSession
	headers, err := SignHeaders(f.client.Priv, http.MethodGet, path, nil, "", fixedNow())
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, c.http.URL+path, nil)
	for h, v := range headers {
		req.Header.Set(h, v)
	}
	gresp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer gresp.Body.Close()
	if gresp.StatusCode != http.StatusOK {
		t.Fatalf("GET status=%d", gresp.StatusCode)
	}
	var view SessionView
	if err := json.NewDecoder(gresp.Body).Decode(&view); err != nil {
		t.Fatal(err)
	}
	if view.Counts.Receipts != 1 || view.Session != testSession {
		t.Fatalf("view=%+v", view)
	}
	if strings.Contains(string(mustJSON(t, view)), c.dir) {
		t.Fatal("session view leaked a local path")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestHTTPRejectsBadSignature(t *testing.T) {
	f := newFixture(t)
	c := newTestCollector(t, f.client)
	var b linkmeter.BatchReceipt
	json.Unmarshal(f.records[0].Body, &b)
	body, _ := json.Marshal(b)
	path := PathReceipt
	req, _ := http.NewRequest(http.MethodPost, c.http.URL+path, bytes.NewReader(body))
	headers, _ := SignHeaders(f.client.Priv, http.MethodPost, path, body, "", fixedNow())
	headers[HeaderSignature] = strings.Repeat("00", ed25519.SignatureSize)
	for h, v := range headers {
		req.Header.Set(h, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status=%d, want 401", resp.StatusCode)
	}
	if c.store.Count() != 0 {
		t.Fatal("bad signature was stored")
	}
}

func TestHTTPRejectsUnregisteredNode(t *testing.T) {
	f := newFixture(t)
	c := newTestCollector(t, f.client)
	other := newKey(t)
	var b linkmeter.BatchReceipt
	json.Unmarshal(f.records[0].Body, &b)
	body, _ := json.Marshal(b)
	resp, out := postEvidence(t, c, other, TypeBatchReceipt, body)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s, want 401", resp.StatusCode, out)
	}
	if c.store.Count() != 0 {
		t.Fatal("unregistered node was stored")
	}
}

func TestHTTPRejectsNonceReplay(t *testing.T) {
	f := newFixture(t)
	c := newTestCollector(t, f.client)
	var b linkmeter.BatchReceipt
	json.Unmarshal(f.records[0].Body, &b)
	body, _ := json.Marshal(b)
	path := PathReceipt
	headers, _ := SignHeaders(f.client.Priv, http.MethodPost, path, body, "", fixedNow())
	send := func() int {
		req, _ := http.NewRequest(http.MethodPost, c.http.URL+path, bytes.NewReader(body))
		for h, v := range headers {
			req.Header.Set(h, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if code := send(); code != http.StatusOK {
		t.Fatalf("first status=%d", code)
	}
	// Exact replay: same nonce, same request id, same body.
	if code := send(); code != http.StatusUnauthorized {
		t.Fatalf("replay status=%d, want 401", code)
	}
}

func TestHTTPIdempotentRetryAndConflict(t *testing.T) {
	f := newFixture(t)
	c := newTestCollector(t, f.client, f.pos0)
	var b linkmeter.BatchReceipt
	json.Unmarshal(f.records[0].Body, &b)
	body, _ := json.Marshal(b)
	path := PathReceipt
	// A retry reuses the request id but signs a fresh nonce/timestamp.
	makeReq := func(b []byte, rid string) *http.Request {
		req, _ := http.NewRequest(http.MethodPost, c.http.URL+path, bytes.NewReader(b))
		headers, err := SignHeaders(f.client.Priv, http.MethodPost, path, b, rid, fixedNow())
		if err != nil {
			t.Fatal(err)
		}
		for h, v := range headers {
			req.Header.Set(h, v)
		}
		return req
	}
	resp, err := http.DefaultClient.Do(makeReq(body, "stable-id"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first status=%d", resp.StatusCode)
	}
	resp, err = http.DefaultClient.Do(makeReq(body, "stable-id"))
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || out["duplicate"] != true {
		t.Fatalf("retry status=%d out=%v, want duplicate", resp.StatusCode, out)
	}
	if c.store.Count() != 1 {
		t.Fatalf("count=%d, want 1", c.store.Count())
	}

	// Same request id, different body -> 409.
	b2 := testBatch(t, testSession, testFlow, testEpoch, 0, linkmeter.Forward, 4, 6, f.client, f.pos0, 50, 2)
	body2, _ := json.Marshal(b2)
	resp, err = http.DefaultClient.Do(makeReq(body2, "stable-id"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("conflict status=%d, want 409", resp.StatusCode)
	}
	if len(c.store.Conflicts()) != 1 {
		t.Fatalf("conflicts=%d", len(c.store.Conflicts()))
	}
}

func TestHTTPRejectsStaleTimestampAndOversizeBody(t *testing.T) {
	f := newFixture(t)
	c := newTestCollector(t, f.client)
	var b linkmeter.BatchReceipt
	json.Unmarshal(f.records[0].Body, &b)
	body, _ := json.Marshal(b)
	path := PathReceipt
	headers, _ := SignHeaders(f.client.Priv, http.MethodPost, path, body, "", fixedNow().Add(-time.Hour))
	req, _ := http.NewRequest(http.MethodPost, c.http.URL+path, bytes.NewReader(body))
	for h, v := range headers {
		req.Header.Set(h, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("stale timestamp status=%d, want 401", resp.StatusCode)
	}

	srv2, err := NewServer(ServerConfig{Registry: c.nodes, Store: c.store, Now: fixedNow, MaxBody: 16})
	if err != nil {
		t.Fatal(err)
	}
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()
	req, _ = http.NewRequest(http.MethodPost, ts2.URL+path, bytes.NewReader(body))
	headers, _ = SignHeaders(f.client.Priv, http.MethodPost, path, body, "", fixedNow())
	for h, v := range headers {
		req.Header.Set(h, v)
	}
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize status=%d, want 413", resp.StatusCode)
	}
}

func TestHTTPManifestEndpoint(t *testing.T) {
	f := newFixture(t)
	c := newTestCollector(t, f.client)
	body, _ := json.Marshal(f.manifest)
	resp, out := postEvidence(t, c, f.client, TypeManifest, body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, out)
	}
	recs := c.store.BySession(testSession)
	if len(recs) != 1 || recs[0].Type != TypeManifest {
		t.Fatalf("stored=%+v", recs)
	}
	var m Manifest
	if err := json.Unmarshal(recs[0].Body, &m); err != nil {
		t.Fatal(err)
	}
	if err := m.Verify(f.client.Pub); err != nil {
		t.Fatal(err)
	}
}

func TestUploaderQueueNeverBlocks(t *testing.T) {
	k := newKey(t)
	u, err := NewUploader(UploadConfig{
		BaseURL:   "http://127.0.0.1:1",
		Key:       k.Priv,
		QueueSize: 1,
		Timeout:   50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if !u.Enqueue(TypeBatchReceipt, []byte("one")) {
		t.Fatal("first enqueue should fit")
	}
	if u.Enqueue(TypeBatchReceipt, []byte("two")) {
		t.Fatal("second enqueue should be dropped by the bounded queue")
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("enqueue blocked for %s", elapsed)
	}
	if u.Stats().Dropped != 1 {
		t.Fatalf("dropped=%d, want 1", u.Stats().Dropped)
	}
}

func TestUploaderRetriesUseStableRequestID(t *testing.T) {
	f := newFixture(t)
	var attempts int
	var ids []string
	var nonces []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		ids = append(ids, r.Header.Get(HeaderRequestID))
		nonces = append(nonces, r.Header.Get(HeaderNonce))
		if attempts < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()
	var b linkmeter.BatchReceipt
	json.Unmarshal(f.records[0].Body, &b)
	body, _ := json.Marshal(b)
	u, err := NewUploader(UploadConfig{
		BaseURL: ts.URL,
		Key:     f.client.Priv,
		Retries: 3,
		Backoff: time.Millisecond,
		Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := u.UploadNow(nil, TypeBatchReceipt, body); err != nil {
		t.Fatalf("upload: %v", err)
	}
	if attempts != 3 {
		t.Fatalf("attempts=%d, want 3", attempts)
	}
	if len(ids) != 3 || ids[0] != ids[1] || ids[1] != ids[2] {
		t.Fatalf("request ids not stable: %v", ids)
	}
	if len(nonces) != 3 || nonces[0] == nonces[1] {
		t.Fatalf("nonces must be fresh per retry: %v", nonces)
	}
}

func TestManifestRoundTripAndTamper(t *testing.T) {
	f := newFixture(t)
	enc, err := json.Marshal(f.manifest)
	if err != nil {
		t.Fatal(err)
	}
	var m Manifest
	if err := json.Unmarshal(enc, &m); err != nil {
		t.Fatal(err)
	}
	if err := m.Verify(f.client.Pub); err != nil {
		t.Fatalf("round trip verify: %v", err)
	}
	m.EvidenceDeadline = FormatTime(fixedNow().Add(48 * time.Hour))
	if err := m.Verify(f.client.Pub); err == nil {
		t.Fatal("tampered manifest verified")
	}
}

func TestParseEvidenceRejectsInvalidDocuments(t *testing.T) {
	f := newFixture(t)
	var b linkmeter.BatchReceipt
	json.Unmarshal(f.records[0].Body, &b)
	body, _ := json.Marshal(b)
	if _, err := ParseEvidence(TypeBatchReceipt, body); err != nil {
		t.Fatalf("valid batch rejected: %v", err)
	}
	// Unknown type.
	if _, err := ParseEvidence("Unknown", body); err == nil {
		t.Fatal("unknown evidence type accepted")
	}
	// Tampered body.
	var obj map[string]any
	json.Unmarshal(body, &obj)
	obj["accepted_bytes"] = float64(999999)
	tampered, _ := json.Marshal(obj)
	if _, err := ParseEvidence(TypeBatchReceipt, tampered); err == nil {
		t.Fatal("tampered batch accepted")
	}
}

func TestNoPayloadDestinationFieldsStored(t *testing.T) {
	f := newFixture(t)
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, rec := range f.records {
		if _, err := st.Append(rec, RequestMeta{RequestID: rec.RequestID, NodeID: "n", BodyHash: rec.BodyHash}); err != nil {
			t.Fatal(err)
		}
	}
	for _, rec := range st.Records() {
		var v map[string]any
		if err := json.Unmarshal(rec.Body, &v); err != nil {
			t.Fatal(err)
		}
		for _, banned := range []string{"payload", "destination", "dst_ip", "dst", "ip_payload", "path"} {
			if _, ok := v[banned]; ok {
				t.Fatalf("evidence %s contains banned field %q", rec.Type, banned)
			}
		}
	}
}

// TestCollectorOfflineDoesNotBlock is the explicit availability test: an
// uploader pointed at a dead collector returns from Enqueue immediately.
func TestCollectorOfflineDoesNotBlock(t *testing.T) {
	k := newKey(t)
	u, err := NewUploader(UploadConfig{
		BaseURL:   "http://127.0.0.1:1",
		Key:       k.Priv,
		QueueSize: 4,
		Timeout:   50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for i := 0; i < 16; i++ {
		u.Enqueue(TypeBatchReceipt, []byte(fmt.Sprintf("body-%d", i)))
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("Enqueue blocked for %s with collector offline", elapsed)
	}
	// The data plane never imports this package; this test is the local proof
	// that even the helper's enqueue path is non-blocking.
}

func TestStorePruneRetention(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t)
	old := f.records[0]
	old.ReceivedAt = FormatTime(fixedNow().Add(-48 * time.Hour))
	if _, err := st.Append(old, RequestMeta{RequestID: "old", NodeID: "n", BodyHash: old.BodyHash}); err != nil {
		t.Fatal(err)
	}
	fresh := f.records[1]
	if _, err := st.Append(fresh, RequestMeta{RequestID: "fresh", NodeID: "n", BodyHash: fresh.BodyHash}); err != nil {
		t.Fatal(err)
	}
	n, err := st.PruneBefore(fixedNow().Add(-24 * time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 || st.Count() != 1 {
		t.Fatalf("pruned=%d count=%d, want 1/1", n, st.Count())
	}
	st.Close()
	st2, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	if st2.Count() != 1 {
		t.Fatalf("pruned store reload count=%d", st2.Count())
	}
}

func TestEvidenceFilesHaveNoLocalPath(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t)
	for _, rec := range f.records {
		if _, err := st.Append(rec, RequestMeta{RequestID: rec.RequestID, NodeID: "n", BodyHash: rec.BodyHash}); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte(dir)) {
			t.Fatalf("%s contains the local store path", e.Name())
		}
	}
}

// Ensure the test key type is a real Ed25519 key (defensive).
func TestKeysAreEd25519(t *testing.T) {
	k := newKey(t)
	if len(k.Priv) != ed25519.PrivateKeySize || len(k.Pub) != ed25519.PublicKeySize {
		t.Fatal("bad key sizes")
	}
	if _, err := rand.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
}

func TestAuditFinalRequiresCloseEvent(t *testing.T) {
	f := newFixture(t)
	final := buildManifest(t, f.client, f.pos0, f.pos1, f.exit, true, nil, fixedNow().Add(30*time.Minute))
	in := validInput(f)
	in.Manifest = &final
	in.RequireFinal = true
	var kept []Record
	for _, r := range f.records {
		if r.Type == TypeSessionEvent {
			var ev SessionEvent
			if json.Unmarshal(r.Body, &ev) == nil && ev.Event == EventClose {
				continue
			}
		}
		kept = append(kept, r)
	}
	in.Records = kept
	rep := RunAudit(in)
	if rep.Status != StatusIncomplete {
		t.Fatalf("status=%s, want INCOMPLETE; %v", rep.Status, rep.FindingLines())
	}
	found := false
	for _, m := range rep.Missing {
		if m.Kind == string(TypeSessionEvent)+":CLOSE" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing CLOSE event not reported: %+v", rep.Missing)
	}
}

func TestAuditTamperedManifestIsConflict(t *testing.T) {
	f := newFixture(t)
	bad := f.manifest
	bad.EvidenceDeadline = FormatTime(fixedNow().Add(2 * time.Hour))
	in := validInput(f)
	in.Manifest = &bad
	rep := RunAudit(in)
	if rep.Status != StatusConflict {
		t.Fatalf("status=%s, want CONFLICT; %v", rep.Status, rep.FindingLines())
	}
	if !hasCode(rep, "manifest_invalid_signature") {
		t.Fatalf("expected manifest_invalid_signature, got %v", rep.FindingLines())
	}
}

type fakeObserverEvaluator struct{}

func (fakeObserverEvaluator) EvaluateObserverReports(session string, epoch int64) (ObserverEvaluation, error) {
	return ObserverEvaluation{
		ReportHashes: []string{"observer-report-hash-1"},
		Status:       "OBSERVED",
		Findings:     []Finding{{Code: "observer_test", Severity: "INFO", Message: "interface-only test evaluator"}},
	}, nil
}

func TestAuditObserverEvaluatorInterface(t *testing.T) {
	f := newFixture(t)
	in := validInput(f)
	in.Observer = ObserverInput{Evaluator: fakeObserverEvaluator{}}
	rep := RunAudit(in)
	if rep.Status != StatusConsistent {
		t.Fatalf("status=%s, want CONSISTENT; %v", rep.Status, rep.FindingLines())
	}
	if rep.ObserverStatus != "OBSERVED" {
		t.Fatalf("observer status=%q", rep.ObserverStatus)
	}
	if len(rep.ObserverReportHashes) != 1 || rep.ObserverReportHashes[0] != "observer-report-hash-1" {
		t.Fatalf("observer hashes=%v", rep.ObserverReportHashes)
	}
	if !hasCode(rep, "observer_test") {
		t.Fatalf("evaluator finding missing: %v", rep.FindingLines())
	}
}

func TestAuditObserverReportsObservedIsAdvisory(t *testing.T) {
	f := newFixture(t)
	in := validInput(f)
	in.Observer = ObserverInput{Reports: []ObserverReportEvidence{
		{
			ReportHash: strings.Repeat("c", 64), ObserverID: "exit-observer",
			ObservationPoint: "exit_tun", Direction: "FORWARD",
			EvidenceLevel: "sysfs_kernel_interface_counters",
			WindowStart:   1, WindowEnd: 2, Status: ObserverStatusObserved, Valid: true,
		},
	}}
	rep := RunAudit(in)
	if rep.Status != StatusConsistent {
		t.Fatalf("status=%s, want CONSISTENT; %v", rep.Status, rep.FindingLines())
	}
	if rep.ObserverStatus != ObserverStatusObserved {
		t.Fatalf("observer status=%q, want OBSERVED", rep.ObserverStatus)
	}
	if len(rep.ObserverReports) != 1 || len(rep.ObserverReportHashes) != 1 ||
		len(rep.ObserverIDs) != 1 || len(rep.ObserverObservationPoints) != 1 {
		t.Fatalf("observer report fields missing: %+v", rep.ObserverReports)
	}
	if rep.ObserverIDs[0] != "exit-observer" || rep.ObserverObservationPoints[0] != "exit_tun" {
		t.Fatalf("observer ids/points = %v/%v", rep.ObserverIDs, rep.ObserverObservationPoints)
	}
	finding, ok := findingByCode(rep, "observer_report_observed")
	if !ok || finding.Severity != "INFO" {
		t.Fatalf("missing INFO observer finding: %v", rep.FindingLines())
	}
	if rep.ConflictCount != 0 || rep.SettlementEligible {
		t.Fatalf("OBSERVED observer evidence changed conflict/settlement: conflicts=%d eligible=%v",
			rep.ConflictCount, rep.SettlementEligible)
	}
}

func TestAuditObserverIncompleteUnavailableAreWarnings(t *testing.T) {
	f := newFixture(t)
	in := validInput(f)
	in.Observer = ObserverInput{Reports: []ObserverReportEvidence{
		{
			ReportHash: strings.Repeat("d", 64), ObserverID: "observer-a",
			ObservationPoint: "exit_tun", Direction: "FORWARD", Status: ObserverStatusIncomplete,
			Reason: "counter reset", Valid: true,
		},
		{
			ReportHash: strings.Repeat("e", 64), ObserverID: "observer-b",
			ObservationPoint: "exit_public", Direction: "REVERSE", Status: ObserverStatusUnavailable,
			Reason: "interface unavailable", Valid: true,
		},
	}}
	rep := RunAudit(in)
	if rep.Status != StatusConsistent {
		t.Fatalf("WARN observer evidence changed status to %s: %v", rep.Status, rep.FindingLines())
	}
	if rep.ObserverStatus != ObserverStatusIncomplete {
		t.Fatalf("observer status=%q, want INCOMPLETE", rep.ObserverStatus)
	}
	if len(rep.ObserverReports) != 2 || len(rep.ObserverIDs) != 2 || len(rep.ObserverObservationPoints) != 2 {
		t.Fatalf("multiple observer reports missing: reports=%d ids=%v points=%v",
			len(rep.ObserverReports), rep.ObserverIDs, rep.ObserverObservationPoints)
	}
	for _, code := range []string{"observer_report_incomplete", "observer_report_unavailable"} {
		finding, ok := findingByCode(rep, code)
		if !ok || finding.Severity != "WARN" {
			t.Fatalf("missing WARN %s: %v", code, rep.FindingLines())
		}
	}
	if rep.ConflictCount != 0 || rep.SettlementEligible {
		t.Fatalf("WARN observer evidence became conflict/settlement: conflicts=%d eligible=%v",
			rep.ConflictCount, rep.SettlementEligible)
	}
}

func TestAuditObserverInvalidIsConflict(t *testing.T) {
	f := newFixture(t)
	in := validInput(f)
	in.Observer = ObserverInput{Reports: []ObserverReportEvidence{
		{
			ReportHash: strings.Repeat("f", 64), ObserverID: "exit-observer",
			ObservationPoint: "exit_tun", Direction: "FORWARD",
			Status: ObserverStatusInvalid, Valid: false,
			Reason: "observer signature/hash does not verify under any pinned observer key",
		},
	}}
	rep := RunAudit(in)
	if rep.Status != StatusConflict {
		t.Fatalf("status=%s, want CONFLICT; %v", rep.Status, rep.FindingLines())
	}
	if rep.ObserverStatus != ObserverStatusInvalid {
		t.Fatalf("observer status=%q, want INVALID", rep.ObserverStatus)
	}
	finding, ok := findingByCode(rep, "observer_report_invalid")
	if !ok || finding.Severity != "ERROR" {
		t.Fatalf("missing ERROR observer finding: %v", rep.FindingLines())
	}
	if rep.ConflictCount == 0 {
		t.Fatal("invalid observer report did not increment conflict count")
	}
	if rep.SettlementEligible {
		t.Fatal("invalid observer report made the evidence report settlement eligible")
	}
}

func TestAuditObserverReportHashesDeduplicated(t *testing.T) {
	f := newFixture(t)
	in := validInput(f)
	entry := ObserverReportEvidence{
		ReportHash: strings.Repeat("a", 64), ObserverID: "exit-observer",
		ObservationPoint: "exit_tun", Direction: "FORWARD",
		Status: ObserverStatusObserved, Valid: true,
	}
	in.Observer = ObserverInput{Reports: []ObserverReportEvidence{entry, entry}}
	rep := RunAudit(in)
	if len(rep.ObserverReports) != 1 || len(rep.ObserverReportHashes) != 1 {
		t.Fatalf("duplicate observer report not deduplicated: reports=%d hashes=%v",
			len(rep.ObserverReports), rep.ObserverReportHashes)
	}
	if rep.Status != StatusConsistent || rep.ObserverStatus != ObserverStatusObserved {
		t.Fatalf("deduplicated report status=%s observer=%s", rep.Status, rep.ObserverStatus)
	}
}

func findingByCode(rep AuditReport, code string) (Finding, bool) {
	for _, f := range rep.Findings {
		if f.Code == code {
			return f, true
		}
	}
	return Finding{}, false
}

func TestAuditExitMeterRegressionIsConflict(t *testing.T) {
	f := newFixture(t)
	second := f.meters
	second.Counters.AcceptedIPForward -= 10
	second.Counters.EgressBytes -= 10
	second.Counters.AcceptedIPReverse -= 10
	second.Counters.IngressBytes -= 10
	second.CreatedAt = f.meters.CreatedAt + 10
	second.Signature = nil
	if err := second.Sign(f.exit.Priv); err != nil {
		t.Fatal(err)
	}
	in := validInput(f)
	in.Records = append(append([]Record(nil), in.Records...), parsedRecord(t, TypeExitMeter, second))
	rep := RunAudit(in)
	if rep.Status != StatusConflict {
		t.Fatalf("status=%s, want CONFLICT; %v", rep.Status, rep.FindingLines())
	}
	if !hasCode(rep, "exit_meter_regression") {
		t.Fatalf("expected regression finding, got %v", rep.FindingLines())
	}
	if rep.ConflictCount == 0 {
		t.Fatal("conflict count is zero")
	}
}

func TestUploaderCloseDrainsQueue(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()
	k := newKey(t)
	u, err := NewUploader(UploadConfig{BaseURL: ts.URL, Key: k.Priv, QueueSize: 8, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	u.Start(context.Background())
	for i := 0; i < 5; i++ {
		if !u.Enqueue(TypeBatchReceipt, []byte(fmt.Sprintf("body-%d", i))) {
			t.Fatal("enqueue failed")
		}
	}
	u.Close()
	if u.Enqueue(TypeBatchReceipt, []byte("too-late")) {
		t.Fatal("enqueue after Close succeeded")
	}
	done := make(chan struct{})
	go func() { u.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Wait did not return after Close")
	}
	if got := u.Stats().Delivered; got != 5 {
		t.Fatalf("delivered=%d, want 5", got)
	}
}

// TestOpenManifestHasNoClaimHash covers the pre-data registration point: the
// exit claim does not exist when the open manifest is signed, so an open
// manifest is valid with an empty claim hash and must not invent one.
func TestOpenManifestHasNoClaimHash(t *testing.T) {
	client, pos0, pos1, exit := newKey(t), newKey(t), newKey(t), newKey(t)
	m := buildManifest(t, client, pos0, pos1, exit, false, nil, fixedNow().Add(30*time.Minute))
	m.ClaimHash = ""
	if err := m.Sign(client.Priv); err != nil {
		t.Fatalf("open manifest without claim hash was rejected: %v", err)
	}
	if m.ClaimHash != "" {
		t.Fatalf("open manifest claim_hash = %q, want empty", m.ClaimHash)
	}
	body, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(body, []byte(`"claim_hash":""`)) {
		t.Fatalf("open manifest body does not carry an empty claim_hash: %s", body)
	}
	// The collector runs ParseEvidence on upload, so the open document must be
	// accepted there too, not only by Manifest.Sign.
	parsed, err := ParseEvidence(TypeManifest, body)
	if err != nil {
		t.Fatalf("collector rejected an open manifest without a claim hash: %v", err)
	}
	var got Manifest
	if err := json.Unmarshal(parsed.Body, &got); err != nil {
		t.Fatal(err)
	}
	if got.Final || got.ClaimHash != "" {
		t.Fatalf("stored open manifest final=%v claim_hash=%q", got.Final, got.ClaimHash)
	}
}

// TestFinalManifestRequiresClaimHash is the close-time counterpart: once a
// manifest claims Final=true it must register the real claim hash.
func TestFinalManifestRequiresClaimHash(t *testing.T) {
	client, pos0, pos1, exit := newKey(t), newKey(t), newKey(t), newKey(t)
	m := buildManifest(t, client, pos0, pos1, exit, true, nil, fixedNow().Add(30*time.Minute))
	m.ClaimHash = ""
	if err := m.Sign(client.Priv); err == nil {
		t.Fatal("final manifest without a claim hash was signed")
	} else if !strings.Contains(err.Error(), "claim_hash") {
		t.Fatalf("final manifest error = %v, want a claim_hash error", err)
	}
}
