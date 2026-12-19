package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/evidence"
	"dvpn-sim/internal/linkmeter"
)

var receiptStateBase = time.Unix(1765000000, 0).UTC()

func receiptStateHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

type receiptStateFiles struct {
	open, final, ledger, halfLedger, policy string
	clientPub                               []byte
	client, relay                           linkmeter.Key
}

type receiptStateManifestOpts struct {
	session  string
	flow     string
	epoch    int64
	deadline time.Time
	ranges   []evidence.EvidenceRange
}

func receiptStateManifest(t *testing.T, client, relay linkmeter.Key, final bool, opts receiptStateManifestOpts) evidence.Manifest {
	t.Helper()
	if opts.session == "" {
		opts.session = "matrix"
	}
	if opts.flow == "" {
		opts.flow = "matrix"
	}
	if opts.epoch == 0 {
		opts.epoch = 1
	}
	if opts.deadline.IsZero() {
		opts.deadline = receiptStateBase.Add(30 * time.Minute)
	}
	clientID := evidence.EncodeKey(client.Pub)
	relayID := evidence.EncodeKey(relay.Pub)
	created := receiptStateBase.Add(-time.Hour)
	claim := ""
	if final {
		created = receiptStateBase.Add(time.Minute)
		claim = strings.Repeat("b", 64)
	}
	m := evidence.Manifest{
		Version:    evidence.ManifestVersion,
		ManifestID: receiptStateHash("receipt-state/" + opts.session + "/open"),
		SessionID:  opts.session,
		FlowID:     opts.flow,
		Epoch:      opts.epoch,
		Final:      final,
		ExpectedNodes: []evidence.NodeRef{
			{NodeID: clientID, Role: "client", Pub: clientID},
			{NodeID: relayID, Role: "relay", Pub: relayID},
		},
		ExpectedLinks:      []string{"matrix/0"},
		ExpectedDirections: []string{evidence.DirectionForward},
		SenderReceiverMapping: []evidence.LinkMapping{{
			LinkID: "matrix/0", Direction: evidence.DirectionForward,
			SenderNodeID: clientID, ReceiverNodeID: relayID,
		}},
		SequencePolicy:        evidence.SequencePolicy{StartSeq: 1, EpochBoundBatchIDs: true},
		ExpectedEvidenceTypes: []evidence.EvidenceType{evidence.TypeBatchReceipt},
		GrantHash:             strings.Repeat("a", 64),
		ClaimHash:             claim,
		EvidenceDeadline:      evidence.FormatTime(opts.deadline),
		ActualRanges:          opts.ranges,
		ProducerNodeID:        clientID,
		CreatedAt:             evidence.FormatTime(created),
	}
	if final {
		m.ManifestID = receiptStateHash("receipt-state/" + opts.session + "/final")
	}
	if err := m.Sign(client.Priv); err != nil {
		t.Fatalf("sign manifest: %v", err)
	}
	return m
}

// receiptStateReceipt builds one batch receipt. dual=false leaves the sender
// countersignature empty.
func receiptStateReceipt(t *testing.T, client, relay linkmeter.Key, counter, first, last uint64, bytes uint64, createdAt time.Time, dual bool) linkmeter.BatchReceipt {
	t.Helper()
	span := last - first + 1
	bitmap := make([]byte, (span+7)/8)
	for seq := first; seq <= last; seq++ {
		if err := linkmeter.BitmapSet(bitmap, first, seq); err != nil {
			t.Fatalf("bitmap seq %d: %v", seq, err)
		}
	}
	batchID, err := linkmeter.MakeBatchID(1, counter)
	if err != nil {
		t.Fatalf("batch id: %v", err)
	}
	payload := sha256.Sum256([]byte("payload"))
	r := linkmeter.BatchReceipt{
		Version:        linkmeter.BatchVersion,
		Tag:            []byte{1, 2, 3, 4, 5, 6, 7, 8},
		Epoch:          1,
		BatchID:        batchID,
		Direction:      linkmeter.Forward,
		Session:        "matrix",
		FlowID:         "matrix",
		LinkID:         "matrix/0",
		Sender:         append([]byte(nil), client.Pub...),
		Receiver:       append([]byte(nil), relay.Pub...),
		FirstSeq:       first,
		LastSeq:        last,
		AcceptedFrames: span,
		AcceptedBytes:  bytes,
		AcceptedBitmap: bitmap,
		PayloadHash:    append([]byte(nil), payload[:]...),
		CreatedAt:      createdAt.UnixNano(),
	}
	if err := linkmeter.SignBatchReceipt(&r, relay.Priv); err != nil {
		t.Fatalf("sign receipt: %v", err)
	}
	if dual {
		if err := linkmeter.SignBatchSender(&r, client.Priv); err != nil {
			t.Fatalf("countersign receipt: %v", err)
		}
	}
	return r
}

func writeReceiptStateFixture(t *testing.T) receiptStateFiles {
	t.Helper()
	dir := t.TempDir()
	client, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	relay, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ranges := []evidence.EvidenceRange{{
		LinkID: "matrix/0", Direction: evidence.DirectionForward, FirstSeq: 1, LastSeq: 6,
	}}
	open := receiptStateManifest(t, client, relay, false, receiptStateManifestOpts{})
	final := receiptStateManifest(t, client, relay, true, receiptStateManifestOpts{ranges: ranges})

	writeJSON := func(name string, v any) string {
		path := filepath.Join(dir, name)
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	writeLedger := func(name string, receipts ...linkmeter.BatchReceipt) string {
		path := filepath.Join(dir, name)
		var body []byte
		for _, r := range receipts {
			line, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			body = append(body, line...)
			body = append(body, '\n')
		}
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	dual := receiptStateReceipt(t, client, relay, 1, 1, 6, 600,
		receiptStateBase.Add(2*time.Minute), true)
	half := receiptStateReceipt(t, client, relay, 1, 1, 6, 600,
		receiptStateBase.Add(2*time.Minute), false)
	return receiptStateFiles{
		open:       writeJSON("open.json", open),
		final:      writeJSON("final.json", final),
		ledger:     writeLedger("receipts.jsonl", dual),
		halfLedger: writeLedger("half.jsonl", half),
		policy:     writeJSON("policy.json", receiptStatePolicy{GraceSeconds: 60}),
		clientPub:  append([]byte(nil), client.Pub...),
		client:     client,
		relay:      relay,
	}
}

func runReceiptStateArgs(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := runReceiptState(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestRunReceiptStateWritesReport(t *testing.T) {
	f := writeReceiptStateFixture(t)
	out := filepath.Join(t.TempDir(), "receipt-state.json")
	code, stdout, stderr := runReceiptStateArgs(t,
		"-open-manifest", f.open, "-final-manifest", f.final,
		"-ledger", f.ledger,
		"-now", receiptStateBase.Add(time.Hour).Format(time.RFC3339Nano), "-out", out)
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "status=RECEIPT_STATE_COMPLETE") ||
		!strings.Contains(stdout, "confirmed=6") ||
		!strings.Contains(stdout, "verified_bytes=600") {
		t.Fatalf("summary=%q", stdout)
	}
	body, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var rep struct {
		Status            string         `json:"status"`
		Counts            map[string]int `json:"counts"`
		ExpectedSequences int            `json:"expected_sequences"`
		VerifiedBytes     uint64         `json:"verified_bytes"`
		VerifiedFrames    uint64         `json:"verified_frames"`
		ManifestTrust     string         `json:"manifest_trust"`
		Limits            []string       `json:"limits"`
	}
	if err := json.Unmarshal(body, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Status != "RECEIPT_STATE_COMPLETE" || rep.Counts["CONFIRMED"] != 6 ||
		rep.ExpectedSequences != 6 || rep.VerifiedBytes != 600 || rep.VerifiedFrames != 6 {
		t.Fatalf("report=%+v", rep)
	}
	if rep.ManifestTrust != "self-signed-unpinned" {
		t.Fatalf("trust=%q", rep.ManifestTrust)
	}
	if len(rep.Limits) == 0 {
		t.Fatal("report has no limits")
	}
}

func TestRunReceiptStateHalfLedgerIsHeld(t *testing.T) {
	f := writeReceiptStateFixture(t)
	out := filepath.Join(t.TempDir(), "receipt-state.json")
	code, stdout, stderr := runReceiptStateArgs(t,
		"-open-manifest", f.open, "-final-manifest", f.final,
		"-half-ledger", f.halfLedger,
		"-now", receiptStateBase.Add(time.Hour).Format(time.RFC3339Nano), "-out", out)
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "status=RECEIPT_STATE_HELD") ||
		!strings.Contains(stdout, "uncountersigned=6") ||
		!strings.Contains(stdout, "missing_receiver=0") ||
		!strings.Contains(stdout, "verified_bytes=0") {
		t.Fatalf("summary=%q", stdout)
	}
}

func TestRunReceiptStateSkipsMalformedLines(t *testing.T) {
	f := writeReceiptStateFixture(t)
	dir := t.TempDir()
	good, err := os.ReadFile(f.ledger)
	if err != nil {
		t.Fatal(err)
	}
	bad := []byte("{not json}\n{\"version\":1}\n")
	path := filepath.Join(dir, "mixed.jsonl")
	if err := os.WriteFile(path, append(bad, good...), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "receipt-state.json")
	code, stdout, stderr := runReceiptStateArgs(t,
		"-open-manifest", f.open, "-final-manifest", f.final, "-ledger", path,
		"-now", receiptStateBase.Add(time.Hour).Format(time.RFC3339Nano), "-out", out)
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "invalid=2") || !strings.Contains(stdout, "confirmed=6") {
		t.Fatalf("summary=%q", stdout)
	}
	var rep struct {
		InvalidReceipts int `json:"invalid_receipts"`
	}
	body, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(body, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.InvalidReceipts != 2 {
		t.Fatalf("invalid=%d", rep.InvalidReceipts)
	}
}

func TestRunReceiptStateFinalOnly(t *testing.T) {
	f := writeReceiptStateFixture(t)
	out := filepath.Join(t.TempDir(), "receipt-state.json")
	code, stdout, stderr := runReceiptStateArgs(t,
		"-final-manifest", f.final, "-ledger", f.ledger,
		"-now", receiptStateBase.Add(time.Hour).Format(time.RFC3339Nano), "-out", out)
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "status=RECEIPT_STATE_COMPLETE") || !strings.Contains(stdout, "confirmed=6") {
		t.Fatalf("summary=%q", stdout)
	}
}

func TestRunReceiptStateConflict(t *testing.T) {
	f := writeReceiptStateFixture(t)
	dir := t.TempDir()
	first, err := os.ReadFile(f.ledger)
	if err != nil {
		t.Fatal(err)
	}
	var r linkmeter.BatchReceipt
	if err := json.Unmarshal(bytes.TrimSpace(first), &r); err != nil {
		t.Fatal(err)
	}
	// Same batch id, different signed body: a conflict, never a second
	// confirmation.
	other := r
	other.AcceptedBytes = 300
	other.AcceptedFrames = 3
	other.AcceptedBitmap = []byte{0b00000111}
	if err := linkmeter.SignBatchReceipt(&other, f.relay.Priv); err != nil {
		t.Fatal(err)
	}
	if err := linkmeter.SignBatchSender(&other, f.client.Priv); err != nil {
		t.Fatal(err)
	}
	line, err := json.Marshal(other)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "conflict.jsonl")
	if err := os.WriteFile(path, append(first, append(line, '\n')...), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "receipt-state.json")
	code, stdout, stderr := runReceiptStateArgs(t,
		"-open-manifest", f.open, "-final-manifest", f.final, "-ledger", path,
		"-now", receiptStateBase.Add(time.Hour).Format(time.RFC3339Nano), "-out", out)
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "status=RECEIPT_STATE_CONFLICT") ||
		!strings.Contains(stdout, "conflict=6") ||
		!strings.Contains(stdout, "verified_bytes=0") {
		t.Fatalf("summary=%q", stdout)
	}
}

func TestRunReceiptStatePinsProducer(t *testing.T) {
	f := writeReceiptStateFixture(t)
	out := filepath.Join(t.TempDir(), "receipt-state.json")
	code, stdout, stderr := runReceiptStateArgs(t,
		"-open-manifest", f.open, "-final-manifest", f.final, "-ledger", f.ledger,
		"-client-pub", hex.EncodeToString(f.clientPub),
		"-now", receiptStateBase.Add(time.Hour).Format(time.RFC3339Nano), "-out", out)
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "status=RECEIPT_STATE_COMPLETE") {
		t.Fatalf("summary=%q", stdout)
	}
	// A different key must be rejected before any report is written.
	code, _, stderr = runReceiptStateArgs(t,
		"-open-manifest", f.open, "-final-manifest", f.final, "-ledger", f.ledger,
		"-client-pub", strings.Repeat("00", 32),
		"-now", receiptStateBase.Add(time.Hour).Format(time.RFC3339Nano), "-out", out)
	if code != 1 {
		t.Fatalf("wrong pin code=%d stderr=%s", code, stderr)
	}
}

func TestRunReceiptStatePolicyGrace(t *testing.T) {
	f := writeReceiptStateFixture(t)
	// Replace the ledger with a receipt created one minute after the deadline.
	dir := t.TempDir()
	late := receiptStateReceipt(t, f.client, f.relay, 1, 1, 6, 600,
		receiptStateBase.Add(31*time.Minute), true)
	line, err := json.Marshal(late)
	if err != nil {
		t.Fatal(err)
	}
	ledger := filepath.Join(dir, "late.jsonl")
	if err := os.WriteFile(ledger, append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	now := receiptStateBase.Add(time.Hour).Format(time.RFC3339Nano)
	out := filepath.Join(dir, "no-grace.json")
	_, stdout, _ := runReceiptStateArgs(t,
		"-open-manifest", f.open, "-final-manifest", f.final, "-ledger", ledger,
		"-now", now, "-out", out)
	if !strings.Contains(stdout, "late=6") {
		t.Fatalf("summary=%q", stdout)
	}
	out = filepath.Join(dir, "with-grace.json")
	_, stdout, _ = runReceiptStateArgs(t,
		"-open-manifest", f.open, "-final-manifest", f.final, "-ledger", ledger,
		"-grace", "1m", "-now", now, "-out", out)
	if !strings.Contains(stdout, "confirmed=6") {
		t.Fatalf("grace summary=%q", stdout)
	}
	// The policy file's grace_seconds must have the same effect when -grace is
	// not given explicitly.
	out = filepath.Join(dir, "policy-grace.json")
	_, stdout, _ = runReceiptStateArgs(t,
		"-open-manifest", f.open, "-final-manifest", f.final, "-ledger", ledger,
		"-policy", f.policy, "-now", now, "-out", out)
	if !strings.Contains(stdout, "confirmed=6") {
		t.Fatalf("policy summary=%q", stdout)
	}
}

func TestRunReceiptStateUsageErrors(t *testing.T) {
	f := writeReceiptStateFixture(t)
	out := filepath.Join(t.TempDir(), "x.json")
	cases := [][]string{
		{"-open-manifest", f.open},
		{"-out", out},
		{"-open-manifest", f.open, "-out", out, "-now", "not-a-time"},
		{"-open-manifest", f.open, "-out", out, "-client-pub", "zz"},
		{"-open-manifest", f.open, "-out", out, "-policy", filepath.Join(t.TempDir(), "missing.json")},
		{"-open-manifest", f.open, "-out", out, "-grace", "-1s"},
	}
	for _, args := range cases {
		if code, _, _ := runReceiptStateArgs(t, args...); code == 0 {
			t.Fatalf("args %v accepted", args)
		}
	}
}

func TestRunReceiptStateLedgerKindIsEnforced(t *testing.T) {
	f := writeReceiptStateFixture(t)
	now := receiptStateBase.Add(time.Hour).Format(time.RFC3339Nano)
	// A dual-signed document is rejected by -half-ledger (receiver-only is
	// required), so it cannot become verified evidence through the wrong flag.
	out := filepath.Join(t.TempDir(), "half-with-dual.json")
	code, stdout, stderr := runReceiptStateArgs(t,
		"-open-manifest", f.open, "-final-manifest", f.final,
		"-half-ledger", f.ledger, "-now", now, "-out", out)
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "invalid=1") || !strings.Contains(stdout, "verified_bytes=0") {
		t.Fatalf("summary=%q", stdout)
	}
	// Conversely a half document is rejected by -ledger, so it can never be
	// counted as dual-signed evidence.
	out = filepath.Join(t.TempDir(), "dual-with-half.json")
	code, stdout, stderr = runReceiptStateArgs(t,
		"-open-manifest", f.open, "-final-manifest", f.final,
		"-ledger", f.halfLedger, "-now", now, "-out", out)
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "invalid=1") || !strings.Contains(stdout, "verified_bytes=0") {
		t.Fatalf("summary=%q", stdout)
	}
}
