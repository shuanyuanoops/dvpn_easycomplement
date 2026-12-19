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

var coverageBase = time.Unix(1765000000, 0).UTC()

func coverageHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

type coverageFiles struct {
	open, final, ledger, policy string
	clientPub                   []byte
}

func writeCoverageFixture(t *testing.T) coverageFiles {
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
	clientID := evidence.EncodeKey(client.Pub)
	relayID := evidence.EncodeKey(relay.Pub)

	nodes := []evidence.NodeRef{
		{NodeID: clientID, Role: "client", Pub: clientID},
		{NodeID: relayID, Role: "relay", Pub: relayID},
	}
	mapping := []evidence.LinkMapping{{
		LinkID: "matrix/0", Direction: evidence.DirectionForward,
		SenderNodeID: clientID, ReceiverNodeID: relayID,
	}}
	build := func(final bool) evidence.Manifest {
		phase := "open"
		created := coverageBase.Add(-time.Hour)
		claim := ""
		var ranges []evidence.EvidenceRange
		if final {
			phase = "final"
			created = coverageBase.Add(time.Minute)
			claim = strings.Repeat("b", 64)
			ranges = []evidence.EvidenceRange{{LinkID: "matrix/0", Direction: "FORWARD", FirstSeq: 1, LastSeq: 6}}
		}
		m := evidence.Manifest{
			Version:               evidence.ManifestVersion,
			ManifestID:            coverageHash("cli/" + phase),
			SessionID:             "matrix",
			FlowID:                "matrix",
			Epoch:                 1,
			Final:                 final,
			ExpectedNodes:         nodes,
			ExpectedLinks:         []string{"matrix/0"},
			ExpectedDirections:    []string{evidence.DirectionForward},
			SenderReceiverMapping: mapping,
			SequencePolicy:        evidence.SequencePolicy{StartSeq: 1, EpochBoundBatchIDs: true},
			ExpectedEvidenceTypes: []evidence.EvidenceType{evidence.TypeBatchReceipt},
			GrantHash:             strings.Repeat("a", 64),
			ClaimHash:             claim,
			EvidenceDeadline:      evidence.FormatTime(coverageBase.Add(30 * time.Minute)),
			ActualRanges:          ranges,
			ProducerNodeID:        clientID,
			CreatedAt:             evidence.FormatTime(created),
		}
		if err := m.Sign(client.Priv); err != nil {
			t.Fatalf("sign manifest: %v", err)
		}
		return m
	}
	open := build(false)
	final := build(true)

	batchID, err := linkmeter.MakeBatchID(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	bitmap := make([]byte, 1)
	for seq := uint64(1); seq <= 6; seq++ {
		if err := linkmeter.BitmapSet(bitmap, 1, seq); err != nil {
			t.Fatal(err)
		}
	}
	payload := sha256.Sum256([]byte("payload"))
	receipt := linkmeter.BatchReceipt{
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
		FirstSeq:       1,
		LastSeq:        6,
		AcceptedFrames: 6,
		AcceptedBytes:  600,
		AcceptedBitmap: bitmap,
		PayloadHash:    append([]byte(nil), payload[:]...),
		CreatedAt:      coverageBase.Add(2 * time.Minute).UnixNano(),
	}
	if err := linkmeter.SignBatchReceipt(&receipt, relay.Priv); err != nil {
		t.Fatal(err)
	}
	if err := linkmeter.SignBatchSender(&receipt, client.Priv); err != nil {
		t.Fatal(err)
	}
	line, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}

	write := func(name string, v any) string {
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
	ledger := filepath.Join(dir, "receipts.jsonl")
	if err := os.WriteFile(ledger, append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	policy := write("policy.json", coveragePolicyFile{MinCoverageBPS: 10000})
	return coverageFiles{
		open:      write("open.json", open),
		final:     write("final.json", final),
		ledger:    ledger,
		policy:    policy,
		clientPub: append([]byte(nil), client.Pub...),
	}
}

// coveragePolicyFile mirrors coverage.Policy for the test fixture without
// importing the package just to build a JSON document.
type coveragePolicyFile struct {
	MinCoverageBPS uint32 `json:"min_coverage_bps"`
	GraceSeconds   int64  `json:"grace_seconds"`
	RequireFinal   bool   `json:"require_final"`
}

func runCoverageArgs(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := runCoverage(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestRunCoverageWritesReport(t *testing.T) {
	f := writeCoverageFixture(t)
	out := filepath.Join(t.TempDir(), "coverage.json")
	now := coverageBase.Add(time.Hour).Format(time.RFC3339Nano)
	code, stdout, stderr := runCoverageArgs(t,
		"-open-manifest", f.open, "-final-manifest", f.final,
		"-ledger", f.ledger, "-ledger-rev", f.ledger,
		"-session", "matrix", "-epoch", "1", "-now", now, "-out", out)
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "status=EVIDENCE_COMPLETE") {
		t.Fatalf("summary=%q", stdout)
	}
	if !strings.Contains(stdout, "expected=6 valid=6") {
		t.Fatalf("summary=%q", stdout)
	}
	body, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var rep struct {
		Status        string `json:"status"`
		ManifestTrust string `json:"manifest_trust"`
		TimeSource    string `json:"time_source"`
		Duplicates    int    `json:"duplicate_receipts"`
		Overall       struct {
			ExpectedCount int    `json:"expected_count"`
			ValidCount    int    `json:"valid_count"`
			CoverageBPS   uint32 `json:"coverage_bps"`
		} `json:"overall"`
		Cells []map[string]any `json:"cells"`
	}
	if err := json.Unmarshal(body, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Status != "EVIDENCE_COMPLETE" || rep.Overall.ValidCount != 6 || rep.Overall.CoverageBPS != 10000 {
		t.Fatalf("report=%+v", rep)
	}
	if rep.ManifestTrust != "self-signed-unpinned" {
		t.Fatalf("trust=%q", rep.ManifestTrust)
	}
	if rep.TimeSource != "receipt_created_at" {
		t.Fatalf("time source=%q", rep.TimeSource)
	}
	if rep.Duplicates != 1 {
		t.Fatalf("duplicates=%d", rep.Duplicates)
	}
	if len(rep.Cells) != 2 {
		t.Fatalf("cells=%d", len(rep.Cells))
	}
}

func TestRunCoveragePinsProducerAndPolicy(t *testing.T) {
	f := writeCoverageFixture(t)
	out := filepath.Join(t.TempDir(), "coverage.json")
	code, stdout, stderr := runCoverageArgs(t,
		"-open-manifest", f.open, "-final-manifest", f.final, "-ledger", f.ledger,
		"-client-pub", hex.EncodeToString(f.clientPub), "-policy", f.policy,
		"-now", coverageBase.Add(time.Hour).Format(time.RFC3339Nano), "-out", out)
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "trust=pinned") {
		t.Fatalf("summary=%q", stdout)
	}
}

func TestRunCoverageUsageErrors(t *testing.T) {
	f := writeCoverageFixture(t)
	if code, _, _ := runCoverageArgs(t, "-final-manifest", f.final); code != 2 {
		t.Fatalf("missing -open-manifest code=%d", code)
	}
	if code, _, _ := runCoverageArgs(t, "-open-manifest", f.open); code != 2 {
		t.Fatalf("missing -out code=%d", code)
	}
	if code, _, _ := runCoverageArgs(t, "-open-manifest", f.open, "-out", filepath.Join(t.TempDir(), "x.json"), "-now", "not-a-time"); code != 2 {
		t.Fatalf("bad -now code=%d", code)
	}
	if code, _, _ := runCoverageArgs(t, "-open-manifest", f.open, "-final-manifest", f.final,
		"-ledger", f.ledger, "-client-pub", "zz", "-out", filepath.Join(t.TempDir(), "x.json")); code != 2 {
		t.Fatalf("bad -client-pub code=%d", code)
	}
}

func TestRunCoverageSessionMismatchIsIncomplete(t *testing.T) {
	f := writeCoverageFixture(t)
	out := filepath.Join(t.TempDir(), "coverage.json")
	code, stdout, stderr := runCoverageArgs(t,
		"-open-manifest", f.open, "-final-manifest", f.final, "-ledger", f.ledger,
		"-session", "other", "-out", out)
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "status=AUDIT_INCOMPLETE") {
		t.Fatalf("summary=%q", stdout)
	}
	if !strings.Contains(stderr, "note:") {
		t.Fatalf("stderr=%q", stderr)
	}
}

func TestRunCoverageBadLedgerLine(t *testing.T) {
	f := writeCoverageFixture(t)
	bad := filepath.Join(t.TempDir(), "bad.jsonl")
	if err := os.WriteFile(bad, []byte("{not json}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, _ := runCoverageArgs(t,
		"-open-manifest", f.open, "-final-manifest", f.final, "-ledger", bad,
		"-out", filepath.Join(t.TempDir(), "coverage.json"))
	if code != 1 {
		t.Fatalf("code=%d", code)
	}
}
