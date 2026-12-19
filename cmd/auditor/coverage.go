// Command coverage measures per-node evidence coverage from local, signed
// session manifests and the batch receipt ledgers a run already produced.
//
// It is an offline subcommand of the auditor: it opens local JSON/JSONL files
// only, never contacts the evidence collector or any node, and never changes a
// settlement amount. A low coverage value is a measurement, not a slashing
// verdict.
//
// Typical use:
//
//	bin/auditor coverage \
//	  -open-manifest evidence/open-manifest.json \
//	  -final-manifest evidence/final-manifest.json \
//	  -ledger receipts-client.jsonl -ledger receipts-pos0.jsonl \
//	  -ledger receipts-pos1.jsonl -ledger receipts-pos0-rev.jsonl \
//	  -ledger receipts-pos1-rev.jsonl -ledger receipts-exit-rev.jsonl \
//	  -session matrix -epoch 1 -out evidence/coverage.json
//
// The structured JSON report is written to -out; one summary line goes to
// stdout. -final-manifest and -ledger are repeatable: ranges for the same
// (link, direction) are unioned, and the direction of each ledger line is taken
// from the receipt itself.
package main

import (
	"bufio"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"dvpn-sim/internal/coverage"
	"dvpn-sim/internal/evidence"
	"dvpn-sim/internal/linkmeter"
)

type repeatedString []string

func (r *repeatedString) String() string { return strings.Join(*r, ",") }

func (r *repeatedString) Set(v string) error {
	*r = append(*r, v)
	return nil
}

func runCoverage(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("auditor coverage", flag.ContinueOnError)
	fs.SetOutput(stderr)
	openPath := fs.String("open-manifest", "", "signed OpenManifest JSON defining expected nodes/links (required)")
	var finalPaths repeatedString
	fs.Var(&finalPaths, "final-manifest", "signed FinalManifest JSON with actual ranges (repeatable; ranges are unioned)")
	var ledgerPaths repeatedString
	fs.Var(&ledgerPaths, "ledger", "JSONL BatchReceipt ledger (repeatable; direction comes from each receipt)")
	var reverseLedgerPaths repeatedString
	fs.Var(&reverseLedgerPaths, "ledger-rev", "reverse JSONL BatchReceipt ledger (repeatable; alias for -ledger, direction comes from the receipt)")
	evidenceDir := fs.String("evidence-dir", "", "collector evidence store directory; reads BatchReceipt records and uses Record.ReceivedAt as SubmittedAt (distinct from raw -ledger JSONL)")
	policyPath := fs.String("policy", "", "coverage policy JSON {\"min_coverage_bps\",\"grace_seconds\",\"require_final\"}")
	session := fs.String("session", "", "session filter/validation (default: from the open manifest)")
	epoch := fs.Int64("epoch", 0, "epoch filter/validation (default: from the open manifest)")
	clientPub := fs.String("client-pub", "", "pin the open manifest producer Ed25519 public key (hex)")
	nowFlag := fs.String("now", "", "measurement time RFC3339Nano (default: now)")
	out := fs.String("out", "", "structured coverage report JSON output (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	usageErr := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "auditor coverage: "+format+"\n", a...)
		return 2
	}
	if *openPath == "" {
		return usageErr("-open-manifest is required")
	}
	if *out == "" {
		return usageErr("-out is required")
	}
	if *epoch < 0 {
		return usageErr("-epoch must not be negative")
	}

	open, err := loadManifestFile(*openPath)
	if err != nil {
		fmt.Fprintf(stderr, "auditor coverage: %v\n", err)
		return 1
	}
	finals := make([]evidence.Manifest, 0, len(finalPaths))
	for _, path := range finalPaths {
		m, err := loadManifestFile(path)
		if err != nil {
			fmt.Fprintf(stderr, "auditor coverage: %v\n", err)
			return 1
		}
		finals = append(finals, m)
	}
	subs := make([]coverage.Submission, 0)
	for _, path := range append(append([]string(nil), ledgerPaths...), reverseLedgerPaths...) {
		part, err := loadReceiptLedger(path)
		if err != nil {
			fmt.Fprintf(stderr, "auditor coverage: %v\n", err)
			return 1
		}
		subs = append(subs, part...)
	}
	if *evidenceDir != "" {
		part, err := loadEvidenceStoreSubmissions(*evidenceDir)
		if err != nil {
			fmt.Fprintf(stderr, "auditor coverage: %v\n", err)
			return 1
		}
		subs = append(subs, part...)
	}
	pol := coverage.Policy{}
	if *policyPath != "" {
		b, err := os.ReadFile(*policyPath)
		if err != nil {
			fmt.Fprintf(stderr, "auditor coverage: read policy %q: %v\n", *policyPath, err)
			return 1
		}
		if err := json.Unmarshal(b, &pol); err != nil {
			fmt.Fprintf(stderr, "auditor coverage: decode policy %q: %v\n", *policyPath, err)
			return 1
		}
	}
	now := time.Now()
	if *nowFlag != "" {
		parsed, err := time.Parse(time.RFC3339Nano, *nowFlag)
		if err != nil {
			return usageErr("-now: %v", err)
		}
		now = parsed
	}
	var producerPub ed25519.PublicKey
	if *clientPub != "" {
		raw, err := hex.DecodeString(strings.TrimSpace(*clientPub))
		if err != nil {
			return usageErr("-client-pub is not hex: %v", err)
		}
		if len(raw) != ed25519.PublicKeySize {
			return usageErr("-client-pub is %d bytes, want %d", len(raw), ed25519.PublicKeySize)
		}
		producerPub = ed25519.PublicKey(raw)
	}

	report := coverage.Compute(coverage.Input{
		Open:            open,
		Finals:          finals,
		Receipts:        subs,
		Policy:          pol,
		Now:             now,
		Session:         *session,
		Epoch:           *epoch,
		OpenProducerPub: producerPub,
	})
	body, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "auditor coverage: encode report: %v\n", err)
		return 1
	}
	body = append(body, '\n')
	if err := os.WriteFile(*out, body, 0o600); err != nil {
		fmt.Fprintf(stderr, "auditor coverage: write %s: %v\n", *out, err)
		return 1
	}
	fmt.Fprintf(stdout, "auditor coverage: status=%s session=%s epoch=%d deadline=%s past_deadline=%v trust=%s cells=%d nodes=%d expected=%d valid=%d missing=%d invalid=%d late=%d filtered=%d coverage_bps=%d time_source=%s out=%s\n",
		report.Status, report.Session, report.Epoch, report.Deadline, report.PastDeadline,
		report.ManifestTrust, len(report.Cells), len(report.Nodes),
		report.Overall.ExpectedCount, report.Overall.ValidCount, report.Overall.MissingCount,
		report.Overall.InvalidCount, report.Overall.LateCount, report.FilteredReceipts,
		report.Overall.CoverageBPS, report.TimeSource, *out)
	for _, note := range report.Notes {
		fmt.Fprintf(stderr, "auditor coverage: note: %s\n", note)
	}
	return 0
}

func loadManifestFile(path string) (evidence.Manifest, error) {
	var m evidence.Manifest
	b, err := os.ReadFile(path)
	if err != nil {
		return m, fmt.Errorf("read manifest %q: %w", path, err)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return m, fmt.Errorf("decode manifest %q: %w", path, err)
	}
	return m, nil
}

// loadReceiptLedger reads one append-only raw JSONL BatchReceipt ledger (the
// sender/receiver-written ledger). It carries no collector received_at, so
// SubmittedAt remains zero and coverage records TimeSource=receipt_created_at
// (falling back to the signed Receipt.CreatedAt). This is deliberately
// distinct from loadEvidenceStoreSubmissions, which reads Collector records.
func loadReceiptLedger(path string) ([]coverage.Submission, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open ledger %q: %w", path, err)
	}
	defer f.Close()
	var out []coverage.Submission
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		var r linkmeter.BatchReceipt
		if err := json.Unmarshal([]byte(text), &r); err != nil {
			return nil, fmt.Errorf("ledger %q line %d: %w", path, line, err)
		}
		out = append(out, coverage.Submission{Receipt: r, Source: path})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan ledger %q: %w", path, err)
	}
	return out, nil
}

// loadEvidenceStoreSubmissions reads BatchReceipt records from an Evidence
// Collector store directory. Collector records carry ReceivedAt; it becomes
// coverage.Submission.SubmittedAt and therefore TimeSource=collector_received_at
// in provenance. Raw sender/receiver JSONL is never treated as a collector
// submission.
func loadEvidenceStoreSubmissions(dir string) ([]coverage.Submission, error) {
	if _, err := os.Stat(dir); err != nil {
		return nil, fmt.Errorf("evidence-dir %q: %w", dir, err)
	}
	store, err := evidence.OpenStore(dir)
	if err != nil {
		return nil, fmt.Errorf("open evidence-dir %q: %w", dir, err)
	}
	defer store.Close()
	var out []coverage.Submission
	for _, rec := range store.Records() {
		if rec.Type != evidence.TypeBatchReceipt {
			continue
		}
		parsed, err := evidence.ParseEvidence(evidence.TypeBatchReceipt, rec.Body)
		if err != nil {
			return nil, fmt.Errorf("evidence record %s: %w", rec.EvidenceID, err)
		}
		if rec.BodyHash != "" && rec.BodyHash != parsed.BodyHash {
			return nil, fmt.Errorf("evidence record %s body hash mismatch", rec.EvidenceID)
		}
		at, err := evidence.ParseTime(rec.ReceivedAt)
		if err != nil || at.IsZero() {
			return nil, fmt.Errorf("evidence record %s has invalid received_at %q", rec.EvidenceID, rec.ReceivedAt)
		}
		var r linkmeter.BatchReceipt
		if err := json.Unmarshal(parsed.Body, &r); err != nil {
			return nil, fmt.Errorf("evidence record %s decode receipt: %w", rec.EvidenceID, err)
		}
		out = append(out, coverage.Submission{
			Receipt: r, SubmittedAt: at.UTC(), Source: "collector:" + rec.EvidenceID,
		})
	}
	return out, nil
}
