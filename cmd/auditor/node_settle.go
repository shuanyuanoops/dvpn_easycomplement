// Command node-settle-report builds and signs a node-scoped settlement report
// from a Phase-1 coverage report, the client-signed usage grant, the
// relay-signed usage claim, and the local receipt ledgers.
//
// It is an offline auditor subcommand: it reads local files only and does not
// contact the collector, the relays or chaind. The signed report states only
// the downstream-confirmed service volume measured by coverage. It does not
// attest that any destination received data, and it does not authorize the
// exit's old settlement.
//
// Typical use:
//
//	bin/auditor node-settle-report \
//	  -coverage evidence/coverage.json \
//	  -grant grant-relay-pos0-fwd.json -claim node-claim-pos0-fwd.json \
//	  -ledger receipts-pos0.jsonl -ledger receipts-pos0-rev.jsonl \
//	  -node <relay receipt pub hex> -direction forward \
//	  -session matrix -key auditor.key -out node-report-pos0-fwd.json
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"dvpn-sim/internal/coverage"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/nodesettle"
	"dvpn-sim/internal/usage"
)

func runNodeSettleReport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("auditor node-settle-report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	coveragePath := fs.String("coverage", "", "Phase-1 coverage report JSON (required)")
	grantPath := fs.String("grant", "", "client-signed usage grant JSON (required)")
	claimPath := fs.String("claim", "", "relay-signed usage claim JSON (required)")
	var ledgerPaths repeatedString
	fs.Var(&ledgerPaths, "ledger", "raw JSONL BatchReceipt ledger (repeatable; time source=receipt_created_at; all directions/link ids are filtered)")
	evidenceDir := fs.String("evidence-dir", "", "collector evidence store directory; reads BatchReceipt records and preserves Record.ReceivedAt (required for collector_received_at provenance)")
	session := fs.String("session", "", "session filter/validation")
	node := fs.String("node", "", "node id: the relay receipt public key hex (required)")
	direction := fs.String("direction", "forward", "settlement direction: forward|reverse")
	keyPath := fs.String("key", "", "auditor Ed25519 key file (hex seed or private key); empty = fresh ephemeral key")
	nowFlag := fs.String("now", "", "report creation time RFC3339Nano (default: now)")
	settlementGrace := fs.Duration("settlement-grace", usage.DefaultSettlementGrace, "settlement window after the grant's expiry; must match chaind's -settlement-grace")
	out := fs.String("out", "", "signed node settlement report JSON output (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	usageErr := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "auditor node-settle-report: "+format+"\n", a...)
		return 2
	}
	if *coveragePath == "" || *grantPath == "" || *claimPath == "" || *node == "" || *out == "" {
		return usageErr("-coverage, -grant, -claim, -node and -out are required")
	}
	if len(ledgerPaths) == 0 && *evidenceDir == "" {
		return usageErr("at least one -ledger or -evidence-dir is required")
	}

	cb, err := os.ReadFile(*coveragePath)
	if err != nil {
		fmt.Fprintf(stderr, "auditor node-settle-report: read coverage %q: %v\n", *coveragePath, err)
		return 1
	}
	var cov coverage.Report
	if err := json.Unmarshal(cb, &cov); err != nil {
		fmt.Fprintf(stderr, "auditor node-settle-report: decode coverage %q: %v\n", *coveragePath, err)
		return 1
	}
	if cov.Version != coverage.Version {
		fmt.Fprintf(stderr, "auditor node-settle-report: coverage version %d, want %d (v1 coverage has no provenance; regenerate it with auditor coverage)\n", cov.Version, coverage.Version)
		return 1
	}
	grant, claim, err := loadGrantClaim(*grantPath, *claimPath)
	if err != nil {
		fmt.Fprintf(stderr, "auditor node-settle-report: %v\n", err)
		return 1
	}
	var submissions []coverage.Submission
	for _, path := range ledgerPaths {
		subs, err := loadReceiptLedger(path)
		if err != nil {
			fmt.Fprintf(stderr, "auditor node-settle-report: %v\n", err)
			return 1
		}
		submissions = append(submissions, subs...)
	}
	if *evidenceDir != "" {
		subs, err := loadEvidenceStoreSubmissions(*evidenceDir)
		if err != nil {
			fmt.Fprintf(stderr, "auditor node-settle-report: %v\n", err)
			return 1
		}
		submissions = append(submissions, subs...)
	}
	receipts := make([]linkmeter.BatchReceipt, 0, len(submissions))
	for _, s := range submissions {
		receipts = append(receipts, s.Receipt)
	}
	now := time.Now()
	if *nowFlag != "" {
		parsed, err := time.Parse(time.RFC3339Nano, *nowFlag)
		if err != nil {
			return usageErr("-now: %v", err)
		}
		now = parsed
	}
	report, err := nodesettle.Build(nodesettle.BuildInput{
		Coverage:        cov,
		Grant:           grant,
		Claim:           claim,
		Receipts:        receipts,
		Submissions:     submissions,
		Session:         *session,
		Node:            *node,
		Direction:       *direction,
		Now:             now,
		SettlementGrace: *settlementGrace,
	})
	if err != nil {
		fmt.Fprintf(stderr, "auditor node-settle-report: %v\n", err)
		return 1
	}
	key, err := auditorKey(*keyPath)
	if err != nil {
		fmt.Fprintf(stderr, "auditor node-settle-report: %v\n", err)
		return 1
	}
	if err := report.Sign(key.Priv); err != nil {
		fmt.Fprintf(stderr, "auditor node-settle-report: sign: %v\n", err)
		return 1
	}
	body, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "auditor node-settle-report: encode: %v\n", err)
		return 1
	}
	body = append(body, '\n')
	if err := os.WriteFile(*out, body, 0o600); err != nil {
		fmt.Fprintf(stderr, "auditor node-settle-report: write %s: %v\n", *out, err)
		return 1
	}
	fmt.Fprintf(stdout, "auditor node-settle-report: %s auditor_pub=%x out=%s\n",
		report.SummaryLine(), report.AuditorPub, *out)
	return 0
}
