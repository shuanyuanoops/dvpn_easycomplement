// Command receipt-state classifies every expected data sequence of one session
// epoch as EXPECTED, CONFIRMED, MISSING_RECEIVER, UNCOUNTERSIGNED, CONFLICT or
// LATE. It is the P2 receipt refusal state machine from docs/GPT1.md §0.3.
//
// It is an offline auditor subcommand: it reads local manifests and JSONL
// ledgers only, never contacts a node, and never changes a settlement amount or
// a slashing decision. A sequence without an on-time dual-signed receipt is
// HELD: it produces zero verified bytes. MISSING_RECEIVER and UNCOUNTERSIGNED
// are reported separately because they place the missing evidence on different
// parties.
//
// Typical use:
//
//	bin/auditor receipt-state \
//	  -open-manifest evidence/open-manifest.json \
//	  -final-manifest evidence/final-manifest.json \
//	  -ledger receipts-client.jsonl -ledger receipts-pos0.jsonl \
//	  -half-ledger receipts-client-half.jsonl \
//	  -now 2026-12-14T12:00:00Z -grace 1m -out evidence/receipt-state.json
//
// -final-manifest, -ledger and -half-ledger are repeatable; ranges for the same
// (link, direction) are unioned, and a ledger's direction comes from each
// receipt. When only final manifests are supplied, the expected pairs are
// derived from their sender_receiver_mapping.
package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"dvpn-sim/internal/evidence"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/receiptstate"
)

// receiptStatePolicy is the optional -policy document. Only the grace window
// is configurable; the state machine itself is not policy-dependent.
type receiptStatePolicy struct {
	GraceSeconds int64 `json:"grace_seconds"`
}

func runReceiptState(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("auditor receipt-state", flag.ContinueOnError)
	fs.SetOutput(stderr)
	openPath := fs.String("open-manifest", "", "signed OpenManifest JSON defining expected links/directions")
	var finalPaths repeatedString
	fs.Var(&finalPaths, "final-manifest", "signed FinalManifest JSON with actual_ranges (repeatable; ranges are unioned)")
	var ledgerPaths repeatedString
	fs.Var(&ledgerPaths, "ledger", "JSONL dual-signed BatchReceipt ledger (repeatable)")
	var halfLedgerPaths repeatedString
	fs.Var(&halfLedgerPaths, "half-ledger", "JSONL receiver-signed half BatchReceipt ledger (repeatable)")
	nowFlag := fs.String("now", "", "snapshot time RFC3339Nano (default: now)")
	out := fs.String("out", "", "receipt-state report JSON output (required)")
	graceFlag := fs.Duration("grace", 0, "grace added to the evidence deadline (default 0)")
	policyPath := fs.String("policy", "", "optional receipt policy JSON {\"grace_seconds\"}")
	clientPub := fs.String("client-pub", "", "pin the manifest producer Ed25519 public key (hex)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	usageErr := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "auditor receipt-state: "+format+"\n", a...)
		return 2
	}
	if *out == "" {
		return usageErr("-out is required")
	}
	if *openPath == "" && len(finalPaths) == 0 {
		return usageErr("one of -open-manifest or -final-manifest is required")
	}
	graceSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "grace" {
			graceSet = true
		}
	})
	grace := *graceFlag
	if *policyPath != "" {
		b, err := os.ReadFile(*policyPath)
		if err != nil {
			fmt.Fprintf(stderr, "auditor receipt-state: read policy %q: %v\n", *policyPath, err)
			return 1
		}
		var pol receiptStatePolicy
		if err := json.Unmarshal(b, &pol); err != nil {
			return usageErr("decode policy %q: %v", *policyPath, err)
		}
		if pol.GraceSeconds < 0 {
			return usageErr("policy grace_seconds must not be negative")
		}
		// An explicit -grace wins over the policy file so an operator can
		// reproduce a policy run with a different window without editing it.
		if !graceSet {
			grace = time.Duration(pol.GraceSeconds) * time.Second
		}
	}
	if grace < 0 {
		return usageErr("-grace must not be negative")
	}

	var pin ed25519.PublicKey
	trust := "self-signed-unpinned"
	if *clientPub != "" {
		raw, err := hex.DecodeString(strings.TrimSpace(*clientPub))
		if err != nil {
			return usageErr("-client-pub is not hex: %v", err)
		}
		if len(raw) != ed25519.PublicKeySize {
			return usageErr("-client-pub is %d bytes, want %d", len(raw), ed25519.PublicKeySize)
		}
		pin = ed25519.PublicKey(raw)
		trust = "pinned"
	}

	var open *evidence.Manifest
	if *openPath != "" {
		m, err := loadVerifiedManifest(*openPath, pin)
		if err != nil {
			fmt.Fprintf(stderr, "auditor receipt-state: %v\n", err)
			return 1
		}
		if m.Final {
			fmt.Fprintf(stderr, "auditor receipt-state: %q is a final manifest, not an open manifest\n", *openPath)
			return 1
		}
		open = &m
	}
	finals := make([]evidence.Manifest, 0, len(finalPaths))
	for _, path := range finalPaths {
		// With an open manifest, the final is authenticated by its own producer
		// key and then bound to the open expectation below; -client-pub pins the
		// session creator, not every relay that may register a final range.
		finalPin := pin
		if open != nil {
			finalPin = nil
		}
		m, err := loadVerifiedManifest(path, finalPin)
		if err != nil {
			fmt.Fprintf(stderr, "auditor receipt-state: %v\n", err)
			return 1
		}
		if !m.Final {
			fmt.Fprintf(stderr, "auditor receipt-state: %q is an open manifest, not a final manifest\n", path)
			return 1
		}
		if open != nil {
			if err := checkFinalBelongsToOpen(*open, m); err != nil {
				fmt.Fprintf(stderr, "auditor receipt-state: %v\n", err)
				return 1
			}
		}
		finals = append(finals, m)
	}

	var primary evidence.Manifest
	if open != nil {
		primary = *open
	} else {
		if err := checkFinalSet(finals); err != nil {
			fmt.Fprintf(stderr, "auditor receipt-state: %v\n", err)
			return 1
		}
		primary = finals[0]
	}
	deadline, err := primary.Deadline()
	if err != nil {
		fmt.Fprintf(stderr, "auditor receipt-state: manifest evidence_deadline: %v\n", err)
		return 1
	}

	// Expected pairs come from the OpenManifest when available, otherwise from
	// a final manifest's explicit sender_receiver_mapping. The cross-product
	// fallback in ExpectedPairs is not enough to derive key bindings, so a
	// final manifest without a mapping cannot supply the expectation.
	var expected []evidence.LinkMapping
	if open != nil {
		expected = open.ExpectedPairs()
	} else {
		for _, f := range finals {
			if len(f.SenderReceiverMapping) == 0 {
				continue
			}
			expected = append(expected, f.ExpectedPairs()...)
		}
		if len(expected) == 0 {
			fmt.Fprintln(stderr, "auditor receipt-state: cannot derive expected pairs: supply -open-manifest or a final manifest with sender_receiver_mapping")
			return 1
		}
	}
	expected, err = dedupeExpectedPairs(expected)
	if err != nil {
		fmt.Fprintf(stderr, "auditor receipt-state: %v\n", err)
		return 1
	}

	var nodeRefs []evidence.NodeRef
	var ranges []evidence.EvidenceRange
	if open != nil {
		nodeRefs = append(nodeRefs, open.ExpectedNodes...)
	}
	for _, f := range finals {
		nodeRefs = append(nodeRefs, f.ExpectedNodes...)
		ranges = append(ranges, f.ActualRanges...)
	}
	nodes, err := mergeNodeRefs(nodeRefs)
	if err != nil {
		fmt.Fprintf(stderr, "auditor receipt-state: %v\n", err)
		return 1
	}

	var receipts, halfReceipts []linkmeter.BatchReceipt
	ledgerInvalid := 0
	for _, path := range ledgerPaths {
		dual, _, bad, err := loadReceiptStateLedger(path, true)
		if err != nil {
			fmt.Fprintf(stderr, "auditor receipt-state: %v\n", err)
			return 1
		}
		receipts = append(receipts, dual...)
		ledgerInvalid += bad
	}
	for _, path := range halfLedgerPaths {
		_, half, bad, err := loadReceiptStateLedger(path, false)
		if err != nil {
			fmt.Fprintf(stderr, "auditor receipt-state: %v\n", err)
			return 1
		}
		halfReceipts = append(halfReceipts, half...)
		ledgerInvalid += bad
	}

	now := time.Now()
	if *nowFlag != "" {
		parsed, err := time.Parse(time.RFC3339Nano, *nowFlag)
		if err != nil {
			return usageErr("-now: %v", err)
		}
		now = parsed
	}

	report, err := receiptstate.Build(receiptstate.Input{
		Session:      primary.SessionID,
		FlowID:       primary.FlowID,
		Epoch:        primary.Epoch,
		Expected:     expected,
		Nodes:        nodes,
		Ranges:       ranges,
		Receipts:     receipts,
		HalfReceipts: halfReceipts,
		Deadline:     deadline,
		Grace:        grace,
		Now:          now,
	})
	if err != nil {
		fmt.Fprintf(stderr, "auditor receipt-state: %v\n", err)
		return 1
	}
	report.ManifestTrust = trust
	if trust != "pinned" {
		report.Notes = append(report.Notes,
			"manifest signatures were checked against the manifest's own producer key; supply -client-pub to pin the producer")
	}
	if ledgerInvalid > 0 {
		report.InvalidReceipts += ledgerInvalid
		report.Notes = append(report.Notes,
			fmt.Sprintf("%d ledger lines were skipped as malformed or invalid", ledgerInvalid))
	}

	body, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "auditor receipt-state: encode report: %v\n", err)
		return 1
	}
	body = append(body, '\n')
	if err := os.WriteFile(*out, body, 0o600); err != nil {
		fmt.Fprintf(stderr, "auditor receipt-state: write %s: %v\n", *out, err)
		return 1
	}
	fmt.Fprintf(stdout, "auditor receipt-state: %s out=%s\n", report.SummaryLine(), *out)
	for _, gap := range report.Gaps {
		fmt.Fprintf(stderr, "auditor receipt-state: gap: %s\n", gap)
	}
	for _, note := range report.Notes {
		fmt.Fprintf(stderr, "auditor receipt-state: note: %s\n", note)
	}
	return 0
}

// loadVerifiedManifest reads a manifest, checks its hash self-commitment, and
// verifies its signature under the pinned producer key (or its own key when the
// caller did not pin one, in which case the report records that trust level).
func loadVerifiedManifest(path string, pin ed25519.PublicKey) (evidence.Manifest, error) {
	m, err := loadManifestFile(path)
	if err != nil {
		return m, err
	}
	if err := m.Validate(); err != nil {
		return m, fmt.Errorf("invalid manifest %q: %w", path, err)
	}
	// Validate checks the hash shape only; recompute it before trusting the
	// document's own manifest_hash field.
	got, err := m.Hash()
	if err != nil {
		return m, fmt.Errorf("manifest %q: %w", path, err)
	}
	if got != m.ManifestHash {
		return m, fmt.Errorf("manifest %q: manifest_hash %s does not commit to the manifest", path, m.ManifestHash)
	}
	anchor := m.ProducerPub
	if len(pin) > 0 {
		if !bytes.Equal(m.ProducerPub, pin) {
			return m, fmt.Errorf("manifest %q producer does not match the pinned -client-pub", path)
		}
		anchor = pin
	}
	if err := m.Verify(anchor); err != nil {
		return m, fmt.Errorf("manifest %q: %w", path, err)
	}
	return m, nil
}

// checkFinalBelongsToOpen binds a final manifest to the open one. The producer
// must be the open producer or one of its expected nodes.
func checkFinalBelongsToOpen(open, final evidence.Manifest) error {
	if final.SessionID != open.SessionID || final.FlowID != open.FlowID || final.Epoch != open.Epoch {
		return fmt.Errorf("final manifest %s is for %s/%s epoch %d, open manifest is %s/%s epoch %d",
			final.ManifestID, final.SessionID, final.FlowID, final.Epoch,
			open.SessionID, open.FlowID, open.Epoch)
	}
	if bytes.Equal(final.ProducerPub, open.ProducerPub) {
		return nil
	}
	for _, n := range open.ExpectedNodes {
		key, err := n.NodeKey()
		if err == nil && bytes.Equal(key, final.ProducerPub) {
			return nil
		}
	}
	return fmt.Errorf("final manifest %s producer %x is not the open producer or an expected node",
		final.ManifestID, final.ProducerPub)
}

// checkFinalSet requires multiple finals to describe the same session/epoch when
// no open manifest anchors them.
func checkFinalSet(finals []evidence.Manifest) error {
	if len(finals) == 0 {
		return errors.New("at least one final manifest is required")
	}
	first := finals[0]
	for _, f := range finals[1:] {
		if f.SessionID != first.SessionID || f.FlowID != first.FlowID || f.Epoch != first.Epoch {
			return fmt.Errorf("final manifests disagree: %s is %s/%s epoch %d, %s is %s/%s epoch %d",
				first.ManifestID, first.SessionID, first.FlowID, first.Epoch,
				f.ManifestID, f.SessionID, f.FlowID, f.Epoch)
		}
	}
	return nil
}

// dedupeExpectedPairs keeps the explicit mapping authoritative and rejects
// manifests that disagree about one link/direction's endpoints.
func dedupeExpectedPairs(pairs []evidence.LinkMapping) ([]evidence.LinkMapping, error) {
	seen := map[string]evidence.LinkMapping{}
	out := make([]evidence.LinkMapping, 0, len(pairs))
	for _, p := range pairs {
		key := p.LinkID + "\x00" + p.Direction
		if prev, ok := seen[key]; ok {
			if prev.SenderNodeID != p.SenderNodeID || prev.ReceiverNodeID != p.ReceiverNodeID {
				return nil, fmt.Errorf("expected pair %s/%s has conflicting endpoints across manifests", p.LinkID, p.Direction)
			}
			continue
		}
		seen[key] = p
		out = append(out, p)
	}
	return out, nil
}

// mergeNodeRefs unions expected nodes and rejects two different keys under one
// node id.
func mergeNodeRefs(refs []evidence.NodeRef) ([]evidence.NodeRef, error) {
	seen := map[string]evidence.NodeRef{}
	out := make([]evidence.NodeRef, 0, len(refs))
	for _, n := range refs {
		if n.NodeID == "" {
			return nil, errors.New("manifest lists an expected node without a node_id")
		}
		if prev, ok := seen[n.NodeID]; ok {
			prevKey, prevErr := prev.NodeKey()
			nextKey, nextErr := n.NodeKey()
			if prevErr == nil && nextErr == nil && !bytes.Equal(prevKey, nextKey) {
				return nil, fmt.Errorf("expected node %q has conflicting public keys across manifests", n.NodeID)
			}
			continue
		}
		seen[n.NodeID] = n
		out = append(out, n)
	}
	return out, nil
}

// loadReceiptStateLedger reads one JSONL receipt ledger. Malformed or invalid
// lines are skipped and counted instead of aborting the audit; wantDual selects
// the required signature kind (a document is classified by its own
// SenderSignature presence, and a document of the wrong kind is invalid here).
func loadReceiptStateLedger(path string, wantDual bool) (dual, half []linkmeter.BatchReceipt, invalid int, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("open ledger %q: %w", path, err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for sc.Scan() {
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		var r linkmeter.BatchReceipt
		if err := json.Unmarshal([]byte(text), &r); err != nil {
			invalid++
			continue
		}
		if err := r.Validate(); err != nil {
			invalid++
			continue
		}
		isDual := len(r.SenderSignature) > 0
		if isDual != wantDual {
			invalid++
			continue
		}
		if wantDual {
			if err := linkmeter.VerifyBatchBoth(r); err != nil {
				invalid++
				continue
			}
			dual = append(dual, r)
			continue
		}
		if err := linkmeter.VerifyBatchReceipt(r); err != nil {
			invalid++
			continue
		}
		half = append(half, r)
	}
	if err := sc.Err(); err != nil {
		return nil, nil, invalid, fmt.Errorf("scan ledger %q: %w", path, err)
	}
	return dual, half, invalid, nil
}
