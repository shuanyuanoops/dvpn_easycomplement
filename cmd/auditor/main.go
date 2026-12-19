// Command auditor independently verifies the three per-link receipt ledgers of
// a matrix run and emits a signed audit report for chain settlement.
//
// It is intentionally a separate process with a separate Ed25519 key. It does
// not talk to the client, the relays or the exit, and it never receives a
// sender/receiver private key: its inputs are the JSONL receipt ledgers written
// by the senders plus the client-signed usage grant and exit-signed usage
// claim. The report is a signed statement that those ledgers are internally
// consistent, that the first sender is the client named in the grant, that the
// last receiver is the exit named in the claim, and that the ledger totals
// equal the paid grant/claim totals. It is not proof that packets physically
// arrived.
//
// Typical use:
//
//	auditor -grant grant.json -claim claim.json \
//	        -l0 receipts-client.jsonl -l1 receipts-pos0.jsonl \
//	        -l2 receipts-pos1.jsonl -key auditor.key -out audit.json
//	chainclient -cmd settle ... -audit audit.json -auditor-pub auditor.key.pub
//
// A FAIL report is still signed and written when the ledgers or anchors do not
// verify, so a rejected run leaves a verifiable diagnostic. Invalid grant or
// claim documents are rejected before any report is written. The process exits
// 1 on FAIL and 2 on usage errors.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/usage"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "serve":
			return runServe(args[1:], stdout, stderr)
		case "audit-evidence":
			return runAuditEvidence(args[1:], stdout, stderr)
		case "audit-samples":
			return runSamplingAudit(args[1:], stdout, stderr)
		case "coverage":
			return runCoverage(args[1:], stdout, stderr)
		case "receipt-state":
			return runReceiptState(args[1:], stdout, stderr)
		case "node-settle-report", "audit-node":
			return runNodeSettleReport(args[1:], stdout, stderr)
		}
	}
	fs := flag.NewFlagSet("auditor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	session := fs.String("session", "", "run session used in link_id = session/position; must match the grant when set")
	flow := fs.String("flow", "", "logical flow id (default: same as session)")
	grantPath := fs.String("grant", "", "client-signed usage grant JSON (required)")
	claimPath := fs.String("claim", "", "exit-signed usage claim JSON (required)")
	l0 := fs.String("l0", "", "forward L0 ledger: client -> position 0")
	l1 := fs.String("l1", "", "forward L1 ledger: position 0 -> position 1")
	l2 := fs.String("l2", "", "forward L2 ledger: position 1 -> position 2")
	r0 := fs.String("r0", "", "reverse L0 ledger: position 0 -> client")
	r1 := fs.String("r1", "", "reverse L1 ledger: position 1 -> position 0")
	r2 := fs.String("r2", "", "reverse L2 ledger: position 2 -> position 1")
	requireReverse := fs.Bool("reverse", false, "require and verify all three reverse-direction ledgers")
	keyPath := fs.String("key", "", "auditor Ed25519 key file (hex seed or private key); empty = fresh ephemeral key")
	out := fs.String("out", "", "signed audit report JSON output")
	evidenceDir := fs.String("evidence-dir", "", "collector store directory; enables the separate evidence audit")
	evidenceManifest := fs.String("manifest", "", "explicit manifest JSON (default: select final/open from the evidence store)")
	evidenceOut := fs.String("evidence-out", "", "signed evidence-audit report output (required with evidence flags)")
	evidenceRequireFinal := fs.Bool("evidence-require-final", false, "require a final session evidence manifest")
	settlementGrace := fs.Duration("settlement-grace", usage.DefaultSettlementGrace, "settlement window after the grant's expiry; must match chaind")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	usageErr := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "auditor: "+format+"\n", a...)
		return 2
	}
	if *grantPath == "" {
		return usageErr("-grant is required")
	}
	if *claimPath == "" {
		return usageErr("-claim is required")
	}
	paths := linkmeter.LedgerPaths{Forward: [3]string{*l0, *l1, *l2}, Reverse: [3]string{*r0, *r1, *r2}}
	for i, p := range paths.Forward {
		if p == "" {
			return usageErr("-l%d is required", i)
		}
	}
	revSet := 0
	for _, p := range paths.Reverse {
		if p != "" {
			revSet++
		}
	}
	if revSet != 0 && revSet != 3 {
		return usageErr("supply all three of -r0/-r1/-r2 or none")
	}
	paths.RequireReverse = *requireReverse || revSet == 3
	if *requireReverse && revSet != 3 {
		return usageErr("-reverse requires -r0, -r1 and -r2")
	}
	if *out == "" {
		return usageErr("-out is required")
	}
	grant, claim, err := loadGrantClaim(*grantPath, *claimPath)
	if err != nil {
		fmt.Fprintf(stderr, "auditor: %v\n", err)
		return 1
	}
	runSession := grant.Session
	if *session != "" {
		if *session != grant.Session {
			fmt.Fprintf(stderr, "auditor: -session %q does not match grant session %q\n",
				*session, grant.Session)
			return 2
		}
		runSession = *session
	}
	if !usage.VerifyGrantForSettlementAt(grant, timeNow(), *settlementGrace) {
		fmt.Fprintf(stderr, "auditor: grant expired at %d (now %s, grace %s)\n",
			grant.Expiry, timeNow().UTC().Format(time.RFC3339Nano), *settlementGrace)
		return 1
	}
	if claim.Bytes > grant.MaxBytes || claim.Packets > grant.MaxPackets {
		fmt.Fprintf(stderr, "auditor: claim bytes=%d packets=%d exceeds grant cap bytes=%d packets=%d\n",
			claim.Bytes, claim.Packets, grant.MaxBytes, grant.MaxPackets)
		return 1
	}
	paidBytes, paidPackets, _, err := usage.Settle(grant, claim, 1)
	if err != nil {
		fmt.Fprintf(stderr, "auditor: usage settlement rejected: %v\n", err)
		return 1
	}
	if paidBytes != claim.Bytes || paidPackets != claim.Packets {
		fmt.Fprintf(stderr, "auditor: paid bytes=%d packets=%d != claim bytes=%d packets=%d\n",
			paidBytes, paidPackets, claim.Bytes, claim.Packets)
		return 1
	}
	grantHash, err := usage.GrantHash(grant)
	if err != nil {
		fmt.Fprintf(stderr, "auditor: grant hash: %v\n", err)
		return 2
	}
	claimHash, err := usage.ClaimHash(claim)
	if err != nil {
		fmt.Fprintf(stderr, "auditor: claim hash: %v\n", err)
		return 2
	}
	if claim.GrantHash == "" || claim.GrantHash != grantHash {
		fmt.Fprintf(stderr, "auditor: claim grant_hash=%q does not bind grant %q\n", claim.GrantHash, grantHash)
		return 1
	}
	identityErr := ""
	if !bytes.Equal(claim.Pub, claim.ReceiptPub) {
		identityErr = fmt.Sprintf("claim signer pub=%x != claim receipt_pub=%x", claim.Pub, claim.ReceiptPub)
	} else if hex.EncodeToString(claim.ReceiptPub) != grant.Node {
		identityErr = fmt.Sprintf("grant node=%q != claim receipt_pub=%x", grant.Node, claim.ReceiptPub)
	}

	key, err := auditorKey(*keyPath)
	if err != nil {
		return usageErr("%v", err)
	}
	fmt.Fprintf(stdout, "auditor: pub=%x", key.Pub)
	if *keyPath == "" {
		fmt.Fprint(stdout, " (ephemeral key, no -key)")
	}
	fmt.Fprintln(stdout)

	flowID := *flow
	if flowID == "" {
		flowID = runSession
	}
	anchors := linkmeter.AuditAnchors{
		Session:         runSession,
		FlowID:          flowID,
		Client:          grant.Client,
		Node:            grant.Node,
		Epoch:           grant.Epoch,
		GrantHash:       grantHash,
		ClaimHash:       claimHash,
		GrantReceiptPub: grant.ReceiptPub,
		ClaimReceiptPub: claim.ReceiptPub,
		PaidBytes:       paidBytes,
		PaidPackets:     paidPackets,
	}
	report := linkmeter.VerifyLedgers(anchors, paths, timeNow())
	if identityErr != "" {
		report.Status = linkmeter.AuditFail
		if report.Error == "" {
			report.Error = identityErr
		} else {
			report.Error = report.Error + "; " + identityErr
		}
	}
	evidenceCode := 0
	if *evidenceDir != "" || *evidenceManifest != "" {
		if *evidenceOut == "" {
			fmt.Fprintln(stderr, "auditor: -evidence-out is required when evidence flags are set")
			return 2
		}
		cfg := evidenceAuditConfig{
			Session: runSession, Flow: flowID, Epoch: grant.Epoch,
			DataDir: *evidenceDir, ManifestPath: *evidenceManifest, OutPath: *evidenceOut,
			GrantHash: grantHash, ClaimHash: claimHash,
			ClientKey:    grant.ReceiptPub,
			RequireFinal: *evidenceRequireFinal,
			Key:          key,
		}
		var code int
		code, _ = runEvidenceAuditCore(cfg, stdout, stderr)
		if code != 0 {
			evidenceCode = code
		}
	}
	if err := report.Sign(key.Priv); err != nil {
		fmt.Fprintf(stderr, "auditor: sign report: %v\n", err)
		return 2
	}
	hash, err := report.Hash()
	if err != nil {
		fmt.Fprintf(stderr, "auditor: hash report: %v\n", err)
		return 2
	}

	body, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "auditor: encode report: %v\n", err)
		return 2
	}
	body = append(body, '\n')
	if err := os.WriteFile(*out, body, 0o600); err != nil {
		fmt.Fprintf(stderr, "auditor: write %s: %v\n", *out, err)
		return 2
	}

	for _, link := range report.Links {
		fmt.Fprintf(stdout, "link=%s direction=%s status=%s batches=%d frames=%d bytes=%d packets=%d seq=%d..%d\n",
			link.LinkID, link.Direction, link.Status, link.Batches, link.Count, link.Bytes,
			link.Packets, link.FirstSeq, link.LastSeq)
		if link.Error != "" {
			fmt.Fprintf(stdout, "link=%s error=%s\n", link.LinkID, link.Error)
		}
	}
	for _, link := range report.ReverseLinks {
		fmt.Fprintf(stdout, "reverse_link=%s direction=%s status=%s batches=%d frames=%d bytes=%d packets=%d seq=%d..%d\n",
			link.LinkID, link.Direction, link.Status, link.Batches, link.Count, link.Bytes,
			link.Packets, link.FirstSeq, link.LastSeq)
		if link.Error != "" {
			fmt.Fprintf(stdout, "reverse_link=%s error=%s\n", link.LinkID, link.Error)
		}
	}
	if report.Error != "" {
		fmt.Fprintf(stdout, "auditor: error=%s\n", report.Error)
	}
	reverseStatus := "not-checked"
	if report.ReverseTotals != nil {
		reverseStatus = fmt.Sprintf("bytes=%d packets=%d match=%v",
			report.ReverseTotals.Bytes, report.ReverseTotals.Packets, report.ReverseTotals.Match)
	}
	fmt.Fprintf(stdout, "auditor: status=%s session=%s flow=%s client=%s node=%s epoch=%d grant_hash=%s claim_hash=%s links=%d bytes=%d packets=%d match=%v reverse=[%s] hash=%s out=%s\n",
		report.Status, report.Session, flowID, report.Client, report.Node, report.Epoch,
		grantHash, claimHash, len(report.Links),
		report.Totals.Bytes, report.Totals.Packets, report.Totals.Match, reverseStatus, hash, *out)
	if report.Status != linkmeter.AuditPass {
		fmt.Fprintf(stderr, "auditor: FAIL (signed report written to %s)\n", *out)
		return 1
	}
	if evidenceCode != 0 {
		fmt.Fprintf(stderr, "auditor: evidence audit is not CONSISTENT (exit=%d, settlement report unchanged)\n", evidenceCode)
		return evidenceCode
	}
	return 0
}

// loadGrantClaim reads and cryptographically verifies the two usage documents.
// The signatures are checked here, before any ledger bytes are trusted.
func loadGrantClaim(grantPath, claimPath string) (usage.Grant, usage.Claim, error) {
	var g usage.Grant
	var c usage.Claim
	gb, err := os.ReadFile(grantPath)
	if err != nil {
		return g, c, fmt.Errorf("read grant %q: %w", grantPath, err)
	}
	if err := json.Unmarshal(gb, &g); err != nil {
		return g, c, fmt.Errorf("decode grant %q: %w", grantPath, err)
	}
	if !usage.VerifyGrant(g) {
		return g, c, fmt.Errorf("grant %q has an invalid signature or missing receipt_pub", grantPath)
	}
	cb, err := os.ReadFile(claimPath)
	if err != nil {
		return g, c, fmt.Errorf("read claim %q: %w", claimPath, err)
	}
	if err := json.Unmarshal(cb, &c); err != nil {
		return g, c, fmt.Errorf("decode claim %q: %w", claimPath, err)
	}
	if !usage.VerifyClaim(c) {
		return g, c, fmt.Errorf("claim %q has an invalid signature or missing receipt_pub", claimPath)
	}
	return g, c, nil
}

func auditorKey(path string) (linkmeter.Key, error) {
	if path == "" {
		key, err := linkmeter.GenerateKey()
		if err != nil {
			return linkmeter.Key{}, err
		}
		return key, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return linkmeter.Key{}, fmt.Errorf("read auditor key %q: %w", path, err)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return linkmeter.Key{}, fmt.Errorf("auditor key %q is not hex: %w", path, err)
	}
	key, err := linkmeter.KeyFromSeed(raw)
	if err != nil {
		return linkmeter.Key{}, err
	}
	return key, nil
}

// timeNow is a variable so tests can pin the report timestamp if needed.
var timeNow = func() time.Time { return time.Now() }
