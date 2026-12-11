package main

// evidence-manifest is the minimal trusted Session Evidence Manifest producer
// for the MVP. The session creator (the client) signs the expected nodes,
// links, directions, sender/receiver mapping, sequence policy, grant/claim
// hashes and evidence deadline. It deliberately does not predict a final batch
// count; a final manifest registers actual sequence ranges at close.
//
// Example:
//
//	matrixlab evidence-manifest -priv client.json -matrix matrix.json -row 0 \
//	  -session matrix -epoch 1 -grant grant.json -claim claim.json \
//	  -mode open -ttl 15m -out open-manifest.json
//
//	matrixlab evidence-manifest ... -mode final \
//	  -l0 receipts-client.jsonl -l1 receipts-relay-a.jsonl -l2 receipts-relay-b.jsonl \
//	  -r0 receipts-relay-a-rev.jsonl -r1 receipts-relay-b-rev.jsonl -r2 receipts-relay-c-rev.jsonl \
//	  -out final-manifest.json

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"dvpn-sim/internal/evidence"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/usage"
)

type manifestMatrixView struct {
	Rows []struct {
		ClientPub []byte `json:"ClientPub"`
		EntryPub  []byte `json:"EntryPub"`
		MiddlePub []byte `json:"MiddlePub"`
		ExitPub   []byte `json:"ExitPub"`
	} `json:"Rows"`
	ReceiptPubs []struct {
		Pub        []byte `json:"pub"`
		ReceiptPub []byte `json:"receipt_pub"`
	} `json:"receipt_pubs"`
}

func evidenceManifest(args []string) {
	fs := flag.NewFlagSet("evidence-manifest", flag.ExitOnError)
	privPath := fs.String("priv", "", "client runtime JSON (contains receipt_priv; required)")
	matrixPath := fs.String("matrix", "", "matrix JSON with receipt_pubs (required)")
	row := fs.Int("row", 0, "matrix row index")
	session := fs.String("session", "", "session id (required)")
	flow := fs.String("flow", "", "flow id (default: session)")
	epoch := fs.Int64("epoch", 0, "epoch (required)")
	grantPath := fs.String("grant", "", "client usage grant JSON (required)")
	claimPath := fs.String("claim", "", "exit usage claim JSON (required)")
	mode := fs.String("mode", "open", "open|final")
	ttl := fs.Duration("ttl", 15*time.Minute, "evidence deadline, now + ttl, when -deadline is empty")
	deadline := fs.String("deadline", "", "evidence deadline RFC3339Nano (overrides -ttl)")
	types := fs.String("evidence-types", "BatchReceipt,ExitMeter,SessionEvent", "expected evidence types")
	l0 := fs.String("l0", "", "forward L0 ledger (optional, final mode)")
	l1 := fs.String("l1", "", "forward L1 ledger (optional, final mode)")
	l2 := fs.String("l2", "", "forward L2 ledger (optional, final mode)")
	r0 := fs.String("r0", "", "reverse L0 ledger (optional, final mode)")
	r1 := fs.String("r1", "", "reverse L1 ledger (optional, final mode)")
	r2 := fs.String("r2", "", "reverse L2 ledger (optional, final mode)")
	out := fs.String("out", "", "manifest JSON output (required)")
	fs.Parse(args)
	if *privPath == "" || *matrixPath == "" || *session == "" || *epoch <= 0 ||
		*grantPath == "" || *claimPath == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "matrixlab evidence-manifest: -priv -matrix -session -epoch -grant -claim -out are required")
		os.Exit(2)
	}
	if *flow == "" {
		*flow = *session
	}
	final := false
	switch *mode {
	case "open":
	case "final":
		final = true
	default:
		fmt.Fprintf(os.Stderr, "matrixlab evidence-manifest: -mode must be open or final, got %q\n", *mode)
		os.Exit(2)
	}
	clientKey, err := manifestClientKey(*privPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "matrixlab evidence-manifest: %v\n", err)
		os.Exit(1)
	}
	mb, err := os.ReadFile(*matrixPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "matrixlab evidence-manifest: read matrix: %v\n", err)
		os.Exit(1)
	}
	var mv manifestMatrixView
	if err := json.Unmarshal(mb, &mv); err != nil {
		fmt.Fprintf(os.Stderr, "matrixlab evidence-manifest: decode matrix: %v\n", err)
		os.Exit(1)
	}
	if *row < 0 || *row >= len(mv.Rows) {
		fmt.Fprintf(os.Stderr, "matrixlab evidence-manifest: row %d out of range (%d rows)\n", *row, len(mv.Rows))
		os.Exit(2)
	}
	entryPub := mv.Rows[*row].EntryPub
	middlePub := mv.Rows[*row].MiddlePub
	exitPub := mv.Rows[*row].ExitPub
	entryRcpt, err := manifestReceiptPub(mv, entryPub)
	if err != nil {
		fmt.Fprintf(os.Stderr, "matrixlab evidence-manifest: entry: %v\n", err)
		os.Exit(1)
	}
	middleRcpt, err := manifestReceiptPub(mv, middlePub)
	if err != nil {
		fmt.Fprintf(os.Stderr, "matrixlab evidence-manifest: middle: %v\n", err)
		os.Exit(1)
	}
	exitRcpt, err := manifestReceiptPub(mv, exitPub)
	if err != nil {
		fmt.Fprintf(os.Stderr, "matrixlab evidence-manifest: exit: %v\n", err)
		os.Exit(1)
	}
	clientID := evidence.EncodeKey(clientKey.Pub)
	entryID := evidence.EncodeKey(entryRcpt)
	middleID := evidence.EncodeKey(middleRcpt)
	exitID := evidence.EncodeKey(exitRcpt)
	if clientID == entryID || entryID == middleID || middleID == exitID {
		fmt.Fprintln(os.Stderr, "matrixlab evidence-manifest: degenerate matrix row (duplicate receipt keys)")
		os.Exit(1)
	}
	links := []string{
		linkmeter.LinkID(*session, 0), linkmeter.LinkID(*session, 1), linkmeter.LinkID(*session, 2),
		linkmeter.ReverseLinkID(*session, 0), linkmeter.ReverseLinkID(*session, 1), linkmeter.ReverseLinkID(*session, 2),
	}
	mapping := []evidence.LinkMapping{
		{LinkID: linkmeter.LinkID(*session, 0), Direction: evidence.DirectionForward, SenderNodeID: clientID, ReceiverNodeID: entryID},
		{LinkID: linkmeter.LinkID(*session, 1), Direction: evidence.DirectionForward, SenderNodeID: entryID, ReceiverNodeID: middleID},
		{LinkID: linkmeter.LinkID(*session, 2), Direction: evidence.DirectionForward, SenderNodeID: middleID, ReceiverNodeID: exitID},
		{LinkID: linkmeter.ReverseLinkID(*session, 2), Direction: evidence.DirectionReverse, SenderNodeID: exitID, ReceiverNodeID: middleID},
		{LinkID: linkmeter.ReverseLinkID(*session, 1), Direction: evidence.DirectionReverse, SenderNodeID: middleID, ReceiverNodeID: entryID},
		{LinkID: linkmeter.ReverseLinkID(*session, 0), Direction: evidence.DirectionReverse, SenderNodeID: entryID, ReceiverNodeID: clientID},
	}
	// Trusted client/exit identities are the grant/claim receipt keys. Refuse a
	// matrix row that contradicts the signed usage documents.
	grant, claim, grantHash, claimHash, err := loadManifestUsage(*grantPath, *claimPath, *session, *epoch)
	if err != nil {
		fmt.Fprintf(os.Stderr, "matrixlab evidence-manifest: %v\n", err)
		os.Exit(1)
	}
	if hex.EncodeToString(grant.ReceiptPub) != clientID {
		fmt.Fprintf(os.Stderr, "matrixlab evidence-manifest: client receipt key %x != grant receipt key %x\n", clientKey.Pub, grant.ReceiptPub)
		os.Exit(1)
	}
	if hex.EncodeToString(claim.ReceiptPub) != exitID {
		fmt.Fprintf(os.Stderr, "matrixlab evidence-manifest: matrix exit receipt key %s != claim receipt key %x\n", exitID, claim.ReceiptPub)
		os.Exit(1)
	}
	now := time.Now().UTC()
	created := now
	deadlineAt := now.Add(*ttl)
	if *deadline != "" {
		deadlineAt, err = time.Parse(time.RFC3339Nano, *deadline)
		if err != nil {
			fmt.Fprintf(os.Stderr, "matrixlab evidence-manifest: -deadline: %v\n", err)
			os.Exit(2)
		}
	}
	var ranges []evidence.EvidenceRange
	if final {
		ranges, err = manifestRanges(*session, *flow, *epoch, [3]string{*l0, *l1, *l2}, [3]string{*r0, *r1, *r2})
		if err != nil {
			fmt.Fprintf(os.Stderr, "matrixlab evidence-manifest: %v\n", err)
			os.Exit(1)
		}
	}
	phase := "open"
	if final {
		phase = "final"
	}
	idSum := sha256.Sum256([]byte("dvpn-manifest-id-v1\x00" + *session + "\x00" + fmt.Sprintf("%d", *epoch) + "\x00" + phase))
	m := evidence.Manifest{
		Version:    evidence.ManifestVersion,
		ManifestID: hex.EncodeToString(idSum[:]),
		SessionID:  *session,
		FlowID:     *flow,
		Epoch:      *epoch,
		Final:      final,
		ExpectedNodes: []evidence.NodeRef{
			{NodeID: clientID, Role: "client", Pub: clientID},
			{NodeID: entryID, Role: "relay", Pub: entryID},
			{NodeID: middleID, Role: "relay", Pub: middleID},
			{NodeID: exitID, Role: "exit", Pub: exitID},
		},
		ExpectedLinks:         links,
		ExpectedDirections:    []string{evidence.DirectionForward, evidence.DirectionReverse},
		SenderReceiverMapping: mapping,
		SequencePolicy:        evidence.SequencePolicy{StartSeq: 1, EpochBoundBatchIDs: true, RequireNoGaps: false},
		ExpectedEvidenceTypes: parseEvidenceTypes(*types),
		GrantHash:             grantHash,
		ClaimHash:             claimHash,
		EvidenceDeadline:      evidence.FormatTime(deadlineAt),
		ActualRanges:          ranges,
		ProducerNodeID:        clientID,
		CreatedAt:             evidence.FormatTime(created),
	}
	if err := m.Sign(clientKey.Priv); err != nil {
		fmt.Fprintf(os.Stderr, "matrixlab evidence-manifest: sign: %v\n", err)
		os.Exit(1)
	}
	body, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "matrixlab evidence-manifest: encode: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out, append(body, '\n'), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "matrixlab evidence-manifest: write %s: %v\n", *out, err)
		os.Exit(1)
	}
	fmt.Printf("manifest: %s out=%s\n", m.SummaryLine(), *out)
}

// manifestClientKey reads the client's Ed25519 receipt seed from either the
// runtime client file or the participant private file. The producer needs only
// this signing key; it does not need the payload/X25519 runtime view.
func manifestClientKey(path string) (linkmeter.Key, error) {
	var f struct {
		ReceiptPriv []byte `json:"receipt_priv"`
		ReceiptPub  []byte `json:"receipt_pub"`
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return linkmeter.Key{}, fmt.Errorf("read %s: %w", path, err)
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return linkmeter.Key{}, fmt.Errorf("decode %s: %w", path, err)
	}
	key, err := linkmeter.KeyFromSeed(f.ReceiptPriv)
	if err != nil {
		return linkmeter.Key{}, fmt.Errorf("%s: %w", path, err)
	}
	if len(f.ReceiptPub) == 32 && !strings.EqualFold(hex.EncodeToString(f.ReceiptPub), hex.EncodeToString(key.Pub)) {
		return linkmeter.Key{}, fmt.Errorf("%s receipt_pub does not match receipt_priv", path)
	}
	return key, nil
}

func manifestReceiptPub(mv manifestMatrixView, pub []byte) ([]byte, error) {
	for _, e := range mv.ReceiptPubs {
		if string(e.Pub) == string(pub) {
			if len(e.ReceiptPub) != 32 {
				return nil, fmt.Errorf("receipt_pub for %x is %d bytes", pub, len(e.ReceiptPub))
			}
			return e.ReceiptPub, nil
		}
	}
	return nil, fmt.Errorf("no receipt_pub entry for matrix key %x", pub)
}

func loadManifestUsage(grantPath, claimPath, session string, epoch int64) (usage.Grant, usage.Claim, string, string, error) {
	var g usage.Grant
	var c usage.Claim
	gb, err := os.ReadFile(grantPath)
	if err != nil {
		return g, c, "", "", fmt.Errorf("read grant: %w", err)
	}
	if err := json.Unmarshal(gb, &g); err != nil {
		return g, c, "", "", fmt.Errorf("decode grant: %w", err)
	}
	if !usage.VerifyGrant(g) {
		return g, c, "", "", fmt.Errorf("grant signature invalid")
	}
	cb, err := os.ReadFile(claimPath)
	if err != nil {
		return g, c, "", "", fmt.Errorf("read claim: %w", err)
	}
	if err := json.Unmarshal(cb, &c); err != nil {
		return g, c, "", "", fmt.Errorf("decode claim: %w", err)
	}
	if !usage.VerifyClaim(c) {
		return g, c, "", "", fmt.Errorf("claim signature invalid")
	}
	if g.Session != session || c.Session != session {
		return g, c, "", "", fmt.Errorf("grant/claim session does not match -session")
	}
	if g.Epoch != epoch || c.Epoch != epoch {
		return g, c, "", "", fmt.Errorf("grant/claim epoch does not match -epoch")
	}
	gh, err := usage.GrantHash(g)
	if err != nil {
		return g, c, "", "", err
	}
	ch, err := usage.ClaimHash(c)
	if err != nil {
		return g, c, "", "", err
	}
	return g, c, gh, ch, nil
}

func parseEvidenceTypes(csv string) []evidence.EvidenceType {
	var out []evidence.EvidenceType
	for _, part := range splitCSV(csv) {
		switch strings.ToLower(part) {
		case "batchreceipt", "receipt", "batch-receipt":
			out = append(out, evidence.TypeBatchReceipt)
		case "exitmeter", "exit-meter":
			out = append(out, evidence.TypeExitMeter)
		case "sessionevent", "session-event", "event":
			out = append(out, evidence.TypeSessionEvent)
		case "manifest", "sessionmanifest":
			out = append(out, evidence.TypeManifest)
		}
	}
	return out
}

// manifestRanges derives actual sequence ranges from the ledgers the run
// already produced. A missing ledger path is skipped; a present ledger must
// match the session/flow/epoch and the expected direction-specific link id.
func manifestRanges(session, flow string, epoch int64, forward, reverse [3]string) ([]evidence.EvidenceRange, error) {
	var out []evidence.EvidenceRange
	for i, path := range forward {
		if path == "" {
			continue
		}
		r, err := ledgerRange(path, session, flow, epoch, linkmeter.LinkID(session, i), linkmeter.Forward)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	for i, path := range reverse {
		if path == "" {
			continue
		}
		r, err := ledgerRange(path, session, flow, epoch, linkmeter.ReverseLinkID(session, i), linkmeter.Reverse)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func ledgerRange(path, session, flow string, epoch int64, linkID string, dir linkmeter.Direction) (evidence.EvidenceRange, error) {
	f, err := os.Open(path)
	if err != nil {
		return evidence.EvidenceRange{}, fmt.Errorf("open ledger %q: %w", path, err)
	}
	defer f.Close()
	var out evidence.EvidenceRange
	out.LinkID = linkID
	out.Direction = linkmeter.DirectionName(dir)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	lines := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		lines++
		var b linkmeter.BatchReceipt
		if err := json.Unmarshal([]byte(line), &b); err != nil {
			return out, fmt.Errorf("ledger %q line %d: %w", path, lines, err)
		}
		if b.Session != session || b.FlowID != flow || b.Epoch != epoch {
			return out, fmt.Errorf("ledger %q line %d: session/flow/epoch mismatch", path, lines)
		}
		if b.LinkID != linkID || b.Direction != dir {
			return out, fmt.Errorf("ledger %q line %d: link %s/%s, want %s/%s",
				path, lines, b.LinkID, linkmeter.DirectionName(b.Direction), linkID, linkmeter.DirectionName(dir))
		}
		if out.FirstSeq == 0 || b.FirstSeq < out.FirstSeq {
			out.FirstSeq = b.FirstSeq
		}
		if b.LastSeq > out.LastSeq {
			out.LastSeq = b.LastSeq
		}
	}
	if err := sc.Err(); err != nil {
		return out, fmt.Errorf("scan ledger %q: %w", path, err)
	}
	if lines == 0 {
		return out, fmt.Errorf("ledger %q has no batch receipts", path)
	}
	return out, nil
}
