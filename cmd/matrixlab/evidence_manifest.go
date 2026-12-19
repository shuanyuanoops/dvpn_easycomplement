package main

// evidence-manifest is the minimal trusted Session Evidence Manifest producer
// for the MVP. The session creator (the client) signs the expected nodes,
// links, directions, sender/receiver mapping, sequence policy, grant/claim
// hashes and evidence deadline. It deliberately does not predict a final batch
// count; a final manifest registers actual sequence ranges at close.
//
// Example:
//
// The claim does not exist yet when the session opens, so the open manifest is
// created with -grant only: it carries the grant hash and no claim hash. The
// final manifest is created after the data plane closes and requires -claim.
//
//	matrixlab evidence-manifest -priv client.json -matrix matrix.json -row 0 \
//	  -session matrix -epoch 1 -grant grant.json \
//	  -mode open -ttl 15m -out open-manifest.json
//
//	matrixlab evidence-manifest ... -mode final -claim claim.json \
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
	"io"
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

// stringList is a repeatable string flag for -grant-ref.
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func evidenceManifest(args []string) {
	os.Exit(runEvidenceManifest(args, os.Stdout, os.Stderr))
}

// runEvidenceManifest implements the CLI and returns a process exit code. The
// open manifest runs before any user data is sent, when the exit claim does not
// exist yet: -claim is optional and the manifest deliberately carries an empty
// claim hash. The final manifest runs after the data plane closes: -claim is
// required and its hash is registered.
func runEvidenceManifest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("evidence-manifest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	privPath := fs.String("priv", "", "client runtime JSON (contains receipt_priv; required)")
	matrixPath := fs.String("matrix", "", "matrix JSON with receipt_pubs (required)")
	row := fs.Int("row", 0, "matrix row index")
	session := fs.String("session", "", "session id (required)")
	flow := fs.String("flow", "", "flow id (default: session)")
	epoch := fs.Int64("epoch", 0, "epoch (required)")
	grantPath := fs.String("grant", "", "client usage grant JSON (required; legacy exit grant)")
	var grantRefPaths stringList
	fs.Var(&grantRefPaths, "grant-ref", "pre-session client grant JSON to record in grant_refs (repeatable)")
	claimPath := fs.String("claim", "", "exit usage claim JSON (required in final mode; optional in open mode)")
	mode := fs.String("mode", "open", "open|final")
	ttl := fs.Duration("ttl", 15*time.Minute, "evidence deadline, now + ttl, when -deadline is empty")
	deadline := fs.String("deadline", "", "evidence deadline RFC3339Nano (overrides -ttl)")
	types := fs.String("evidence-types", "BatchReceipt,SessionEvent", "expected evidence types")
	l0 := fs.String("l0", "", "forward L0 ledger (optional, final mode)")
	l1 := fs.String("l1", "", "forward L1 ledger (optional, final mode)")
	l2 := fs.String("l2", "", "forward L2 ledger (optional, final mode)")
	r0 := fs.String("r0", "", "reverse L0 ledger (optional, final mode)")
	r1 := fs.String("r1", "", "reverse L1 ledger (optional, final mode)")
	r2 := fs.String("r2", "", "reverse L2 ledger (optional, final mode)")
	out := fs.String("out", "", "manifest JSON output (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fail := func(code int, format string, a ...any) int {
		fmt.Fprintf(stderr, "matrixlab evidence-manifest: "+format+"\n", a...)
		return code
	}
	if *privPath == "" || *matrixPath == "" || *session == "" || *epoch <= 0 ||
		*grantPath == "" || *out == "" {
		return fail(2, "-priv -matrix -session -epoch -grant -out are required")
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
		return fail(2, "-mode must be open or final, got %q", *mode)
	}
	if final && *claimPath == "" {
		return fail(2, "-claim is required in final mode; an open manifest has no claim hash")
	}
	clientKey, err := manifestClientKey(*privPath)
	if err != nil {
		return fail(1, "%v", err)
	}
	mb, err := os.ReadFile(*matrixPath)
	if err != nil {
		return fail(1, "read matrix: %v", err)
	}
	var mv manifestMatrixView
	if err := json.Unmarshal(mb, &mv); err != nil {
		return fail(1, "decode matrix: %v", err)
	}
	if *row < 0 || *row >= len(mv.Rows) {
		return fail(2, "row %d out of range (%d rows)", *row, len(mv.Rows))
	}
	entryPub := mv.Rows[*row].EntryPub
	middlePub := mv.Rows[*row].MiddlePub
	exitPub := mv.Rows[*row].ExitPub
	entryRcpt, err := manifestReceiptPub(mv, entryPub)
	if err != nil {
		return fail(1, "entry: %v", err)
	}
	middleRcpt, err := manifestReceiptPub(mv, middlePub)
	if err != nil {
		return fail(1, "middle: %v", err)
	}
	exitRcpt, err := manifestReceiptPub(mv, exitPub)
	if err != nil {
		return fail(1, "exit: %v", err)
	}
	clientID := evidence.EncodeKey(clientKey.Pub)
	entryID := evidence.EncodeKey(entryRcpt)
	middleID := evidence.EncodeKey(middleRcpt)
	exitID := evidence.EncodeKey(exitRcpt)
	if clientID == entryID || clientID == middleID || clientID == exitID ||
		entryID == middleID || entryID == exitID || middleID == exitID {
		return fail(1, "degenerate matrix row (duplicate receipt keys)")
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
	// The grant is always available. The client receipt key in the grant must
	// match the matrix row's client identity.
	grant, grantHash, err := loadManifestGrant(*grantPath, *session, *epoch)
	if err != nil {
		return fail(1, "%v", err)
	}
	if hex.EncodeToString(grant.ReceiptPub) != clientID {
		return fail(1, "client receipt key %x != grant receipt key %x", clientKey.Pub, grant.ReceiptPub)
	}
	var grantRefs []evidence.GrantRef
	for _, path := range grantRefPaths {
		g, gh, err := loadManifestGrant(path, *session, *epoch)
		if err != nil {
			return fail(1, "grant-ref %s: %v", path, err)
		}
		grantRefs = append(grantRefs, evidence.GrantRef{
			Node:      g.Node,
			Link:      g.Link,
			Direction: g.Direction,
			GrantHash: gh,
		})
	}
	// The claim exists only after close. In open mode it is ignored even if a
	// path is supplied: the open manifest must not fabricate a claim hash.
	claimHash := ""
	if final {
		claim, ch, err := loadManifestClaim(*claimPath, *session, *epoch)
		if err != nil {
			return fail(1, "%v", err)
		}
		if hex.EncodeToString(claim.ReceiptPub) != exitID {
			return fail(1, "matrix exit receipt key %s != claim receipt key %x", exitID, claim.ReceiptPub)
		}
		claimHash = ch
	}
	now := time.Now().UTC()
	created := now
	deadlineAt := now.Add(*ttl)
	if *deadline != "" {
		deadlineAt, err = time.Parse(time.RFC3339Nano, *deadline)
		if err != nil {
			return fail(2, "-deadline: %v", err)
		}
	}
	var ranges []evidence.EvidenceRange
	if final {
		ranges, err = manifestRanges(*session, *flow, *epoch, mapping, [3]string{*l0, *l1, *l2}, [3]string{*r0, *r1, *r2})
		if err != nil {
			return fail(1, "%v", err)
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
		GrantRefs:             grantRefs,
		EvidenceDeadline:      evidence.FormatTime(deadlineAt),
		ActualRanges:          ranges,
		ProducerNodeID:        clientID,
		CreatedAt:             evidence.FormatTime(created),
	}
	if err := m.Sign(clientKey.Priv); err != nil {
		return fail(1, "sign: %v", err)
	}
	body, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fail(1, "encode: %v", err)
	}
	if err := os.WriteFile(*out, append(body, '\n'), 0o600); err != nil {
		return fail(1, "write %s: %v", *out, err)
	}
	fmt.Fprintf(stdout, "manifest: %s out=%s\n", m.SummaryLine(), *out)
	return 0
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

func loadManifestGrant(grantPath, session string, epoch int64) (usage.Grant, string, error) {
	var g usage.Grant
	gb, err := os.ReadFile(grantPath)
	if err != nil {
		return g, "", fmt.Errorf("read grant: %w", err)
	}
	if err := json.Unmarshal(gb, &g); err != nil {
		return g, "", fmt.Errorf("decode grant: %w", err)
	}
	if !usage.VerifyGrant(g) {
		return g, "", fmt.Errorf("grant signature invalid")
	}
	if g.Session != session {
		return g, "", fmt.Errorf("grant session does not match -session")
	}
	if g.Epoch != epoch {
		return g, "", fmt.Errorf("grant epoch does not match -epoch")
	}
	gh, err := usage.GrantHash(g)
	if err != nil {
		return g, "", err
	}
	return g, gh, nil
}

func loadManifestClaim(claimPath, session string, epoch int64) (usage.Claim, string, error) {
	var c usage.Claim
	cb, err := os.ReadFile(claimPath)
	if err != nil {
		return c, "", fmt.Errorf("read claim: %w", err)
	}
	if err := json.Unmarshal(cb, &c); err != nil {
		return c, "", fmt.Errorf("decode claim: %w", err)
	}
	if !usage.VerifyClaim(c) {
		return c, "", fmt.Errorf("claim signature invalid")
	}
	if c.Session != session {
		return c, "", fmt.Errorf("claim session does not match -session")
	}
	if c.Epoch != epoch {
		return c, "", fmt.Errorf("claim epoch does not match -epoch")
	}
	ch, err := usage.ClaimHash(c)
	if err != nil {
		return c, "", err
	}
	return c, ch, nil
}

func parseEvidenceTypes(csv string) []evidence.EvidenceType {
	var out []evidence.EvidenceType
	for _, part := range splitCSV(csv) {
		switch strings.ToLower(part) {
		case "batchreceipt", "receipt", "batch-receipt":
			out = append(out, evidence.TypeBatchReceipt)
		case "sessionevent", "session-event", "event":
			out = append(out, evidence.TypeSessionEvent)
		case "manifest", "sessionmanifest":
			out = append(out, evidence.TypeManifest)
		}
	}
	return out
}

// manifestRanges derives actual sequence ranges from the ledgers the run
// already produced. A missing ledger path is skipped; every line in a present
// ledger must pass BatchReceipt structural + dual-signature verification and
// match the session/flow/epoch, link/direction, and expected sender/receiver.
func manifestRanges(session, flow string, epoch int64, mapping []evidence.LinkMapping, forward, reverse [3]string) ([]evidence.EvidenceRange, error) {
	expected := make(map[string]evidence.LinkMapping, len(mapping))
	for _, m := range mapping {
		expected[m.LinkID+"\x00"+m.Direction] = m
	}
	var out []evidence.EvidenceRange
	for i, path := range forward {
		if path == "" {
			continue
		}
		linkID := linkmeter.LinkID(session, i)
		r, err := ledgerRange(path, session, flow, epoch, linkID, linkmeter.Forward, expected[linkID+"\x00"+evidence.DirectionForward])
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	for i, path := range reverse {
		if path == "" {
			continue
		}
		linkID := linkmeter.ReverseLinkID(session, i)
		r, err := ledgerRange(path, session, flow, epoch, linkID, linkmeter.Reverse, expected[linkID+"\x00"+evidence.DirectionReverse])
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func ledgerRange(path, session, flow string, epoch int64, linkID string, dir linkmeter.Direction, want evidence.LinkMapping) (evidence.EvidenceRange, error) {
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
		if err := linkmeter.VerifyBatchBoth(b); err != nil {
			return out, fmt.Errorf("ledger %q line %d: %w", path, lines, err)
		}
		if b.Session != session || b.FlowID != flow || b.Epoch != epoch {
			return out, fmt.Errorf("ledger %q line %d: session/flow/epoch mismatch", path, lines)
		}
		if b.LinkID != linkID || b.Direction != dir {
			return out, fmt.Errorf("ledger %q line %d: link %s/%s, want %s/%s",
				path, lines, b.LinkID, linkmeter.DirectionName(b.Direction), linkID, linkmeter.DirectionName(dir))
		}
		if want.SenderNodeID != "" && evidence.EncodeKey(b.Sender) != want.SenderNodeID {
			return out, fmt.Errorf("ledger %q line %d: sender %x does not match expected %s", path, lines, b.Sender, want.SenderNodeID)
		}
		if want.ReceiverNodeID != "" && evidence.EncodeKey(b.Receiver) != want.ReceiverNodeID {
			return out, fmt.Errorf("ledger %q line %d: receiver %x does not match expected %s", path, lines, b.Receiver, want.ReceiverNodeID)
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
