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

	"dvpn-sim/internal/coverage"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/nodesettle"
	"dvpn-sim/internal/usage"
)

var nodeSettleBase = time.Unix(1765000000, 0).UTC()

func nodeSettleKey(t *testing.T) linkmeter.Key {
	t.Helper()
	k, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func nodeSettleReceipt(t *testing.T, session, flow string, epoch int64, linkID string, sender, receiver linkmeter.Key, first, last uint64, bytes uint64, createdAt time.Time) linkmeter.BatchReceipt {
	t.Helper()
	span := last - first + 1
	bitmap := make([]byte, (span+7)/8)
	for seq := first; seq <= last; seq++ {
		if err := linkmeter.BitmapSet(bitmap, first, seq); err != nil {
			t.Fatal(err)
		}
	}
	batchID, err := linkmeter.MakeBatchID(epoch, 1)
	if err != nil {
		t.Fatal(err)
	}
	payload := sha256.Sum256([]byte("payload"))
	r := linkmeter.BatchReceipt{
		Version:        linkmeter.BatchVersion,
		Tag:            []byte{1, 2, 3, 4, 5, 6, 7, 8},
		Epoch:          epoch,
		BatchID:        batchID,
		Direction:      linkmeter.Forward,
		Session:        session,
		FlowID:         flow,
		LinkID:         linkID,
		Sender:         append([]byte(nil), sender.Pub...),
		Receiver:       append([]byte(nil), receiver.Pub...),
		FirstSeq:       first,
		LastSeq:        last,
		AcceptedFrames: last - first + 1,
		AcceptedBytes:  bytes,
		AcceptedBitmap: bitmap,
		PayloadHash:    append([]byte(nil), payload[:]...),
		CreatedAt:      createdAt.UnixNano(),
	}
	if err := linkmeter.SignBatchReceipt(&r, receiver.Priv); err != nil {
		t.Fatal(err)
	}
	if err := linkmeter.SignBatchSender(&r, sender.Priv); err != nil {
		t.Fatal(err)
	}
	return r
}

type nodeSettleFiles struct {
	coverage, grant, claim, ledger, key, out string
	nodeID                                   string
	nodeKey                                  linkmeter.Key
	auditor                                  linkmeter.Key
}

func writeNodeSettleFixture(t *testing.T) nodeSettleFiles {
	t.Helper()
	dir := t.TempDir()
	nodeKey := nodeSettleKey(t)
	peerKey := nodeSettleKey(t)
	clientReceipt := nodeSettleKey(t)
	clientUsage := nodeSettleKey(t)
	auditor := nodeSettleKey(t)
	nodeID := hex.EncodeToString(nodeKey.Pub)
	linkID := linkmeter.LinkID("matrix", 1)
	session, flow := "matrix", "matrix"

	metrics := coverage.Metrics{ExpectedCount: 6, ValidCount: 6, CoverageBPS: 10000, Status: coverage.StatusComplete}
	cov := coverage.Report{
		Version:  coverage.Version,
		Session:  session,
		FlowID:   flow,
		Epoch:    1,
		Deadline: nodeSettleBase.Add(30 * time.Minute).Format(time.RFC3339Nano),
		Status:   coverage.StatusComplete,
		Cells: []coverage.Cell{{
			NodeID: nodeID, NodePub: nodeID, Role: "sender", LinkID: linkID, Direction: "FORWARD", Metrics: metrics,
		}},
		Nodes: []coverage.NodeCoverage{
			{
				NodeID: nodeID, NodePub: nodeID, Role: "relay",
				Forward: coverage.DirectionCoverage{
					Metrics: metrics, SenderVerifiedBytes: 600, VerifiedServiceVolume: 600,
					VolumeBasis: coverage.VolumeBasisDownstream,
				},
			},
			{
				NodeID: hex.EncodeToString(clientReceipt.Pub), NodePub: hex.EncodeToString(clientReceipt.Pub), Role: "client",
			},
		},
	}
	g := usage.Grant{
		Version: usage.GrantSchemaVersion, GrantVersion: 1,
		Session: session, Client: "client", BudgetSubject: "budget", Node: nodeID,
		Link: linkID, Direction: usage.DirectionForward, Epoch: 1,
		MaxBytes: 600, MaxPackets: 6, Price: 1,
		Expiry: time.Now().Add(time.Hour).Unix(), Nonce: "nonce",
		ReceiptPub: append([]byte(nil), clientReceipt.Pub...),
		Pub:        append([]byte(nil), clientUsage.Pub...),
	}
	usage.SignGrant(&g, clientUsage.Priv)
	grantHash, err := usage.GrantHash(g)
	if err != nil {
		t.Fatal(err)
	}
	c := usage.Claim{
		Version: usage.ClaimSchemaVersion,
		Session: session, Node: nodeID, Link: linkID, Direction: usage.DirectionForward,
		Epoch: 1, Bytes: 600, Packets: 6, GrantHash: grantHash,
		ReceiptPub: append([]byte(nil), nodeKey.Pub...),
		Pub:        append([]byte(nil), nodeKey.Pub...),
	}
	usage.SignClaim(&c, nodeKey.Priv)
	receipt := nodeSettleReceipt(t, session, flow, 1, linkID, nodeKey, peerKey, 1, 6, 600, nodeSettleBase.Add(2*time.Minute))
	receiptHash, err := nodesettle.ReceiptHash(receipt)
	if err != nil {
		t.Fatal(err)
	}
	cov.Provenance = []coverage.PairProvenance{{
		LinkID:         linkID,
		Direction:      "FORWARD",
		SenderNodeID:   nodeID,
		SenderPub:      hex.EncodeToString(nodeKey.Pub),
		ReceiverNodeID: hex.EncodeToString(peerKey.Pub),
		ReceiverPub:    hex.EncodeToString(peerKey.Pub),
		ExpectedRanges: []coverage.SeqRange{{First: 1, Last: 6}},
		ExpectedCount:  6,
		Receipts: []coverage.ReceiptProvenance{{
			Hash: receiptHash, TimeSource: coverage.TimeSourceReceiptCreatedAt,
		}},
	}}
	line, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}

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
	ledger := filepath.Join(dir, "receipts.jsonl")
	if err := os.WriteFile(ledger, append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "auditor.key")
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(auditor.Seed())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return nodeSettleFiles{
		coverage: writeJSON("coverage.json", cov),
		grant:    writeJSON("grant.json", g),
		claim:    writeJSON("claim.json", c),
		ledger:   ledger,
		key:      keyPath,
		out:      filepath.Join(dir, "node-report.json"),
		nodeID:   nodeID,
		nodeKey:  nodeKey,
		auditor:  auditor,
	}
}

func TestRunNodeSettleReport(t *testing.T) {
	f := writeNodeSettleFixture(t)
	var stdout, stderr bytes.Buffer
	code := runNodeSettleReport([]string{
		"-coverage", f.coverage, "-grant", f.grant, "-claim", f.claim,
		"-ledger", f.ledger, "-node", f.nodeID, "-direction", "forward",
		"-session", "matrix", "-key", f.key, "-now", nodeSettleBase.Add(time.Hour).Format(time.RFC3339Nano),
		"-out", f.out,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "node_report session=matrix") {
		t.Fatalf("stdout=%q", stdout.String())
	}
	body, err := os.ReadFile(f.out)
	if err != nil {
		t.Fatal(err)
	}
	var rep nodesettle.Report
	if err := json.Unmarshal(body, &rep); err != nil {
		t.Fatal(err)
	}
	if err := rep.Verify(f.auditor.Pub); err != nil {
		t.Fatalf("verify signed report: %v", err)
	}
	if rep.VerifiedBytes != 600 || rep.VerifiedPackets != 6 || rep.Node != f.nodeID {
		t.Fatalf("report=%+v", rep)
	}
}

func TestRunNodeSettleReportRejectsLowClaim(t *testing.T) {
	f := writeNodeSettleFixture(t)
	// Rewrite the claim with a smaller byte count and a valid signature.
	var claim usage.Claim
	b, err := os.ReadFile(f.claim)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &claim); err != nil {
		t.Fatal(err)
	}
	claim.Bytes = 599
	claim.Pub = append([]byte(nil), f.nodeKey.Pub...)
	usage.SignClaim(&claim, f.nodeKey.Priv)
	low, err := json.MarshalIndent(claim, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.claim, append(low, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := runNodeSettleReport([]string{
		"-coverage", f.coverage, "-grant", f.grant, "-claim", f.claim,
		"-ledger", f.ledger, "-node", f.nodeID, "-direction", "forward",
		"-key", f.key, "-out", f.out,
	}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "claim") {
		t.Fatalf("stderr=%q", stderr.String())
	}
}
