package nodesettle_test

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"testing"
	"time"

	"dvpn-sim/internal/coverage"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/nodesettle"
	"dvpn-sim/internal/usage"
)

var buildBase = time.Unix(1765000000, 0).UTC()

type buildFixture struct {
	session, flow string
	epoch         int64
	node          string
	nodeKey       linkmeter.Key
	peerKey       linkmeter.Key
	clientKey     linkmeter.Key
	grant         usage.Grant
	claim         usage.Claim
	coverage      coverage.Report
	receipts      []linkmeter.BatchReceipt
}

func usageKey(t *testing.T) linkmeter.Key {
	t.Helper()
	k, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func makeBuildReceipt(t *testing.T, session, flow string, epoch int64, linkID string, dir linkmeter.Direction, sender, receiver linkmeter.Key, counter, first, last uint64, accepted []uint64, bytes uint64, createdAt time.Time) linkmeter.BatchReceipt {
	t.Helper()
	span := last - first + 1
	bitmap := make([]byte, (span+7)/8)
	for _, seq := range accepted {
		if err := linkmeter.BitmapSet(bitmap, first, seq); err != nil {
			t.Fatal(err)
		}
	}
	batchID, err := linkmeter.MakeBatchID(epoch, counter)
	if err != nil {
		t.Fatal(err)
	}
	payload := sha256.Sum256([]byte("payload"))
	r := linkmeter.BatchReceipt{
		Version:        linkmeter.BatchVersion,
		Tag:            []byte{1, 2, 3, 4, 5, 6, 7, 8},
		Epoch:          epoch,
		BatchID:        batchID,
		Direction:      dir,
		Session:        session,
		FlowID:         flow,
		LinkID:         linkID,
		Sender:         append([]byte(nil), sender.Pub...),
		Receiver:       append([]byte(nil), receiver.Pub...),
		FirstSeq:       first,
		LastSeq:        last,
		AcceptedFrames: uint64(len(accepted)),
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

func seqs(first, last uint64) []uint64 {
	var out []uint64
	for s := first; s <= last; s++ {
		out = append(out, s)
	}
	return out
}

func newBuildFixture(t *testing.T) *buildFixture {
	t.Helper()
	f := &buildFixture{
		session:   "matrix",
		flow:      "matrix",
		epoch:     1,
		nodeKey:   usageKey(t),
		peerKey:   usageKey(t),
		clientKey: usageKey(t),
	}
	f.node = hex.EncodeToString(f.nodeKey.Pub)
	linkID := linkmeter.LinkID(f.session, 1)

	cellMetrics := coverage.Metrics{
		ExpectedCount: 6, ValidCount: 6, CoverageBPS: 10000, Status: coverage.StatusComplete,
	}
	f.coverage = coverage.Report{
		Version:  coverage.Version,
		Session:  f.session,
		FlowID:   f.flow,
		Epoch:    f.epoch,
		Deadline: buildBase.Add(30 * time.Minute).Format(time.RFC3339Nano),
		Status:   coverage.StatusComplete,
		Cells: []coverage.Cell{{
			NodeID: f.node, NodePub: f.node, Role: "sender",
			LinkID: linkID, Direction: "FORWARD", Metrics: cellMetrics,
		}},
		Nodes: []coverage.NodeCoverage{
			{
				NodeID: f.node, NodePub: f.node, Role: "relay",
				Forward: coverage.DirectionCoverage{
					Metrics:               cellMetrics,
					SenderVerifiedBytes:   600,
					VerifiedServiceVolume: 600,
					VolumeBasis:           coverage.VolumeBasisDownstream,
				},
			},
			{
				NodeID: hex.EncodeToString(f.clientKey.Pub), NodePub: hex.EncodeToString(f.clientKey.Pub), Role: "client",
			},
		},
	}
	f.grant = usage.Grant{
		Version: usage.GrantSchemaVersion, GrantVersion: 1,
		Session: f.session, Client: "client", BudgetSubject: "budget", Node: f.node,
		Link: linkID, Direction: usage.DirectionForward, Epoch: f.epoch,
		MaxBytes: 600, MaxPackets: 6, Price: 1,
		Expiry:     buildBase.Add(3 * time.Hour).Unix(),
		Nonce:      "00112233445566778899aabbccddeeff",
		ReceiptPub: append([]byte(nil), f.clientKey.Pub...),
		Pub:        append([]byte(nil), f.clientKey.Pub...),
	}
	usage.SignGrant(&f.grant, f.clientKey.Priv)
	grantHash, err := usage.GrantHash(f.grant)
	if err != nil {
		t.Fatal(err)
	}
	f.claim = usage.Claim{
		Version: usage.ClaimSchemaVersion,
		Session: f.session, Node: f.node, Link: linkID, Direction: usage.DirectionForward,
		Epoch: f.epoch, Bytes: 600, Packets: 6, GrantHash: grantHash,
		ReceiptPub: append([]byte(nil), f.nodeKey.Pub...),
		Pub:        append([]byte(nil), f.nodeKey.Pub...),
	}
	usage.SignClaim(&f.claim, f.nodeKey.Priv)
	f.receipts = []linkmeter.BatchReceipt{
		makeBuildReceipt(t, f.session, f.flow, f.epoch, linkID, linkmeter.Forward,
			f.nodeKey, f.peerKey, 1, 1, 6, seqs(1, 6), 600, buildBase.Add(2*time.Minute)),
	}
	f.refreshPairProvenance(t, linkID, f.nodeKey, f.peerKey,
		[]coverage.SeqRange{{First: 1, Last: 6}}, f.receipts...)
	return f
}

func rangeTotal(ranges []coverage.SeqRange) int {
	total := 0
	for _, r := range ranges {
		total += int(r.Last - r.First + 1)
	}
	return total
}

// refreshPairProvenance builds the v2 pair-level provenance for a complete
// test pair. It is a fixture helper only; production provenance is generated
// by coverage.Compute.
func (f *buildFixture) refreshPairProvenance(t *testing.T, linkID string, senderKey, receiverKey linkmeter.Key, ranges []coverage.SeqRange, receipts ...linkmeter.BatchReceipt) {
	t.Helper()
	provReceipts := make([]coverage.ReceiptProvenance, 0, len(receipts))
	for _, r := range receipts {
		h, err := nodesettle.ReceiptHash(r)
		if err != nil {
			t.Fatal(err)
		}
		provReceipts = append(provReceipts, coverage.ReceiptProvenance{
			Hash: h, TimeSource: coverage.TimeSourceReceiptCreatedAt,
		})
	}
	sort.SliceStable(provReceipts, func(i, j int) bool { return provReceipts[i].Hash < provReceipts[j].Hash })
	f.coverage.Version = coverage.Version
	f.coverage.Provenance = []coverage.PairProvenance{{
		LinkID:         linkID,
		Direction:      nodesettle.DirectionForward,
		SenderNodeID:   hex.EncodeToString(senderKey.Pub),
		SenderPub:      hex.EncodeToString(senderKey.Pub),
		ReceiverNodeID: hex.EncodeToString(receiverKey.Pub),
		ReceiverPub:    hex.EncodeToString(receiverKey.Pub),
		ExpectedRanges: append([]coverage.SeqRange(nil), ranges...),
		ExpectedCount:  rangeTotal(ranges),
		Receipts:       provReceipts,
	}}
}

func (f *buildFixture) build(now time.Time) (nodesettle.Report, error) {
	return nodesettle.Build(nodesettle.BuildInput{
		Coverage:  f.coverage,
		Grant:     f.grant,
		Claim:     f.claim,
		Receipts:  f.receipts,
		Session:   f.session,
		Node:      f.node,
		Direction: nodesettle.DirectionForward,
		Now:       now,
	})
}

// resignGrantAndClaim re-signs the grant after a field change and re-binds the
// claim to the new grant hash. The claim's GrantHash is part of its signature,
// so changing the grant without this would test the wrong failure.
func (f *buildFixture) resignGrantAndClaim(t *testing.T) {
	t.Helper()
	usage.SignGrant(&f.grant, f.clientKey.Priv)
	gh, err := usage.GrantHash(f.grant)
	if err != nil {
		t.Fatal(err)
	}
	f.claim.GrantHash = gh
	usage.SignClaim(&f.claim, f.nodeKey.Priv)
}

func TestBuildAndSign(t *testing.T) {
	f := newBuildFixture(t)
	rep, err := f.build(buildBase.Add(time.Hour))
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if rep.VerifiedBytes != 600 || rep.VerifiedPackets != 6 {
		t.Fatalf("verified=%d/%d", rep.VerifiedBytes, rep.VerifiedPackets)
	}
	if len(rep.LinkIDs) != 1 || rep.LinkIDs[0] != linkmeter.LinkID("matrix", 1) {
		t.Fatalf("links=%v", rep.LinkIDs)
	}
	if len(rep.ReceiptHashes) != 1 {
		t.Fatalf("receipt hashes=%v", rep.ReceiptHashes)
	}
	if rep.Role != nodesettle.RoleSender || rep.CoverageBPS != 10000 {
		t.Fatalf("role=%s bps=%d", rep.Role, rep.CoverageBPS)
	}
	grantHash, err := usage.GrantHash(f.grant)
	if err != nil {
		t.Fatal(err)
	}
	claimHash, err := usage.ClaimHash(f.claim)
	if err != nil {
		t.Fatal(err)
	}
	if rep.GrantHash != grantHash || rep.ClaimHash != claimHash {
		t.Fatalf("grant/claim hash mismatch")
	}
	_, auditor := key(t)
	if err := rep.Sign(auditor); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := rep.Verify(rep.AuditorPub); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestBuildReceiverRole(t *testing.T) {
	f := newBuildFixture(t)
	// Make the node the terminal receiver of a forward link.
	f.nodeKey, f.peerKey = f.peerKey, f.nodeKey
	f.node = hex.EncodeToString(f.nodeKey.Pub)
	linkID := linkmeter.LinkID(f.session, 2)
	f.coverage.Cells = []coverage.Cell{{
		NodeID: f.node, NodePub: f.node, Role: "receiver", LinkID: linkID, Direction: "FORWARD",
		Metrics: coverage.Metrics{ExpectedCount: 6, ValidCount: 6, CoverageBPS: 10000, Status: coverage.StatusComplete},
	}}
	f.coverage.Nodes = []coverage.NodeCoverage{
		{
			NodeID: f.node, NodePub: f.node, Role: "exit",
			Forward: coverage.DirectionCoverage{
				Metrics:               coverage.Metrics{ExpectedCount: 6, ValidCount: 6, CoverageBPS: 10000, Status: coverage.StatusComplete},
				ReceiverVerifiedBytes: 600, VerifiedServiceVolume: 600,
				VolumeBasis: coverage.VolumeBasisTerminalReceiver,
			},
		},
		{
			NodeID: hex.EncodeToString(f.clientKey.Pub), NodePub: hex.EncodeToString(f.clientKey.Pub), Role: "client",
		},
	}
	f.grant.Node = f.node
	f.grant.Link = linkID
	f.claim.Node = f.node
	f.claim.Link = linkID
	f.claim.ReceiptPub = append([]byte(nil), f.nodeKey.Pub...)
	f.claim.Pub = append([]byte(nil), f.nodeKey.Pub...)
	f.resignGrantAndClaim(t)
	// sender is the peer, receiver is the node.
	f.receipts = []linkmeter.BatchReceipt{
		makeBuildReceipt(t, f.session, f.flow, f.epoch, linkID, linkmeter.Forward,
			f.peerKey, f.nodeKey, 1, 1, 6, seqs(1, 6), 600, buildBase.Add(2*time.Minute)),
	}
	f.refreshPairProvenance(t, linkID, f.peerKey, f.nodeKey,
		[]coverage.SeqRange{{First: 1, Last: 6}}, f.receipts...)
	rep, err := f.build(buildBase.Add(time.Hour))
	if err != nil {
		t.Fatalf("build receiver: %v", err)
	}
	if rep.Role != nodesettle.RoleReceiver || rep.VerifiedBytes != 600 {
		t.Fatalf("role=%s bytes=%d", rep.Role, rep.VerifiedBytes)
	}
}

func TestBuildFailsClosed(t *testing.T) {
	cases := []struct {
		name   string
		change func(t *testing.T, f *buildFixture)
	}{
		{"wrong node", func(t *testing.T, f *buildFixture) {
			f.node = hex.EncodeToString(f.peerKey.Pub)
		}},
		{"claim below verified", func(t *testing.T, f *buildFixture) {
			f.claim.Bytes = 599
			usage.SignClaim(&f.claim, f.nodeKey.Priv)
		}},
		{"claim packets below verified", func(t *testing.T, f *buildFixture) {
			f.claim.Packets = 5
			usage.SignClaim(&f.claim, f.nodeKey.Priv)
		}},
		{"grant below verified", func(t *testing.T, f *buildFixture) {
			f.grant.MaxBytes = 599
			f.resignGrantAndClaim(t)
		}},
		{"grant packets below verified", func(t *testing.T, f *buildFixture) {
			f.grant.MaxPackets = 5
			f.resignGrantAndClaim(t)
		}},
		{"missing ledger", func(t *testing.T, f *buildFixture) { f.receipts = nil }},
		{"invalid receipt signature", func(t *testing.T, f *buildFixture) {
			f.receipts[0].Signature[0] ^= 0xff
		}},
		{"late receipt", func(t *testing.T, f *buildFixture) {
			f.receipts[0].CreatedAt = buildBase.Add(31 * time.Minute).UnixNano()
			// Re-sign because CreatedAt is covered by the signatures.
			if err := linkmeter.SignBatchReceipt(&f.receipts[0], f.peerKey.Priv); err != nil {
				t.Fatal(err)
			}
			if err := linkmeter.SignBatchSender(&f.receipts[0], f.nodeKey.Priv); err != nil {
				t.Fatal(err)
			}
		}},
		{"pending coverage cell", func(t *testing.T, f *buildFixture) {
			f.coverage.Cells[0].Status = coverage.StatusPending
		}},
		{"incomplete coverage cell", func(t *testing.T, f *buildFixture) {
			f.coverage.Cells[0].Status = coverage.StatusIncomplete
		}},
		{"zero valid count cell", func(t *testing.T, f *buildFixture) {
			f.coverage.Cells[0].ValidCount = 0
		}},
		{"missing grant link cell", func(t *testing.T, f *buildFixture) {
			f.coverage.Cells = nil
		}},
		{"expected count zero", func(t *testing.T, f *buildFixture) {
			f.coverage.Cells[0].ExpectedCount = 0
		}},
		{"valid count exceeds expected", func(t *testing.T, f *buildFixture) {
			f.coverage.Cells[0].ValidCount = 7
		}},
		{"ambiguous duplicate cell", func(t *testing.T, f *buildFixture) {
			f.coverage.Cells = append(f.coverage.Cells, f.coverage.Cells[0])
		}},
		{"grant receipt pub mismatch", func(t *testing.T, f *buildFixture) {
			f.grant.ReceiptPub = append([]byte(nil), f.peerKey.Pub...)
			f.resignGrantAndClaim(t)
		}},
		{"claim receipt pub mismatch", func(t *testing.T, f *buildFixture) {
			f.claim.ReceiptPub = append([]byte(nil), f.peerKey.Pub...)
			usage.SignClaim(&f.claim, f.nodeKey.Priv)
		}},
		{"claim exceeds grant cap", func(t *testing.T, f *buildFixture) {
			f.claim.Bytes = f.grant.MaxBytes + 1
			usage.SignClaim(&f.claim, f.nodeKey.Priv)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newBuildFixture(t)
			tc.change(t, f)
			if _, err := f.build(buildBase.Add(time.Hour)); err == nil {
				t.Fatal("Build accepted an invalid input")
			}
		})
	}
}

func TestBuildRejectsConflictingBatchBody(t *testing.T) {
	f := newBuildFixture(t)
	// Same batch id, different accepted body, both validly signed.
	conflict := makeBuildReceipt(t, f.session, f.flow, f.epoch, linkmeter.LinkID(f.session, 1), linkmeter.Forward,
		f.nodeKey, f.peerKey, 1, 1, 6, seqs(1, 3), 300, buildBase.Add(2*time.Minute))
	f.receipts = append(f.receipts, conflict)
	if _, err := f.build(buildBase.Add(time.Hour)); err == nil {
		t.Fatal("Build accepted conflicting batch bodies")
	}
}

func TestBuildWrongDirection(t *testing.T) {
	f := newBuildFixture(t)
	if _, err := nodesettle.Build(nodesettle.BuildInput{
		Coverage: f.coverage, Grant: f.grant, Claim: f.claim, Receipts: f.receipts,
		Node: f.node, Direction: nodesettle.DirectionReverse, Now: buildBase.Add(time.Hour),
	}); err == nil {
		t.Fatal("Build accepted a direction with no coverage")
	}
}

// TestBuildSettlementGraceBoundaries verifies the shared settlement-window
// rule in the offline Builder: expiry and expiry+grace are accepted,
// expiry+grace+1ns is rejected, and grace never relaxes VerifyGrantAt used by
// the data plane.
func TestBuildSettlementGraceBoundaries(t *testing.T) {
	f := newBuildFixture(t)
	expiry := buildBase.Add(2 * time.Hour).Unix()
	f.grant.Expiry = expiry
	f.resignGrantAndClaim(t)
	grace := 2 * time.Hour
	deadline := time.Unix(expiry, 0).UTC().Add(grace)

	buildAt := func(now time.Time, g time.Duration) error {
		_, err := nodesettle.Build(nodesettle.BuildInput{
			Coverage: f.coverage, Grant: f.grant, Claim: f.claim, Receipts: f.receipts,
			Session: f.session, Node: f.node, Direction: nodesettle.DirectionForward,
			Now: now, SettlementGrace: g,
		})
		return err
	}
	if err := buildAt(time.Unix(expiry, 0).UTC(), grace); err != nil {
		t.Fatalf("build at expiry: %v", err)
	}
	if err := buildAt(deadline, grace); err != nil {
		t.Fatalf("build at expiry+grace: %v", err)
	}
	if err := buildAt(deadline.Add(time.Nanosecond), grace); err == nil {
		t.Fatal("build at expiry+grace+1ns accepted")
	}
	if err := buildAt(time.Unix(expiry, 0).UTC().Add(time.Nanosecond), 0); err == nil {
		t.Fatal("build just after expiry with zero grace accepted")
	}
	if err := buildAt(deadline, -time.Second); err == nil {
		t.Fatal("build with negative grace accepted")
	}
	if usage.VerifyGrantAt(f.grant, deadline) {
		t.Fatal("data-plane VerifyGrantAt accepted a grant inside settlement grace")
	}
}
