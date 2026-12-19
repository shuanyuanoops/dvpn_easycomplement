package nodesettle_test

import (
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/coverage"
	"dvpn-sim/internal/evidence"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/nodesettle"
	"dvpn-sim/internal/usage"
)

// TestProductionReceiverReceiptThroughCoverageAndNodeReport builds a receipt
// through the real linkmeter Receiver and Sender path (not a hand-written
// timestamp fixture), then feeds the same receipt through coverage.Compute and
// nodesettle.Build with SubmittedAt unset. This is the regression test for the
// UnixNano/Unix(seconds) mismatch: a seconds reader would put the receipt in a
// far-future year and classify it as late.
func TestProductionReceiverReceiptThroughCoverageAndNodeReport(t *testing.T) {
	cases := []struct {
		name         string
		position     int
		nodeIsSender bool
		wantRole     string
		wantBasis    string
	}{
		{name: "sender relay", position: 1, nodeIsSender: true, wantRole: nodesettle.RoleSender, wantBasis: coverage.VolumeBasisDownstream},
		{name: "terminal receiver", position: 2, nodeIsSender: false, wantRole: nodesettle.RoleReceiver, wantBasis: coverage.VolumeBasisTerminalReceiver},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clientKey, err := linkmeter.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			nodeKey, err := linkmeter.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			peerKey, err := linkmeter.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			sender, receiver := nodeKey, peerKey
			if !tc.nodeIsSender {
				sender, receiver = peerKey, nodeKey
			}

			const (
				session = "prod-time"
				flow    = "prod-time"
				epoch   = int64(1)
			)
			linkID := linkmeter.LinkID(session, tc.position)
			spec := linkmeter.LinkSpec{
				Session: session, FlowID: flow, Epoch: epoch,
				Position: tc.position, Direction: linkmeter.Forward,
			}
			cfg := linkmeter.BatchConfig{MaxBatchFrames: 3, MaxBatchInterval: time.Hour}
			recv, err := linkmeter.NewReceiver(spec, receiver, sender.Pub, nil, cfg)
			if err != nil {
				t.Fatalf("NewReceiver: %v", err)
			}
			send, err := linkmeter.NewSender(linkmeter.Expected{
				Link: spec, SenderPub: sender.Pub, ReceiverPub: receiver.Pub,
			}, sender, nil, "", cfg)
			if err != nil {
				t.Fatalf("NewSender: %v", err)
			}

			start := time.Now().UTC()
			const frames = 3
			const payloadSize = 64
			tag := uint64(0x0102030405060708)
			payload := []byte(strings.Repeat("z", payloadSize))
			for i := 0; i < frames; i++ {
				seq, err := send.NextSeq(tag, payloadSize, payload)
				if err != nil {
					t.Fatalf("NextSeq: %v", err)
				}
				closed, fresh, err := recv.Accept(tag, seq, payloadSize, payload)
				if err != nil {
					t.Fatalf("Receiver.Accept: %v", err)
				}
				if !fresh {
					t.Fatalf("seq %d was not fresh", seq)
				}
				for _, b := range closed {
					if err := send.AcceptBatch(b); err != nil {
						t.Fatalf("Sender.AcceptBatch: %v", err)
					}
				}
			}
			for _, b := range recv.FlushAll() {
				if err := send.AcceptBatch(b); err != nil {
					t.Fatalf("Sender.AcceptBatch(flush): %v", err)
				}
			}
			receipts := send.Batches()
			if len(receipts) != 1 {
				t.Fatalf("got %d dual-signed receipts, want 1", len(receipts))
			}
			r := receipts[0]
			if r.CreatedAt < 1_000_000_000_000_000 {
				t.Fatalf("production receipt created_at=%d is not Unix nanoseconds", r.CreatedAt)
			}
			if r.CreatedAtTime().Before(start.Add(-time.Second)) || r.CreatedAtTime().After(time.Now().Add(time.Second)) {
				t.Fatalf("receipt created_at time=%s is outside the production window around %s", r.CreatedAtTime(), start)
			}
			if r.AcceptedFrames != frames || r.AcceptedBytes != frames*payloadSize {
				t.Fatalf("receipt totals=%d/%d, want %d/%d", r.AcceptedFrames, r.AcceptedBytes, frames, frames*payloadSize)
			}

			clientID := evidence.EncodeKey(clientKey.Pub)
			nodeID := evidence.EncodeKey(nodeKey.Pub)
			peerID := evidence.EncodeKey(peerKey.Pub)
			now := time.Now().UTC().Add(time.Second)
			deadline := start.Add(30 * time.Minute)
			buildManifest := func(final bool) evidence.Manifest {
				phase := "open"
				manifestID := "open-" + session
				claimHash := ""
				var ranges []evidence.EvidenceRange
				if final {
					phase = "final"
					manifestID = "final-" + session
					claimHash = strings.Repeat("b", 64)
					ranges = []evidence.EvidenceRange{{
						LinkID: linkID, Direction: evidence.DirectionForward,
						FirstSeq: 1, LastSeq: frames,
					}}
				}
				m := evidence.Manifest{
					Version:    evidence.ManifestVersion,
					ManifestID: manifestID,
					SessionID:  session,
					FlowID:     flow,
					Epoch:      epoch,
					Final:      final,
					ExpectedNodes: []evidence.NodeRef{
						{NodeID: clientID, Role: "client", Pub: clientID},
						{NodeID: nodeID, Role: "relay", Pub: nodeID},
						{NodeID: peerID, Role: "relay", Pub: peerID},
					},
					ExpectedLinks:      []string{linkID},
					ExpectedDirections: []string{evidence.DirectionForward},
					SenderReceiverMapping: []evidence.LinkMapping{{
						LinkID: linkID, Direction: evidence.DirectionForward,
						SenderNodeID: evidence.EncodeKey(sender.Pub), ReceiverNodeID: evidence.EncodeKey(receiver.Pub),
					}},
					SequencePolicy:        evidence.SequencePolicy{StartSeq: 1, EpochBoundBatchIDs: true},
					ExpectedEvidenceTypes: []evidence.EvidenceType{evidence.TypeBatchReceipt},
					GrantHash:             strings.Repeat("a", 64),
					ClaimHash:             claimHash,
					EvidenceDeadline:      evidence.FormatTime(deadline),
					ActualRanges:          ranges,
					ProducerNodeID:        clientID,
					CreatedAt:             evidence.FormatTime(start),
				}
				if err := m.Sign(clientKey.Priv); err != nil {
					t.Fatalf("sign %s manifest: %v", phase, err)
				}
				return m
			}
			open := buildManifest(false)
			final := buildManifest(true)
			subs := make([]coverage.Submission, 0, len(receipts))
			for _, rec := range receipts {
				// SubmittedAt stays zero: coverage must use the receipt's signed
				// CreatedAt (nanoseconds) and report that weaker time source.
				subs = append(subs, coverage.Submission{Receipt: rec, Source: "production"})
			}
			cov := coverage.Compute(coverage.Input{
				Open:     open,
				Finals:   []evidence.Manifest{final},
				Receipts: subs,
				Now:      now,
				Session:  session,
				Epoch:    epoch,
			})
			if cov.Status != coverage.StatusComplete {
				t.Fatalf("coverage status=%s notes=%v cells=%+v", cov.Status, cov.Notes, cov.Cells)
			}
			if cov.TimeSource != "receipt_created_at" {
				t.Fatalf("coverage time source=%q, want receipt_created_at", cov.TimeSource)
			}
			if cov.Overall.LateCount != 0 || cov.Overall.InvalidCount != 0 || cov.Overall.ValidCount != frames {
				t.Fatalf("coverage overall=%+v", cov.Overall)
			}
			var nodeCov coverage.NodeCoverage
			found := false
			for _, n := range cov.Nodes {
				if n.NodeID == nodeID {
					nodeCov = n
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("coverage has no node %s", nodeID)
			}
			dc := nodeCov.Forward
			if dc.VerifiedServiceVolume != frames*payloadSize || dc.VolumeBasis != tc.wantBasis {
				t.Fatalf("node coverage volume=%d basis=%s, want %d/%s",
					dc.VerifiedServiceVolume, dc.VolumeBasis, frames*payloadSize, tc.wantBasis)
			}

			grant := usage.Grant{
				Version: usage.GrantSchemaVersion, GrantVersion: 1,
				Session: session, Client: "client", BudgetSubject: "budget",
				Node: nodeID, Link: linkID, Direction: usage.DirectionForward, Epoch: epoch,
				MaxBytes: frames * payloadSize, MaxPackets: frames, Price: 2,
				Expiry: now.Add(time.Hour).Unix(), Nonce: "00112233445566778899aabbccddeeff",
				ReceiptPub: append([]byte(nil), clientKey.Pub...),
				Pub:        append([]byte(nil), clientKey.Pub...),
			}
			usage.SignGrant(&grant, clientKey.Priv)
			grantHash, err := usage.GrantHash(grant)
			if err != nil {
				t.Fatal(err)
			}
			claim := usage.Claim{
				Version: usage.ClaimSchemaVersion,
				Session: session, Node: nodeID, Link: linkID,
				Direction: usage.DirectionForward, Epoch: epoch,
				Bytes: frames * payloadSize, Packets: frames, GrantHash: grantHash,
				ReceiptPub: append([]byte(nil), nodeKey.Pub...),
				Pub:        append([]byte(nil), nodeKey.Pub...),
			}
			usage.SignClaim(&claim, nodeKey.Priv)
			report, err := nodesettle.Build(nodesettle.BuildInput{
				Coverage: cov, Grant: grant, Claim: claim, Receipts: receipts,
				Session: session, Node: nodeID, Direction: nodesettle.DirectionForward,
				Now: now,
			})
			if err != nil {
				t.Fatalf("nodesettle.Build: %v", err)
			}
			if report.Role != tc.wantRole || report.VerifiedBytes != frames*payloadSize || report.VerifiedPackets != frames {
				t.Fatalf("report role=%s verified=%d/%d, want %s %d/%d",
					report.Role, report.VerifiedBytes, report.VerifiedPackets,
					tc.wantRole, frames*payloadSize, frames)
			}
			if len(report.Links) != 1 || report.Links[0].AcceptedBytes != frames*payloadSize ||
				report.Links[0].AcceptedFrames != frames {
				t.Fatalf("report links=%+v", report.Links)
			}
			if report.GrantHash != grantHash {
				t.Fatalf("report grant_hash=%s, want %s", report.GrantHash, grantHash)
			}
		})
	}
}
