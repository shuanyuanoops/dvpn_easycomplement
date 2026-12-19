package nodesettle_test

import (
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/coverage"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/nodesettle"
	"dvpn-sim/internal/usage"
)

// A node can have cells on multiple Links in the same Direction/Epoch. Build
// must select only the cell for Grant.Link, derive the role from that cell,
// and ignore other Links' statuses, volumes and receipts.
func TestBuildMultiLinkCoverageIsolation(t *testing.T) {
	f := newBuildFixture(t)
	otherLink := linkmeter.LinkID(f.session, 0)
	// Another Link for the same node/direction has a pending status and valid
	// receipts with a different byte volume. It must not pollute Grant.L1.
	f.coverage.Cells = append(f.coverage.Cells, coverage.Cell{
		NodeID: f.node, NodePub: f.node, Role: nodesettle.RoleSender,
		LinkID: otherLink, Direction: nodesettle.DirectionForward,
		Metrics: coverage.Metrics{
			ExpectedCount: 6, ValidCount: 6, CoverageBPS: 10000, Status: coverage.StatusPending,
		},
	})
	// Also corrupt the node-direction aggregate to prove Build no longer uses it.
	f.coverage.Nodes[0].Forward.Status = coverage.StatusIncomplete
	f.coverage.Nodes[0].Forward.VerifiedServiceVolume = 9999
	f.coverage.Nodes[0].Forward.SenderVerifiedBytes = 9999
	f.receipts = append(f.receipts, makeBuildReceipt(t,
		f.session, f.flow, f.epoch, otherLink, linkmeter.Forward,
		f.nodeKey, f.peerKey, 2, 1, 6, seqs(1, 6), 900, buildBase.Add(2*time.Minute)))

	rep, err := f.build(buildBase.Add(time.Hour))
	if err != nil {
		t.Fatalf("Grant.L1 report failed due to another link: %v", err)
	}
	if rep.VerifiedBytes != 600 || rep.VerifiedPackets != 6 {
		t.Fatalf("verified=%d/%d, want only Grant.L1 600/6", rep.VerifiedBytes, rep.VerifiedPackets)
	}
	if rep.Role != nodesettle.RoleSender {
		t.Fatalf("role=%s, want sender", rep.Role)
	}
	if len(rep.Links) != 1 || rep.LinkIDs[0] != linkmeter.LinkID(f.session, 1) ||
		rep.Links[0].AcceptedBytes != 600 || len(rep.ReceiptHashes) != 1 {
		t.Fatalf("report links=%+v link_ids=%v hashes=%v", rep.Links, rep.LinkIDs, rep.ReceiptHashes)
	}
}

func TestBuildMultiLinkSelectsOtherGrantLinkWithReceiverRole(t *testing.T) {
	f := newBuildFixture(t)
	// Grant/Claim switch to link L0, whose cell for this node is the receiver
	// role. The default L1 sender cell and node aggregate say "sender", but
	// Build must derive the role from the selected L0 cell.
	link0 := linkmeter.LinkID(f.session, 0)
	link2 := linkmeter.LinkID(f.session, 2)
	f.grant.Link = link0
	f.claim.Link = link0
	f.resignGrantAndClaim(t)
	f.coverage.Cells = append(f.coverage.Cells, coverage.Cell{
		NodeID: f.node, NodePub: f.node, Role: nodesettle.RoleReceiver,
		LinkID: link0, Direction: nodesettle.DirectionForward,
		Metrics: coverage.Metrics{
			ExpectedCount: 6, ValidCount: 6, CoverageBPS: 10000, Status: coverage.StatusPending,
		},
	})
	// Default L1 cell is deliberately INVALID to prove other-link status is ignored.
	f.coverage.Cells[0].Status = coverage.StatusInvalid
	f.coverage.Cells[0].Metrics.InvalidCount = 1
	// Add a valid receiver receipt for L0; Build must ignore the L1 receipt.
	l0Receipt := makeBuildReceipt(t,
		f.session, f.flow, f.epoch, link0, linkmeter.Forward,
		f.peerKey, f.nodeKey, 2, 1, 6, seqs(1, 6), 600, buildBase.Add(2*time.Minute))
	f.receipts = append(f.receipts, l0Receipt)
	// Make sure the grant link cell is valid/complete for the selected cell.
	f.coverage.Cells[1].Status = coverage.StatusComplete
	f.refreshPairProvenance(t, link0, f.peerKey, f.nodeKey,
		[]coverage.SeqRange{{First: 1, Last: 6}}, l0Receipt)
	rep, err := f.build(buildBase.Add(time.Hour))
	if err != nil {
		t.Fatalf("Grant.L0 receiver-role report failed: %v", err)
	}
	if rep.Role != nodesettle.RoleReceiver || rep.VerifiedBytes != 600 || rep.VerifiedPackets != 6 {
		t.Fatalf("report role=%s verified=%d/%d, want receiver 600/6", rep.Role, rep.VerifiedBytes, rep.VerifiedPackets)
	}
	if len(rep.Links) != 1 || rep.LinkIDs[0] != link0 {
		t.Fatalf("links=%v%+v, want only %s", rep.LinkIDs, rep.Links, link0)
	}
	// Receiver-role grant on a link that only has a sender cell for the node
	// must fail closed rather than silently using the sender cell.
	f2 := newBuildFixture(t)
	f2.grant.Link = link2
	f2.claim.Link = link2
	f2.resignGrantAndClaim(t)
	if _, err := f2.build(buildBase.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "no cell") {
		t.Fatalf("missing Grant.L2 cell err=%v, want no-cell rejection", err)
	}
}

func TestBuildGrantCellFailClosed(t *testing.T) {
	cases := []struct {
		name   string
		change func(t *testing.T, f *buildFixture)
		want   string
	}{
		{
			name: "missing grant link cell",
			change: func(t *testing.T, f *buildFixture) {
				f.coverage.Cells = nil
			},
			want: "no cell",
		},
		{
			name: "ambiguous same link cells",
			change: func(t *testing.T, f *buildFixture) {
				f.coverage.Cells = append(f.coverage.Cells, f.coverage.Cells[0])
			},
			want: "ambiguous",
		},
		{
			name: "ambiguous role cells",
			change: func(t *testing.T, f *buildFixture) {
				other := f.coverage.Cells[0]
				other.Role = nodesettle.RoleReceiver
				f.coverage.Cells = append(f.coverage.Cells, other)
			},
			want: "ambiguous",
		},
		{
			name: "invalid role",
			change: func(t *testing.T, f *buildFixture) {
				f.coverage.Cells[0].Role = "observer"
			},
			want: "invalid role",
		},
		{
			name: "pending cell",
			change: func(t *testing.T, f *buildFixture) {
				f.coverage.Cells[0].Status = coverage.StatusPending
			},
			want: "is EVIDENCE_PENDING",
		},
		{
			name: "incomplete cell",
			change: func(t *testing.T, f *buildFixture) {
				f.coverage.Cells[0].Status = coverage.StatusIncomplete
			},
			want: "is AUDIT_INCOMPLETE",
		},
		{
			name: "zero valid count",
			change: func(t *testing.T, f *buildFixture) {
				f.coverage.Cells[0].ValidCount = 0
			},
			want: "no valid count",
		},
		{
			name: "valid count exceeds expected",
			change: func(t *testing.T, f *buildFixture) {
				f.coverage.Cells[0].ValidCount = 7
			},
			want: "exceeds expected",
		},
		{
			name: "only other link receipt",
			change: func(t *testing.T, f *buildFixture) {
				f.receipts[0].LinkID = linkmeter.LinkID(f.session, 0)
				if err := linkmeter.SignBatchReceipt(&f.receipts[0], f.peerKey.Priv); err != nil {
					t.Fatal(err)
				}
				if err := linkmeter.SignBatchSender(&f.receipts[0], f.nodeKey.Priv); err != nil {
					t.Fatal(err)
				}
			},
			want: "is missing from the input ledger",
		},
		{
			name: "overlapping sequences on grant link",
			change: func(t *testing.T, f *buildFixture) {
				// Two valid batches on the same Link whose accepted bitmaps
				// overlap at seq 3; both are listed in provenance so Builder
				// must detect the overlap instead of double-counting.
				b1 := makeBuildReceipt(t, f.session, f.flow, f.epoch,
					linkmeter.LinkID(f.session, 1), linkmeter.Forward,
					f.nodeKey, f.peerKey, 2, 1, 3, seqs(1, 3), 300, buildBase.Add(2*time.Minute))
				b2 := makeBuildReceipt(t, f.session, f.flow, f.epoch,
					linkmeter.LinkID(f.session, 1), linkmeter.Forward,
					f.nodeKey, f.peerKey, 3, 2, 4, seqs(2, 4), 300, buildBase.Add(2*time.Minute))
				receipts := append(append([]linkmeter.BatchReceipt(nil), f.receipts...), b1, b2)
				f.refreshPairProvenance(t, linkmeter.LinkID(f.session, 1), f.nodeKey, f.peerKey,
					[]coverage.SeqRange{{First: 1, Last: 6}}, receipts...)
				f.receipts = receipts
			},
			want: "already covered",
		},
		{
			name: "claim exceeds grant cap",
			change: func(t *testing.T, f *buildFixture) {
				f.grant.MaxBytes = 600
				f.grant.MaxPackets = 6
				f.claim.Bytes = 601
				f.claim.Packets = 6
				usage.SignGrant(&f.grant, f.clientKey.Priv)
				f.claim.GrantHash, _ = usage.GrantHash(f.grant)
				usage.SignClaim(&f.claim, f.nodeKey.Priv)
			},
			want: "exceeds client grant max_bytes",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newBuildFixture(t)
			tc.change(t, f)
			if _, err := f.build(buildBase.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err=%v, want substring %q", err, tc.want)
			}
		})
	}
}

// A Grant binds one Link; the report must still be single-Link even though the
// same node/direction may have separate Grants/Reports for other Links.
func TestBuildStillRequiresSingleGrantLink(t *testing.T) {
	f := newBuildFixture(t)
	f.grant.Link = linkmeter.LinkID(f.session, 0)
	usage.SignGrant(&f.grant, f.clientKey.Priv)
	f.claim.GrantHash, _ = usage.GrantHash(f.grant)
	usage.SignClaim(&f.claim, f.nodeKey.Priv)
	if _, err := f.build(buildBase.Add(time.Hour)); err == nil {
		t.Fatal("claim link != grant link accepted")
	}
}
