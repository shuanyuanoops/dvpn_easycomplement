package nodesettle_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/coverage"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/nodesettle"
	"dvpn-sim/internal/usage"
)

// One Grant binds one Node/Link/Direction/Epoch scope. A node may have other
// Link cells in the same coverage report, but Build must select only the cell
// matching Grant.Link and must not aggregate or include the other Link's
// receipts. The Stage 3 "reject any second link" rule is superseded by Stage
// 4A per-Link selection; the report itself is still one Link.
func TestBuildIsolatesGrantLinkFromOtherLinks(t *testing.T) {
	f := newBuildFixture(t)
	secondLink := linkmeter.LinkID(f.session, 0)
	f.coverage.Cells = append(f.coverage.Cells, coverage.Cell{
		NodeID: f.node, NodePub: f.node, Role: "sender",
		LinkID: secondLink, Direction: "FORWARD",
		Metrics: coverage.Metrics{ExpectedCount: 6, ValidCount: 6, CoverageBPS: 10000, Status: coverage.StatusComplete},
	})
	secondReceipt := makeBuildReceipt(t,
		f.session, f.flow, f.epoch, secondLink, linkmeter.Forward,
		f.nodeKey, f.peerKey, 2, 1, 6, seqs(1, 6), 600, buildBase.Add(2*time.Minute))
	f.receipts = append(f.receipts, secondReceipt)
	secondHash, err := nodesettle.ReceiptHash(secondReceipt)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := f.build(buildBase.Add(time.Hour))
	if err != nil {
		t.Fatalf("Grant.L1 report rejected because another link cell exists: %v", err)
	}
	if rep.VerifiedBytes != 600 || rep.VerifiedPackets != 6 {
		t.Fatalf("verified=%d/%d, want only Grant.L1 600/6", rep.VerifiedBytes, rep.VerifiedPackets)
	}
	if len(rep.Links) != 1 || len(rep.LinkIDs) != 1 || rep.LinkIDs[0] != linkmeter.LinkID(f.session, 1) {
		t.Fatalf("report links=%v link_ids=%v, want only Grant.L1", rep.Links, rep.LinkIDs)
	}
	for _, h := range rep.ReceiptHashes {
		if h == secondHash {
			t.Fatal("report included receipt from another link")
		}
	}
}

// A Report itself must contain exactly one link; manually constructed
// multi-link reports must fail CheckConsistency even before reaching chaind.
func TestReportCheckConsistencyRejectsMultipleLinks(t *testing.T) {
	r, _ := validReport(t, nodesettle.RoleSender)
	first := r.Links[0]
	second := first
	second.LinkID = "matrix/1"
	second.ReceiptHashes = []string{hashOf('e')}
	r.Links = append(r.Links, second)
	r.LinkIDs = append(r.LinkIDs, second.LinkID)
	r.ReceiptHashes = append(r.ReceiptHashes, hashOf('e'))
	// Keep hashes sorted/unique for the structural checks.
	if err := r.CheckConsistency(); err == nil {
		t.Fatal("multi-link report passed CheckConsistency")
	}
}

func resignClaimWithSigner(t *testing.T, c usage.Claim, receiptPub ed25519.PublicKey, signer ed25519.PrivateKey) usage.Claim {
	t.Helper()
	c.Pub = append([]byte(nil), signer.Public().(ed25519.PublicKey)...)
	c.ReceiptPub = append([]byte(nil), receiptPub...)
	usage.SignClaim(&c, signer)
	return c
}

func TestBuildRejectsClaimSignerAndScopeMismatch(t *testing.T) {
	t.Run("claim signer != receipt_pub", func(t *testing.T) {
		f := newBuildFixture(t)
		_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		f.claim.Pub = append([]byte(nil), otherPriv.Public().(ed25519.PublicKey)...)
		usage.SignClaim(&f.claim, otherPriv)
		if _, err := f.build(buildBase.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "claim signer") {
			t.Fatalf("claim signer mismatch err=%v", err)
		}
	})
	t.Run("claim receipt_pub != node", func(t *testing.T) {
		f := newBuildFixture(t)
		other := usageKey(t)
		f.claim = resignClaimWithSigner(t, f.claim, other.Pub, f.nodeKey.Priv)
		if _, err := f.build(buildBase.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "receipt_pub") {
			t.Fatalf("claim receipt_pub mismatch err=%v", err)
		}
	})
	t.Run("claim node != report node", func(t *testing.T) {
		f := newBuildFixture(t)
		f.claim.Node = hex.EncodeToString(f.peerKey.Pub)
		usage.SignClaim(&f.claim, f.nodeKey.Priv)
		if _, err := f.build(buildBase.Add(time.Hour)); err == nil {
			t.Fatal("claim node mismatch accepted")
		}
	})
	t.Run("claim link != grant link", func(t *testing.T) {
		f := newBuildFixture(t)
		f.claim.Link = linkmeter.LinkID(f.session, 2)
		usage.SignClaim(&f.claim, f.nodeKey.Priv)
		if _, err := f.build(buildBase.Add(time.Hour)); err == nil {
			t.Fatal("claim/grant link mismatch accepted")
		}
	})
	t.Run("claim grant hash mismatch", func(t *testing.T) {
		f := newBuildFixture(t)
		f.claim.GrantHash = strings.Repeat("f", 64)
		usage.SignClaim(&f.claim, f.nodeKey.Priv)
		if _, err := f.build(buildBase.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "grant_hash") {
			t.Fatalf("grant hash mismatch err=%v", err)
		}
	})
	t.Run("claim direction mismatch", func(t *testing.T) {
		f := newBuildFixture(t)
		f.claim.Direction = usage.DirectionReverse
		usage.SignClaim(&f.claim, f.nodeKey.Priv)
		if _, err := f.build(buildBase.Add(time.Hour)); err == nil {
			t.Fatal("claim direction mismatch accepted")
		}
	})
}

// Low Coverage is a separate metric: it must not zero VerifiedServiceVolume
// derived from valid receipts, and the report must still carry the measured
// verified bytes.
func TestBuildLowCoveragePreservesVerifiedVolume(t *testing.T) {
	f := newBuildFixture(t)
	// The ledger has 6 valid accepted frames/600 bytes, while the registered
	// range expects 12 sequences; coverage is 50% and status INSUFFICIENT.
	partial := coverage.Metrics{
		ExpectedCount: 12, ValidCount: 6, MissingCount: 6,
		CoverageBPS: 5000, Status: coverage.StatusInsufficient,
	}
	f.coverage.Cells[0].Metrics = partial
	f.coverage.Nodes[0].Forward.Metrics = partial
	f.coverage.Nodes[0].Forward.Status = coverage.StatusInsufficient
	f.coverage.Provenance[0].ExpectedRanges = []coverage.SeqRange{{First: 1, Last: 12}}
	f.coverage.Provenance[0].ExpectedCount = 12
	rep, err := f.build(buildBase.Add(time.Hour))
	if err != nil {
		t.Fatalf("low coverage + valid verified bytes rejected: %v", err)
	}
	if rep.VerifiedBytes != 600 || rep.VerifiedPackets != 6 {
		t.Fatalf("verified=%d/%d, want 600/6", rep.VerifiedBytes, rep.VerifiedPackets)
	}
	if rep.CoverageBPS != 5000 {
		t.Fatalf("coverage_bps=%d, want 5000", rep.CoverageBPS)
	}
	if len(rep.Links) != 1 || rep.Links[0].AcceptedBytes != 600 {
		t.Fatalf("links=%+v", rep.Links)
	}
}

// High Coverage does not automatically accept the Claim. Claim above Verified
// is recorded as Held = Claim-Verified; the verified/settled volume remains the
// measured 600 bytes.
func TestBuildHighCoverageDoesNotAutoAcceptClaim(t *testing.T) {
	f := newBuildFixture(t)
	// Coverage remains COMPLETE/10000 BPS.
	f.grant.MaxBytes = 1000
	f.grant.MaxPackets = 10
	f.claim.Bytes = 650
	f.claim.Packets = 6
	f.resignGrantAndClaim(t)
	rep, err := f.build(buildBase.Add(time.Hour))
	if err != nil {
		t.Fatalf("build high coverage claim>verified: %v", err)
	}
	if rep.CoverageBPS != 10000 {
		t.Fatalf("coverage_bps=%d, want 10000", rep.CoverageBPS)
	}
	if rep.VerifiedBytes != 600 || rep.VerifiedPackets != 6 {
		t.Fatalf("verified=%d/%d, want 600/6", rep.VerifiedBytes, rep.VerifiedPackets)
	}
	if rep.HeldBytes != 50 || rep.HeldPackets != 0 || rep.HeldReason != "UNCONFIRMED_RECEIPTS" {
		t.Fatalf("held=%d/%d reason=%q, want 50/0 UNCONFIRMED_RECEIPTS",
			rep.HeldBytes, rep.HeldPackets, rep.HeldReason)
	}
}

// A receiver-only half receipt is not dual-signed and must never add Verified
// bytes. If only half receipts exist the Build rejects; if a valid dual receipt
// is also present only the dual receipt's bytes are counted.
func TestBuildHalfReceiptNeverAddsVerifiedBytes(t *testing.T) {
	f := newBuildFixture(t)
	half := f.receipts[0]
	half.SenderSignature = nil

	// Only a half receipt: no valid dual-signed evidence reproduces the 600
	// coverage volume, so Build rejects whole.
	fOnly := *f
	fOnly.receipts = []linkmeter.BatchReceipt{half}
	if _, err := fOnly.build(buildBase.Add(time.Hour)); err == nil {
		t.Fatal("Build accepted a half receipt as verified evidence")
	}

	// Half receipt alongside a valid dual receipt: verified stays 600, not
	// inflated by the half copy.
	fBoth := *f
	fBoth.receipts = []linkmeter.BatchReceipt{half, f.receipts[0]}
	rep, err := fBoth.build(buildBase.Add(time.Hour))
	if err != nil {
		t.Fatalf("valid dual receipt with half copy rejected: %v", err)
	}
	if rep.VerifiedBytes != 600 || rep.VerifiedPackets != 6 {
		t.Fatalf("half receipt inflated verified=%d/%d", rep.VerifiedBytes, rep.VerifiedPackets)
	}
	if len(rep.Links) != 1 || rep.Links[0].AcceptedFrames != 6 {
		t.Fatalf("links=%+v", rep.Links)
	}
}
