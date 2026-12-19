package chainstore_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"dvpn-sim/internal/chainstore"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/usage"
)

// Legacy Audit settlement must reference a registered Grant; there is no
// node.Price fallback for an unregistered legacy grant hash.
func TestLegacySettlementRequiresRegisteredGrantNoNodePriceFallback(t *testing.T) {
	store, auditorPriv := auditedStore(t, "")
	_, nodePriv := newKey(t)
	if _, err := store.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatal(err)
	}
	_, clientPriv := newKey(t)
	req := settleRequest(clientPriv, "exit-0", 1)
	report, hash := reportForRequest(t, req, auditorPriv)
	req.Audit, req.AuditHash = report, hash
	chainstore.SignSettle(&req, clientPriv)
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrGrantRequired) {
		t.Fatalf("err=%v, want ErrGrantRequired", err)
	}
	st := store.Snapshot()
	if len(st.Settlements) != 0 || st.Paid != 0 || st.Nodes["exit-0"].Earned != 0 {
		t.Fatalf("rejected legacy settlement mutated state: %+v", st)
	}
}

// A legacy exit grant scoped to L0 cannot authorize the exit's L2 service even
// though the legacy report lists all three path links.
func TestLegacySettlementRejectsWrongGrantLink(t *testing.T) {
	store, auditorPriv := auditedStore(t, "")
	_, nodePriv := newKey(t)
	if _, err := store.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatal(err)
	}
	_, clientPriv := newKey(t)
	req := settleRequest(clientPriv, "exit-0", 1)
	receipt := sha256.Sum256([]byte("wrong-link-receipt"))
	g := usage.Grant{
		Version: usage.GrantSchemaVersion, GrantVersion: 1,
		Session: req.Session, Client: req.Client, BudgetSubject: "budget", Node: req.Node,
		Link: linkmeter.LinkID(req.Session, 0), Direction: usage.DirectionForward, Epoch: req.Epoch,
		MaxBytes: req.Bytes, MaxPackets: req.Packets, Price: 2,
		Expiry: 2000000000, Nonce: "wrong-link",
		ReceiptPub: receipt[:], Pub: append([]byte(nil), clientPriv.Public().(ed25519.PublicKey)...),
	}
	usage.SignGrant(&g, clientPriv)
	if _, err := store.RegisterGrant(chainstore.GrantRequest{Grant: g}); err != nil {
		t.Fatal(err)
	}
	hash, err := usage.GrantHash(g)
	if err != nil {
		t.Fatal(err)
	}
	req.GrantHash = hash
	report, auditHash := reportForRequest(t, req, auditorPriv)
	req.Audit, req.AuditHash = report, auditHash
	chainstore.SignSettle(&req, clientPriv)
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrGrantMismatch) {
		t.Fatalf("err=%v, want ErrGrantMismatch", err)
	}
	if len(store.Snapshot().Settlements) != 0 {
		t.Fatal("wrong-link legacy settlement accepted")
	}
}

// Chaind must reject a NodeReport whose implied Claim = Verified + Held exceeds
// the Grant cap, even if the paid Verified part itself fits.
func TestNodeReportImpliedClaimOverGrantCapRejected(t *testing.T) {
	store, auditor, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	g := makeGrantFor(t, req, clientPriv, req.Bytes, req.Packets, 1, time.Now().Add(time.Hour).Unix(), req.Client)
	registerGrant(t, store, &req, g)
	report, _ := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), auditor)
	report.HeldBytes = 1
	report.HeldReason = "UNCONFIRMED_RECEIPTS"
	report.Sig = nil
	report.AuditorPub = nil
	if err := report.Sign(auditor); err != nil {
		t.Fatal(err)
	}
	hash, err := report.Hash()
	if err != nil {
		t.Fatal(err)
	}
	req.NodeReport = report
	req.AuditHash = hash
	req.Permissionless = true
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrGrantCap) {
		t.Fatalf("err=%v, want ErrGrantCap", err)
	}
	rec, ok := store.GrantStatus(req.GrantHash)
	if !ok || rec.UsedBytes != 0 || rec.UsedPackets != 0 {
		t.Fatalf("over-cap implied claim mutated grant: %+v ok=%v", rec, ok)
	}
	if len(store.Snapshot().Settlements) != 0 {
		t.Fatal("over-cap implied claim created a settlement")
	}
}

// Held = Claim - Verified within the cap is discrepancy accounting only: the
// settlement pays Verified, records Held, and does not consume Held from the
// grant cap as paid bytes.
func TestNodeReportHeldIsDiscrepancyNotPaid(t *testing.T) {
	store, auditor, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	g := makeGrantFor(t, req, clientPriv, req.Bytes+100, req.Packets+1, 1, time.Now().Add(time.Hour).Unix(), req.Client)
	registerGrant(t, store, &req, g)
	report, _ := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), auditor)
	report.HeldBytes = 50
	report.HeldPackets = 1
	report.HeldReason = "UNCONFIRMED_RECEIPTS"
	report.Sig = nil
	report.AuditorPub = nil
	if err := report.Sign(auditor); err != nil {
		t.Fatal(err)
	}
	hash, err := report.Hash()
	if err != nil {
		t.Fatal(err)
	}
	req.NodeReport = report
	req.AuditHash = hash
	req.Permissionless = true
	settled, err := store.Settle(req)
	if err != nil {
		t.Fatalf("settle held within cap: %v", err)
	}
	if settled.Bytes != req.Bytes || settled.Amount != req.Amount ||
		settled.HeldBytes != 50 || settled.HeldPackets != 1 || settled.HeldReason != "UNCONFIRMED_RECEIPTS" {
		t.Fatalf("settlement=%+v", settled)
	}
	rec, ok := store.GrantStatus(req.GrantHash)
	if !ok || rec.UsedBytes != req.Bytes || rec.UsedPackets != req.Packets {
		t.Fatalf("grant usage=%+v ok=%v, want paid verified only", rec, ok)
	}
	if store.Snapshot().Paid != req.Amount {
		t.Fatalf("paid=%d, want verified amount %d (held not paid)", store.Snapshot().Paid, req.Amount)
	}
}

// A NodeReport whose single link is not the registered Grant's link is rejected
// by chainstore even if the report itself is internally consistent.
func TestNodeReportWrongGrantLinkRejected(t *testing.T) {
	store, auditor, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	g := makeGrantFor(t, req, clientPriv, req.Bytes, req.Packets, 1, time.Now().Add(time.Hour).Unix(), req.Client)
	registerGrant(t, store, &req, g)
	report, _ := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), auditor)
	otherLink := linkmeter.LinkID(req.Session, 1)
	report.LinkIDs = []string{otherLink}
	report.Links[0].LinkID = otherLink
	report.Sig = nil
	report.AuditorPub = nil
	if err := report.Sign(auditor); err != nil {
		t.Fatal(err)
	}
	hash, err := report.Hash()
	if err != nil {
		t.Fatal(err)
	}
	req.NodeReport = report
	req.AuditHash = hash
	req.Permissionless = true
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrGrantMismatch) {
		t.Fatalf("err=%v, want ErrGrantMismatch", err)
	}
}

// Re-registering the exact Grant hash is idempotent and does not reset or
// double-count the settled usage; duplicate report/settlement idempotency stays
// enforced.
func TestGrantRegistrationAndSettlementIdempotency(t *testing.T) {
	store, auditor, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	g := makeGrantFor(t, req, clientPriv, req.Bytes, req.Packets, 1, time.Now().Add(time.Hour).Unix(), req.Client)
	registerGrant(t, store, &req, g)
	first, err := store.RegisterGrant(chainstore.GrantRequest{Grant: g})
	if err != nil {
		t.Fatalf("idempotent register: %v", err)
	}
	if first.GrantHash != req.GrantHash || first.UsedBytes != 0 {
		t.Fatalf("idempotent register=%+v", first)
	}
	report, hash := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), auditor)
	req.NodeReport = report
	req.AuditHash = hash
	req.Permissionless = true
	if _, err := store.Settle(req); err != nil {
		t.Fatalf("settle: %v", err)
	}
	again, err := store.RegisterGrant(chainstore.GrantRequest{Grant: g})
	if err != nil {
		t.Fatalf("re-register after settle: %v", err)
	}
	if again.UsedBytes != req.Bytes || again.UsedPackets != req.Packets {
		t.Fatalf("re-register reset usage: %+v", again)
	}
	// Exact report replay is rejected by audit-hash reuse before any new grant
	// usage can be added.
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrAuditReused) {
		t.Fatalf("replay err=%v, want ErrAuditReused", err)
	}
	rec, ok := store.GrantStatus(req.GrantHash)
	if !ok || rec.UsedBytes != req.Bytes || rec.UsedPackets != req.Packets {
		t.Fatalf("replay changed usage: %+v ok=%v", rec, ok)
	}
	// A fresh report for the same (client,session,node,epoch,direction) loses to
	// the idempotency key even if a new report hash is minted.
	report2, hash2 := nodeReportFor(t, req, chainstore.DirectionForward, time.Now().Add(time.Second), auditor)
	req.NodeReport = report2
	req.AuditHash = hash2
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrDuplicateEpoch) {
		t.Fatalf("duplicate settlement err=%v, want ErrDuplicateEpoch", err)
	}
	if got := store.Snapshot().Paid; got != req.Amount {
		t.Fatalf("duplicate changed paid=%d", got)
	}
}

// Ensure node report with multiple links fails CheckConsistency/Verify before
// reaching grant settlement.
func TestNodeReportMultiLinkRejectedByVerify(t *testing.T) {
	_, auditor, node, _ := nodeStore(t)
	req := nodeSettleRequest(t, node)
	report, _ := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), auditor)
	second := report.Links[0]
	second.LinkID = linkmeter.LinkID(req.Session, 1)
	second.ReceiptHashes = []string{hex.EncodeToString(sha256.New().Sum(nil))}
	report.Links = append(report.Links, second)
	report.LinkIDs = append(report.LinkIDs, second.LinkID)
	report.ReceiptHashes = append(report.ReceiptHashes, second.ReceiptHashes[0])
	if err := report.Verify(auditor.Public().(ed25519.PublicKey)); err == nil {
		t.Fatal("multi-link node report verified")
	}
}
