package chainstore_test

import (
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"dvpn-sim/internal/chainstore"
	"dvpn-sim/internal/linkmeter"
)

// reverseReportFor builds a signed report that contains both a valid forward
// body and an independently verified reverse body, so a reverse settlement can
// be exercised without inventing a different audit format.
func reverseReportFor(t *testing.T, req chainstore.SettleRequest, auditorPriv ed25519.PrivateKey) (*linkmeter.AuditReport, string) {
	t.Helper()
	var keys [4]linkmeter.Key
	for i := range keys {
		key, err := linkmeter.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = key
	}
	forward := make([]linkmeter.AuditLink, 3)
	reverse := make([]linkmeter.AuditLink, 3)
	for i := 0; i < 3; i++ {
		forward[i] = linkmeter.AuditLink{
			Position: i, LinkID: linkmeter.LinkID(req.Session, i), Direction: "FORWARD",
			Status: linkmeter.AuditPass, Count: int(req.Packets), FirstSeq: 1,
			LastSeq: uint64(req.Packets), Bytes: req.Bytes, Packets: req.Packets,
			SenderPub: keys[i].Pub, ReceiverPub: keys[i+1].Pub,
		}
		// Reverse continuity is exit -> upstream: link i's sender continues
		// link i-1's receiver.
		reverse[i] = linkmeter.AuditLink{
			Position: i, LinkID: linkmeter.ReverseLinkID(req.Session, i), Direction: "REVERSE",
			Status: linkmeter.AuditPass, Count: int(req.Packets), FirstSeq: 1,
			LastSeq: uint64(req.Packets), Bytes: req.Bytes, Packets: req.Packets,
			SenderPub: keys[i+1].Pub, ReceiverPub: keys[i].Pub,
		}
	}
	report := &linkmeter.AuditReport{
		Version:      linkmeter.AuditVersion,
		Session:      req.Session,
		Client:       req.Client,
		Node:         req.Node,
		Epoch:        req.Epoch,
		GrantHash:    req.GrantHash,
		ClaimHash:    req.ClaimHash,
		Timestamp:    time.Now().UTC().Format(time.RFC3339),
		Status:       linkmeter.AuditPass,
		Links:        forward,
		Totals:       linkmeter.AuditTotals{Bytes: req.Bytes, Packets: req.Packets, Count: req.Packets, Match: true},
		ReverseLinks: reverse,
		ReverseTotals: &linkmeter.AuditTotals{
			Bytes: req.Bytes, Packets: req.Packets, Count: req.Packets, Match: true,
		},
		PaidBytes:   req.Bytes,
		PaidPackets: req.Packets,
	}
	if err := report.Sign(auditorPriv); err != nil {
		t.Fatal(err)
	}
	hash, err := report.Hash()
	if err != nil {
		t.Fatal(err)
	}
	if err := report.CheckConsistency(); err != nil {
		t.Fatalf("test reverse report inconsistent: %v", err)
	}
	return report, hash
}

// reverseRequest builds a reverse settlement request with a signed
// authorization and a reverse-aware audit report. It signs the request last so
// every field (including the audit hash and reverse grant hash) is covered.
func reverseRequest(t *testing.T, store *chainstore.Store, clientPriv ed25519.PrivateKey, auditorPriv ed25519.PrivateKey, node string, epoch int64, capBytes, capPackets int64) chainstore.SettleRequest {
	t.Helper()
	req := settleRequest(clientPriv, node, epoch)
	req.Direction = chainstore.DirectionReverse
	req.ReverseGrant = &chainstore.ReverseGrant{
		Session: req.Session, Client: req.Client, Node: req.Node, Epoch: req.Epoch,
		Bytes: capBytes, Packets: capPackets,
	}
	chainstore.SignReverseGrant(req.ReverseGrant, clientPriv)
	hash, err := chainstore.ReverseGrantHash(*req.ReverseGrant)
	if err != nil {
		t.Fatal(err)
	}
	req.ReverseGrantHash = hash
	prepareLegacyGrant(t, store, &req, clientPriv)
	report, auditHash := reverseReportFor(t, req, auditorPriv)
	req.Audit, req.AuditHash = report, auditHash
	chainstore.SignSettle(&req, clientPriv)
	return req
}

func TestSettleDirectionIsPartOfIdempotencyKey(t *testing.T) {
	store, auditorPriv := auditedStore(t, "")
	_, nodePriv := newKey(t)
	if _, err := store.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatal(err)
	}
	_, clientPriv := newKey(t)

	forward := settleRequest(clientPriv, "exit-0", 3)
	attachAudit(t, store, &forward, clientPriv, auditorPriv)
	if _, err := store.Settle(forward); err != nil {
		t.Fatalf("forward settle: %v", err)
	}

	reverse := reverseRequest(t, store, clientPriv, auditorPriv, "exit-0", 3, 4096, 32)
	if _, err := store.Settle(reverse); err != nil {
		t.Fatalf("reverse settle with its own authorization: %v", err)
	}
	state := store.Snapshot()
	if len(state.Settlements) != 2 {
		t.Fatalf("settlements=%d, want 2 (one per direction)", len(state.Settlements))
	}
	if state.Settlements[0].Direction != chainstore.DirectionForward ||
		state.Settlements[1].Direction != chainstore.DirectionReverse {
		t.Fatalf("directions=%q/%q", state.Settlements[0].Direction, state.Settlements[1].Direction)
	}
	if state.Paid != 8192 || state.Nodes["exit-0"].Earned != 8192 {
		t.Fatalf("paid=%d earned=%d, want 8192", state.Paid, state.Nodes["exit-0"].Earned)
	}

	// A second reverse settlement is a duplicate even with a fresh report and
	// a fresh authorization.
	again := reverseRequest(t, store, clientPriv, auditorPriv, "exit-0", 3, 4096, 32)
	if _, err := store.Settle(again); !errors.Is(err, chainstore.ErrDuplicateEpoch) {
		t.Fatalf("duplicate reverse error=%v, want ErrDuplicateEpoch", err)
	}
	if got := store.Snapshot().Paid; got != 8192 {
		t.Fatalf("duplicate reverse changed paid to %d", got)
	}
}

func TestReverseSettlementWithoutAuthorizationIsRejected(t *testing.T) {
	store, auditorPriv := auditedStore(t, "")
	_, nodePriv := newKey(t)
	if _, err := store.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatal(err)
	}
	_, clientPriv := newKey(t)

	req := settleRequest(clientPriv, "exit-0", 1)
	req.Direction = chainstore.DirectionReverse
	report, hash := reverseReportFor(t, req, auditorPriv)
	req.Audit, req.AuditHash = report, hash
	chainstore.SignSettle(&req, clientPriv)
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrReverseAuthRequired) {
		t.Fatalf("missing reverse auth error=%v, want ErrReverseAuthRequired", err)
	}
	if got := len(store.Snapshot().Settlements); got != 0 {
		t.Fatalf("rejected reverse created %d settlements", got)
	}
}

func TestReverseSettlementOverAuthorizationCapIsRejected(t *testing.T) {
	store, auditorPriv := auditedStore(t, "")
	_, nodePriv := newKey(t)
	if _, err := store.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatal(err)
	}
	_, clientPriv := newKey(t)

	// The settlement is for 2048 bytes but the client authorized only 1000.
	req := reverseRequest(t, store, clientPriv, auditorPriv, "exit-0", 1, 1000, 32)
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrReverseAuthMismatch) {
		t.Fatalf("over-cap reverse error=%v, want ErrReverseAuthMismatch", err)
	}
}

func TestForwardSettlementRejectsReverseAuthorization(t *testing.T) {
	store, auditorPriv := auditedStore(t, "")
	_, nodePriv := newKey(t)
	if _, err := store.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatal(err)
	}
	_, clientPriv := newKey(t)
	req := settleRequest(clientPriv, "exit-0", 1)
	req.ReverseGrant = &chainstore.ReverseGrant{Session: req.Session, Client: req.Client, Node: req.Node, Epoch: req.Epoch, Bytes: 1, Packets: 1}
	attachAudit(t, store, &req, clientPriv, auditorPriv)
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrInvalidRequest) {
		t.Fatalf("forward with reverse auth error=%v, want ErrInvalidRequest", err)
	}
}

func TestSettlementsPersistPerDirectionAcrossRestart(t *testing.T) {
	pub, auditorPriv := newKey(t)
	path := t.TempDir() + "/state.json"
	store, err := chainstore.OpenWithOptions(path, chainstore.Options{AuditorPub: pub})
	if err != nil {
		t.Fatal(err)
	}
	_, nodePriv := newKey(t)
	if _, err := store.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatal(err)
	}
	_, clientPriv := newKey(t)
	forward := settleRequest(clientPriv, "exit-0", 9)
	attachAudit(t, store, &forward, clientPriv, auditorPriv)
	if _, err := store.Settle(forward); err != nil {
		t.Fatalf("forward: %v", err)
	}
	reverse := reverseRequest(t, store, clientPriv, auditorPriv, "exit-0", 9, 4096, 32)
	if _, err := store.Settle(reverse); err != nil {
		t.Fatalf("reverse: %v", err)
	}

	// normalize() must treat direction as part of the uniqueness key and the
	// audit-reuse key; otherwise a legitimate two-direction state file would
	// fail to reload.
	reopened, err := chainstore.OpenWithOptions(path, chainstore.Options{AuditorPub: pub})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	st := reopened.Snapshot()
	if len(st.Settlements) != 2 || st.Paid != 8192 {
		t.Fatalf("reopened state: settlements=%d paid=%d", len(st.Settlements), st.Paid)
	}
	if st.Settlements[0].Direction != chainstore.DirectionForward ||
		st.Settlements[1].Direction != chainstore.DirectionReverse {
		t.Fatalf("directions after reload: %q/%q",
			st.Settlements[0].Direction, st.Settlements[1].Direction)
	}
}

func TestSettlementStatusAndUpdateStake(t *testing.T) {
	store, auditorPriv := auditedStore(t, "")
	_, nodePriv := newKey(t)
	reg := registerRequest(t, nodePriv, "exit-0", 500)
	if _, err := store.Register(reg); err != nil {
		t.Fatal(err)
	}
	_, clientPriv := newKey(t)
	req := settleRequest(clientPriv, "exit-0", 1)
	attachAudit(t, store, &req, clientPriv, auditorPriv)
	if _, err := store.Settle(req); err != nil {
		t.Fatal(err)
	}

	st, err := store.SettlementStatus(req.Session, req.Node, req.Epoch, "")
	if err != nil {
		t.Fatal(err)
	}
	if !st.Found || st.Status != chainstore.SettlementSettled || st.Settlement.Direction != chainstore.DirectionForward {
		t.Fatalf("status=%+v", st)
	}
	rev, err := store.SettlementStatus(req.Session, req.Node, req.Epoch, chainstore.DirectionReverse)
	if err != nil || rev.Found || rev.Status != chainstore.SettlementNotFound {
		t.Fatalf("reverse status=%+v err=%v", rev, err)
	}

	stake := chainstore.StakeRequest{Node: "exit-0", Stake: 800}
	chainstore.SignStake(&stake, nodePriv)
	node, err := store.UpdateStake(stake)
	if err != nil {
		t.Fatalf("update stake: %v", err)
	}
	if node.Stake != 800 || store.Snapshot().Treasury != 800 {
		t.Fatalf("stake=%d treasury=%d", node.Stake, store.Snapshot().Treasury)
	}
	// A different key cannot move the node's stake.
	_, otherPriv := newKey(t)
	bad := chainstore.StakeRequest{Node: "exit-0", Stake: 900}
	chainstore.SignStake(&bad, otherPriv)
	if _, err := store.UpdateStake(bad); !errors.Is(err, chainstore.ErrBadSignature) {
		t.Fatalf("foreign stake update error=%v, want ErrBadSignature", err)
	}
}
