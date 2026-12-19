package chainstore_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/chainstore"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/nodesettle"
	"dvpn-sim/internal/usage"
)

func nodeSettleRequest(t *testing.T, node string) chainstore.SettleRequest {
	t.Helper()
	return chainstore.SettleRequest{
		Session:   "session-1",
		Client:    "client-1",
		Node:      node,
		Epoch:     1,
		Direction: chainstore.DirectionForward,
		Bytes:     2048,
		Packets:   16,
		Amount:    4096,
		GrantHash: strings.Repeat("a", 64),
		ClaimHash: strings.Repeat("b", 64),
	}
}

// nodeReportFor builds a valid node-scoped report matching req's bytes/packets
// and hashes. The report's node is req.Node and the role is sender, so
// nodesettle.CheckConsistency can verify the endpoint binding.
func nodeReportFor(t *testing.T, req chainstore.SettleRequest, direction string, createdAt time.Time, auditor ed25519.PrivateKey) (*nodesettle.Report, string) {
	t.Helper()
	peer, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	linkID := linkmeter.LinkID(req.Session, 0)
	if direction == nodesettle.DirectionReverse {
		linkID = linkmeter.ReverseLinkID(req.Session, 0)
	}
	receiptHash := strings.Repeat("e", 64)
	r := &nodesettle.Report{
		Version:         nodesettle.Version,
		Session:         req.Session,
		Client:          req.Client,
		Node:            req.Node,
		Epoch:           req.Epoch,
		Direction:       direction,
		Role:            nodesettle.RoleSender,
		VerifiedBytes:   uint64(req.Bytes),
		VerifiedPackets: uint64(req.Packets),
		LinkIDs:         []string{linkID},
		ReceiptHashes:   []string{receiptHash},
		Links: []nodesettle.Link{{
			LinkID:         linkID,
			Sender:         req.Node,
			Receiver:       hex.EncodeToString(peer.Pub),
			AcceptedBytes:  uint64(req.Bytes),
			AcceptedFrames: uint64(req.Packets),
			ReceiptHashes:  []string{receiptHash},
		}},
		CoverageBPS: 10000,
		GrantHash:   req.GrantHash,
		ClaimHash:   req.ClaimHash,
		CreatedAt:   createdAt.UTC().Format(time.RFC3339Nano),
	}
	if err := r.Sign(auditor); err != nil {
		t.Fatalf("sign node report: %v", err)
	}
	hash, err := r.Hash()
	if err != nil {
		t.Fatal(err)
	}
	return r, hash
}

func attachNodeReport(t *testing.T, req *chainstore.SettleRequest, clientPriv, auditor ed25519.PrivateKey) {
	t.Helper()
	report, hash := nodeReportFor(t, *req, req.Direction, time.Now(), auditor)
	req.NodeReport = report
	req.AuditHash = hash
	chainstore.SignSettle(req, clientPriv)
}

func nodeStore(t *testing.T) (*chainstore.Store, ed25519.PrivateKey, string, ed25519.PrivateKey) {
	t.Helper()
	store, auditor := auditedStore(t, "")
	nodeKey, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	node := hex.EncodeToString(nodeKey.Pub)
	if _, err := store.Register(registerRequest(t, nodeKey.Priv, node, 500)); err != nil {
		t.Fatalf("register node: %v", err)
	}
	_, clientPriv := newKey(t)
	return store, auditor, node, clientPriv
}

// registerGrantFor creates and registers the pre-session grant a node report
// settlement needs. It sets req.GrantHash to the exact registered hash; a test
// that wants a mismatch can overwrite it afterwards.
func registerGrantFor(t *testing.T, store *chainstore.Store, req *chainstore.SettleRequest, clientPriv ed25519.PrivateKey) usage.Grant {
	t.Helper()
	link := linkmeter.LinkID(req.Session, 0)
	if req.Direction == chainstore.DirectionReverse {
		link = linkmeter.ReverseLinkID(req.Session, 0)
	}
	clientReceipt, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	g := usage.Grant{
		Version: usage.GrantSchemaVersion, GrantVersion: 1,
		Session: req.Session, Client: req.Client, BudgetSubject: "budget", Node: req.Node,
		Link: link, Direction: req.Direction, Epoch: req.Epoch,
		MaxBytes: req.Bytes, MaxPackets: req.Packets, Price: 2,
		Expiry: time.Now().Add(time.Hour).Unix(), Nonce: "nonce",
		ReceiptPub: clientReceipt.Pub,
		Pub:        append([]byte(nil), clientPriv.Public().(ed25519.PublicKey)...),
	}
	usage.SignGrant(&g, clientPriv)
	if _, err := store.RegisterGrant(chainstore.GrantRequest{Grant: g}); err != nil {
		t.Fatalf("register grant: %v", err)
	}
	hash, err := usage.GrantHash(g)
	if err != nil {
		t.Fatal(err)
	}
	req.GrantHash = hash
	return g
}

func TestNodeReportSettlement(t *testing.T) {
	store, auditor, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	registerGrantFor(t, store, &req, clientPriv)
	report, hash := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), auditor)
	req.NodeReport = report
	req.AuditHash = hash
	chainstore.SignSettle(&req, clientPriv)

	settlement, err := store.Settle(req)
	if err != nil {
		t.Fatalf("settle: %v", err)
	}
	if settlement.Node != node || settlement.Bytes != 2048 || settlement.Packets != 16 ||
		settlement.Amount != 4096 || settlement.Direction != chainstore.DirectionForward {
		t.Fatalf("settlement=%+v", settlement)
	}
	if settlement.AuditHash != hash {
		t.Fatalf("audit hash=%q want %q", settlement.AuditHash, hash)
	}
	state := store.Snapshot()
	if got := state.Nodes[node].Earned; got != 4096 {
		t.Fatalf("earned=%d", got)
	}
	if state.Paid != 4096 {
		t.Fatalf("paid=%d", state.Paid)
	}
}

func TestNodeReportWrongNode(t *testing.T) {
	store, auditor, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	registerGrantFor(t, store, &req, clientPriv)
	report, hash := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), auditor)
	other, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	otherID := hex.EncodeToString(other.Pub)
	report.Node = otherID
	report.Links[0].Sender = otherID
	report.Sig = nil
	report.AuditorPub = nil
	if err := report.Sign(auditor); err != nil {
		t.Fatal(err)
	}
	hash, err = report.Hash()
	if err != nil {
		t.Fatal(err)
	}
	req.NodeReport = report
	req.AuditHash = hash
	chainstore.SignSettle(&req, clientPriv)
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrAuditMismatch) {
		t.Fatalf("err=%v, want ErrAuditMismatch", err)
	}
}

func TestNodeReportWrongBytes(t *testing.T) {
	store, auditor, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	registerGrantFor(t, store, &req, clientPriv)
	report, hash := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), auditor)
	report.VerifiedBytes++
	report.Links[0].AcceptedBytes++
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
	chainstore.SignSettle(&req, clientPriv)
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrAuditMismatch) {
		t.Fatalf("err=%v, want ErrAuditMismatch", err)
	}
}

func TestNodeReportBadSignature(t *testing.T) {
	store, _, node, clientPriv := nodeStore(t)
	_, otherAuditor := newKey(t)
	req := nodeSettleRequest(t, node)
	registerGrantFor(t, store, &req, clientPriv)
	report, hash := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), otherAuditor)
	req.NodeReport = report
	req.AuditHash = hash
	chainstore.SignSettle(&req, clientPriv)
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrBadAudit) {
		t.Fatalf("err=%v, want ErrBadAudit", err)
	}
}

func TestNodeReportAndAuditMutuallyExclusive(t *testing.T) {
	store, auditor, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	registerGrantFor(t, store, &req, clientPriv)
	pathReport, _ := reportForRequest(t, req, auditor)
	nodeReport, hash := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), auditor)
	req.Audit = pathReport
	req.NodeReport = nodeReport
	req.AuditHash = hash
	chainstore.SignSettle(&req, clientPriv)
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrInvalidRequest) {
		t.Fatalf("err=%v, want ErrInvalidRequest", err)
	}
}

func TestNodeReportUnknownNode(t *testing.T) {
	store, auditor, _, clientPriv := nodeStore(t)
	unknownKey, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	req := nodeSettleRequest(t, hex.EncodeToString(unknownKey.Pub))
	report, hash := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), auditor)
	req.NodeReport = report
	req.AuditHash = hash
	chainstore.SignSettle(&req, clientPriv)
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrUnknownNode) {
		t.Fatalf("err=%v, want ErrUnknownNode", err)
	}
}

func TestNodeReportAmountMismatch(t *testing.T) {
	store, auditor, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	registerGrantFor(t, store, &req, clientPriv)
	req.Amount = 4095
	report, hash := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), auditor)
	req.NodeReport = report
	req.AuditHash = hash
	chainstore.SignSettle(&req, clientPriv)
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrAmountMismatch) {
		t.Fatalf("err=%v, want ErrAmountMismatch", err)
	}
}

func TestNodeReportDirectionMismatch(t *testing.T) {
	store, auditor, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	registerGrantFor(t, store, &req, clientPriv)
	// Report is a reverse report while the settlement asks for forward.
	report, hash := nodeReportFor(t, req, nodesettle.DirectionReverse, time.Now(), auditor)
	req.NodeReport = report
	req.AuditHash = hash
	chainstore.SignSettle(&req, clientPriv)
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrAuditMismatch) {
		t.Fatalf("err=%v, want ErrAuditMismatch", err)
	}
}

func TestNodeReportGrantHashMismatch(t *testing.T) {
	store, auditor, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	registerGrantFor(t, store, &req, clientPriv)
	report, hash := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), auditor)
	report.GrantHash = strings.Repeat("f", 64)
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
	chainstore.SignSettle(&req, clientPriv)
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrAuditMismatch) {
		t.Fatalf("err=%v, want ErrAuditMismatch", err)
	}
}

func TestNodeReportDuplicateSettlement(t *testing.T) {
	store, auditor, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	registerGrantFor(t, store, &req, clientPriv)
	report, hash := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), auditor)
	req.NodeReport = report
	req.AuditHash = hash
	chainstore.SignSettle(&req, clientPriv)
	if _, err := store.Settle(req); err != nil {
		t.Fatalf("first settle: %v", err)
	}
	// Exact replay: the report hash is already used.
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrAuditReused) {
		t.Fatalf("replay err=%v, want ErrAuditReused", err)
	}
	// Fresh report, same idempotency key: ErrDuplicateEpoch.
	report2, hash2 := nodeReportFor(t, req, chainstore.DirectionForward, time.Now().Add(time.Second), auditor)
	req.NodeReport = report2
	req.AuditHash = hash2
	chainstore.SignSettle(&req, clientPriv)
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrDuplicateEpoch) {
		t.Fatalf("fresh-report duplicate err=%v, want ErrDuplicateEpoch", err)
	}
}

func TestNodeReportRejectsReverseGrant(t *testing.T) {
	store, auditor, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	registerGrantFor(t, store, &req, clientPriv)
	report, hash := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), auditor)
	req.NodeReport = report
	req.AuditHash = hash
	req.ReverseGrant = &chainstore.ReverseGrant{}
	chainstore.SignSettle(&req, clientPriv)
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrInvalidRequest) {
		t.Fatalf("err=%v, want ErrInvalidRequest", err)
	}
}

func TestNodeReportRequiresAuditorPin(t *testing.T) {
	store, err := chainstore.Open("")
	if err != nil {
		t.Fatal(err)
	}
	nodeKey, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	node := hex.EncodeToString(nodeKey.Pub)
	if _, err := store.Register(registerRequest(t, nodeKey.Priv, node, 500)); err != nil {
		t.Fatal(err)
	}
	_, clientPriv := newKey(t)
	_, auditor := newKey(t)
	req := nodeSettleRequest(t, node)
	registerGrantFor(t, store, &req, clientPriv)
	report, hash := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), auditor)
	req.NodeReport = report
	req.AuditHash = hash
	chainstore.SignSettle(&req, clientPriv)
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrAuditRequired) {
		t.Fatalf("err=%v, want ErrAuditRequired", err)
	}
}
