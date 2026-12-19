package chainstore_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"dvpn-sim/internal/chainstore"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/usage"
)

// makeGrantFor builds a grant with an explicit cap/version for the request's
// lineage. It does not register it; callers decide which failure they want.
func makeGrantFor(t *testing.T, req chainstore.SettleRequest, clientPriv ed25519.PrivateKey, maxBytes, maxPackets int64, version uint64, expiry int64, clientID string) usage.Grant {
	t.Helper()
	link := linkmeter.LinkID(req.Session, 0)
	if req.Direction == chainstore.DirectionReverse {
		link = linkmeter.ReverseLinkID(req.Session, 0)
	}
	receipt, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	g := usage.Grant{
		Version: usage.GrantSchemaVersion, GrantVersion: version,
		Session: req.Session, Client: clientID, BudgetSubject: "budget", Node: req.Node,
		Link: link, Direction: req.Direction, Epoch: req.Epoch,
		MaxBytes: maxBytes, MaxPackets: maxPackets, Price: 2,
		Expiry: expiry, Nonce: "nonce",
		ReceiptPub: receipt.Pub,
		Pub:        append([]byte(nil), clientPriv.Public().(ed25519.PublicKey)...),
	}
	usage.SignGrant(&g, clientPriv)
	return g
}

func registerGrant(t *testing.T, store *chainstore.Store, req *chainstore.SettleRequest, g usage.Grant) {
	t.Helper()
	if _, err := store.RegisterGrant(chainstore.GrantRequest{Grant: g}); err != nil {
		t.Fatalf("register grant: %v", err)
	}
	hash, err := usage.GrantHash(g)
	if err != nil {
		t.Fatal(err)
	}
	req.GrantHash = hash
}

func TestRegisterGrantAndPermissionlessSettle(t *testing.T) {
	store, auditor, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	g := makeGrantFor(t, req, clientPriv, 2048, 16, 1, time.Now().Add(time.Hour).Unix(), req.Client)
	registerGrant(t, store, &req, g)

	report, hash := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), auditor)
	req.NodeReport = report
	req.AuditHash = hash
	// No client signature: the registered grant plus the auditor-signed report
	// is the whole authorization.
	req.Permissionless = true
	settlement, err := store.Settle(req)
	if err != nil {
		t.Fatalf("permissionless settle: %v", err)
	}
	if !settlement.Permissionless {
		t.Fatalf("settlement did not record permissionless: %+v", settlement)
	}
	if settlement.ClientPub == "" || settlement.BudgetSubject != "budget" || settlement.GrantVersion != 1 {
		t.Fatalf("settlement missing grant binding: %+v", settlement)
	}
	rec, ok := store.GrantStatus(req.GrantHash)
	if !ok || rec.UsedBytes != req.Bytes || rec.UsedPackets != req.Packets {
		t.Fatalf("grant usage not recorded: %+v ok=%v", rec, ok)
	}
}

func TestNodeReportRequiresRegisteredGrant(t *testing.T) {
	store, auditor, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	report, hash := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), auditor)
	req.NodeReport = report
	req.AuditHash = hash
	req.Permissionless = true
	chainstore.SignSettle(&req, clientPriv)
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrGrantRequired) {
		t.Fatalf("err=%v, want ErrGrantRequired", err)
	}
}

func TestGrantCapIsEnforcedAtSettlement(t *testing.T) {
	store, auditor, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	g := makeGrantFor(t, req, clientPriv, 1024, 8, 1, time.Now().Add(time.Hour).Unix(), req.Client)
	registerGrant(t, store, &req, g)
	report, hash := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), auditor)
	req.NodeReport = report
	req.AuditHash = hash
	req.Permissionless = true
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrGrantCap) {
		t.Fatalf("err=%v, want ErrGrantCap", err)
	}
	if got := len(store.Snapshot().Settlements); got != 0 {
		t.Fatalf("over-cap settlement created %d records", got)
	}
}

func TestAcceptedGrantCannotShrink(t *testing.T) {
	store, _, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	now := time.Now()
	g1 := makeGrantFor(t, req, clientPriv, 2048, 16, 1, now.Add(time.Hour).Unix(), req.Client)
	registerGrant(t, store, &req, g1)

	g2 := makeGrantFor(t, req, clientPriv, 1024, 16, 2, now.Add(2*time.Hour).Unix(), req.Client)
	if _, err := store.RegisterGrant(chainstore.GrantRequest{Grant: g2}); !errors.Is(err, chainstore.ErrGrantShrink) {
		t.Fatalf("err=%v, want ErrGrantShrink", err)
	}

	// A replacement may grow the cap and must carry a strictly higher version.
	g3 := makeGrantFor(t, req, clientPriv, 4096, 32, 2, now.Add(2*time.Hour).Unix(), req.Client)
	if _, err := store.RegisterGrant(chainstore.GrantRequest{Grant: g3}); err != nil {
		t.Fatalf("grow grant: %v", err)
	}
	// Reusing version 2 with a different document is rejected.
	g4 := makeGrantFor(t, req, clientPriv, 8192, 64, 2, now.Add(2*time.Hour).Unix(), req.Client)
	if _, err := store.RegisterGrant(chainstore.GrantRequest{Grant: g4}); !errors.Is(err, chainstore.ErrGrantVersion) {
		t.Fatalf("err=%v, want ErrGrantVersion", err)
	}
}

func TestClientBindingCannotChangeKeyOrBudget(t *testing.T) {
	store, _, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	now := time.Now()
	g1 := makeGrantFor(t, req, clientPriv, 2048, 16, 1, now.Add(time.Hour).Unix(), req.Client)
	registerGrant(t, store, &req, g1)

	_, otherKey := newKey(t)
	g2 := makeGrantFor(t, req, otherKey, 4096, 32, 2, now.Add(2*time.Hour).Unix(), req.Client)
	if _, err := store.RegisterGrant(chainstore.GrantRequest{Grant: g2}); !errors.Is(err, chainstore.ErrClientBinding) {
		t.Fatalf("err=%v, want ErrClientBinding", err)
	}
	g3 := makeGrantFor(t, req, clientPriv, 4096, 32, 2, now.Add(2*time.Hour).Unix(), req.Client)
	g3.BudgetSubject = "other-budget"
	usage.SignGrant(&g3, clientPriv)
	if _, err := store.RegisterGrant(chainstore.GrantRequest{Grant: g3}); !errors.Is(err, chainstore.ErrClientBinding) {
		t.Fatalf("err=%v, want ErrClientBinding", err)
	}
}

func TestExpiredGrantIsRejected(t *testing.T) {
	store, _, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	g := makeGrantFor(t, req, clientPriv, 2048, 16, 1, time.Now().Add(-time.Minute).Unix(), req.Client)
	if _, err := store.RegisterGrant(chainstore.GrantRequest{Grant: g}); !errors.Is(err, chainstore.ErrGrantExpired) {
		t.Fatalf("err=%v, want ErrGrantExpired", err)
	}
}

func TestGrantDirectionMustMatchSettlement(t *testing.T) {
	store, auditor, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	g := makeGrantFor(t, req, clientPriv, 2048, 16, 1, time.Now().Add(time.Hour).Unix(), req.Client)
	registerGrant(t, store, &req, g)

	// The settlement asks for reverse while the registered grant is forward.
	req.Direction = chainstore.DirectionReverse
	report, hash := nodeReportFor(t, req, chainstore.DirectionReverse, time.Now(), auditor)
	req.NodeReport = report
	req.AuditHash = hash
	req.Permissionless = true
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrGrantMismatch) {
		t.Fatalf("err=%v, want ErrGrantMismatch", err)
	}
}

// A replacement grant's cap is absolute for the lineage. An older grant must
// not remain settleable after the replacement, or the two records together
// could exceed the newer cap.
func TestSupersededGrantCannotSettle(t *testing.T) {
	store, auditor, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	now := time.Now()
	g1 := makeGrantFor(t, req, clientPriv, 2048, 16, 1, now.Add(time.Hour).Unix(), req.Client)
	registerGrant(t, store, &req, g1)
	g2 := makeGrantFor(t, req, clientPriv, 4096, 32, 2, now.Add(time.Hour).Unix(), req.Client)
	registerGrant(t, store, &req, g2)

	// The test helper registers g2 and sets req.GrantHash to g2; point it back
	// at the superseded grant and build a report for it.
	g1Hash, err := usage.GrantHash(g1)
	if err != nil {
		t.Fatal(err)
	}
	req.GrantHash = g1Hash
	report, hash := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), auditor)
	req.NodeReport = report
	req.AuditHash = hash
	req.Permissionless = true
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrGrantSuperseded) {
		t.Fatalf("err=%v, want ErrGrantSuperseded", err)
	}

	// The current grant is still settleable.
	g2Hash, err := usage.GrantHash(g2)
	if err != nil {
		t.Fatal(err)
	}
	req.GrantHash = g2Hash
	report, hash = nodeReportFor(t, req, chainstore.DirectionForward, time.Now().Add(time.Second), auditor)
	req.NodeReport = report
	req.AuditHash = hash
	if _, err := store.Settle(req); err != nil {
		t.Fatalf("current grant settle: %v", err)
	}
}

// One signing key must not be able to create several client ids and inherit
// several budgets.
func TestOnePubCannotOwnMultipleClients(t *testing.T) {
	store, _, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	now := time.Now()
	g1 := makeGrantFor(t, req, clientPriv, 2048, 16, 1, now.Add(time.Hour).Unix(), "client-1")
	registerGrant(t, store, &req, g1)

	g2 := makeGrantFor(t, req, clientPriv, 2048, 16, 1, now.Add(time.Hour).Unix(), "client-2")
	if _, err := store.RegisterGrant(chainstore.GrantRequest{Grant: g2}); !errors.Is(err, chainstore.ErrPubBound) {
		t.Fatalf("err=%v, want ErrPubBound", err)
	}
}

// UsedBytes is part of the persisted grant record; after a restart the cap
// must not reset and allow the same bytes to be settled again.
func TestGrantUsageSurvivesRestart(t *testing.T) {
	auditorPub, auditor := newKey(t)
	path := t.TempDir() + "/state.json"
	store, err := chainstore.OpenWithOptions(path, chainstore.Options{AuditorPub: auditorPub})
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
	req := nodeSettleRequest(t, node)
	g := makeGrantFor(t, req, clientPriv, 2048, 16, 1, time.Now().Add(time.Hour).Unix(), req.Client)
	registerGrant(t, store, &req, g)
	report, hash := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), auditor)
	req.NodeReport = report
	req.AuditHash = hash
	req.Permissionless = true
	if _, err := store.Settle(req); err != nil {
		t.Fatal(err)
	}

	reopened, err := chainstore.OpenWithOptions(path, chainstore.Options{AuditorPub: auditorPub})
	if err != nil {
		t.Fatal(err)
	}
	rec, ok := reopened.GrantStatus(req.GrantHash)
	if !ok {
		t.Fatal("grant record missing after restart")
	}
	if rec.UsedBytes != req.Bytes || rec.UsedPackets != req.Packets {
		t.Fatalf("used after restart=%d/%d, want %d/%d", rec.UsedBytes, rec.UsedPackets, req.Bytes, req.Packets)
	}
}
