package chainstore_test

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"dvpn-sim/internal/chainstore"
	"dvpn-sim/internal/linkmeter"
)

// TestTwoClientsSameSessionDoNotCollide is the P0 regression test for the
// missing client dimension: a session id is a global evidence key, so the
// second client must be rejected with a clear ownership error rather than
// silently superseding or double-settling the first client's grant.
func TestTwoClientsSameSessionDoNotCollide(t *testing.T) {
	store, auditor, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	g := makeGrantFor(t, req, clientPriv, 2048, 16, 1, time.Now().Add(time.Hour).Unix(), req.Client)
	registerGrant(t, store, &req, g)

	// A different client, different signing key, same session string.
	otherReq := req
	otherReq.Client = "client-2"
	_, otherPriv := newKey(t)
	otherGrant := makeGrantFor(t, otherReq, otherPriv, 2048, 16, 1, time.Now().Add(time.Hour).Unix(), "client-2")
	if _, err := store.RegisterGrant(chainstore.GrantRequest{Grant: otherGrant}); !errors.Is(err, chainstore.ErrSessionOwned) {
		t.Fatalf("second client register err=%v, want ErrSessionOwned", err)
	}
	if got := store.Snapshot().SessionOwners[req.Session]; got != req.Client {
		t.Fatalf("session owner=%q, want %q", got, req.Client)
	}

	// The first client's grant and settlement are untouched.
	report, hash := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), auditor)
	req.NodeReport = report
	req.AuditHash = hash
	req.Permissionless = true
	if _, err := store.Settle(req); err != nil {
		t.Fatalf("first client settle: %v", err)
	}
}

// TestGrantSettlementGrace is the P0 regression test for expiry semantics:
// service ends before Expiry, the evidence is submitted after it, and an
// explicit SettlementGrace still allows the pre-expiry service to be settled.
func TestGrantSettlementGrace(t *testing.T) {
	auditorPub, auditor := newKey(t)
	path := filepath.Join(t.TempDir(), "state.json")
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
	expiry := time.Now().Add(2 * time.Second).Unix()
	g := makeGrantFor(t, req, clientPriv, 2048, 16, 1, expiry, req.Client)
	registerGrant(t, store, &req, g)
	report, hash := nodeReportFor(t, req, chainstore.DirectionForward, time.Now(), auditor)
	req.NodeReport = report
	req.AuditHash = hash
	req.Permissionless = true

	// Service is over; the settlement arrives after Expiry.
	for time.Now().Unix() <= expiry {
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrGrantExpired) {
		t.Fatalf("no-grace err=%v, want ErrGrantExpired", err)
	}

	withGrace, err := chainstore.OpenWithOptions(path, chainstore.Options{
		AuditorPub:      auditorPub,
		SettlementGrace: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	settlement, err := withGrace.Settle(req)
	if err != nil {
		t.Fatalf("grace settle: %v", err)
	}
	if settlement.Amount != req.Amount {
		t.Fatalf("amount=%d, want %d", settlement.Amount, req.Amount)
	}
}

// TestSettlementUsesGrantPrice is the P0 regression test for price locking:
// once the client signed a grant, a later node price change must not rewrite
// the amount the client agreed to.
func TestSettlementUsesGrantPrice(t *testing.T) {
	auditorPub, auditor := newKey(t)
	path := filepath.Join(t.TempDir(), "state.json")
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

	// The node later raises its price from 2 to 3. The grant keeps its signed
	// price of 2, and the state must still load.
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	nodes := raw["nodes"].(map[string]any)
	nodes[node].(map[string]any)["price"] = float64(3)
	b, err = json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	reopened, err := chainstore.OpenWithOptions(path, chainstore.Options{AuditorPub: auditorPub})
	if err != nil {
		t.Fatalf("reopen after node price change: %v", err)
	}

	// Paying the new node price is rejected; the locked grant price is used.
	req.Amount = 2048 * 3
	if _, err := reopened.Settle(req); !errors.Is(err, chainstore.ErrAmountMismatch) {
		t.Fatalf("node-price amount err=%v, want ErrAmountMismatch", err)
	}
	req.Amount = 2048 * 2
	settlement, err := reopened.Settle(req)
	if err != nil {
		t.Fatalf("grant-price settle: %v", err)
	}
	if settlement.Price != 2 || settlement.Amount != 4096 {
		t.Fatalf("settlement price=%d amount=%d, want 2/4096", settlement.Price, settlement.Amount)
	}
}

// TestV3StateUpgradesToV4 verifies the on-load migration: a version-3 state
// has no SessionOwners and no Settlement.Price, and the upgrade must rebuild
// both without losing the accepted settlement or grant usage.
func TestV3StateUpgradesToV4(t *testing.T) {
	auditorPub, auditor := newKey(t)
	path := filepath.Join(t.TempDir(), "state.json")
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

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	raw["version"] = float64(3)
	delete(raw, "session_owners")
	delete(raw, "grant_keys")
	for _, s := range raw["settlements"].([]any) {
		delete(s.(map[string]any), "price")
	}
	b, err = json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}

	upgraded, err := chainstore.OpenWithOptions(path, chainstore.Options{AuditorPub: auditorPub})
	if err != nil {
		t.Fatalf("upgrade v3 state: %v", err)
	}
	snap := upgraded.Snapshot()
	if snap.Version != chainstore.StateVersion {
		t.Fatalf("version=%d, want %d", snap.Version, chainstore.StateVersion)
	}
	if got := snap.SessionOwners[req.Session]; got != req.Client {
		t.Fatalf("session owner=%q, want %q", got, req.Client)
	}
	if len(snap.Settlements) != 1 || snap.Settlements[0].Price != 2 {
		t.Fatalf("settlements=%+v, want one with price 2", snap.Settlements)
	}
	if rec, ok := upgraded.GrantStatus(req.GrantHash); !ok || rec.UsedBytes != req.Bytes {
		t.Fatalf("grant usage lost after upgrade: %+v ok=%v", rec, ok)
	}
}

// TestSettlementStatusIncludesClientDimension verifies that the status query
// carries the same client dimension as the settlement idempotency key. A
// migrated state with the same session under two clients stays readable (and
// marked ambiguous), but an unqualified lookup cannot silently pick one.
func TestSettlementStatusIncludesClientDimension(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	grantHash := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	claimHash := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	state := chainstore.State{
		// Simulate a v4 legacy state containing pre-GrantRecord exit
		// settlements; normalize must infer the exit L2 link for both.
		Version: 4,
		Nodes: map[string]chainstore.Node{
			"n1": {Node: "n1", Price: 2, Stake: 500, Active: true},
		},
		Settlements: []chainstore.Settlement{
			{
				Session: "sess-shared", Client: "client-a", Node: "n1", Epoch: 1,
				Direction: chainstore.DirectionForward,
				Bytes:     100, Packets: 10, Amount: 200, Price: 2,
				GrantHash: grantHash, ClaimHash: claimHash,
			},
			{
				Session: "sess-shared", Client: "client-b", Node: "n1", Epoch: 1,
				Direction: chainstore.DirectionForward,
				Bytes:     100, Packets: 10, Amount: 200, Price: 2,
				GrantHash: grantHash, ClaimHash: claimHash,
			},
		},
	}
	b, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := chainstore.Open(path)
	if err != nil {
		t.Fatalf("open migrated state: %v", err)
	}
	if got, ok := store.Snapshot().SessionOwners["sess-shared"]; !ok || got != "" {
		t.Fatalf("session owner=%q ok=%v, want ambiguous marker", got, ok)
	}
	if _, err := store.SettlementStatus("sess-shared", "n1", 1, "FORWARD"); !errors.Is(err, chainstore.ErrInvalidRequest) {
		t.Fatalf("unqualified ambiguous lookup err=%v, want ErrInvalidRequest", err)
	}
	for _, client := range []string{"client-a", "client-b"} {
		st, err := store.SettlementStatusForClient(client, "sess-shared", "n1", 1, "FORWARD")
		if err != nil {
			t.Fatalf("lookup %s: %v", client, err)
		}
		if !st.Found || st.Settlement.Client != client {
			t.Fatalf("lookup %s returned found=%v client=%q", client, st.Found, st.Settlement.Client)
		}
	}
	missing, err := store.SettlementStatusForClient("client-c", "sess-shared", "n1", 1, "FORWARD")
	if err != nil || missing.Found {
		t.Fatalf("lookup client-c found=%v err=%v, want not found", missing.Found, err)
	}
}

// Legacy settlements must claim session ownership too, otherwise two clients
// could settle the same global session id on the legacy path.
func TestLegacySettlementClaimsSessionOwnership(t *testing.T) {
	store, auditorPriv := auditedStore(t, "")
	_, nodePriv := newKey(t)
	if _, err := store.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatal(err)
	}
	_, node2Priv := newKey(t)
	if _, err := store.Register(registerRequest(t, node2Priv, "exit-1", 500)); err != nil {
		t.Fatal(err)
	}
	_, clientPriv := newKey(t)
	first := settleRequest(clientPriv, "exit-0", 1)
	attachAudit(t, store, &first, clientPriv, auditorPriv)
	if _, err := store.Settle(first); err != nil {
		t.Fatalf("first legacy settle: %v", err)
	}
	if got := store.Snapshot().SessionOwners[first.Session]; got != first.Client {
		t.Fatalf("legacy session owner=%q, want %q", got, first.Client)
	}

	_, otherClientPriv := newKey(t)
	second := settleRequest(otherClientPriv, "exit-1", 1)
	second.Session = first.Session
	second.Client = "client-2"
	chainstore.SignSettle(&second, otherClientPriv)
	if _, err := store.Settle(second); !errors.Is(err, chainstore.ErrSessionOwned) {
		t.Fatalf("second client legacy settle err=%v, want ErrSessionOwned", err)
	}
}
