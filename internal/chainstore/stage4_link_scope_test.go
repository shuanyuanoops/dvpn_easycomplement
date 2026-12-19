package chainstore_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/chainstore"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/nodesettle"
	"dvpn-sim/internal/usage"
)

func makeGrantForLink(t *testing.T, req chainstore.SettleRequest, clientPriv ed25519.PrivateKey, linkID string, maxBytes, maxPackets int64, version uint64, expiry int64, nonce string) usage.Grant {
	t.Helper()
	receipt, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	g := usage.Grant{
		Version: usage.GrantSchemaVersion, GrantVersion: version,
		Session: req.Session, Client: req.Client, BudgetSubject: "budget", Node: req.Node,
		Link: linkID, Direction: req.Direction, Epoch: req.Epoch,
		MaxBytes: maxBytes, MaxPackets: maxPackets, Price: 2,
		Expiry: expiry, Nonce: nonce,
		ReceiptPub: receipt.Pub,
		Pub:        append([]byte(nil), clientPriv.Public().(ed25519.PublicKey)...),
	}
	usage.SignGrant(&g, clientPriv)
	return g
}

func nodeReportForLink(t *testing.T, req chainstore.SettleRequest, direction, linkID string, createdAt time.Time, auditor ed25519.PrivateKey) (*nodesettle.Report, string) {
	t.Helper()
	peer, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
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

func settleNodeReportLink(t *testing.T, store *chainstore.Store, req chainstore.SettleRequest, linkID string, auditor ed25519.PrivateKey, createdAt time.Time) chainstore.Settlement {
	t.Helper()
	report, hash := nodeReportForLink(t, req, req.Direction, linkID, createdAt, auditor)
	req.NodeReport = report
	req.AuditHash = hash
	req.Permissionless = true
	settlement, err := store.Settle(req)
	if err != nil {
		t.Fatalf("settle link %s: %v", linkID, err)
	}
	return settlement
}

func TestMultiLinkIndependentSettlementAndStatusLookup(t *testing.T) {
	store, auditor, node, clientPriv := nodeStore(t)
	base := nodeSettleRequest(t, node)
	link1 := linkmeter.LinkID(base.Session, 1)
	link2 := linkmeter.LinkID(base.Session, 2)

	req1 := base
	g1 := makeGrantForLink(t, req1, clientPriv, link1, req1.Bytes, req1.Packets, 1, time.Now().Add(time.Hour).Unix(), "nonce-link-1")
	registerGrant(t, store, &req1, g1)
	settled1 := settleNodeReportLink(t, store, req1, link1, auditor, time.Now())

	req2 := base
	g2 := makeGrantForLink(t, req2, clientPriv, link2, req2.Bytes, req2.Packets, 1, time.Now().Add(time.Hour).Unix(), "nonce-link-2")
	registerGrant(t, store, &req2, g2)
	settled2 := settleNodeReportLink(t, store, req2, link2, auditor, time.Now().Add(time.Second))

	if settled1.Link != link1 || settled2.Link != link2 {
		t.Fatalf("settlement links=%q/%q, want %q/%q", settled1.Link, settled2.Link, link1, link2)
	}
	st := store.Snapshot()
	if len(st.Settlements) != 2 || st.Paid != 2*base.Amount || st.Nodes[node].Earned != 2*base.Amount {
		t.Fatalf("state after two links: settlements=%d paid=%d earned=%d",
			len(st.Settlements), st.Paid, st.Nodes[node].Earned)
	}
	for _, tc := range []struct {
		hash string
		link string
	}{{req1.GrantHash, link1}, {req2.GrantHash, link2}} {
		rec, ok := store.GrantStatus(tc.hash)
		if !ok || rec.UsedBytes != req1.Bytes || rec.Link != tc.link {
			t.Fatalf("grant %s usage=%+v ok=%v, want link %s", tc.hash, rec, ok, tc.link)
		}
	}

	// Exact Link lookups work independently.
	for _, link := range []string{link1, link2} {
		got, err := store.SettlementStatusForScope(base.Client, base.Session, base.Node, base.Epoch, base.Direction, link)
		if err != nil {
			t.Fatalf("status for %s: %v", link, err)
		}
		if !got.Found || got.Settlement.Link != link {
			t.Fatalf("status for %s: found=%v settlement=%+v", link, got.Found, got.Settlement)
		}
	}
	missing, err := store.SettlementStatusForScope(base.Client, base.Session, base.Node, base.Epoch, base.Direction, linkmeter.LinkID(base.Session, 0))
	if err != nil || missing.Found {
		t.Fatalf("missing link status=%+v err=%v, want not found", missing, err)
	}
	// Old queries without Link are compatible only when unique; two Links for
	// the same client/node/direction must return a clear ambiguity error.
	if _, err := store.SettlementStatusForClient(base.Client, base.Session, base.Node, base.Epoch, base.Direction); !errors.Is(err, chainstore.ErrInvalidRequest) ||
		!strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("unqualified client lookup err=%v, want ambiguous ErrInvalidRequest", err)
	}
	if _, err := store.SettlementStatus(base.Session, base.Node, base.Epoch, base.Direction); !errors.Is(err, chainstore.ErrInvalidRequest) ||
		!strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("unqualified legacy lookup err=%v, want ambiguous ErrInvalidRequest", err)
	}

	// Same Link still duplicates, even with a fresh report/hash and after the
	// first settlement consumed the grant cap.
	req1.Permissionless = true
	report2, hash2 := nodeReportForLink(t, req1, req1.Direction, link1, time.Now().Add(2*time.Second), auditor)
	req1.NodeReport = report2
	req1.AuditHash = hash2
	if _, err := store.Settle(req1); !errors.Is(err, chainstore.ErrDuplicateEpoch) {
		t.Fatalf("same-link duplicate err=%v, want ErrDuplicateEpoch", err)
	}
	if got := store.Snapshot(); len(got.Settlements) != 2 || got.Paid != 2*base.Amount {
		t.Fatalf("duplicate mutated state: %+v", got)
	}
}

func TestNodeReportLinkMustMatchGrantLinkDerivedFromRecord(t *testing.T) {
	store, auditor, node, clientPriv := nodeStore(t)
	req := nodeSettleRequest(t, node)
	link := linkmeter.LinkID(req.Session, 1)
	g := makeGrantForLink(t, req, clientPriv, link, req.Bytes, req.Packets, 1, time.Now().Add(time.Hour).Unix(), "nonce-mismatch")
	registerGrant(t, store, &req, g)
	// Report is internally consistent for a different Link but does not match
	// the registered GrantRecord.Link.
	otherLink := linkmeter.LinkID(req.Session, 2)
	report, hash := nodeReportForLink(t, req, chainstore.DirectionForward, otherLink, time.Now(), auditor)
	req.NodeReport = report
	req.AuditHash = hash
	req.Permissionless = true
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrGrantMismatch) {
		t.Fatalf("report/grant link mismatch err=%v, want ErrGrantMismatch", err)
	}
	if got := store.Snapshot(); len(got.Settlements) != 0 {
		t.Fatal("mismatched report link created settlement")
	}
}

func TestLegacySettlementRecordsExitL2Link(t *testing.T) {
	store, auditorPriv := auditedStore(t, "")
	_, nodePriv := newKey(t)
	if _, err := store.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatal(err)
	}
	_, clientPriv := newKey(t)
	req := settleRequest(clientPriv, "exit-0", 1)
	attachAudit(t, store, &req, clientPriv, auditorPriv)
	settled, err := store.Settle(req)
	if err != nil {
		t.Fatalf("legacy settle: %v", err)
	}
	want := linkmeter.LinkID(req.Session, 2)
	if settled.Link != want {
		t.Fatalf("legacy settlement link=%q, want %q", settled.Link, want)
	}
	status, err := store.SettlementStatusForScope(req.Client, req.Session, req.Node, req.Epoch, req.Direction, want)
	if err != nil || !status.Found || status.Settlement.Link != want {
		t.Fatalf("legacy status=%+v err=%v", status, err)
	}
}

func writeState(t *testing.T, path string, st chainstore.State) {
	t.Helper()
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestV4ToV5MigrationFillsLinkFromRegisteredGrant(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	auditorPub, auditor := newKey(t)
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
	link := linkmeter.LinkID(req.Session, 1)
	g := makeGrantForLink(t, req, clientPriv, link, req.Bytes, req.Packets, 1, time.Now().Add(time.Hour).Unix(), "nonce-migrate")
	registerGrant(t, store, &req, g)
	settled := settleNodeReportLink(t, store, req, link, auditor, time.Now())
	if settled.Link != link {
		t.Fatalf("new settlement link=%q, want %q", settled.Link, link)
	}

	// Simulate a v4 state file: version 4 and no Settlement.Link field.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["version"] = float64(4)
	for _, item := range doc["settlements"].([]any) {
		delete(item.(map[string]any), "link")
	}
	raw, err = json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	migrated, err := chainstore.OpenWithOptions(path, chainstore.Options{AuditorPub: auditorPub})
	if err != nil {
		t.Fatalf("open v4 state: %v", err)
	}
	snap := migrated.Snapshot()
	if snap.Version != chainstore.StateVersion || len(snap.Settlements) != 1 ||
		snap.Settlements[0].Link != link {
		t.Fatalf("migrated state=%+v, want version %d link %q", snap, chainstore.StateVersion, link)
	}

	// Persist migrated v5 state and reload: migration is deterministic and
	// repeatable (Link already present, GrantRecord still matches).
	writeState(t, path, snap)
	reloaded, err := chainstore.OpenWithOptions(path, chainstore.Options{AuditorPub: auditorPub})
	if err != nil {
		t.Fatalf("reload migrated v5 state: %v", err)
	}
	got := reloaded.Snapshot()
	if got.Version != chainstore.StateVersion || len(got.Settlements) != 1 ||
		got.Settlements[0].Link != link || got.Paid != snap.Paid {
		t.Fatalf("reloaded state=%+v", got)
	}
}

func TestV4ToV5MigrationLegacyExitFallbackAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	session := "legacy-session"
	node := "exit-legacy"
	bytes := int64(100)
	packets := int64(10)
	price := int64(2)
	amount := bytes * price
	validHash := strings.Repeat("a", 64)
	otherHash := strings.Repeat("b", 64)

	legacyForward := chainstore.Settlement{
		Session: session, Client: "client-legacy", Node: node, Epoch: 1,
		Direction: chainstore.DirectionForward,
		Bytes:     bytes, Packets: packets, Amount: amount,
		GrantHash: validHash, ClaimHash: otherHash,
	}
	legacyReverse := chainstore.Settlement{
		Session: session, Client: "client-legacy", Node: node, Epoch: 1,
		Direction: chainstore.DirectionReverse,
		Bytes:     bytes, Packets: packets, Amount: amount,
		GrantHash: validHash, ClaimHash: otherHash,
	}

	// Legacy v4 records with pre-GrantRecord schema markers infer exit L2.
	legacyState := chainstore.State{
		Version: 4,
		Nodes: map[string]chainstore.Node{
			node: {Node: node, Price: price, Stake: 500, Active: true},
		},
		Settlements: []chainstore.Settlement{legacyForward, legacyReverse},
	}
	path := filepath.Join(dir, "legacy-v4.json")
	writeState(t, path, legacyState)
	store, err := chainstore.Open(path)
	if err != nil {
		t.Fatalf("open legacy v4 state: %v", err)
	}
	snap := store.Snapshot()
	if snap.Version != chainstore.StateVersion || len(snap.Settlements) != 2 {
		t.Fatalf("legacy migrated state=%+v", snap)
	}
	wantForward := linkmeter.LinkID(session, 2)
	wantReverse := linkmeter.ReverseLinkID(session, 2)
	if snap.Settlements[0].Link != wantForward || snap.Settlements[1].Link != wantReverse {
		t.Fatalf("legacy inferred links=%q/%q, want %q/%q",
			snap.Settlements[0].Link, snap.Settlements[1].Link, wantForward, wantReverse)
	}
	// Re-save migrated v5 and reload: the legacy L2 link validation is
	// repeatable without a GrantRecord.
	writeState(t, path, snap)
	reloaded, err := chainstore.Open(path)
	if err != nil {
		t.Fatalf("reload migrated legacy v5: %v", err)
	}
	rs := reloaded.Snapshot()
	if len(rs.Settlements) != 2 || rs.Settlements[0].Link != wantForward || rs.Settlements[1].Link != wantReverse {
		t.Fatalf("reloaded legacy links=%+v", rs.Settlements)
	}

	// Fail-closed cases: no guessing.
	badCases := []struct {
		name  string
		state chainstore.State
	}{
		{
			name: "v4 non-legacy record missing grant",
			state: chainstore.State{
				Version: 4,
				Nodes:   map[string]chainstore.Node{node: {Node: node, Price: price, Stake: 500, Active: true}},
				Settlements: []chainstore.Settlement{func() chainstore.Settlement {
					s := legacyForward
					s.ClientPub = strings.Repeat("d", 64)
					return s
				}()},
			},
		},
		{
			name: "v4 permissionless missing grant",
			state: chainstore.State{
				Version: 4,
				Nodes:   map[string]chainstore.Node{node: {Node: node, Price: price, Stake: 500, Active: true}},
				Settlements: []chainstore.Settlement{func() chainstore.Settlement {
					s := legacyForward
					s.Permissionless = true
					return s
				}()},
			},
		},
		{
			name: "v5 record missing link and grant",
			state: chainstore.State{
				Version:     5,
				Nodes:       map[string]chainstore.Node{node: {Node: node, Price: price, Stake: 500, Active: true}},
				Settlements: []chainstore.Settlement{legacyForward},
			},
		},
		{
			name: "legacy link mismatch",
			state: chainstore.State{
				Version: 4,
				Nodes:   map[string]chainstore.Node{node: {Node: node, Price: price, Stake: 500, Active: true}},
				Settlements: []chainstore.Settlement{func() chainstore.Settlement {
					s := legacyForward
					s.Link = linkmeter.LinkID(session, 1)
					return s
				}()},
			},
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-")+".json")
			writeState(t, p, tc.state)
			if _, err := chainstore.Open(p); err == nil {
				t.Fatal("invalid state loaded; want fail-closed error")
			}
		})
	}
}

func TestV4ToV5MigrationRejectsLinkMismatchWithGrant(t *testing.T) {
	dir := t.TempDir()
	session := "mismatch-session"
	node := "node-1"
	expiry := time.Now().Add(time.Hour).Unix()
	// Build a valid GrantRecord whose ClientPub/ReceiptPub are 32-byte values.
	clientKey, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	receiptKey, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	grantLink := linkmeter.LinkID(session, 1)
	grantHash := strings.Repeat("a", 64)
	claimHash := strings.Repeat("b", 64)
	state := chainstore.State{
		Version: 4,
		Nodes: map[string]chainstore.Node{
			node: {Node: node, Price: 2, Stake: 500, Active: true},
		},
		Grants: map[string]chainstore.GrantRecord{
			grantHash: {
				GrantHash: grantHash, GrantVersion: 1,
				Session: session, Client: "client-1", ClientPub: clientKey.Pub,
				BudgetSubject: "budget", Node: node, Link: grantLink,
				Direction: usage.DirectionForward, Epoch: 1,
				MaxBytes: 100, MaxPackets: 10, Price: 2, Expiry: expiry,
				Nonce: "nonce", ReceiptPub: receiptKey.Pub,
			},
		},
		Settlements: []chainstore.Settlement{{
			Session: session, Client: "client-1", Node: node, Epoch: 1,
			Direction: chainstore.DirectionForward,
			Link:      linkmeter.LinkID(session, 2), // wrong vs GrantRecord.Link
			Bytes:     100, Packets: 10, Amount: 200,
			GrantHash: grantHash, ClaimHash: claimHash,
			ClientPub: hex.EncodeToString(clientKey.Pub), BudgetSubject: "budget", GrantVersion: 1,
		}},
	}
	path := filepath.Join(dir, "mismatch.json")
	writeState(t, path, state)
	if _, err := chainstore.Open(path); err == nil {
		t.Fatal("state with settlement link mismatch loaded")
	}
}
