package chainstore_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/chainstore"
	"dvpn-sim/internal/linkmeter"
)

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return pub, priv
}

func registerRequest(t *testing.T, priv ed25519.PrivateKey, node string, stake int64) chainstore.RegisterRequest {
	t.Helper()
	req := chainstore.RegisterRequest{
		Node:     node,
		Endpoint: "127.0.0.1:17001",
		Region:   "test-region",
		Price:    2,
		Stake:    stake,
	}
	chainstore.SignRegister(&req, priv)
	return req
}

func settleRequest(clientPriv ed25519.PrivateKey, node string, epoch int64) chainstore.SettleRequest {
	req := chainstore.SettleRequest{
		Session:   "session-" + node,
		Client:    "client-1",
		Node:      node,
		Epoch:     epoch,
		Bytes:     2048,
		Packets:   16,
		Amount:    4096,
		GrantHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		ClaimHash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
	}
	chainstore.SignSettle(&req, clientPriv)
	return req
}

// auditReport builds a validly signed auditor report with three continuous
// links and the requested totals. It is a report constructor, not a ledger
// verifier: the chain tests exercise the chain's audit gate, while
// internal/linkmeter tests cover real ledger verification.
func auditReport(t *testing.T, session string, auditor ed25519.PrivateKey, bytes, packets int64) (*linkmeter.AuditReport, string) {
	t.Helper()
	var keys [4]linkmeter.Key
	for i := range keys {
		key, err := linkmeter.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = key
	}
	links := make([]linkmeter.AuditLink, 3)
	for i := 0; i < 3; i++ {
		links[i] = linkmeter.AuditLink{
			Position:    i,
			LinkID:      linkmeter.LinkID(session, i),
			Status:      linkmeter.AuditPass,
			Count:       int(packets),
			FirstSeq:    1,
			LastSeq:     uint64(packets),
			Bytes:       bytes,
			Packets:     packets,
			SenderPub:   keys[i].Pub,
			ReceiverPub: keys[i+1].Pub,
		}
	}
	report := &linkmeter.AuditReport{
		Version:   linkmeter.AuditVersion,
		Session:   session,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Status:    linkmeter.AuditPass,
		Links:     links,
		Totals: linkmeter.AuditTotals{
			Bytes: bytes, Packets: packets, Count: packets, Match: true,
		},
	}
	if err := report.Sign(auditor); err != nil {
		t.Fatalf("sign audit report: %v", err)
	}
	hash, err := report.Hash()
	if err != nil {
		t.Fatalf("hash audit report: %v", err)
	}
	if err := report.CheckConsistency(); err != nil {
		t.Fatalf("test audit report is inconsistent: %v", err)
	}
	return report, hash
}

func TestRegisterValid(t *testing.T) {
	store, err := chainstore.Open("")
	if err != nil {
		t.Fatal(err)
	}
	_, priv := newKey(t)
	req := registerRequest(t, priv, "exit-0", 500)

	node, err := store.Register(req)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if node.Node != "exit-0" || node.Endpoint != req.Endpoint || node.Region != req.Region {
		t.Fatalf("unexpected node: %+v", node)
	}
	if node.Stake != 500 || node.Price != 2 || !node.Active || node.Earned != 0 {
		t.Fatalf("unexpected node fields: %+v", node)
	}

	state := store.Snapshot()
	if len(state.Nodes) != 1 || state.Nodes["exit-0"].Node != "exit-0" {
		t.Fatalf("node missing from state: %+v", state.Nodes)
	}
	if state.Treasury != 500 || state.Paid != 0 || len(state.Settlements) != 0 {
		t.Fatalf("unexpected totals: treasury=%d paid=%d settlements=%d",
			state.Treasury, state.Paid, len(state.Settlements))
	}
	b, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"settlements":[]`) {
		t.Fatalf("empty settlements should encode as [], got: %s", b)
	}
}

func TestRegisterDuplicate(t *testing.T) {
	store, err := chainstore.Open("")
	if err != nil {
		t.Fatal(err)
	}
	_, priv := newKey(t)
	if _, err := store.Register(registerRequest(t, priv, "exit-0", 500)); err != nil {
		t.Fatalf("first register: %v", err)
	}

	_, other := newKey(t)
	_, err = store.Register(registerRequest(t, other, "exit-0", 900))
	if !errors.Is(err, chainstore.ErrDuplicateNode) {
		t.Fatalf("duplicate register error = %v, want ErrDuplicateNode", err)
	}
	if state := store.Snapshot(); len(state.Nodes) != 1 || state.Treasury != 500 {
		t.Fatalf("duplicate changed state: %+v", state)
	}
}

func TestRegisterBadSignature(t *testing.T) {
	store, err := chainstore.Open("")
	if err != nil {
		t.Fatal(err)
	}
	_, priv := newKey(t)
	req := registerRequest(t, priv, "exit-0", 500)
	req.Sig[0] ^= 0xff

	if _, err := store.Register(req); !errors.Is(err, chainstore.ErrBadSignature) {
		t.Fatalf("bad signature error = %v, want ErrBadSignature", err)
	}
	if state := store.Snapshot(); len(state.Nodes) != 0 {
		t.Fatalf("bad signature registered a node: %+v", state.Nodes)
	}
}

func TestRegisterStakeTooLow(t *testing.T) {
	store, err := chainstore.Open("")
	if err != nil {
		t.Fatal(err)
	}
	_, priv := newKey(t)
	req := registerRequest(t, priv, "exit-0", chainstore.MinStake-1)

	if _, err := store.Register(req); !errors.Is(err, chainstore.ErrLowStake) {
		t.Fatalf("low stake error = %v, want ErrLowStake", err)
	}
}

func TestSettleValid(t *testing.T) {
	store, err := chainstore.Open("")
	if err != nil {
		t.Fatal(err)
	}
	_, nodePriv := newKey(t)
	if _, err := store.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatalf("register: %v", err)
	}

	_, clientPriv := newKey(t)
	req := settleRequest(clientPriv, "exit-0", 1)
	settlement, err := store.Settle(req)
	if err != nil {
		t.Fatalf("settle: %v", err)
	}
	if settlement.Session != req.Session || settlement.Client != req.Client ||
		settlement.Node != req.Node || settlement.Epoch != req.Epoch ||
		settlement.Bytes != req.Bytes || settlement.Packets != req.Packets ||
		settlement.Amount != req.Amount || settlement.GrantHash != req.GrantHash ||
		settlement.ClaimHash != req.ClaimHash {
		t.Fatalf("unexpected settlement: %+v", settlement)
	}

	state := store.Snapshot()
	if len(state.Settlements) != 1 {
		t.Fatalf("settlements = %d, want 1", len(state.Settlements))
	}
	if state.Nodes["exit-0"].Earned != 4096 {
		t.Fatalf("node earned = %d, want 4096", state.Nodes["exit-0"].Earned)
	}
	if state.Paid != 4096 {
		t.Fatalf("paid = %d, want 4096", state.Paid)
	}
	if state.Treasury != 500 {
		t.Fatalf("treasury = %d, want 500", state.Treasury)
	}
}

func TestSettleDuplicateEpoch(t *testing.T) {
	store, err := chainstore.Open("")
	if err != nil {
		t.Fatal(err)
	}
	_, nodePriv := newKey(t)
	if _, err := store.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatalf("register: %v", err)
	}
	_, clientPriv := newKey(t)
	if _, err := store.Settle(settleRequest(clientPriv, "exit-0", 7)); err != nil {
		t.Fatalf("first settle: %v", err)
	}

	again := settleRequest(clientPriv, "exit-0", 7)
	again.Session = "another-session"
	chainstore.SignSettle(&again, clientPriv)
	if _, err := store.Settle(again); !errors.Is(err, chainstore.ErrDuplicateEpoch) {
		t.Fatalf("duplicate epoch error = %v, want ErrDuplicateEpoch", err)
	}

	state := store.Snapshot()
	if len(state.Settlements) != 1 || state.Nodes["exit-0"].Earned != 4096 || state.Paid != 4096 {
		t.Fatalf("duplicate epoch changed state: %+v", state)
	}
}

func TestSettleUnknownNode(t *testing.T) {
	store, err := chainstore.Open("")
	if err != nil {
		t.Fatal(err)
	}
	_, clientPriv := newKey(t)
	if _, err := store.Settle(settleRequest(clientPriv, "ghost", 1)); !errors.Is(err, chainstore.ErrUnknownNode) {
		t.Fatalf("unknown node error = %v, want ErrUnknownNode", err)
	}
}

func TestSettleBadClientSignature(t *testing.T) {
	store, err := chainstore.Open("")
	if err != nil {
		t.Fatal(err)
	}
	_, nodePriv := newKey(t)
	if _, err := store.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatalf("register: %v", err)
	}
	_, clientPriv := newKey(t)
	req := settleRequest(clientPriv, "exit-0", 1)
	req.Amount++
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrBadSignature) {
		t.Fatalf("bad client signature error = %v, want ErrBadSignature", err)
	}
	if state := store.Snapshot(); len(state.Settlements) != 0 || state.Paid != 0 {
		t.Fatalf("bad signature changed state: %+v", state)
	}
}

func TestSettleRequiresValidAuditReport(t *testing.T) {
	auditorPub, auditorPriv := newKey(t)
	store, err := chainstore.OpenWithOptions("", chainstore.Options{AuditorPub: auditorPub})
	if err != nil {
		t.Fatal(err)
	}
	_, nodePriv := newKey(t)
	if _, err := store.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatal(err)
	}
	_, clientPriv := newKey(t)
	session := "session-exit-0"

	// No report at all: rejected because the store has a provisioned auditor.
	missing := settleRequest(clientPriv, "exit-0", 1)
	if _, err := store.Settle(missing); !errors.Is(err, chainstore.ErrAuditRequired) {
		t.Fatalf("missing audit error = %v, want ErrAuditRequired", err)
	}

	// Report signed by a different key must not pass the pinned auditor.
	_, otherPriv := newKey(t)
	wrongSigner, wrongHash := auditReport(t, session, otherPriv, 2048, 16)
	req := settleRequest(clientPriv, "exit-0", 1)
	req.Audit, req.AuditHash = wrongSigner, wrongHash
	chainstore.SignSettle(&req, clientPriv)
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrBadAudit) {
		t.Fatalf("wrong signer error = %v, want ErrBadAudit", err)
	}

	// Right auditor, wrong session.
	wrongSession, wrongSessionHash := auditReport(t, "another-session", auditorPriv, 2048, 16)
	req = settleRequest(clientPriv, "exit-0", 1)
	req.Audit, req.AuditHash = wrongSession, wrongSessionHash
	chainstore.SignSettle(&req, clientPriv)
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrAuditMismatch) {
		t.Fatalf("wrong session error = %v, want ErrAuditMismatch", err)
	}

	// Right auditor and session, but its totals do not match the settlement.
	wrongTotals, wrongTotalsHash := auditReport(t, session, auditorPriv, 2047, 16)
	req = settleRequest(clientPriv, "exit-0", 1)
	req.Audit, req.AuditHash = wrongTotals, wrongTotalsHash
	chainstore.SignSettle(&req, clientPriv)
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrAuditMismatch) {
		t.Fatalf("totals mismatch error = %v, want ErrAuditMismatch", err)
	}

	// A valid report with the wrong hash reference is rejected.
	good, goodHash := auditReport(t, session, auditorPriv, 2048, 16)
	req = settleRequest(clientPriv, "exit-0", 1)
	req.Audit = good
	req.AuditHash = strings.Repeat("a", 64)
	chainstore.SignSettle(&req, clientPriv)
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrAuditMismatch) {
		t.Fatalf("wrong audit hash error = %v, want ErrAuditMismatch", err)
	}

	// audit_hash is part of the client-signed message; changing it after
	// signing invalidates the client signature before the audit check runs.
	req = settleRequest(clientPriv, "exit-0", 1)
	req.Audit, req.AuditHash = good, goodHash
	chainstore.SignSettle(&req, clientPriv)
	req.AuditHash = strings.Repeat("b", 64)
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrBadSignature) {
		t.Fatalf("tampered audit hash error = %v, want ErrBadSignature", err)
	}

	// A signed FAIL report is authentic but must never settle.
	failed := *good
	failed.Status = linkmeter.AuditFail
	if err := failed.Sign(auditorPriv); err != nil {
		t.Fatal(err)
	}
	failedHash, err := failed.Hash()
	if err != nil {
		t.Fatal(err)
	}
	req = settleRequest(clientPriv, "exit-0", 1)
	req.Audit, req.AuditHash = &failed, failedHash
	chainstore.SignSettle(&req, clientPriv)
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrBadAudit) {
		t.Fatalf("FAIL report error = %v, want ErrBadAudit", err)
	}

	// A signed but internally inconsistent report fails content checks.
	badContent := *good
	badContent.Links = append([]linkmeter.AuditLink(nil), good.Links...)
	badContent.Totals.Count++
	if err := badContent.Sign(auditorPriv); err != nil {
		t.Fatal(err)
	}
	badContentHash, err := badContent.Hash()
	if err != nil {
		t.Fatal(err)
	}
	req = settleRequest(clientPriv, "exit-0", 1)
	req.Audit, req.AuditHash = &badContent, badContentHash
	chainstore.SignSettle(&req, clientPriv)
	if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrBadAudit) {
		t.Fatalf("inconsistent report error = %v, want ErrBadAudit", err)
	}

	// Nothing above mutated the ledger.
	if state := store.Snapshot(); len(state.Settlements) != 0 || state.Paid != 0 {
		t.Fatalf("rejected settlements changed state: %+v", state)
	}

	// A valid report with matching session, totals and hash is accepted.
	req = settleRequest(clientPriv, "exit-0", 1)
	req.Audit, req.AuditHash = good, goodHash
	chainstore.SignSettle(&req, clientPriv)
	settlement, err := store.Settle(req)
	if err != nil {
		t.Fatalf("settle with valid audit: %v", err)
	}
	if settlement.AuditHash != goodHash {
		t.Fatalf("settlement audit hash = %q, want %q", settlement.AuditHash, goodHash)
	}
	state := store.Snapshot()
	if len(state.Settlements) != 1 || state.Settlements[0].AuditHash != goodHash ||
		state.Paid != 4096 || state.Nodes["exit-0"].Earned != 4096 {
		t.Fatalf("unexpected state after audited settle: %+v", state)
	}
}

func TestAuditGatedSettlementPersistsOnlyHash(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	auditorPub, auditorPriv := newKey(t)
	opts := chainstore.Options{AuditorPub: auditorPub}
	store, err := chainstore.OpenWithOptions(path, opts)
	if err != nil {
		t.Fatal(err)
	}
	_, nodePriv := newKey(t)
	if _, err := store.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatal(err)
	}
	_, clientPriv := newKey(t)
	report, hash := auditReport(t, "session-exit-0", auditorPriv, 2048, 16)
	req := settleRequest(clientPriv, "exit-0", 1)
	req.Audit, req.AuditHash = report, hash
	chainstore.SignSettle(&req, clientPriv)
	if _, err := store.Settle(req); err != nil {
		t.Fatalf("settle: %v", err)
	}

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	stateJSON := string(b)
	if !strings.Contains(stateJSON, hash) {
		t.Fatalf("state does not contain audit hash %s: %s", hash, stateJSON)
	}
	for _, forbidden := range []string{"auditor_sig", "sender_pub", "receiver_pub", `"audit":`} {
		if strings.Contains(stateJSON, forbidden) {
			t.Fatalf("state persisted raw audit/report data %q: %s", forbidden, stateJSON)
		}
	}
	var reloadedState chainstore.State
	if err := json.Unmarshal(b, &reloadedState); err != nil {
		t.Fatal(err)
	}
	if reloadedState.Settlements[0].AuditHash != hash {
		t.Fatalf("reloaded audit hash = %q, want %q", reloadedState.Settlements[0].AuditHash, hash)
	}

	// A reloaded store keeps the audit policy; a new epoch without a report is
	// still rejected.
	reloaded, err := chainstore.OpenWithOptions(path, opts)
	if err != nil {
		t.Fatal(err)
	}
	noAudit := settleRequest(clientPriv, "exit-0", 2)
	if _, err := reloaded.Settle(noAudit); !errors.Is(err, chainstore.ErrAuditRequired) {
		t.Fatalf("reloaded store accepted missing audit: %v", err)
	}
}

func TestSettleWithoutAuditStillWorksWhenNotConfigured(t *testing.T) {
	store, err := chainstore.Open("")
	if err != nil {
		t.Fatal(err)
	}
	_, nodePriv := newKey(t)
	if _, err := store.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatal(err)
	}
	_, clientPriv := newKey(t)
	settlement, err := store.Settle(settleRequest(clientPriv, "exit-0", 1))
	if err != nil {
		t.Fatalf("historic settle without audit: %v", err)
	}
	if settlement.AuditHash != "" {
		t.Fatalf("unexpected audit hash without audit: %q", settlement.AuditHash)
	}
}

func TestSettleNegativeValues(t *testing.T) {
	store, err := chainstore.Open("")
	if err != nil {
		t.Fatal(err)
	}
	_, nodePriv := newKey(t)
	if _, err := store.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatalf("register: %v", err)
	}
	_, clientPriv := newKey(t)
	for _, mutate := range []func(*chainstore.SettleRequest){
		func(r *chainstore.SettleRequest) { r.Bytes = -1 },
		func(r *chainstore.SettleRequest) { r.Packets = -1 },
		func(r *chainstore.SettleRequest) { r.Amount = -1 },
		func(r *chainstore.SettleRequest) { r.Epoch = -1 },
	} {
		req := settleRequest(clientPriv, "exit-0", 1)
		mutate(&req)
		chainstore.SignSettle(&req, clientPriv)
		if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrNegativeValue) {
			t.Fatalf("negative value error = %v, want ErrNegativeValue", err)
		}
	}
}

func TestSettleInactiveOrZeroStakeNode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state := chainstore.State{
		Version: chainstore.StateVersion,
		Nodes: map[string]chainstore.Node{
			"inactive": {Node: "inactive", Stake: 500, Active: false},
			"zero":     {Node: "zero", Stake: 0, Active: true},
		},
		Settlements: []chainstore.Settlement{},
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
		t.Fatalf("open: %v", err)
	}

	_, clientPriv := newKey(t)
	for _, node := range []string{"inactive", "zero"} {
		req := settleRequest(clientPriv, node, 1)
		if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrInactiveNode) {
			t.Fatalf("%s settlement error = %v, want ErrInactiveNode", node, err)
		}
	}
}

func TestPersistenceReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")

	store, err := chainstore.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	_, nodePriv := newKey(t)
	if _, err := store.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatalf("register: %v", err)
	}
	_, clientPriv := newKey(t)
	if _, err := store.Settle(settleRequest(clientPriv, "exit-0", 1)); err != nil {
		t.Fatalf("settle: %v", err)
	}
	before := store.Snapshot()

	// A restart is just reopening the same file in a fresh Store.
	reloaded, err := chainstore.Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	after := reloaded.Snapshot()

	if after.Version != before.Version ||
		after.Paid != before.Paid || after.Treasury != before.Treasury ||
		len(after.Nodes) != len(before.Nodes) ||
		len(after.Settlements) != len(before.Settlements) {
		t.Fatalf("reloaded state differs:\nbefore=%+v\nafter=%+v", before, after)
	}
	if !reflect.DeepEqual(after.Nodes["exit-0"], before.Nodes["exit-0"]) {
		t.Fatalf("reloaded node differs: before=%+v after=%+v",
			before.Nodes["exit-0"], after.Nodes["exit-0"])
	}
	if after.Settlements[0] != before.Settlements[0] {
		t.Fatalf("reloaded settlement differs: before=%+v after=%+v",
			before.Settlements[0], after.Settlements[0])
	}
	if after.Paid != 4096 || after.Treasury != 500 || after.Nodes["exit-0"].Earned != 4096 {
		t.Fatalf("unexpected reloaded totals: %+v", after)
	}

	// The reloaded store must still accept new writes.
	if _, err := reloaded.Settle(settleRequest(clientPriv, "exit-0", 2)); err != nil {
		t.Fatalf("settle after reload: %v", err)
	}

	// Atomic rename must not leave temporary files behind.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tmp") {
			t.Fatalf("temporary state file left behind: %s", entry.Name())
		}
	}
}

// Ensure the public state JSON cannot contain request signatures or raw
// grant/claim bodies; only the documented aggregate fields may appear.
func TestSnapshotHasNoRawGrantOrSignatures(t *testing.T) {
	store, err := chainstore.Open("")
	if err != nil {
		t.Fatal(err)
	}
	_, nodePriv := newKey(t)
	if _, err := store.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatalf("register: %v", err)
	}
	_, clientPriv := newKey(t)
	if _, err := store.Settle(settleRequest(clientPriv, "exit-0", 1)); err != nil {
		t.Fatalf("settle: %v", err)
	}
	b, err := json.Marshal(store.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"sig", "payload", "grant", "claim"} {
		if _, ok := decoded[forbidden]; ok {
			t.Fatalf("state exposes forbidden top-level field %q: %s", forbidden, b)
		}
	}
	if _, ok := decoded["settlements"]; !ok {
		t.Fatalf("state missing settlements: %s", b)
	}
}
