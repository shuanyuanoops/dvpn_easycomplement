package chainstore_test

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dvpn-sim/internal/chainstore"
)

const auditSummaryHash = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

// signedSummarySettle builds a fully valid audited settlement request whose
// optional, client-signed audit summary hash is set before signing.
func signedSummarySettle(t *testing.T, store *chainstore.Store, clientPriv, auditorPriv ed25519.PrivateKey, node string, epoch int64, summary string) chainstore.SettleRequest {
	t.Helper()
	req := settleRequest(clientPriv, node, epoch)
	prepareLegacyGrant(t, store, &req, clientPriv)
	report, hash := reportForRequest(t, req, auditorPriv)
	req.Audit, req.AuditHash = report, hash
	req.AuditSummaryHash = summary
	chainstore.SignSettle(&req, clientPriv)
	return req
}

// reverseSummarySettle builds a reverse settlement with a client-signed
// authorization and a reverse-aware report, again signing after all optional
// fields (including the audit summary hash) are set.
func reverseSummarySettle(t *testing.T, store *chainstore.Store, clientPriv, auditorPriv ed25519.PrivateKey, node string, epoch int64, summary string) chainstore.SettleRequest {
	t.Helper()
	req := settleRequest(clientPriv, node, epoch)
	req.Direction = chainstore.DirectionReverse
	req.AuditSummaryHash = summary
	req.ReverseGrant = &chainstore.ReverseGrant{
		Session: req.Session, Client: req.Client, Node: req.Node, Epoch: req.Epoch,
		Bytes: 4096, Packets: 32,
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

func TestAuditSummaryHashPersistsAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	pub, auditorPriv := newKey(t)
	opts := chainstore.Options{AuditorPub: pub}
	store, err := chainstore.OpenWithOptions(path, opts)
	if err != nil {
		t.Fatal(err)
	}
	_, nodePriv := newKey(t)
	if _, err := store.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatal(err)
	}
	_, clientPriv := newKey(t)

	req := signedSummarySettle(t, store, clientPriv, auditorPriv, "exit-0", 1, auditSummaryHash)
	settled, err := store.Settle(req)
	if err != nil {
		t.Fatalf("settle with audit summary: %v", err)
	}
	if settled.AuditSummaryHash != auditSummaryHash {
		t.Fatalf("returned audit summary hash=%q, want %q", settled.AuditSummaryHash, auditSummaryHash)
	}
	if settled.AuditHash != req.AuditHash {
		t.Fatalf("audit hash changed: got %q want %q", settled.AuditHash, req.AuditHash)
	}
	if settled.Amount != 4096 || store.Snapshot().Paid != 4096 {
		t.Fatalf("settlement amount/paid changed: settlement=%d paid=%d",
			settled.Amount, store.Snapshot().Paid)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	stateJSON := string(raw)
	if !strings.Contains(stateJSON, `"audit_summary_hash"`) ||
		!strings.Contains(stateJSON, auditSummaryHash) {
		t.Fatalf("persisted state missing audit summary hash: %s", stateJSON)
	}
	// Only the hash may be stored: no raw summary document or evidence field.
	for _, forbidden := range []string{`"audit_summary":`, "raw_evidence", "summary_document"} {
		if strings.Contains(stateJSON, forbidden) {
			t.Fatalf("persisted state exposes raw audit summary data %q: %s", forbidden, stateJSON)
		}
	}

	reloaded, err := chainstore.OpenWithOptions(path, opts)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	state := reloaded.Snapshot()
	if len(state.Settlements) != 1 {
		t.Fatalf("reloaded settlements=%d, want 1", len(state.Settlements))
	}
	if state.Settlements[0].AuditSummaryHash != auditSummaryHash {
		t.Fatalf("reloaded audit summary hash=%q, want %q",
			state.Settlements[0].AuditSummaryHash, auditSummaryHash)
	}
	if state.Paid != 4096 || state.Nodes["exit-0"].Earned != 4096 {
		t.Fatalf("reloaded totals changed: paid=%d earned=%d",
			state.Paid, state.Nodes["exit-0"].Earned)
	}

	status, err := reloaded.SettlementStatus(req.Session, req.Node, req.Epoch, chainstore.DirectionForward)
	if err != nil {
		t.Fatal(err)
	}
	if !status.Found || status.Settlement.AuditSummaryHash != auditSummaryHash {
		t.Fatalf("status after restart=%+v", status)
	}
}

func TestAuditSummaryHashIsOptional(t *testing.T) {
	store, auditorPriv := auditedStore(t, "")
	_, nodePriv := newKey(t)
	if _, err := store.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatal(err)
	}
	_, clientPriv := newKey(t)
	req := settleRequest(clientPriv, "exit-0", 1)
	prepareLegacyGrant(t, store, &req, clientPriv)
	report, hash := reportForRequest(t, req, auditorPriv)
	req.Audit, req.AuditHash = report, hash
	chainstore.SignSettle(&req, clientPriv)
	settled, err := store.Settle(req)
	if err != nil {
		t.Fatalf("settle without audit summary: %v", err)
	}
	if settled.AuditSummaryHash != "" {
		t.Fatalf("unset audit summary hash persisted as %q", settled.AuditSummaryHash)
	}
}

func TestSettleRejectsMalformedAuditSummaryHash(t *testing.T) {
	store, auditorPriv := auditedStore(t, "")
	_, nodePriv := newKey(t)
	if _, err := store.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatal(err)
	}
	_, clientPriv := newKey(t)

	bad := map[string]string{
		"uppercase":   strings.ToUpper(auditSummaryHash),
		"short":       auditSummaryHash[:62],
		"long":        auditSummaryHash + "cc",
		"non-hex":     "zz" + auditSummaryHash[2:],
		"prefix":      "0x" + auditSummaryHash[2:],
		"punctuation": auditSummaryHash[:62] + "-c",
		"whitespace":  " " + auditSummaryHash[:63],
	}
	for name, summary := range bad {
		t.Run(name, func(t *testing.T) {
			req := signedSummarySettle(t, store, clientPriv, auditorPriv, "exit-0", 1, summary)
			if _, err := store.Settle(req); !errors.Is(err, chainstore.ErrInvalidRequest) {
				t.Fatalf("malformed audit summary %q error=%v, want ErrInvalidRequest", summary, err)
			}
		})
	}
	if state := store.Snapshot(); len(state.Settlements) != 0 || state.Paid != 0 {
		t.Fatalf("malformed summary mutated state: settlements=%d paid=%d",
			len(state.Settlements), state.Paid)
	}

	// A state file with a malformed persisted summary must not load.
	path := filepath.Join(t.TempDir(), "state.json")
	pub, auditorPriv2 := newKey(t)
	opts := chainstore.Options{AuditorPub: pub}
	good, err := chainstore.OpenWithOptions(path, opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := good.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatal(err)
	}
	if _, err := good.Settle(signedSummarySettle(t, good, clientPriv, auditorPriv2, "exit-0", 2, auditSummaryHash)); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var persisted chainstore.State
	if err := json.Unmarshal(raw, &persisted); err != nil {
		t.Fatal(err)
	}
	persisted.Settlements[0].AuditSummaryHash = strings.ToUpper(auditSummaryHash)
	corrupt, err := json.Marshal(persisted)
	if err != nil {
		t.Fatal(err)
	}
	corruptPath := filepath.Join(t.TempDir(), "corrupt-state.json")
	if err := os.WriteFile(corruptPath, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := chainstore.OpenWithOptions(corruptPath, opts); err == nil {
		t.Fatal("state file with a malformed audit summary hash loaded")
	}
}

func TestAuditSummaryHashIsSignatureBound(t *testing.T) {
	store, auditorPriv := auditedStore(t, "")
	_, nodePriv := newKey(t)
	if _, err := store.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatal(err)
	}
	_, clientPriv := newKey(t)

	// Tampering with a valid summary after signing invalidates the client
	// signature, even when the replacement is itself a well-formed hash.
	tampered := signedSummarySettle(t, store, clientPriv, auditorPriv, "exit-0", 1, auditSummaryHash)
	tampered.AuditSummaryHash = strings.Repeat("d", 64)
	if _, err := store.Settle(tampered); !errors.Is(err, chainstore.ErrBadSignature) {
		t.Fatalf("tampered summary error=%v, want ErrBadSignature", err)
	}

	// Adding a summary to a request signed without one is also rejected.
	unsigned := settleRequest(clientPriv, "exit-0", 2)
	report, hash := reportForRequest(t, unsigned, auditorPriv)
	unsigned.Audit, unsigned.AuditHash = report, hash
	chainstore.SignSettle(&unsigned, clientPriv)
	unsigned.AuditSummaryHash = auditSummaryHash
	if _, err := store.Settle(unsigned); !errors.Is(err, chainstore.ErrBadSignature) {
		t.Fatalf("unsigned summary error=%v, want ErrBadSignature", err)
	}

	// Removing a signed summary is rejected the same way.
	removed := signedSummarySettle(t, store, clientPriv, auditorPriv, "exit-0", 3, auditSummaryHash)
	removed.AuditSummaryHash = ""
	if _, err := store.Settle(removed); !errors.Is(err, chainstore.ErrBadSignature) {
		t.Fatalf("removed summary error=%v, want ErrBadSignature", err)
	}

	if state := store.Snapshot(); len(state.Settlements) != 0 {
		t.Fatalf("rejected signature variants mutated state: %+v", state)
	}
}

func TestAuditSummaryHashDoesNotReplaceAuditHash(t *testing.T) {
	store, auditorPriv := auditedStore(t, "")
	_, nodePriv := newKey(t)
	if _, err := store.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatal(err)
	}
	_, clientPriv := newKey(t)

	// A summary alone is not an audit report.
	noReport := settleRequest(clientPriv, "exit-0", 1)
	noReport.AuditSummaryHash = auditSummaryHash
	chainstore.SignSettle(&noReport, clientPriv)
	if _, err := store.Settle(noReport); !errors.Is(err, chainstore.ErrAuditRequired) {
		t.Fatalf("summary without report error=%v, want ErrAuditRequired", err)
	}

	// A valid report still needs its own matching AuditHash; the summary does
	// not stand in for it.
	noAuditHash := settleRequest(clientPriv, "exit-0", 2)
	report, hash := reportForRequest(t, noAuditHash, auditorPriv)
	noAuditHash.Audit = report
	noAuditHash.AuditHash = ""
	noAuditHash.AuditSummaryHash = auditSummaryHash
	chainstore.SignSettle(&noAuditHash, clientPriv)
	if _, err := store.Settle(noAuditHash); !errors.Is(err, chainstore.ErrAuditMismatch) {
		t.Fatalf("missing audit hash error=%v, want ErrAuditMismatch (report hash %q)", err, hash)
	}

	if state := store.Snapshot(); len(state.Settlements) != 0 {
		t.Fatalf("summary-as-replacement mutated state: %+v", state)
	}
}

func TestAuditSummaryHashKeepsDirectionKeyIdempotency(t *testing.T) {
	store, auditorPriv := auditedStore(t, "")
	_, nodePriv := newKey(t)
	if _, err := store.Register(registerRequest(t, nodePriv, "exit-0", 500)); err != nil {
		t.Fatal(err)
	}
	_, clientPriv := newKey(t)

	forward := signedSummarySettle(t, store, clientPriv, auditorPriv, "exit-0", 7, auditSummaryHash)
	if _, err := store.Settle(forward); err != nil {
		t.Fatalf("forward settle: %v", err)
	}
	reverse := reverseSummarySettle(t, store, clientPriv, auditorPriv, "exit-0", 7, strings.Repeat("d", 64))
	if _, err := store.Settle(reverse); err != nil {
		t.Fatalf("reverse settle with a different summary: %v", err)
	}

	state := store.Snapshot()
	if len(state.Settlements) != 2 || state.Paid != 8192 {
		t.Fatalf("settlements=%d paid=%d, want 2/8192", len(state.Settlements), state.Paid)
	}
	if state.Settlements[0].AuditSummaryHash != auditSummaryHash ||
		state.Settlements[1].AuditSummaryHash != strings.Repeat("d", 64) {
		t.Fatalf("per-direction summaries=%q/%q",
			state.Settlements[0].AuditSummaryHash, state.Settlements[1].AuditSummaryHash)
	}

	// A new summary does not make a duplicate direction acceptable: the
	// direction key, not the summary, is the idempotency key.
	duplicate := signedSummarySettle(t, store, clientPriv, auditorPriv, "exit-0", 7, strings.Repeat("e", 64))
	if _, err := store.Settle(duplicate); !errors.Is(err, chainstore.ErrDuplicateEpoch) {
		t.Fatalf("duplicate direction error=%v, want ErrDuplicateEpoch", err)
	}
	if got := store.Snapshot().Paid; got != 8192 {
		t.Fatalf("duplicate changed paid to %d", got)
	}
}
