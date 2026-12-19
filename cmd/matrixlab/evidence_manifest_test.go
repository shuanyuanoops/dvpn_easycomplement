package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/evidence"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/usage"
)

type manifestCLIFixture struct {
	dir        string
	clientPath string
	matrixPath string
	grantPath  string
	claimPath  string
	clientKey  linkmeter.Key
	exitKey    linkmeter.Key
	grant      usage.Grant
	claim      usage.Claim
}

func newManifestCLIFixture(t *testing.T) *manifestCLIFixture {
	t.Helper()
	dir := t.TempDir()
	clientKey, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	entryKey, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	middleKey, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	exitKey, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	entryX := bytes.Repeat([]byte{0x11}, 32)
	middleX := bytes.Repeat([]byte{0x22}, 32)
	exitX := bytes.Repeat([]byte{0x33}, 32)
	matrix := map[string]any{
		"Rows": []map[string]any{{
			"ClientPub": bytes.Repeat([]byte{0x01}, 32),
			"EntryPub":  entryX,
			"MiddlePub": middleX,
			"ExitPub":   exitX,
		}},
		"receipt_pubs": []map[string]any{
			{"pub": entryX, "receipt_pub": entryKey.Pub},
			{"pub": middleX, "receipt_pub": middleKey.Pub},
			{"pub": exitX, "receipt_pub": exitKey.Pub},
		},
	}
	clientFile := map[string]any{
		"receipt_priv": clientKey.Priv.Seed(),
		"receipt_pub":  []byte(clientKey.Pub),
	}
	grantPub, grantPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	grant := usage.Grant{
		Version: usage.GrantSchemaVersion, GrantVersion: 1,
		Session: "matrix", Client: "client", BudgetSubject: "budget", Node: "exit",
		Link: "matrix/2", Direction: usage.DirectionForward, Epoch: 1,
		MaxBytes: 0, MaxPackets: 0, Price: 1,
		Expiry: time.Now().Add(time.Hour).Unix(), Nonce: "nonce",
		ReceiptPub: []byte(clientKey.Pub), Pub: grantPub,
	}
	usage.SignGrant(&grant, grantPriv)
	grantHash, err := usage.GrantHash(grant)
	if err != nil {
		t.Fatal(err)
	}
	claimPub, claimPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	claim := usage.Claim{
		Version: usage.ClaimSchemaVersion,
		Session: "matrix", Node: "exit", Link: "matrix/2", Direction: usage.DirectionForward,
		Epoch: 1, Bytes: 1200, Packets: 12, GrantHash: grantHash,
		ReceiptPub: []byte(exitKey.Pub), Pub: claimPub,
	}
	usage.SignClaim(&claim, claimPriv)

	f := &manifestCLIFixture{
		dir:        dir,
		clientPath: filepath.Join(dir, "client.json"),
		matrixPath: filepath.Join(dir, "matrix.json"),
		grantPath:  filepath.Join(dir, "grant.json"),
		claimPath:  filepath.Join(dir, "claim.json"),
		clientKey:  clientKey,
		exitKey:    exitKey,
		grant:      grant,
		claim:      claim,
	}
	for path, v := range map[string]any{
		f.clientPath: clientFile,
		f.matrixPath: matrix,
		f.grantPath:  grant,
		f.claimPath:  claim,
	} {
		body, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(body, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *manifestCLIFixture) baseArgs(out string) []string {
	return []string{
		"-priv", f.clientPath, "-matrix", f.matrixPath, "-row", "0",
		"-session", "matrix", "-flow", "matrix", "-epoch", "1",
		"-grant", f.grantPath, "-ttl", "30m", "-out", out,
	}
}

func readManifestFile(t *testing.T, path string) evidence.Manifest {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m evidence.Manifest
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// TestEvidenceManifestOpenWithoutClaim is the pre-data CLI contract: -claim is
// optional in open mode and the produced manifest has an empty claim hash, an
// expected-node/link/mapping skeleton and a deadline.
func TestEvidenceManifestOpenWithoutClaim(t *testing.T) {
	f := newManifestCLIFixture(t)
	out := filepath.Join(f.dir, "open-manifest.json")
	var stdout, stderr bytes.Buffer
	if code := runEvidenceManifest(append(f.baseArgs(out), "-mode", "open"), &stdout, &stderr); code != 0 {
		t.Fatalf("open manifest exit=%d stderr=%s", code, stderr.String())
	}
	m := readManifestFile(t, out)
	if m.Final {
		t.Fatal("open manifest is marked final")
	}
	if m.ClaimHash != "" {
		t.Fatalf("open manifest claim_hash=%q, want empty", m.ClaimHash)
	}
	if m.GrantHash == "" {
		t.Fatal("open manifest has no grant hash")
	}
	if len(m.ExpectedNodes) != 4 || len(m.ExpectedLinks) != 6 || len(m.SenderReceiverMapping) != 6 {
		t.Fatalf("open manifest skeleton nodes=%d links=%d mapping=%d",
			len(m.ExpectedNodes), len(m.ExpectedLinks), len(m.SenderReceiverMapping))
	}
	if m.EvidenceDeadline == "" {
		t.Fatal("open manifest has no deadline")
	}
	if err := m.Verify(ed25519.PublicKey(f.clientKey.Pub)); err != nil {
		t.Fatalf("open manifest does not verify: %v", err)
	}
	// Supplying a claim path in open mode must still not fabricate a claim
	// hash: the open declaration deliberately stays claim-free.
	out2 := filepath.Join(f.dir, "open-manifest-with-claim.json")
	if code := runEvidenceManifest(append(f.baseArgs(out2), "-mode", "open", "-claim", f.claimPath), &stdout, &stderr); code != 0 {
		t.Fatalf("open manifest with -claim exit=%d stderr=%s", code, stderr.String())
	}
	if got := readManifestFile(t, out2).ClaimHash; got != "" {
		t.Fatalf("open manifest with -claim fabricated claim_hash=%q", got)
	}
}

// TestEvidenceManifestFinalRequiresClaim is the close-time CLI contract: a
// final manifest without -claim is a usage error, and a final manifest with
// -claim registers the real claim hash.
func TestEvidenceManifestFinalRequiresClaim(t *testing.T) {
	f := newManifestCLIFixture(t)
	missing := filepath.Join(f.dir, "final-missing-claim.json")
	var stdout, stderr bytes.Buffer
	if code := runEvidenceManifest(append(f.baseArgs(missing), "-mode", "final"), &stdout, &stderr); code != 2 {
		t.Fatalf("final without -claim exit=%d, want 2; stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "-claim is required in final mode") {
		t.Fatalf("final without -claim stderr=%q", stderr.String())
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("final manifest without claim was written: %v", err)
	}

	out := filepath.Join(f.dir, "final-manifest.json")
	stdout.Reset()
	stderr.Reset()
	if code := runEvidenceManifest(append(f.baseArgs(out), "-mode", "final", "-claim", f.claimPath), &stdout, &stderr); code != 0 {
		t.Fatalf("final manifest exit=%d stderr=%s", code, stderr.String())
	}
	m := readManifestFile(t, out)
	if !m.Final {
		t.Fatal("final manifest is not marked final")
	}
	want, err := usage.ClaimHash(f.claim)
	if err != nil {
		t.Fatal(err)
	}
	if m.ClaimHash != want {
		t.Fatalf("final manifest claim_hash=%q, want %q", m.ClaimHash, want)
	}
	if err := m.Verify(ed25519.PublicKey(f.clientKey.Pub)); err != nil {
		t.Fatalf("final manifest does not verify: %v", err)
	}
}

// TestManifestOpenTimestampBeforeFirstData is a timing unit check for the
// ordering invariant the shell harness asserts end-to-end: an open manifest
// produced before the run must have created_at no later than the first data
// timestamp passed by the harness.
func TestManifestOpenTimestampBeforeFirstData(t *testing.T) {
	f := newManifestCLIFixture(t)
	out := filepath.Join(f.dir, "open-manifest.json")
	var stdout, stderr bytes.Buffer
	if code := runEvidenceManifest(append(f.baseArgs(out), "-mode", "open"), &stdout, &stderr); code != 0 {
		t.Fatalf("open manifest exit=%d stderr=%s", code, stderr.String())
	}
	m := readManifestFile(t, out)
	created, err := time.Parse(time.RFC3339Nano, m.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	firstData := time.Now().Add(10 * time.Millisecond)
	if !created.Before(firstData) {
		t.Fatalf("manifest created_at %s is not before first data %s", m.CreatedAt, firstData)
	}
	deadline, err := m.Deadline()
	if err != nil {
		t.Fatal(err)
	}
	if !deadline.After(created) {
		t.Fatalf("manifest deadline %s is not after created_at %s", deadline, created)
	}
}
