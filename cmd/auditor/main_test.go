package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/usage"
)

func writeLedger(t *testing.T, path, session, flow string, epoch int64, position int, dir linkmeter.Direction,
	sender, receiver linkmeter.Key, n int, bytesPer int64) {
	t.Helper()
	spec := linkmeter.LinkSpec{
		Session: session, FlowID: flow, Epoch: epoch, Position: position, Direction: dir,
	}
	recv, err := linkmeter.NewReceiver(spec, receiver, sender.Pub, nil, linkmeter.BatchConfig{})
	if err != nil {
		t.Fatalf("receiver %d: %v", position, err)
	}
	send, err := linkmeter.NewSender(linkmeter.Expected{
		Link: spec, SenderPub: sender.Pub, ReceiverPub: receiver.Pub,
	}, sender, nil, path, linkmeter.BatchConfig{})
	if err != nil {
		t.Fatalf("sender %d: %v", position, err)
	}
	payload := bytes.Repeat([]byte{0x5a}, int(bytesPer))
	for i := 0; i < n; i++ {
		seq, err := send.NextSeq(1, bytesPer, payload)
		if err != nil {
			t.Fatalf("next seq %d/%d: %v", position, i, err)
		}
		closed, _, err := recv.Accept(1, seq, bytesPer, payload)
		if err != nil {
			t.Fatalf("accept %d/%d: %v", position, i, err)
		}
		for _, b := range closed {
			if err := send.AcceptBatch(b); err != nil {
				t.Fatalf("accept batch %d/%d: %v", position, i, err)
			}
		}
	}
	for _, b := range recv.FlushAll() {
		if err := send.AcceptBatch(b); err != nil {
			t.Fatalf("accept final batch %d: %v", position, err)
		}
	}
	if err := send.Close(); err != nil {
		t.Fatalf("close ledger %d: %v", position, err)
	}
}

type auditorFixture struct {
	dir       string
	paths     [3]string
	revPaths  [3]string
	keys      [4]linkmeter.Key
	grant     usage.Grant
	claim     usage.Claim
	grantPriv ed25519.PrivateKey
	claimPriv ed25519.PrivateKey
	grantPath string
	claimPath string
}

func newAuditorFixture(t *testing.T, n int, bytesPer int64) *auditorFixture {
	t.Helper()
	f := &auditorFixture{dir: t.TempDir()}
	for i := range f.keys {
		key, err := linkmeter.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		f.keys[i] = key
	}
	for i := 0; i < 3; i++ {
		f.paths[i] = filepath.Join(f.dir, "l"+string(rune('0'+i))+".jsonl")
		writeLedger(t, f.paths[i], "matrix", "matrix", 1, i, linkmeter.Forward,
			f.keys[i], f.keys[i+1], n, bytesPer)
	}
	// Reverse chain: L2 exit->pos1, L1 pos1->pos0, L0 pos0->client.
	for i := 0; i < 3; i++ {
		f.revPaths[i] = filepath.Join(f.dir, "r"+string(rune('0'+i))+".jsonl")
		writeLedger(t, f.revPaths[i], "matrix", "matrix", 1, i, linkmeter.Reverse,
			f.keys[i+1], f.keys[i], n, bytesPer)
	}
	gpub, gpriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodeID := hex.EncodeToString(f.keys[3].Pub)
	f.grantPriv, f.claimPriv = gpriv, f.keys[3].Priv
	f.grant = usage.Grant{
		Version: usage.GrantSchemaVersion, GrantVersion: 1,
		Session: "matrix", Client: "client-1", BudgetSubject: "budget", Node: nodeID,
		Link: "matrix/2", Direction: usage.DirectionForward, Epoch: 1,
		MaxBytes: int64(n) * bytesPer, MaxPackets: int64(n), Price: 1,
		Expiry: time.Now().Add(time.Hour).Unix(), Nonce: "nonce",
		ReceiptPub: f.keys[0].Pub, Pub: gpub,
	}
	f.claim = usage.Claim{
		Version: usage.ClaimSchemaVersion,
		Session: "matrix", Node: nodeID, Link: "matrix/2", Direction: usage.DirectionForward,
		Epoch: 1, Bytes: int64(n) * bytesPer, Packets: int64(n),
		ReceiptPub: f.keys[3].Pub, Pub: f.keys[3].Pub,
	}
	f.grantPath = filepath.Join(f.dir, "grant.json")
	f.claimPath = filepath.Join(f.dir, "claim.json")
	f.writeUsage(t)
	return f
}

func (f *auditorFixture) writeUsage(t *testing.T) {
	t.Helper()
	usage.SignGrant(&f.grant, f.grantPriv)
	gh, err := usage.GrantHash(f.grant)
	if err != nil {
		t.Fatal(err)
	}
	f.claim.GrantHash = gh
	usage.SignClaim(&f.claim, f.claimPriv)
	gb, err := json.MarshalIndent(f.grant, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	cb, err := json.MarshalIndent(f.claim, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.grantPath, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.claimPath, cb, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f *auditorFixture) args(extra ...string) []string {
	args := []string{
		"-session", "matrix",
		"-grant", f.grantPath, "-claim", f.claimPath,
		"-l0", f.paths[0], "-l1", f.paths[1], "-l2", f.paths[2],
	}
	return append(args, extra...)
}

func (f *auditorFixture) reverseArgs(extra ...string) []string {
	args := append(f.args(),
		"-r0", f.revPaths[0], "-r1", f.revPaths[1], "-r2", f.revPaths[2], "-reverse")
	return append(args, extra...)
}

func writeAuditorKey(t *testing.T, dir string, key linkmeter.Key) string {
	t.Helper()
	path := filepath.Join(dir, "auditor.key")
	if err := os.WriteFile(path, []byte(hex.EncodeToString(key.Seed())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAuditorRunPassesGoodLedgers(t *testing.T) {
	f := newAuditorFixture(t, 5, 120)
	auditor, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := writeAuditorKey(t, f.dir, auditor)
	out := filepath.Join(f.dir, "audit.json")

	var stdout, stderr bytes.Buffer
	code := run(f.args("-key", keyPath, "-out", out), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run exit=%d stderr=%s", code, stderr.String())
	}

	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var report linkmeter.AuditReport
	if err := json.Unmarshal(b, &report); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if report.Status != linkmeter.AuditPass || len(report.Links) != 3 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if report.Session != "matrix" || report.Client != "client-1" ||
		report.Node != hex.EncodeToString(f.keys[3].Pub) || report.Epoch != 1 || report.Timestamp == "" {
		t.Fatalf("identity/timestamp missing: %+v", report)
	}
	if report.PaidBytes != 600 || report.PaidPackets != 5 ||
		report.Totals.Bytes != 600 || report.Totals.Packets != 5 {
		t.Fatalf("totals unexpected: %+v", report)
	}
	if _, err := time.Parse(time.RFC3339, report.Timestamp); err != nil {
		t.Fatalf("timestamp %q: %v", report.Timestamp, err)
	}
	if err := report.Verify(auditor.Pub); err != nil {
		t.Fatalf("report signature: %v", err)
	}
	if err := report.CheckConsistency(); err != nil {
		t.Fatalf("report consistency: %v", err)
	}
	gh, err := usage.GrantHash(f.grant)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := usage.ClaimHash(f.claim)
	if err != nil {
		t.Fatal(err)
	}
	if report.GrantHash != gh || report.ClaimHash != ch {
		t.Fatalf("report hashes %q/%q, want %q/%q",
			report.GrantHash, report.ClaimHash, gh, ch)
	}
	for i, link := range report.Links {
		if link.LinkID != "matrix/"+string(rune('0'+i)) ||
			link.Bytes != 600 || link.Packets != 5 {
			t.Fatalf("link %d unexpected: %+v", i, link)
		}
	}
	if !bytes.Contains(stdout.Bytes(), []byte("status=PASS")) {
		t.Fatalf("stdout missing PASS: %s", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr: %s", stderr.String())
	}
}

func TestAuditorRunWritesSignedFailReport(t *testing.T) {
	f := newAuditorFixture(t, 5, 120)
	auditor, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := writeAuditorKey(t, f.dir, auditor)
	out := filepath.Join(f.dir, "audit.json")

	// Duplicate the first L0 receipt.
	b, err := os.ReadFile(f.paths[0])
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
	b = append(b, lines[0]...)
	b = append(b, '\n')
	if err := os.WriteFile(f.paths[0], b, 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run(f.args("-key", keyPath, "-out", out), &stdout, &stderr)
	if code != 1 {
		t.Fatalf("run exit=%d, want 1; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	b, err = os.ReadFile(out)
	if err != nil {
		t.Fatalf("FAIL report not written: %v", err)
	}
	var report linkmeter.AuditReport
	if err := json.Unmarshal(b, &report); err != nil {
		t.Fatal(err)
	}
	if report.Status != linkmeter.AuditFail || report.Links[0].Status != linkmeter.AuditFail {
		t.Fatalf("unexpected FAIL report: %+v", report)
	}
	if err := report.Verify(auditor.Pub); err != nil {
		t.Fatalf("FAIL report signature should still verify: %v", err)
	}
	if !bytes.Contains(stderr.Bytes(), []byte("FAIL")) {
		t.Fatalf("stderr missing FAIL: %s", stderr.String())
	}
}

// A truncated grant/claim pair (all ledgers and both usage documents stop at a
// common prefix) must be rejected by the auditor, not silently settled.
func TestAuditorRunRejectsCommonPrefixTruncation(t *testing.T) {
	f := newAuditorFixture(t, 5, 120)
	f.grant.MaxBytes = 4 * 120
	f.grant.MaxPackets = 4
	f.claim.Bytes = 4 * 120
	f.claim.Packets = 4
	f.writeUsage(t)

	auditor, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := writeAuditorKey(t, f.dir, auditor)
	out := filepath.Join(f.dir, "audit.json")
	var stdout, stderr bytes.Buffer
	if code := run(f.args("-key", keyPath, "-out", out), &stdout, &stderr); code != 1 {
		t.Fatalf("truncated run exit=%d, want 1; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	var report linkmeter.AuditReport
	body, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(body, &report); err != nil {
		t.Fatal(err)
	}
	if report.Status != linkmeter.AuditFail || report.Totals.Match {
		t.Fatalf("truncated run accepted: %+v", report)
	}
	if !bytes.Contains([]byte(report.Error), []byte("truncated")) {
		t.Fatalf("report error %q does not name truncation", report.Error)
	}
}

// The auditor must not write a PASS (or any) report for a forged grant/claim.
func TestAuditorRunRejectsForgedGrant(t *testing.T) {
	f := newAuditorFixture(t, 3, 100)
	f.grant.MaxBytes++
	if err := os.WriteFile(f.grantPath, mustJSON(t, f.grant), 0o600); err != nil {
		t.Fatal(err)
	}
	auditor, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := writeAuditorKey(t, f.dir, auditor)
	out := filepath.Join(f.dir, "audit.json")
	var stdout, stderr bytes.Buffer
	if code := run(f.args("-key", keyPath, "-out", out), &stdout, &stderr); code != 1 {
		t.Fatalf("forged grant exit=%d, want 1; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("auditor wrote a report for a forged grant: %v", err)
	}
	if !bytes.Contains(stderr.Bytes(), []byte("grant")) {
		t.Fatalf("stderr %q does not name the grant", stderr.String())
	}
}

func TestAuditorRunPassesForwardAndReverse(t *testing.T) {
	f := newAuditorFixture(t, 4, 90)
	auditor, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := writeAuditorKey(t, f.dir, auditor)
	out := filepath.Join(f.dir, "audit.json")

	var stdout, stderr bytes.Buffer
	code := run(f.reverseArgs("-key", keyPath, "-out", out), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run exit=%d stderr=%s", code, stderr.String())
	}
	body, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var report linkmeter.AuditReport
	if err := json.Unmarshal(body, &report); err != nil {
		t.Fatal(err)
	}
	if report.Status != linkmeter.AuditPass || len(report.Links) != 3 || len(report.ReverseLinks) != 3 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if report.ReverseTotals == nil || report.ReverseTotals.Bytes != 4*90 ||
		report.ReverseTotals.Packets != 4 || !report.ReverseTotals.Match {
		t.Fatalf("reverse totals = %+v", report.ReverseTotals)
	}
	for _, l := range report.ReverseLinks {
		if l.Direction != "REVERSE" || l.Batches == 0 {
			t.Fatalf("reverse link = %+v", l)
		}
	}
	if err := report.Verify(auditor.Pub); err != nil {
		t.Fatalf("report signature: %v", err)
	}
	if err := report.CheckConsistency(); err != nil {
		t.Fatalf("report consistency: %v", err)
	}
	if !bytes.Contains(stdout.Bytes(), []byte("reverse_link=")) {
		t.Fatalf("stdout missing reverse links: %s", stdout.String())
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAuditorRunRequiresInputs(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-session", "matrix"}, &stdout, &stderr); code != 2 {
		t.Fatalf("missing inputs exit=%d, want 2", code)
	}
}

// Even a perfectly valid three-link receipt chain must be rejected when its
// endpoints do not match the receipt keys named in the signed grant/claim.
func TestAuditorRunRejectsDisconnectedUsageAnchors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*auditorFixture, linkmeter.Key)
		link   int
	}{
		{"grant", func(f *auditorFixture, other linkmeter.Key) { f.grant.ReceiptPub = other.Pub }, 0},
		{"claim", func(f *auditorFixture, other linkmeter.Key) { f.claim.ReceiptPub = other.Pub }, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAuditorFixture(t, 3, 100)
			other, err := linkmeter.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			tc.mutate(f, other)
			f.writeUsage(t)

			auditor, err := linkmeter.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			keyPath := writeAuditorKey(t, f.dir, auditor)
			out := filepath.Join(f.dir, "audit.json")
			var stdout, stderr bytes.Buffer
			if code := run(f.args("-key", keyPath, "-out", out), &stdout, &stderr); code != 1 {
				t.Fatalf("exit=%d, want 1; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
			}
			var report linkmeter.AuditReport
			body, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(body, &report); err != nil {
				t.Fatal(err)
			}
			if report.Status != linkmeter.AuditFail || report.Links[tc.link].Status != linkmeter.AuditFail {
				t.Fatalf("disconnected %s anchor accepted: %+v", tc.name, report)
			}
		})
	}
}
