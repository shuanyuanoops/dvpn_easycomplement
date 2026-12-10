package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"dvpn-sim/internal/linkmeter"
)

func writeLedger(t *testing.T, path, session string, position int, sender, receiver linkmeter.Key, n int, bytesPer int64) {
	t.Helper()
	recv, err := linkmeter.NewReceiver(session, position, receiver, sender.Pub)
	if err != nil {
		t.Fatalf("receiver %d: %v", position, err)
	}
	var buf bytes.Buffer
	for seq := 1; seq <= n; seq++ {
		rec, err := recv.Receipt(uint64(seq), bytesPer, 1)
		if err != nil {
			t.Fatalf("receipt %d/%d: %v", position, seq, err)
		}
		b, err := linkmeter.MarshalReceipt(rec)
		if err != nil {
			t.Fatal(err)
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func auditorFixture(t *testing.T) ([3]string, linkmeter.Key) {
	t.Helper()
	dir := t.TempDir()
	var keys [4]linkmeter.Key
	for i := range keys {
		key, err := linkmeter.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = key
	}
	var paths [3]string
	for i := 0; i < 3; i++ {
		paths[i] = filepath.Join(dir, "l"+string(rune('0'+i))+".jsonl")
		writeLedger(t, paths[i], "matrix", i, keys[i], keys[i+1], 5, 120)
	}
	return paths, keys[0]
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
	paths, _ := auditorFixture(t)
	auditor, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := writeAuditorKey(t, filepath.Dir(paths[0]), auditor)
	out := filepath.Join(filepath.Dir(paths[0]), "audit.json")

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"-session", "matrix",
		"-l0", paths[0], "-l1", paths[1], "-l2", paths[2],
		"-key", keyPath, "-out", out,
	}, &stdout, &stderr)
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
	if report.Session != "matrix" || report.Timestamp == "" {
		t.Fatalf("session/timestamp missing: %+v", report)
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
	paths, _ := auditorFixture(t)
	auditor, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(paths[0])
	keyPath := writeAuditorKey(t, dir, auditor)
	out := filepath.Join(dir, "audit.json")

	// Duplicate the first L0 receipt.
	b, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
	b = append(b, lines[0]...)
	b = append(b, '\n')
	if err := os.WriteFile(paths[0], b, 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"-session", "matrix",
		"-l0", paths[0], "-l1", paths[1], "-l2", paths[2],
		"-key", keyPath, "-out", out,
	}, &stdout, &stderr)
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

func TestAuditorRunRequiresInputs(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-session", "matrix"}, &stdout, &stderr); code != 2 {
		t.Fatalf("missing ledgers exit=%d, want 2", code)
	}
}
