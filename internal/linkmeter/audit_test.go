package linkmeter

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const auditTestSession = "matrix"

// auditFixture writes three good ledgers for one continuous run:
//
//	L0 client -> pos0, L1 pos0 -> pos1, L2 pos1 -> pos2.
//
// It also builds the signed-usage anchors: keys[0] is the client receipt key
// (grant.receipt_pub), keys[3] is the exit receipt key (claim.receipt_pub).
func auditFixture(t *testing.T, n int, bytesPer int64) ([3]string, [4]Key, AuditAnchors) {
	t.Helper()
	var keys [4]Key
	for i := range keys {
		key, err := GenerateKey()
		if err != nil {
			t.Fatalf("generate key %d: %v", i, err)
		}
		keys[i] = key
	}
	dir := t.TempDir()
	var paths [3]string
	for i := 0; i < 3; i++ {
		paths[i] = filepath.Join(dir, "l"+string(rune('0'+i))+".jsonl")
		writeAuditLedger(t, paths[i], auditTestSession, i, keys[i], keys[i+1], bytesPer, n)
	}
	anchors := AuditAnchors{
		Session:         auditTestSession,
		Client:          "client-1",
		Node:            "node-1",
		Epoch:           1,
		GrantHash:       strings.Repeat("a", 64),
		ClaimHash:       strings.Repeat("b", 64),
		GrantReceiptPub: keys[0].Pub,
		ClaimReceiptPub: keys[3].Pub,
		PaidBytes:       int64(n) * bytesPer,
		PaidPackets:     int64(n),
	}
	return paths, keys, anchors
}

func writeAuditLedger(t *testing.T, path, session string, position int, sender, receiver Key, bytesPer int64, n int) {
	t.Helper()
	recv, err := NewReceiver(session, 1, position, receiver, sender.Pub)
	if err != nil {
		t.Fatalf("NewReceiver(%d): %v", position, err)
	}
	var buf bytes.Buffer
	for seq := 1; seq <= n; seq++ {
		rec, err := recv.Receipt(uint64(seq), bytesPer, 1)
		if err != nil {
			t.Fatalf("receipt %d/%d: %v", position, seq, err)
		}
		b, err := json.Marshal(rec)
		if err != nil {
			t.Fatalf("marshal receipt: %v", err)
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write ledger %s: %v", path, err)
	}
}

func readReceiptLines(t *testing.T, path string) [][]byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var lines [][]byte
	for _, line := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
		if len(bytes.TrimSpace(line)) != 0 {
			lines = append(lines, append([]byte(nil), line...))
		}
	}
	if len(lines) == 0 {
		t.Fatalf("%s has no receipt lines", path)
	}
	return lines
}

func writeReceiptLines(t *testing.T, path string, lines [][]byte) {
	t.Helper()
	var buf bytes.Buffer
	for _, line := range lines {
		buf.Write(line)
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestAuditPassesThreeGoodLedgers(t *testing.T) {
	paths, _, anchors := auditFixture(t, 4, 100)
	report := VerifyLedgers(anchors, paths, time.Unix(1700000000, 0))
	if report.Status != AuditPass {
		t.Fatalf("status=%s error=%s links=%+v", report.Status, report.Error, report.Links)
	}
	if len(report.Links) != 3 {
		t.Fatalf("links=%d, want 3", len(report.Links))
	}
	if report.Client != anchors.Client || report.Node != anchors.Node ||
		report.Epoch != anchors.Epoch || report.GrantHash != anchors.GrantHash ||
		report.ClaimHash != anchors.ClaimHash {
		t.Fatalf("report anchors not carried through: %+v", report)
	}
	for i, link := range report.Links {
		if link.LinkID != auditTestSession+"/"+string(rune('0'+i)) {
			t.Fatalf("link %d id=%q", i, link.LinkID)
		}
		if link.Status != AuditPass || link.Bytes != 400 || link.Packets != 4 ||
			link.Count != 4 || link.FirstSeq != 1 || link.LastSeq != 4 {
			t.Fatalf("link %d unexpected: %+v", i, link)
		}
	}
	if !report.Totals.Match || report.Totals.Bytes != 400 ||
		report.Totals.Packets != 4 || report.Totals.Count != 4 {
		t.Fatalf("totals unexpected: %+v", report.Totals)
	}
	if report.PaidBytes != 400 || report.PaidPackets != 4 {
		t.Fatalf("paid totals unexpected: %d/%d", report.PaidBytes, report.PaidPackets)
	}

	auditor, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := report.Sign(auditor.Priv); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := report.Verify(auditor.Pub); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := report.CheckConsistency(); err != nil {
		t.Fatalf("consistency: %v", err)
	}
	hash, err := report.Hash()
	if err != nil {
		t.Fatal(err)
	}
	if !IsAuditHash(hash) {
		t.Fatalf("hash %q is not a valid audit hash", hash)
	}

	// The hash is over the canonical content, so a JSON round trip (as done by
	// the chain client) must produce the same report id.
	b, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var roundTrip AuditReport
	if err := json.Unmarshal(b, &roundTrip); err != nil {
		t.Fatal(err)
	}
	roundHash, err := roundTrip.Hash()
	if err != nil {
		t.Fatal(err)
	}
	if roundHash != hash {
		t.Fatalf("hash changed after round trip: %s != %s", roundHash, hash)
	}

	// Tampering without re-signing is detected.
	tampered := report
	tampered.Totals.Bytes++
	if err := tampered.Verify(auditor.Pub); err == nil {
		t.Fatal("tampered report verified")
	}
	// A different auditor key is rejected even if the embedded key is intact.
	other, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := report.Verify(other.Pub); err == nil {
		t.Fatal("report verified under the wrong auditor pin")
	}
}

func TestAuditRejectsBadSignature(t *testing.T) {
	paths, _, anchors := auditFixture(t, 3, 80)
	lines := readReceiptLines(t, paths[1])
	var rec Receipt
	if err := json.Unmarshal(lines[0], &rec); err != nil {
		t.Fatal(err)
	}
	rec.Signature[0] ^= 0xff
	bad, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	lines[0] = bad
	writeReceiptLines(t, paths[1], lines)

	report := VerifyLedgers(anchors, paths, time.Unix(1700000000, 0))
	if report.Status != AuditFail {
		t.Fatalf("status=%s, want FAIL", report.Status)
	}
	if report.Links[1].Status != AuditFail ||
		!strings.Contains(report.Links[1].Error, "signature") {
		t.Fatalf("link 1 = %+v, want signature failure", report.Links[1])
	}
}

func TestAuditRejectsDuplicateSeq(t *testing.T) {
	paths, _, anchors := auditFixture(t, 3, 80)
	lines := readReceiptLines(t, paths[0])
	lines = append(lines, append([]byte(nil), lines[0]...))
	writeReceiptLines(t, paths[0], lines)

	report := VerifyLedgers(anchors, paths, time.Unix(1700000000, 0))
	if report.Status != AuditFail {
		t.Fatalf("status=%s, want FAIL", report.Status)
	}
	if report.Links[0].Status != AuditFail ||
		!strings.Contains(report.Links[0].Error, "duplicate") {
		t.Fatalf("link 0 = %+v, want duplicate failure", report.Links[0])
	}
}

func TestAuditRejectsLinkMismatch(t *testing.T) {
	paths, keys, anchors := auditFixture(t, 3, 80)

	// Put L2 receipts (link_id matrix/2) into the L1 slot. The receipt
	// signature is valid, but the link identity is wrong.
	writeAuditLedger(t, paths[1], auditTestSession, 2, keys[1], keys[2], 80, 3)
	report := VerifyLedgers(anchors, paths, time.Unix(1700000000, 0))
	if report.Status != AuditFail {
		t.Fatalf("status=%s, want FAIL", report.Status)
	}
	if report.Links[1].Status != AuditFail ||
		!strings.Contains(report.Links[1].Error, "link_id") {
		t.Fatalf("link 1 = %+v, want link_id failure", report.Links[1])
	}

	// Cross-link continuity: a well-formed L1 signed by a key that is not L0's
	// receiver must also fail.
	paths, _, anchors = auditFixture(t, 3, 80)
	fresh, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pos1, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	writeAuditLedger(t, paths[1], auditTestSession, 1, fresh, pos1, 80, 3)
	report = VerifyLedgers(anchors, paths, time.Unix(1700000000, 0))
	if report.Status != AuditFail {
		t.Fatalf("discontinuous status=%s, want FAIL", report.Status)
	}
	if report.Links[1].Status != AuditFail ||
		!strings.Contains(report.Links[1].Error, "sender_pub") {
		t.Fatalf("link 1 = %+v, want sender continuity failure", report.Links[1])
	}
}

func TestAuditRejectsTotalsMismatch(t *testing.T) {
	paths, keys, anchors := auditFixture(t, 4, 100)
	// L2 stops one receipt early; each individual receipt is valid and all
	// signatures/links/seq checks pass, but the cross-link totals disagree.
	writeAuditLedger(t, paths[2], auditTestSession, 2, keys[2], keys[3], 100, 3)

	report := VerifyLedgers(anchors, paths, time.Unix(1700000000, 0))
	if report.Status != AuditFail {
		t.Fatalf("status=%s, want FAIL", report.Status)
	}
	if report.Totals.Match {
		t.Fatalf("totals unexpectedly match: %+v", report.Totals)
	}
	if report.Links[2].Status != AuditFail ||
		!strings.Contains(report.Links[2].Error, "totals mismatch") {
		t.Fatalf("link 2 = %+v, want totals mismatch", report.Links[2])
	}
}

// A malicious exit/client can collude to sign a grant and claim that describe
// only a prefix of the run. If all three ledgers are truncated consistently,
// every per-link check passes and the three totals match. The audit must still
// reject the run because the totals differ from the anchored paid totals.
func TestAuditRejectsCommonPrefixTruncation(t *testing.T) {
	paths, _, anchors := auditFixture(t, 4, 100)
	for i := 0; i < 3; i++ {
		lines := readReceiptLines(t, paths[i])
		writeReceiptLines(t, paths[i], lines[:2])
	}
	report := VerifyLedgers(anchors, paths, time.Unix(1700000000, 0))
	if report.Status != AuditFail {
		t.Fatalf("truncated run status=%s, want FAIL", report.Status)
	}
	if report.Totals.Bytes != 200 || report.Totals.Match {
		t.Fatalf("truncated totals = %+v", report.Totals)
	}
	if !strings.Contains(report.Error, "truncated") {
		t.Fatalf("error %q does not name truncation", report.Error)
	}
}

// The audit must bind L0.sender_pub to grant.receipt_pub and L2.receiver_pub to
// claim.receipt_pub. Otherwise any continuous three-link receipt chain can be
// substituted for a grant/claim pair with the same totals.
func TestAuditRejectsWrongReceiptAnchors(t *testing.T) {
	paths, _, anchors := auditFixture(t, 2, 50)
	other, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	wrongGrant := anchors
	wrongGrant.GrantReceiptPub = other.Pub
	report := VerifyLedgers(wrongGrant, paths, time.Unix(1700000000, 0))
	if report.Status != AuditFail || report.Links[0].Status != AuditFail {
		t.Fatalf("wrong grant anchor status=%s links=%+v", report.Status, report.Links)
	}
	if !strings.Contains(report.Links[0].Error, "sender_pub") {
		t.Fatalf("link0 error %q does not name sender_pub", report.Links[0].Error)
	}

	wrongClaim := anchors
	wrongClaim.ClaimReceiptPub = other.Pub
	report = VerifyLedgers(wrongClaim, paths, time.Unix(1700000000, 0))
	if report.Status != AuditFail || report.Links[2].Status != AuditFail {
		t.Fatalf("wrong claim anchor status=%s links=%+v", report.Status, report.Links)
	}
	if !strings.Contains(report.Links[2].Error, "receiver_pub") {
		t.Fatalf("link2 error %q does not name receiver_pub", report.Links[2].Error)
	}
}

// A single receipt may not claim an unbounded number of bytes. This closes the
// "one giant receipt hides a truncated prefix" variant.
func TestAuditRejectsOversizedReceipt(t *testing.T) {
	paths, keys, anchors := auditFixture(t, 2, 50)
	lines := readReceiptLines(t, paths[0])
	rec := Receipt{
		Session:     auditTestSession,
		Epoch:       1,
		LinkID:      LinkID(auditTestSession, 0),
		Seq:         3,
		Bytes:       MaxReceiptBytes + 1,
		Packets:     1,
		SenderPub:   keys[0].Pub,
		ReceiverPub: keys[1].Pub,
	}
	rec.Signature = ed25519.Sign(keys[1].Priv, rec.message())
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	lines = append(lines, b)
	writeReceiptLines(t, paths[0], lines)

	report := VerifyLedgers(anchors, paths, time.Unix(1700000000, 0))
	if report.Status != AuditFail || report.Links[0].Status != AuditFail {
		t.Fatalf("oversized receipt status=%s links=%+v", report.Status, report.Links)
	}
	if !strings.Contains(report.Links[0].Error, "exceeds per-receipt maximum") {
		t.Fatalf("link0 error %q does not name the per-receipt cap", report.Links[0].Error)
	}
}

func TestAuditRejectsInconsistentReportEvenWhenSigned(t *testing.T) {
	paths, _, anchors := auditFixture(t, 2, 50)
	report := VerifyLedgers(anchors, paths, time.Unix(1700000000, 0))
	auditor, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	// A malicious or buggy auditor can sign an internally inconsistent report;
	// the verifier must reject it on content, not just on the signature.
	report.Totals.Bytes++
	if err := report.Sign(auditor.Priv); err != nil {
		t.Fatal(err)
	}
	if err := report.Verify(auditor.Pub); err != nil {
		t.Fatalf("signature should still verify: %v", err)
	}
	if err := report.CheckConsistency(); err == nil {
		t.Fatal("inconsistent signed report passed CheckConsistency")
	}
}

// Re-auditing an epoch-1 ledger under an epoch-2 grant/claim must fail: the
// epoch is signed into every receipt, not just into the report.
func TestAuditRejectsCrossEpochReplay(t *testing.T) {
	paths, _, anchors := auditFixture(t, 3, 100)
	replayed := anchors
	replayed.Epoch = 2
	replayed.GrantHash = strings.Repeat("c", 64)
	replayed.ClaimHash = strings.Repeat("d", 64)
	report := VerifyLedgers(replayed, paths, time.Unix(1700000000, 0))
	if report.Status != AuditFail {
		t.Fatalf("cross-epoch replay status=%s, want FAIL", report.Status)
	}
	if report.Links[0].Status != AuditFail || !strings.Contains(report.Links[0].Error, "epoch") {
		t.Fatalf("link 0 = %+v, want epoch failure", report.Links[0])
	}
}
