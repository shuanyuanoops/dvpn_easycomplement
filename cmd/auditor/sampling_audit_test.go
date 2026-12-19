package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/sampling"
)

func testCandidates(n int, result sampling.Result) []sampling.Candidate {
	out := make([]sampling.Candidate, 0, n)
	for i := 0; i < n; i++ {
		response := uint64(0)
		if result == sampling.SuccessObserved {
			response = 16
		}
		start := int64(1700000000000000000) + int64(i)*1000
		out = append(out, sampling.Candidate{
			Version:       sampling.Version,
			Session:       "sess",
			FlowID:        "flow-" + string(rune('a'+i)),
			ExitID:        "exit-1",
			ClientID:      "client-1",
			Direction:     sampling.DirectionForward,
			Epoch:         1,
			Protocol:      sampling.TCP,
			StartUnixNano: start,
			EndUnixNano:   start + 1,
			RequestBytes:  8,
			ResponseBytes: response,
			Result:        result,
		})
	}
	return out
}

func writeSamplingFixture(t *testing.T, candidates []sampling.Candidate, tier string) (candPath, commitPath string, clientPub ed25519.PublicKey) {
	t.Helper()
	dir := t.TempDir()
	tree, err := sampling.BuildTree(candidates)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	commitment := sampling.Commitment{
		Version:   sampling.Version,
		Session:   "sess",
		Epoch:     1,
		Tier:      tier,
		Count:     len(candidates),
		Root:      tree.Root,
		CreatedAt: time.Now().Unix(),
	}
	if err := commitment.Sign(priv); err != nil {
		t.Fatal(err)
	}
	candPath = filepath.Join(dir, "candidates.json")
	commitPath = filepath.Join(dir, "commitment.json")
	writeTestJSON(t, candPath, candidates)
	writeTestJSON(t, commitPath, commitment)
	return candPath, commitPath, pub
}

func writeTestJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSamplingAuditNormal(t *testing.T) {
	candidates := testCandidates(4, sampling.SuccessObserved)
	candPath, commitPath, _ := writeSamplingFixture(t, candidates, "high_assurance")
	out := filepath.Join(t.TempDir(), "report.json")
	var stdout, stderr bytes.Buffer
	code := runSamplingAudit([]string{
		"-candidates", candPath,
		"-commitment", commitPath,
		"-seed", "abcdef",
		"-tier", "high_assurance",
		"-min-samples", "2",
		"-out", out,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, stderr.String())
	}
	rep := readSamplingReport(t, out)
	if rep.Status != "NORMAL" {
		t.Fatalf("status=%s, want NORMAL; verdict=%+v", rep.Status, rep.Verdict)
	}
	if rep.Selected != 2 {
		t.Fatalf("selected=%d, want 2", rep.Selected)
	}
	if !strings.Contains(stdout.String(), "status=NORMAL") {
		t.Fatalf("stdout=%s", stdout.String())
	}
}

func TestSamplingAuditDetectsPersistentDrop(t *testing.T) {
	candidates := testCandidates(4, sampling.NoResponse)
	candPath, commitPath, _ := writeSamplingFixture(t, candidates, "high_assurance")
	out := filepath.Join(t.TempDir(), "report.json")
	var stdout, stderr bytes.Buffer
	code := runSamplingAudit([]string{
		"-candidates", candPath,
		"-commitment", commitPath,
		"-seed", "abcdef",
		"-tier", "high_assurance",
		"-min-samples", "2",
		"-out", out,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, stderr.String())
	}
	rep := readSamplingReport(t, out)
	if rep.Status != "WATCH" {
		t.Fatalf("status=%s, want WATCH; verdict=%+v", rep.Status, rep.Verdict)
	}
	if !rep.Verdict.Anomaly {
		t.Fatalf("verdict not anomalous: %+v", rep.Verdict)
	}
}

func TestSamplingAuditHistoryEscalatesToRestricted(t *testing.T) {
	candidates := testCandidates(4, sampling.NoResponse)
	candPath, commitPath, _ := writeSamplingFixture(t, candidates, "high_assurance")
	dir := t.TempDir()
	history := filepath.Join(dir, "history.json")
	writeTestJSON(t, history, samplingHistory{Status: "WATCH", ConsecutiveAnomalies: 1})
	out := filepath.Join(dir, "report.json")
	historyOut := filepath.Join(dir, "history-out.json")
	var stdout, stderr bytes.Buffer
	code := runSamplingAudit([]string{
		"-candidates", candPath,
		"-commitment", commitPath,
		"-seed", "abcdef",
		"-tier", "high_assurance",
		"-min-samples", "2",
		"-history", history,
		"-history-out", historyOut,
		"-out", out,
	}, &stdout, &stderr)
	if code != 3 {
		t.Fatalf("code=%d, want 3 (RESTRICTED); stderr=%s stdout=%s", code, stderr.String(), stdout.String())
	}
	rep := readSamplingReport(t, out)
	if rep.Status != "RESTRICTED" {
		t.Fatalf("status=%s, want RESTRICTED", rep.Status)
	}
	var next samplingHistory
	b, err := os.ReadFile(historyOut)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &next); err != nil {
		t.Fatal(err)
	}
	if next.Status != "RESTRICTED" || next.ConsecutiveAnomalies != 2 {
		t.Fatalf("history-out=%+v", next)
	}
}

func TestSamplingAuditRejectsTamperedReveal(t *testing.T) {
	candidates := testCandidates(4, sampling.SuccessObserved)
	candPath, commitPath, _ := writeSamplingFixture(t, candidates, "high_assurance")
	tree, err := sampling.BuildTree(candidates)
	if err != nil {
		t.Fatal(err)
	}
	indices, err := sampling.Select(tree.Root, []byte("abcdef"), len(candidates), 2)
	if err != nil {
		t.Fatal(err)
	}
	reveal, err := sampling.BuildReveal(candidates, indices)
	if err != nil {
		t.Fatal(err)
	}
	reveal.Samples[0].Candidate.Result = sampling.NoResponse
	revealPath := filepath.Join(t.TempDir(), "reveal.json")
	writeTestJSON(t, revealPath, reveal)
	out := filepath.Join(t.TempDir(), "report.json")
	var stdout, stderr bytes.Buffer
	code := runSamplingAudit([]string{
		"-candidates", candPath,
		"-commitment", commitPath,
		"-reveal", revealPath,
		"-seed", "abcdef",
		"-tier", "high_assurance",
		"-min-samples", "2",
		"-out", out,
	}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("code=%d, want 1; stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "leaf hash") && !strings.Contains(stderr.String(), "reveal") {
		t.Fatalf("stderr=%s", stderr.String())
	}
}

func TestSamplingAuditRejectsCommitmentMismatch(t *testing.T) {
	candidates := testCandidates(4, sampling.SuccessObserved)
	candPath, commitPath, _ := writeSamplingFixture(t, candidates, "high_assurance")
	var commitment sampling.Commitment
	b, err := os.ReadFile(commitPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &commitment); err != nil {
		t.Fatal(err)
	}
	commitment.Count++
	writeTestJSON(t, commitPath, commitment)
	out := filepath.Join(t.TempDir(), "report.json")
	var stdout, stderr bytes.Buffer
	code := runSamplingAudit([]string{
		"-candidates", candPath,
		"-commitment", commitPath,
		"-seed", "abcdef",
		"-tier", "high_assurance",
		"-min-samples", "2",
		"-out", out,
	}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("code=%d, want 1; stderr=%s", code, stderr.String())
	}
}

func readSamplingReport(t *testing.T, path string) samplingAuditReport {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rep samplingAuditReport
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestSamplingAuditWritesAdmissionStatus(t *testing.T) {
	candidates := testCandidates(4, sampling.NoResponse)
	candPath, commitPath, _ := writeSamplingFixture(t, candidates, "high_assurance")
	dir := t.TempDir()
	out := filepath.Join(dir, "report.json")
	statusOut := filepath.Join(dir, "status.json")
	var stdout, stderr bytes.Buffer
	code := runSamplingAudit([]string{
		"-candidates", candPath,
		"-commitment", commitPath,
		"-seed", "abcdef",
		"-tier", "high_assurance",
		"-min-samples", "2",
		"-out", out,
		"-status-out", statusOut,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, stderr.String())
	}
	var status map[string]string
	b, err := os.ReadFile(statusOut)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &status); err != nil {
		t.Fatal(err)
	}
	if status["exit-1"] != "WATCH" {
		t.Fatalf("status=%v", status)
	}
}

func TestSamplingAuditRevealOnlyWithoutPrivateCandidates(t *testing.T) {
	candidates := testCandidates(6, sampling.SuccessObserved)
	_, commitPath, _ := writeSamplingFixture(t, candidates, "high_assurance")
	tree, err := sampling.BuildTree(candidates)
	if err != nil {
		t.Fatal(err)
	}
	seedHex := "deadbeef01020304"
	seed, err := hex.DecodeString(seedHex)
	if err != nil {
		t.Fatal(err)
	}
	// high_assurance rate = 0.50 -> ceil(0.50*6) = 3 samples.
	indices, err := sampling.Select(tree.Root, seed, len(candidates), 3)
	if err != nil {
		t.Fatal(err)
	}
	reveal, err := sampling.BuildReveal(candidates, indices)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	revealPath := filepath.Join(dir, "reveal.json")
	writeTestJSON(t, revealPath, reveal)
	out := filepath.Join(dir, "report.json")
	var stdout, stderr bytes.Buffer
	code := runSamplingAudit([]string{
		"-commitment", commitPath,
		"-reveal", revealPath,
		"-seed", seedHex,
		"-tier", "high_assurance",
		"-min-samples", "2",
		"-out", out,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("reveal-only audit failed code=%d stderr=%s", code, stderr.String())
	}
	rep := readSamplingReport(t, out)
	if rep.RevealSource != "client_reveal" || rep.CommitmentCount != len(candidates) || rep.Selected != 3 || rep.Status != "NORMAL" {
		t.Fatalf("unexpected reveal-only report: %+v", rep)
	}
}
