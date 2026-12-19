package supervisor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"dvpn-sim/internal/lab/events"
	"dvpn-sim/internal/runtimeview"
)

func shortTempRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "dl-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestRunDirMarkerAndCleanSafety(t *testing.T) {
	root := shortTempRoot(t)
	rd, err := CreateRunDir(root, "scheme-a-local", "fixed")
	if err != nil {
		t.Fatalf("CreateRunDir: %v", err)
	}
	if st, err := os.Stat(rd.Path); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("expected 0700 run dir, got %v err=%v", st.Mode().Perm(), err)
	}

	// Unmarked directory MUST be refused by CleanRunDir.
	unmarked := filepath.Join(root, "dvpn-lab-unmarked")
	if err := os.MkdirAll(unmarked, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := CleanRunDir(root, "unmarked"); err == nil {
		t.Fatal("expected CleanRunDir to refuse unmarked directory")
	}
	// Path traversal MUST be refused.
	if _, err := CleanRunDir(root, "../evil"); err == nil {
		t.Fatal("expected CleanRunDir to refuse path traversal")
	}

	runs, err := ListRuns(root)
	if err != nil || len(runs) != 1 || runs[0].RunID != rd.RunID {
		t.Fatalf("unexpected ListRuns: %+v err=%v", runs, err)
	}

	// Marker-verified run dir cleans cleanly.
	if _, err := CleanRunDir(root, rd.RunID); err != nil {
		t.Fatalf("CleanRunDir verified run failed: %v", err)
	}
	if _, err := os.Stat(rd.Path); !os.IsNotExist(err) {
		t.Fatalf("expected cleaned run dir to be removed")
	}
}

func TestSupervisorStartStopProcessOnlyOwnPID(t *testing.T) {
	dir := t.TempDir()
	bus := events.NewBus(32)
	sup := New("run-test", bus)
	info, err := sup.StartProcess(ProcessSpec{
		Name:    "sleeper",
		Role:    "infra",
		Binary:  "/bin/sleep",
		Args:    []string{"30"},
		Dir:     dir,
		LogPath: filepath.Join(dir, "sleeper.log"),
	})
	if err != nil {
		t.Fatalf("StartProcess: %v", err)
	}
	if info.PID <= 0 || !sup.IsAlive("sleeper") {
		t.Fatalf("expected running process, got %+v", info)
	}
	sup.MarkRunning("sleeper")
	if err := sup.StopProcess("sleeper", 2*time.Second); err != nil {
		t.Fatalf("StopProcess: %v", err)
	}
	if sup.IsAlive("sleeper") {
		t.Fatal("expected process to be stopped")
	}
	snap := sup.Snapshot()
	if len(snap) != 1 || snap[0].State != runtimeview.ProcessStopped {
		t.Fatalf("unexpected process snapshot: %+v", snap)
	}
}

func TestCreateRunDirNeverCollidesInTightLoop(t *testing.T) {
	root := shortTempRoot(t)
	// Pre-create an unrelated sibling directory to guarantee CreateRunDir never overwrites or enters it.
	sibling := filepath.Join(root, "dvpn-lab-existing-user-dir")
	if err := os.MkdirAll(sibling, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(sibling, "keep.txt")
	if err := os.WriteFile(sentinel, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}

	seen := make(map[string]struct{}, 25)
	for i := 0; i < 25; i++ {
		rd, err := CreateRunDir(root, "component", "fixed")
		if err != nil {
			t.Fatalf("CreateRunDir #%d: %v", i, err)
		}
		if _, dup := seen[rd.RunID]; dup {
			t.Fatalf("duplicate RunID generated: %q", rd.RunID)
		}
		seen[rd.RunID] = struct{}{}
		if _, err := VerifyRunMarker(root, rd.RunID); err != nil {
			t.Fatalf("VerifyRunMarker(%q): %v", rd.RunID, err)
		}
	}

	raw, err := os.ReadFile(sentinel)
	if err != nil || string(raw) != "untouched" {
		t.Fatalf("pre-existing sibling sentinel was disturbed: %q err=%v", string(raw), err)
	}
}

func TestMarkExternalDeduplicatesUnchangedProcessEvents(t *testing.T) {
	bus := events.NewBus(32)
	sup := New("run-dedup", bus)
	info := ProcessInfo{
		Name:       "relay-1",
		Role:       "relay",
		State:      runtimeview.ProcessRunning,
		PID:        12345,
		ListenAddr: "10.202.0.1:18401",
	}
	for i := 0; i < 10; i++ {
		sup.MarkExternal(info)
	}
	if st := bus.Stats(); st.PublishedTotal != 1 {
		t.Fatalf("expected exactly 1 event for 10 identical MarkExternal calls, got %d", st.PublishedTotal)
	}
	info.State = runtimeview.ProcessStopped
	sup.MarkExternal(info)
	if st := bus.Stats(); st.PublishedTotal != 2 {
		t.Fatalf("expected 2nd event on real state change, got %d", st.PublishedTotal)
	}
}

func TestCreateRunDirRejectsOverlongUDSPathsIncludingNonASCII(t *testing.T) {
	// 1. Normal path succeeds and passes UDS budget validation.
	normalRoot := shortTempRoot(t)
	rd, err := CreateRunDir(normalRoot, "scheme-a-evm-local", "fixed")
	if err != nil {
		t.Fatalf("normal CreateRunDir failed: %v", err)
	}
	if err := ValidateUDSPathBudget(rd.Path); err != nil {
		t.Fatalf("normal RunDir failed UDS budget check: %v", err)
	}

	// 2. Overlong ASCII root fails BEFORE creating any RunDir or marker.
	longASCIIRoot := filepath.Join(shortTempRoot(t), strings.Repeat("a", 55))
	if err := os.MkdirAll(longASCIIRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateRunDir(longASCIIRoot, "scheme-a-evm-local", "fixed"); err == nil {
		t.Fatal("expected overlong ASCII root to fail UDS byte-length check")
	} else if !strings.Contains(err.Error(), "107 bytes") || !strings.Contains(err.Error(), "DVPN_LAB_ROOT") {
		t.Fatalf("unexpected error wording: %v", err)
	}
	if entries, _ := os.ReadDir(longASCIIRoot); len(entries) != 0 {
		t.Fatalf("overlong ASCII root left %d partial directories behind", len(entries))
	}

	// 3. Non-ASCII UTF-8 root: only 20 runes but 60 UTF-8 bytes ->
	// must be judged strictly by byte length len(path), NOT Unicode rune count!
	utf8Segment := strings.Repeat("测", 20) // 20 runes = 60 UTF-8 bytes
	longUTF8Root := filepath.Join(shortTempRoot(t), utf8Segment)
	if err := os.MkdirAll(longUTF8Root, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateRunDir(longUTF8Root, "scheme-a-evm-local", "fixed"); err == nil {
		t.Fatal("expected multi-byte UTF-8 root exceeding 107 bytes to fail")
	}
	if entries, _ := os.ReadDir(longUTF8Root); len(entries) != 0 {
		t.Fatalf("overlong UTF-8 root left %d partial directories behind", len(entries))
	}
}

func TestCreateRunDirConcurrentBarrierNoCollision(t *testing.T) {
	root := shortTempRoot(t)
	sibling := filepath.Join(root, "dvpn-lab-user-preserved")
	if err := os.MkdirAll(sibling, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(sibling, "sentinel.txt")
	if err := os.WriteFile(sentinel, []byte("USER-SENTINEL-OK"), 0o600); err != nil {
		t.Fatal(err)
	}

	const workers = 48
	barrier := make(chan struct{})
	type result struct {
		rd  *RunDir
		err error
	}
	results := make([]result, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		idx := i
		go func() {
			defer wg.Done()
			<-barrier
			rd, err := CreateRunDir(root, "component", "fixed")
			if err == nil {
				err = rd.SaveManifest(&RunManifest{
					Schema:      "dvpn-lab-manifest/v1",
					RunID:       rd.RunID,
					Profile:     "component",
					PaddingMode: "fixed",
					RunDir:      rd.Path,
					CreatedAt:   time.Now().UTC(),
					Status:      "CREATED",
				})
			}
			results[idx] = result{rd: rd, err: err}
		}()
	}
	close(barrier)
	wg.Wait()

	seenIDs := make(map[string]struct{}, workers)
	seenPaths := make(map[string]struct{}, workers)
	for i, res := range results {
		if res.err != nil {
			t.Fatalf("worker %d failed: %v", i, res.err)
		}
		if _, dup := seenIDs[res.rd.RunID]; dup {
			t.Fatalf("concurrent duplicate RunID: %q", res.rd.RunID)
		}
		seenIDs[res.rd.RunID] = struct{}{}
		if _, dup := seenPaths[res.rd.Path]; dup {
			t.Fatalf("concurrent duplicate RunDir path: %q", res.rd.Path)
		}
		seenPaths[res.rd.Path] = struct{}{}

		st, err := os.Stat(res.rd.Path)
		if err != nil || st.Mode().Perm() != 0o700 {
			t.Fatalf("worker %d bad dir perms %v err=%v", i, st.Mode().Perm(), err)
		}
		if _, err := VerifyRunMarker(root, res.rd.RunID); err != nil {
			t.Fatalf("worker %d marker check failed: %v", i, err)
		}
		raw, err := os.ReadFile(res.rd.ManifestPath)
		if err != nil {
			t.Fatalf("worker %d read manifest: %v", i, err)
		}
		var m RunManifest
		if err := json.Unmarshal(raw, &m); err != nil || m.RunID != res.rd.RunID {
			t.Fatalf("worker %d manifest run_id mismatch: %q vs %q err=%v", i, m.RunID, res.rd.RunID, err)
		}
	}

	raw, err := os.ReadFile(sentinel)
	if err != nil || string(raw) != "USER-SENTINEL-OK" {
		t.Fatalf("pre-existing sibling sentinel was disturbed: %q err=%v", string(raw), err)
	}
}
