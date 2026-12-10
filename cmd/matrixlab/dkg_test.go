package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"dvpn-sim/internal/threshold"
)

// TestDKGCommandWritesSplitArtifacts checks the CLI contract: the -out file is
// public-only and each per-AS file contains exactly one share.
func TestDKGCommandWritesSplitArtifacts(t *testing.T) {
	dir := t.TempDir()
	publicPath := filepath.Join(dir, "dkg.json")
	sharesDir := filepath.Join(dir, "as-shares")
	dkgCmd([]string{"-out", publicPath, "-shares-dir", sharesDir})

	raw, err := os.ReadFile(publicPath)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if _, ok := fields["shares"]; ok {
		t.Fatalf("public DKG contains a shares field: %s", raw)
	}
	if _, ok := fields["share"]; ok {
		t.Fatalf("public DKG contains a share field: %s", raw)
	}
	pub, err := threshold.LoadPublicDKG(publicPath, threshold.NewSuite())
	if err != nil {
		t.Fatalf("LoadPublicDKG: %v", err)
	}
	if pub.Threshold != threshold.DefaultThreshold || len(pub.Commits) != threshold.DefaultThreshold {
		t.Fatalf("public DKG = t%d/%d commits", pub.Threshold, len(pub.Commits))
	}

	for i := 0; i < threshold.NumNodes; i++ {
		path := filepath.Join(sharesDir, fmt.Sprintf("as%d-share.json", i))
		share, err := threshold.LoadASShare(path, threshold.NewSuite())
		if err != nil {
			t.Fatalf("LoadASShare %d: %v", i, err)
		}
		if share.Index != uint32(i) || share.NumNodes != threshold.NumNodes {
			t.Fatalf("share %d metadata: index=%d n=%d", i, share.Index, share.NumNodes)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var fs map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fs); err != nil {
			t.Fatal(err)
		}
		if _, ok := fs["shares"]; ok {
			t.Fatalf("AS %d share file contains a shares array", i)
		}
	}
}
