package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dvpn-sim/internal/matrix"
	"dvpn-sim/internal/torpath"
)

func TestCheckExitAdmissionStatus(t *testing.T) {
	c := matrix.ClientFile{
		ExitPub:        []byte("01234567890123456789012345678901"),
		ExitOperatorID: "operator-1",
		ExitTier:       "basic",
	}
	if err := checkExitAdmission(c, "", map[string]string{"operator-1": torpath.StatusNormal}); err != nil {
		t.Fatalf("NORMAL rejected: %v", err)
	}
	if err := checkExitAdmission(c, "", map[string]string{"operator-1": torpath.StatusWatch}); err != nil {
		t.Fatalf("WATCH rejected: %v", err)
	}
	for _, status := range []string{torpath.StatusRestricted, torpath.StatusSuspended, torpath.StatusSlashed} {
		if err := checkExitAdmission(c, "", map[string]string{"operator-1": status}); err == nil {
			t.Fatalf("%s admitted", status)
		}
	}
	// Missing status is admitted (absence is not a penalty).
	if err := checkExitAdmission(c, "", nil); err != nil {
		t.Fatalf("missing status rejected: %v", err)
	}
	// Empty operator id falls back to the per-epoch pub.
	c.ExitOperatorID = ""
	c.ExitPub = []byte("01234567890123456789012345678901")
	if err := checkExitAdmission(c, "", map[string]string{auditNodeID(c): torpath.StatusRestricted}); err == nil {
		t.Fatal("per-epoch id restriction admitted")
	}
}

func TestCheckExitAdmissionTier(t *testing.T) {
	c := matrix.ClientFile{
		ExitPub:        []byte("01234567890123456789012345678901"),
		ExitOperatorID: "operator-1",
		ExitTier:       "standard",
	}
	if err := checkExitAdmission(c, "basic", nil); err != nil {
		t.Fatalf("basic required, standard advertised: %v", err)
	}
	if err := checkExitAdmission(c, "standard", nil); err != nil {
		t.Fatalf("standard required, standard advertised: %v", err)
	}
	if err := checkExitAdmission(c, "high_assurance", nil); err == nil {
		t.Fatal("high required, standard advertised admitted")
	}
	if err := checkExitAdmission(c, "bogus", nil); err == nil {
		t.Fatal("unknown required tier admitted")
	}
	c.ExitTier = ""
	if err := checkExitAdmission(c, "standard", nil); err == nil {
		t.Fatal("empty tier admitted for standard requirement")
	}
}

func TestLoadAdmissionStatusValidates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "status.json")
	if err := os.WriteFile(path, []byte(`{"operator-1":"RESTRICTED"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadAdmissionStatus(path)
	if err != nil {
		t.Fatal(err)
	}
	if got["operator-1"] != torpath.StatusRestricted {
		t.Fatalf("got %v", got)
	}
	if err := os.WriteFile(path, []byte(`{"operator-1":"TYPO"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAdmissionStatus(path); err == nil || !strings.Contains(err.Error(), "unknown") {
		t.Fatalf("typo status error=%v", err)
	}
}

func TestSamplingStatusFileShape(t *testing.T) {
	// Guard the JSON shape used by both audit-samples -status-out and
	// matrixlab -admission-status-file.
	m := map[string]string{"operator-1": "RESTRICTED"}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]string
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if back["operator-1"] != "RESTRICTED" {
		t.Fatalf("round trip=%v", back)
	}
}
