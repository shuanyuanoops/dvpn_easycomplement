package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadStatusFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "status.json")
	if err := os.WriteFile(path, []byte(`{"aabbcc":"RESTRICTED","ddeeff":"watch"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadStatusFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got["aabbcc"] != "RESTRICTED" || got["ddeeff"] != "WATCH" {
		t.Fatalf("status=%v", got)
	}
	if err := os.WriteFile(path, []byte(`{"aabbcc":"TYPO"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadStatusFile(path); err == nil || !strings.Contains(err.Error(), "unknown") {
		t.Fatalf("typo error=%v", err)
	}
}
