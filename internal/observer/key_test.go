package observer_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"dvpn-sim/internal/observer"
)

func TestObserverKeyLoadAndCreate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "observer.key")
	key, err := observer.LoadOrCreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(key.Public) != ed25519.PublicKeySize || len(key.Private) != ed25519.PrivateKeySize {
		t.Fatalf("bad key sizes pub=%d priv=%d", len(key.Public), len(key.Private))
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("key mode=%o, want 600", got)
	}
	again, err := observer.LoadOrCreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if !again.Public.Equal(key.Public) {
		t.Fatal("reloading the key changed the public key")
	}

	// A 64-byte private key file is also accepted.
	privPath := filepath.Join(t.TempDir(), "observer.priv")
	if err := os.WriteFile(privPath, []byte(hex.EncodeToString(key.Private)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := observer.LoadKey(privPath)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Public.Equal(key.Public) {
		t.Fatal("private key file loaded a different public key")
	}
}

func TestObserverKeyRejectsMalformedFiles(t *testing.T) {
	if _, err := observer.KeyFromSeed([]byte("short")); err == nil {
		t.Fatal("short seed accepted")
	}
	for name, body := range map[string]string{
		"not-hex":   "zzzz\n",
		"short":     "00\n",
		"bad-priv":  "00aa\n",
		"empty":     "",
		"wrong-len": hex.EncodeToString(make([]byte, 33)) + "\n",
	} {
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := observer.LoadKey(path); err == nil {
			t.Fatalf("%s key file was accepted", name)
		}
	}
}
