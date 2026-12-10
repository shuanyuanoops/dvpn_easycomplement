package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const dkgdIdentityFormat = "dvpn-sim/dkgd-identity/v1"

// identityDocument is the on-disk long-term identity of one AS. The Ed25519
// seed is the only secret; it is written with mode 0600.
type identityDocument struct {
	Format string `json:"format"`
	Seed   []byte `json:"seed"`
	Public []byte `json:"public"`
}

// loadOrCreateIdentity loads path if it exists, otherwise generates a new
// Ed25519 identity and stores it at path (mode 0600). An empty path generates
// an ephemeral identity (used only by throwaway test processes).
func loadOrCreateIdentity(path string) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	if path == "" {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		return pub, priv, nil
	}
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		var doc identityDocument
		if err := json.Unmarshal(b, &doc); err != nil {
			return nil, nil, fmt.Errorf("identity %s: %w", path, err)
		}
		if doc.Format != "" && doc.Format != dkgdIdentityFormat {
			return nil, nil, fmt.Errorf("identity %s: unsupported format %q", path, doc.Format)
		}
		if len(doc.Seed) != ed25519.SeedSize {
			return nil, nil, fmt.Errorf("identity %s: seed has %d bytes, want %d", path, len(doc.Seed), ed25519.SeedSize)
		}
		priv := ed25519.NewKeyFromSeed(doc.Seed)
		pub := priv.Public().(ed25519.PublicKey)
		if len(doc.Public) > 0 && !ed25519.PublicKey(doc.Public).Equal(pub) {
			return nil, nil, fmt.Errorf("identity %s: stored public key does not match the seed", path)
		}
		return pub, priv, nil
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, nil, err
		}
		seed := make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, nil, err
		}
		priv := ed25519.NewKeyFromSeed(seed)
		pub := priv.Public().(ed25519.PublicKey)
		doc := identityDocument{Format: dkgdIdentityFormat, Seed: seed, Public: pub}
		raw, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return nil, nil, err
		}
		if err := writeFile0600(path, raw); err != nil {
			return nil, nil, err
		}
		return pub, priv, nil
	default:
		return nil, nil, err
	}
}

// writeFile0600 writes b atomically and forces mode 0600 even if the target
// already existed with wider permissions.
func writeFile0600(path string, b []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".dkgd-id-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
