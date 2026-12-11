package observer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Key is an independent observer identity. The observer never reuses the exit
// meter key or the auditor key.
type Key struct {
	Public  ed25519.PublicKey
	Private ed25519.PrivateKey
}

// GenerateKey creates a fresh observer key.
func GenerateKey() (Key, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Key{}, fmt.Errorf("observer: generate key: %w", err)
	}
	return Key{Public: pub, Private: priv}, nil
}

// KeyFromSeed derives an observer key from a 32-byte Ed25519 seed.
func KeyFromSeed(seed []byte) (Key, error) {
	if len(seed) != ed25519.SeedSize {
		return Key{}, fmt.Errorf("observer: seed is %d bytes, want %d", len(seed), ed25519.SeedSize)
	}
	priv := ed25519.NewKeyFromSeed(append([]byte(nil), seed...))
	return Key{
		Public:  priv.Public().(ed25519.PublicKey),
		Private: priv,
	}, nil
}

// LoadKey reads a hex-encoded 32-byte seed or 64-byte private key.
func LoadKey(path string) (Key, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Key{}, fmt.Errorf("observer: read key %q: %w", path, err)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return Key{}, fmt.Errorf("observer: key %q is not hex: %w", path, err)
	}
	switch len(raw) {
	case ed25519.SeedSize:
		return KeyFromSeed(raw)
	case ed25519.PrivateKeySize:
		priv := ed25519.PrivateKey(append([]byte(nil), raw...))
		pub := priv.Public().(ed25519.PublicKey)
		if !bytes.Equal(pub, priv[32:]) {
			return Key{}, errors.New("observer: private key has an inconsistent public half")
		}
		return Key{Public: pub, Private: priv}, nil
	default:
		return Key{}, fmt.Errorf("observer: key %q is %d bytes, want %d or %d",
			path, len(raw), ed25519.SeedSize, ed25519.PrivateKeySize)
	}
}

// LoadOrCreateKey loads an observer key, creating a new 0600 key file when the
// path does not exist. The seed is written, not the expanded private key.
func LoadOrCreateKey(path string) (Key, error) {
	if path == "" {
		return Key{}, errors.New("observer: key path is required")
	}
	key, err := LoadKey(path)
	if err == nil {
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return Key{}, err
	}
	key, err = GenerateKey()
	if err != nil {
		return Key{}, err
	}
	seed := key.Private.Seed()
	body := []byte(hex.EncodeToString(seed) + "\n")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		// Another process may have created it between the read and the
		// exclusive create; use that key rather than failing.
		if os.IsExist(err) {
			return LoadKey(path)
		}
		return Key{}, fmt.Errorf("observer: create key %q: %w", path, err)
	}
	if _, err := f.Write(body); err != nil {
		f.Close()
		return Key{}, fmt.Errorf("observer: write key %q: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return Key{}, fmt.Errorf("observer: close key %q: %w", path, err)
	}
	return key, nil
}
