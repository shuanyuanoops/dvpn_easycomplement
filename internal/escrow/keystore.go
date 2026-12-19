package escrow

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	KeySetManifestStatusPending    = "PENDING"
	KeySetManifestStatusRegistered = "REGISTERED"
)

// KeySetManifestEntry tracks the local pre-write / on-chain registration
// lifecycle for an RSA issuer KeySet. It stores ONLY public metadata and hashes
// (never private key material or raw DER bytes).
type KeySetManifestEntry struct {
	KeyID         string `json:"key_id"`
	Operation     string `json:"operation"` // "register" or "rotate"
	OldKeyID      string `json:"old_key_id,omitempty"`
	Status        string `json:"status"` // PENDING | REGISTERED
	Denomination  uint64 `json:"denomination"`
	NotBefore     int64  `json:"not_before"`
	ExpiresAt     int64  `json:"expires_at"`
	PubKeyHashHex string `json:"pubkey_hash_hex"`
	RequestID     string `json:"request_id"`
	TxHash        string `json:"tx_hash,omitempty"`
	UpdatedAt     int64  `json:"updated_at"`
}

// KeySetManifestStore is an optional extension implemented by ExternalDirKeyStore
// to persist PENDING / REGISTERED KeySet states across crashes before/after tx broadcast.
type KeySetManifestStore interface {
	SaveKeySetManifestEntry(entry KeySetManifestEntry) error
	MarkKeySetRegistered(keyID, txHash string) error
	LoadKeySetManifest() (map[string]KeySetManifestEntry, error)
}

// KeyStore abstracts private-key storage so production VVA deployments do NOT
// keep Escrow Ed25519 or Issuer RSA private keys inline inside the plaintext
// state JSON file. Implementations may back onto an external restricted key
// directory (0700/0600), environment injection, or an OS/HSM vault.
type KeyStore interface {
	LoadOrCreateEscrowKey() (ed25519.PublicKey, ed25519.PrivateKey, error)
	SaveIssuerKey(keyID string, privDER []byte) error
	LoadIssuerKey(keyID string) ([]byte, error)
	ListIssuerKeys() ([]string, error)
}

// ExternalDirKeyStore stores VVA private keys outside the state JSON inside a
// dedicated 0700 directory (0600 per key file), with optional env override
// (EscrowPrivEnvVar, 64-byte Ed25519 private key or 32-byte seed in hex).
type ExternalDirKeyStore struct {
	Dir              string
	EscrowPrivEnvVar string
	manifestMu       sync.Mutex
}

// NewExternalDirKeyStore constructs a KeyStore writing private keys under dir
// (0700) instead of embedding them in the Escrow state JSON.
func NewExternalDirKeyStore(dir string) (*ExternalDirKeyStore, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, errors.New("escrow: external key store directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	return &ExternalDirKeyStore{
		Dir:              dir,
		EscrowPrivEnvVar: "DVPN_ESCROW_PRIV_HEX",
	}, nil
}

func (k *ExternalDirKeyStore) LoadOrCreateEscrowKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	// 1. Optional environment-injected Ed25519 key (32B seed or 64B priv hex).
	if k.EscrowPrivEnvVar != "" {
		if rawHex := strings.TrimSpace(os.Getenv(k.EscrowPrivEnvVar)); rawHex != "" {
			raw, err := hex.DecodeString(rawHex)
			if err != nil {
				return nil, nil, fmt.Errorf("escrow: invalid %s hex: %w", k.EscrowPrivEnvVar, err)
			}
			switch len(raw) {
			case ed25519.SeedSize:
				priv := ed25519.NewKeyFromSeed(raw)
				return priv.Public().(ed25519.PublicKey), priv, nil
			case ed25519.PrivateKeySize:
				priv := ed25519.PrivateKey(raw)
				return priv.Public().(ed25519.PublicKey), priv, nil
			default:
				return nil, nil, fmt.Errorf("escrow: invalid %s length %d (want 32 or 64 bytes)", k.EscrowPrivEnvVar, len(raw))
			}
		}
	}

	// 2. External restricted key file inside KeyStore Dir.
	keyPath := filepath.Join(k.Dir, "escrow.ed25519.key")
	if raw, err := os.ReadFile(keyPath); err == nil {
		b, derr := hex.DecodeString(strings.TrimSpace(string(raw)))
		if derr != nil || len(b) != ed25519.PrivateKeySize {
			return nil, nil, fmt.Errorf("escrow: corrupt external escrow key %s", keyPath)
		}
		priv := ed25519.PrivateKey(b)
		return priv.Public().(ed25519.PublicKey), priv, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	if err := writeSecretBytes0600(keyPath, []byte(hex.EncodeToString(priv)+"\n")); err != nil {
		return nil, nil, err
	}
	return pub, priv, nil
}

func (k *ExternalDirKeyStore) issuerKeyPath(keyID string) (string, error) {
	kid := strings.ToLower(strings.TrimSpace(keyID))
	raw, err := hex.DecodeString(kid)
	if err != nil || len(raw) != 16 {
		return "", errors.New("escrow: invalid key_id for key store path")
	}
	return filepath.Join(k.Dir, fmt.Sprintf("issuer-%s.pkcs1.der", kid)), nil
}

func (k *ExternalDirKeyStore) SaveIssuerKey(keyID string, privDER []byte) error {
	p, err := k.issuerKeyPath(keyID)
	if err != nil {
		return err
	}
	return writeSecretBytes0600(p, privDER)
}

func (k *ExternalDirKeyStore) LoadIssuerKey(keyID string) ([]byte, error) {
	p, err := k.issuerKeyPath(keyID)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(p)
}

// ListIssuerKeys enumerates all persisted 16-byte hex issuer KeyIDs stored in k.Dir.
func (k *ExternalDirKeyStore) ListIssuerKeys() ([]string, error) {
	entries, err := os.ReadDir(k.Dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var ids []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, "issuer-") || !strings.HasSuffix(name, ".pkcs1.der") {
			continue
		}
		kid := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(name, "issuer-"), ".pkcs1.der"))
		if raw, derr := hex.DecodeString(kid); derr == nil && len(raw) == 16 {
			ids = append(ids, kid)
		}
	}
	return ids, nil
}

func (k *ExternalDirKeyStore) manifestPath() string {
	return filepath.Join(k.Dir, "keyset-manifest.json")
}

// LoadKeySetManifest reads the persisted KeySet manifest map (keyed by lowercase keyID).
func (k *ExternalDirKeyStore) LoadKeySetManifest() (map[string]KeySetManifestEntry, error) {
	k.manifestMu.Lock()
	defer k.manifestMu.Unlock()
	return k.loadKeySetManifestLocked()
}

func (k *ExternalDirKeyStore) loadKeySetManifestLocked() (map[string]KeySetManifestEntry, error) {
	raw, err := os.ReadFile(k.manifestPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return make(map[string]KeySetManifestEntry), nil
		}
		return nil, err
	}
	var m map[string]KeySetManifestEntry
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("escrow: corrupt keyset manifest %s: %w", k.manifestPath(), err)
	}
	if m == nil {
		m = make(map[string]KeySetManifestEntry)
	}
	return m, nil
}

// SaveKeySetManifestEntry atomically upserts a KeySet manifest entry (0600 + file/dir sync).
func (k *ExternalDirKeyStore) SaveKeySetManifestEntry(entry KeySetManifestEntry) error {
	kid := strings.ToLower(strings.TrimSpace(entry.KeyID))
	if _, err := k.issuerKeyPath(kid); err != nil {
		return err
	}
	entry.KeyID = kid
	entry.OldKeyID = strings.ToLower(strings.TrimSpace(entry.OldKeyID))
	entry.PubKeyHashHex = strings.ToLower(strings.TrimSpace(entry.PubKeyHashHex))
	if entry.UpdatedAt == 0 {
		entry.UpdatedAt = time.Now().UTC().Unix()
	}

	k.manifestMu.Lock()
	defer k.manifestMu.Unlock()
	m, err := k.loadKeySetManifestLocked()
	if err != nil {
		return err
	}
	m[kid] = entry
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writeFileAtomic0600(k.manifestPath(), raw)
}

// MarkKeySetRegistered transitions an existing (or newly reconciled) manifest entry to REGISTERED.
func (k *ExternalDirKeyStore) MarkKeySetRegistered(keyID, txHash string) error {
	kid := strings.ToLower(strings.TrimSpace(keyID))
	if _, err := k.issuerKeyPath(kid); err != nil {
		return err
	}
	k.manifestMu.Lock()
	defer k.manifestMu.Unlock()
	m, err := k.loadKeySetManifestLocked()
	if err != nil {
		return err
	}
	entry, ok := m[kid]
	if !ok {
		entry = KeySetManifestEntry{KeyID: kid, Operation: "register"}
	}
	entry.Status = KeySetManifestStatusRegistered
	if strings.TrimSpace(txHash) != "" {
		entry.TxHash = strings.ToLower(strings.TrimSpace(txHash))
	}
	entry.UpdatedAt = time.Now().UTC().Unix()
	m[kid] = entry
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writeFileAtomic0600(k.manifestPath(), raw)
}

const (
	// AtomicWritePhasePreCommit indicates failure occurred BEFORE os.Rename
	// replaced the target path; the previous target file remains untouched.
	AtomicWritePhasePreCommit = "PRE_COMMIT"
	// AtomicWritePhaseDurabilityUnknown indicates os.Rename SUCCEEDED (the new
	// file is visible in the running OS), while parent directory Sync FAILED
	// (crash/power-loss durability of the directory entry is not guaranteed).
	AtomicWritePhaseDurabilityUnknown = "COMMIT_DURABILITY_UNKNOWN"
)

// AtomicWriteError classifies whether an atomic file update failed before
// replacing the target file or after rename during parent-directory Sync.
type AtomicWriteError struct {
	Phase string // AtomicWritePhasePreCommit | AtomicWritePhaseDurabilityUnknown
	Path  string
	Err   error
}

func (e *AtomicWriteError) Error() string {
	return fmt.Sprintf("escrow: atomic write %s (%s): %v", e.Path, e.Phase, e.Err)
}

func (e *AtomicWriteError) Unwrap() error { return e.Err }

type atomicWriteOps struct {
	syncFileFn func(f *os.File) error
	renameFn   func(oldpath, newpath string) error
	syncDirFn  func(dir string) error
}

func defaultAtomicWriteOps() atomicWriteOps {
	return atomicWriteOps{
		syncFileFn: func(f *os.File) error { return f.Sync() },
		renameFn:   os.Rename,
		syncDirFn:  syncDir,
	}
}

func writeSecretBytes0600(path string, data []byte) error {
	return writeFileAtomic0600(path, data)
}

// writeFileAtomic0600 writes data to a temporary file inside filepath.Dir(path),
// restricts mode to 0600, calls File.Sync, atomically renames into place, and
// syncs the parent directory so directory entries survive power loss / crash.
func writeFileAtomic0600(path string, data []byte) error {
	return writeFileAtomic0600WithOps(path, data, defaultAtomicWriteOps())
}

func writeFileAtomic0600WithOps(path string, data []byte, ops atomicWriteOps) error {
	if ops.syncFileFn == nil {
		ops.syncFileFn = func(f *os.File) error { return f.Sync() }
	}
	if ops.renameFn == nil {
		ops.renameFn = os.Rename
	}
	if ops.syncDirFn == nil {
		ops.syncDirFn = syncDir
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return &AtomicWriteError{Phase: AtomicWritePhasePreCommit, Path: path, Err: err}
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return &AtomicWriteError{Phase: AtomicWritePhasePreCommit, Path: path, Err: err}
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return &AtomicWriteError{Phase: AtomicWritePhasePreCommit, Path: path, Err: err}
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return &AtomicWriteError{Phase: AtomicWritePhasePreCommit, Path: path, Err: err}
	}
	if err := ops.syncFileFn(tmp); err != nil {
		cleanup()
		return &AtomicWriteError{Phase: AtomicWritePhasePreCommit, Path: path, Err: err}
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return &AtomicWriteError{Phase: AtomicWritePhasePreCommit, Path: path, Err: err}
	}
	if err := ops.renameFn(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return &AtomicWriteError{Phase: AtomicWritePhasePreCommit, Path: path, Err: err}
	}
	if err := ops.syncDirFn(dir); err != nil {
		return &AtomicWriteError{Phase: AtomicWritePhaseDurabilityUnknown, Path: path, Err: err}
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}
