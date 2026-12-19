package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"dvpn-sim/internal/usage"
)

// quotaLedgerVersion is the on-disk format version of the relay's local quota
// sidecar. It is independent of chainstore.StateVersion and the Grant schema.
const quotaLedgerVersion = 1

// quotaLedgerState is the durable cap accounting for one Grant lineage. The
// ledger deliberately stores no payload, sequence list or private key material.
// DebitedBytes/DebitedPackets are the conservative total of committed plus
// in-flight (reserved) usage. A crash before Commit/Release therefore keeps the
// reservation counted on restart and can never reset the cap.
type quotaLedgerState struct {
	Version int `json:"version"`

	LineageHash string `json:"lineage_hash"`
	Session     string `json:"session"`
	Client      string `json:"client"`
	Budget      string `json:"budget_subject"`
	Node        string `json:"node"`
	Link        string `json:"link"`
	Direction   string `json:"direction"`
	Epoch       int64  `json:"epoch"`

	GrantHash    string `json:"grant_hash"`
	GrantVersion uint64 `json:"grant_version"`
	ClientPub    []byte `json:"client_pub"`
	ReceiptPub   []byte `json:"receipt_pub"`

	MaxBytes   int64 `json:"max_bytes"`
	MaxPackets int64 `json:"max_packets"`
	Price      int64 `json:"price"`
	Expiry     int64 `json:"expiry"`

	DebitedBytes   int64 `json:"debited_bytes"`
	DebitedPackets int64 `json:"debited_packets"`
}

type quotaLedger struct {
	lockPath  string
	statePath string
	lockFile  *os.File
	state     quotaLedgerState
	closed    bool
}

func quotaLineageKey(g *usage.Grant) string {
	return fmt.Sprintf("%s\x00%s\x00%s\x00%d\x00%s\x00%s",
		g.Client, g.Session, g.Node, g.Epoch, g.Link, g.Direction)
}

func quotaLineageHash(g *usage.Grant) string {
	sum := sha256.Sum256([]byte(quotaLineageKey(g)))
	return hex.EncodeToString(sum[:])
}

func validatePersistentGrant(g *usage.Grant) error {
	if g == nil {
		return errors.New("matrixlab: persistent quota requires a grant")
	}
	if g.Expiry <= 0 {
		return fmt.Errorf("matrixlab: persistent quota requires positive grant expiry, got %d", g.Expiry)
	}
	if g.MaxBytes < 0 || g.MaxPackets < 0 || g.Price < 0 {
		return fmt.Errorf("matrixlab: grant has negative cap/price %d/%d/%d", g.MaxBytes, g.MaxPackets, g.Price)
	}
	if g.Epoch <= 0 {
		return fmt.Errorf("matrixlab: grant epoch %d is not positive", g.Epoch)
	}
	if !usage.VerifyGrant(*g) {
		return errors.New("matrixlab: persistent quota requires a valid signed grant")
	}
	return nil
}

func ledgerStateForGrant(g *usage.Grant) (quotaLedgerState, error) {
	hash, err := usage.GrantHash(*g)
	if err != nil {
		return quotaLedgerState{}, err
	}
	return quotaLedgerState{
		Version:      quotaLedgerVersion,
		LineageHash:  quotaLineageHash(g),
		Session:      g.Session,
		Client:       g.Client,
		Budget:       g.BudgetSubject,
		Node:         g.Node,
		Link:         g.Link,
		Direction:    g.Direction,
		Epoch:        g.Epoch,
		GrantHash:    hash,
		GrantVersion: g.GrantVersion,
		ClientPub:    append([]byte(nil), g.Pub...),
		ReceiptPub:   append([]byte(nil), g.ReceiptPub...),
		MaxBytes:     g.MaxBytes,
		MaxPackets:   g.MaxPackets,
		Price:        g.Price,
		Expiry:       g.Expiry,
	}, nil
}

func reconcileLedgerState(st quotaLedgerState, g *usage.Grant) (quotaLedgerState, error) {
	if st.Version != quotaLedgerVersion {
		return quotaLedgerState{}, fmt.Errorf("matrixlab: unsupported quota ledger version %d (want %d)", st.Version, quotaLedgerVersion)
	}
	if st.LineageHash != quotaLineageHash(g) ||
		st.Session != g.Session || st.Client != g.Client || st.Node != g.Node ||
		st.Link != g.Link || st.Direction != g.Direction || st.Epoch != g.Epoch {
		return quotaLedgerState{}, errors.New("matrixlab: quota ledger lineage fields do not match the grant")
	}
	if st.MaxBytes < 0 || st.MaxPackets < 0 || st.Price < 0 || st.Expiry <= 0 || st.GrantVersion == 0 {
		return quotaLedgerState{}, errors.New("matrixlab: quota ledger has invalid numeric metadata")
	}
	if st.DebitedBytes < 0 || st.DebitedPackets < 0 ||
		st.DebitedBytes > st.MaxBytes || st.DebitedPackets > st.MaxPackets {
		return quotaLedgerState{}, fmt.Errorf("matrixlab: quota ledger debited=%d/%d exceeds cap=%d/%d or is negative",
			st.DebitedBytes, st.DebitedPackets, st.MaxBytes, st.MaxPackets)
	}
	if !bytes.Equal(st.ClientPub, g.Pub) || !bytes.Equal(st.ReceiptPub, g.ReceiptPub) ||
		st.Budget != g.BudgetSubject {
		return quotaLedgerState{}, errors.New("matrixlab: quota ledger binding fields differ from the grant")
	}
	if g.GrantVersion < st.GrantVersion {
		return quotaLedgerState{}, fmt.Errorf("matrixlab: grant version %d is older than ledger version %d",
			g.GrantVersion, st.GrantVersion)
	}
	next, err := ledgerStateForGrant(g)
	if err != nil {
		return quotaLedgerState{}, err
	}
	next.DebitedBytes = st.DebitedBytes
	next.DebitedPackets = st.DebitedPackets
	if g.GrantVersion == st.GrantVersion {
		if next.GrantHash != st.GrantHash {
			return quotaLedgerState{}, errors.New("matrixlab: different grant hashes share the same lineage version")
		}
		// Same signed document: all signed metadata must agree exactly.
		if next.MaxBytes != st.MaxBytes || next.MaxPackets != st.MaxPackets ||
			next.Price != st.Price || next.Expiry != st.Expiry {
			return quotaLedgerState{}, errors.New("matrixlab: quota ledger metadata does not match the signed grant")
		}
		return next, nil
	}
	// Higher version: replacement/extension rules mirror chainstore lineage
	// protections so a fresh hash cannot reset already-debited usage.
	if next.Price != st.Price {
		return quotaLedgerState{}, errors.New("matrixlab: replacement grant price changed within lineage")
	}
	if next.MaxBytes < st.MaxBytes || next.MaxPackets < st.MaxPackets || next.Expiry < st.Expiry {
		return quotaLedgerState{}, errors.New("matrixlab: replacement grant shrinks cap or expiry within lineage")
	}
	if next.MaxBytes < st.DebitedBytes || next.MaxPackets < st.DebitedPackets {
		return quotaLedgerState{}, errors.New("matrixlab: replacement grant cap is below debited usage")
	}
	return next, nil
}

func writeQuotaLedgerAtomic(path string, st quotaLedgerState) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("matrixlab: encode quota ledger: %w", err)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".quota-ledger-*.tmp")
	if err != nil {
		return fmt.Errorf("matrixlab: create quota ledger temp: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("matrixlab: chmod quota ledger temp: %w", err)
	}
	if _, err := tmp.Write(b); err != nil {
		cleanup()
		return fmt.Errorf("matrixlab: write quota ledger temp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("matrixlab: sync quota ledger temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("matrixlab: close quota ledger temp: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("matrixlab: replace quota ledger: %w", err)
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func readQuotaLedger(path string) (quotaLedgerState, bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return quotaLedgerState{}, false, nil
		}
		return quotaLedgerState{}, false, fmt.Errorf("matrixlab: read quota ledger: %w", err)
	}
	var st quotaLedgerState
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return quotaLedgerState{}, false, fmt.Errorf("matrixlab: decode quota ledger: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return quotaLedgerState{}, false, errors.New("matrixlab: quota ledger has trailing data")
		}
		return quotaLedgerState{}, false, fmt.Errorf("matrixlab: quota ledger trailing data: %w", err)
	}
	return st, true, nil
}

func openQuotaLedger(g *usage.Grant, stateDir string) (*quotaLedger, error) {
	if err := validatePersistentGrant(g); err != nil {
		return nil, err
	}
	if stateDir == "" {
		return nil, errors.New("matrixlab: quota state directory is empty")
	}
	absDir, err := filepath.Abs(stateDir)
	if err != nil {
		return nil, fmt.Errorf("matrixlab: resolve quota state directory: %w", err)
	}
	if err := os.MkdirAll(absDir, 0o700); err != nil {
		return nil, fmt.Errorf("matrixlab: create quota state directory: %w", err)
	}
	info, err := os.Stat(absDir)
	if err != nil {
		return nil, fmt.Errorf("matrixlab: stat quota state directory: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("matrixlab: quota state path %q is not a directory", absDir)
	}
	lineage := quotaLineageHash(g)
	lockPath := filepath.Join(absDir, "quota-"+lineage+".lock")
	statePath := filepath.Join(absDir, "quota-"+lineage+".json")

	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("matrixlab: open quota lease: %w", err)
	}
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lockFile.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, fmt.Errorf("matrixlab: quota lease for grant lineage %s is already held", lineage)
		}
		return nil, fmt.Errorf("matrixlab: acquire quota lease: %w", err)
	}
	releaseLock := func() {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
	}

	want, err := ledgerStateForGrant(g)
	if err != nil {
		releaseLock()
		return nil, err
	}
	stored, exists, err := readQuotaLedger(statePath)
	if err != nil {
		releaseLock()
		return nil, err
	}
	state := want
	if exists {
		state, err = reconcileLedgerState(stored, g)
		if err != nil {
			releaseLock()
			return nil, err
		}
	}
	// Persist metadata on first open or replacement so a later read cannot see
	// stale cap/version/binding fields or silently regenerate a lost ledger.
	if err := writeQuotaLedgerAtomic(statePath, state); err != nil {
		releaseLock()
		return nil, err
	}
	return &quotaLedger{
		lockPath:  lockPath,
		statePath: statePath,
		lockFile:  lockFile,
		state:     state,
	}, nil
}

func (l *quotaLedger) setDebited(bytes, packets int64) error {
	if l == nil {
		return errors.New("matrixlab: nil quota ledger")
	}
	if l.closed {
		return errors.New("matrixlab: quota ledger is closed")
	}
	if bytes < 0 || packets < 0 {
		return errors.New("matrixlab: quota ledger debited usage cannot be negative")
	}
	if bytes > l.state.MaxBytes || packets > l.state.MaxPackets {
		return fmt.Errorf("matrixlab: quota ledger debited=%d/%d exceeds cap=%d/%d",
			bytes, packets, l.state.MaxBytes, l.state.MaxPackets)
	}
	next := l.state
	next.DebitedBytes = bytes
	next.DebitedPackets = packets
	if err := writeQuotaLedgerAtomic(l.statePath, next); err != nil {
		return err
	}
	l.state = next
	return nil
}

func (l *quotaLedger) Close() error {
	if l == nil || l.closed {
		return nil
	}
	l.closed = true
	var firstErr error
	if l.lockFile != nil {
		if err := syscall.Flock(int(l.lockFile.Fd()), syscall.LOCK_UN); err != nil {
			firstErr = err
		}
		if err := l.lockFile.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		l.lockFile = nil
	}
	return firstErr
}

// openPersistentUsageQuota opens the exclusive lease and durable ledger for a
// signed Grant lineage. It fails closed on invalid/locked/corrupt/unwritable
// state; there is no silent fallback to an in-memory quota.
func openPersistentUsageQuota(g *usage.Grant, stateDir string) (*usageQuota, error) {
	ledger, err := openQuotaLedger(g, stateDir)
	if err != nil {
		return nil, err
	}
	q := newUsageQuota(g)
	if q == nil {
		_ = ledger.Close()
		return nil, errors.New("matrixlab: persistent quota requires a grant")
	}
	q.usedBytes = ledger.state.DebitedBytes
	q.usedPkts = ledger.state.DebitedPackets
	q.reservedBytes = 0
	q.reservedPkts = 0
	q.ledger = ledger
	q.now = time.Now
	return q, nil
}

// openRelayUsageQuota is the relay startup helper. No configured grant keeps
// the legacy nil/unlimited data path; a configured grant always uses the
// persistent fail-closed ledger keyed by its lineage.
func openRelayUsageQuota(g *usage.Grant, grantPath, stateDir string) (*usageQuota, error) {
	if g == nil {
		return nil, nil
	}
	if stateDir == "" {
		if grantPath == "" {
			return nil, errors.New("matrixlab: grant path required to derive quota state directory")
		}
		stateDir = filepath.Dir(grantPath)
	}
	return openPersistentUsageQuota(g, stateDir)
}
