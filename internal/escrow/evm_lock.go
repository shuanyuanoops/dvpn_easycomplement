package escrow

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ErrWriterLockHeld is returned when another process (or active backend instance
// on this host) already holds the exclusive advisory lock for the same VVA
// Ethereum writer account.
var ErrWriterLockHeld = errors.New("escrow/evm: single-writer VVA process lock is already held by another active process")

// ProcessLock holds an OS-level advisory exclusive flock (LOCK_EX|LOCK_NB)
// preventing two local processes from concurrently signing/broadcasting nonces
// for the same VVA Ethereum account.
//
// Scope boundary: advisory flock prevents concurrent writers on the same host
// only; it does NOT coordinate multiple distinct hosts sharing one private key.
type ProcessLock struct {
	mu   sync.Mutex
	path string
	file *os.File
}

// AcquireVVAProcessLock acquires a non-blocking exclusive OS file lock under
// dir (mode 0700) scoped to (chainID, vvaAddr). The lock is held for the
// lifetime of the ProcessLock and automatically released by the OS on crash.
func AcquireVVAProcessLock(dir string, chainID uint64, vvaAddr EVMAddress) (*ProcessLock, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, errors.New("escrow/evm: lock directory is required")
	}
	if vvaAddr.IsZero() {
		return nil, errors.New("escrow/evm: vva address is required for writer lock")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("escrow/evm: create lock dir %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("escrow/evm: chmod lock dir %s: %w", dir, err)
	}
	addrClean := strings.TrimPrefix(strings.ToLower(vvaAddr.Hex()), "0x")
	lockPath := filepath.Join(dir, fmt.Sprintf("vva-writer-%d-%s.lock", chainID, addrClean))
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("escrow/evm: open writer lock %s: %w", lockPath, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("escrow/evm: chmod writer lock %s: %w", lockPath, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, fmt.Errorf("%w (%s)", ErrWriterLockHeld, lockPath)
		}
		return nil, fmt.Errorf("escrow/evm: acquire flock %s: %w", lockPath, err)
	}

	// Write diagnostic owner metadata (advisory flock is the sole mutex;
	// file existence/contents are NEVER used to decide lock ownership).
	_ = f.Truncate(0)
	_, _ = f.Seek(0, 0)
	_, _ = fmt.Fprintf(f, "pid=%d chain_id=%d vva=%s acquired_at=%s\n",
		os.Getpid(), chainID, vvaAddr.Hex(), time.Now().UTC().Format(time.RFC3339))
	_ = f.Sync()

	return &ProcessLock{
		path: lockPath,
		file: f,
	}, nil
}

// Path returns the filesystem path of the lock file.
func (l *ProcessLock) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// Release unlocks and closes the OS advisory lock file.
// The lock file is intentionally NOT unlinked so racing waiters always contend
// on the exact same inode.
func (l *ProcessLock) Release() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	f := l.file
	l.file = nil
	uErr := syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	cErr := f.Close()
	if uErr != nil {
		return uErr
	}
	return cErr
}
