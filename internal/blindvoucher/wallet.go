package blindvoucher

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// JournalEntry statuses for crash-safe Scheme A voucher redemption recovery.
	JournalPending          = "PENDING"           // persisted BEFORE sending CmdVoucherFund; awaiting CmdVoucherAck
	JournalConfirmed        = "CONFIRMED"         // Escrow-backed Grant received or recovered via /recover-grant
	JournalUnspentRecovered = "UNSPENT_RECOVERED" // verified unredeemed at Escrow after crash; voucher safe to reuse
	JournalRefunded         = "REFUNDED"          // unused balance reclaimed
)

// WalletEntry pairs an unblinded BlindVoucher with its client-local redeemPriv
// so the client can sign RedeemAuthorizations (when funding a circuit) and
// RefundAuthorizations (when reclaiming unused post-expiry Grant balance).
type WalletEntry struct {
	Voucher    *BlindVoucher `json:"voucher"`
	RedeemPriv []byte        `json:"redeem_priv"` // 64-byte Ed25519 private key (client-only secret; NEVER log!)
	Pending    bool          `json:"pending,omitempty"`
	Spent      bool          `json:"spent,omitempty"`
}

// PrivateKey returns the validated Ed25519 redeem private key.
func (w *WalletEntry) PrivateKey() (ed25519.PrivateKey, error) {
	if w == nil || len(w.RedeemPriv) != ed25519.PrivateKeySize {
		return nil, errors.New("blindvoucher: invalid wallet redeem_priv")
	}
	return ed25519.PrivateKey(append([]byte(nil), w.RedeemPriv...)), nil
}

// Wallet stores a client's pre-minted blind vouchers on disk (0600 permissions).
type Wallet struct {
	EscrowPub []byte         `json:"escrow_pub,omitempty"`
	Entries   []*WalletEntry `json:"entries"`
}

// SaveWalletJSON writes the client voucher wallet atomically with 0600 permissions.
func SaveWalletJSON(path string, w *Wallet) error {
	return writeFileAtomic0600(path, w)
}

// LoadWalletJSON reads a client voucher wallet from path.
func LoadWalletJSON(path string) (*Wallet, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var w Wallet
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, err
	}
	return &w, nil
}

// JournalEntry records a write-ahead redemption intent persisted to disk BEFORE
// sending CmdVoucherFund over UDP. If the client process crashes before
// receiving CmdVoucherAck, restarting and running RecoverPendingJournal either
// retrieves the exact Escrow-created Grant (with its GrantHash and local
// RedeemPriv for refunds) or confirms the voucher was never spent.
type JournalEntry struct {
	Nullifier  string               `json:"nullifier"`
	Hop        int                  `json:"hop"`
	Direction  string               `json:"direction"`
	Renew      bool                 `json:"renew,omitempty"`
	Status     string               `json:"status"`
	Voucher    *BlindVoucher        `json:"voucher"`
	Auth       *RedeemAuthorization `json:"auth"`
	RedeemPriv []byte               `json:"redeem_priv"` // 0600 journal file only; NEVER log!
	GrantHash  string               `json:"grant_hash,omitempty"`
	GrantJSON  json.RawMessage      `json:"grant_json,omitempty"`
	CreatedAt  int64                `json:"created_at"`
	UpdatedAt  int64                `json:"updated_at"`
}

// RedemptionJournal is an atomically persisted client-side write-ahead log of
// voucher redemptions (0600 permissions).
type RedemptionJournal struct {
	mu      sync.Mutex
	path    string
	Entries map[string]*JournalEntry `json:"entries"` // keyed by lowercase voucher nullifier
}

// OpenRedemptionJournal loads an existing journal from path (if present) or
// initializes an empty journal bound to path.
func OpenRedemptionJournal(path string) (*RedemptionJournal, error) {
	j := &RedemptionJournal{
		path:    path,
		Entries: make(map[string]*JournalEntry),
	}
	if strings.TrimSpace(path) == "" {
		return j, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return j, nil
		}
		return nil, err
	}
	var disk struct {
		Entries map[string]*JournalEntry `json:"entries"`
	}
	if err := json.Unmarshal(raw, &disk); err != nil {
		return nil, err
	}
	if disk.Entries != nil {
		j.Entries = disk.Entries
	}
	return j, nil
}

// RecordPending atomically persists a PENDING redemption entry BEFORE sending
// CmdVoucherFund over the network.
func (j *RedemptionJournal) RecordPending(hop int, dir string, renew bool, v *BlindVoucher, auth *RedeemAuthorization, redeemPriv ed25519.PrivateKey) error {
	if j == nil || v == nil || auth == nil {
		return nil
	}
	key := strings.ToLower(strings.TrimSpace(v.Nullifier))
	now := time.Now().UTC().Unix()
	j.mu.Lock()
	defer j.mu.Unlock()
	prev := j.Entries[key]
	entry := &JournalEntry{
		Nullifier:  key,
		Hop:        hop,
		Direction:  dir,
		Renew:      renew,
		Status:     JournalPending,
		Voucher:    v.Clone(),
		Auth:       auth,
		RedeemPriv: append([]byte(nil), redeemPriv...),
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	if prev != nil && prev.CreatedAt > 0 {
		entry.CreatedAt = prev.CreatedAt
	}
	j.Entries[key] = entry
	if err := j.persistLocked(); err != nil {
		if prev == nil {
			delete(j.Entries, key)
		} else {
			j.Entries[key] = prev
		}
		return err
	}
	return nil
}

// RecordConfirmed atomically upgrades an existing journal entry to CONFIRMED
// with the verified GrantHash and canonical Grant JSON.
func (j *RedemptionJournal) RecordConfirmed(nullifier, grantHash string, grantJSON []byte) error {
	if j == nil {
		return nil
	}
	key := strings.ToLower(strings.TrimSpace(nullifier))
	j.mu.Lock()
	defer j.mu.Unlock()
	e, ok := j.Entries[key]
	if !ok {
		return nil
	}
	prev := *e
	e.Status = JournalConfirmed
	e.GrantHash = strings.ToLower(strings.TrimSpace(grantHash))
	e.GrantJSON = append(json.RawMessage(nil), grantJSON...)
	e.UpdatedAt = time.Now().UTC().Unix()
	if err := j.persistLocked(); err != nil {
		*e = prev
		return err
	}
	return nil
}

// RecordUnspent atomically marks a PENDING entry UNSPENT_RECOVERED after Escrow
// confirmed the nullifier was never consumed.
func (j *RedemptionJournal) RecordUnspent(nullifier string) error {
	if j == nil {
		return nil
	}
	key := strings.ToLower(strings.TrimSpace(nullifier))
	j.mu.Lock()
	defer j.mu.Unlock()
	e, ok := j.Entries[key]
	if !ok {
		return nil
	}
	prev := *e
	e.Status = JournalUnspentRecovered
	e.UpdatedAt = time.Now().UTC().Unix()
	if err := j.persistLocked(); err != nil {
		*e = prev
		return err
	}
	return nil
}

// PendingEntries returns copies of all entries currently in PENDING status.
func (j *RedemptionJournal) PendingEntries() []*JournalEntry {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	var out []*JournalEntry
	for _, e := range j.Entries {
		if e != nil && e.Status == JournalPending {
			cp := *e
			cp.RedeemPriv = append([]byte(nil), e.RedeemPriv...)
			if e.Voucher != nil {
				cp.Voucher = e.Voucher.Clone()
			}
			out = append(out, &cp)
		}
	}
	return out
}

// ConfirmedEntries returns copies of all entries in CONFIRMED status.
func (j *RedemptionJournal) ConfirmedEntries() []*JournalEntry {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	var out []*JournalEntry
	for _, e := range j.Entries {
		if e != nil && e.Status == JournalConfirmed {
			cp := *e
			cp.RedeemPriv = append([]byte(nil), e.RedeemPriv...)
			if e.Voucher != nil {
				cp.Voucher = e.Voucher.Clone()
			}
			out = append(out, &cp)
		}
	}
	return out
}

// GrantRecoverer is the minimal query interface used to reconcile PENDING
// journal entries against VVA/Escrow after a client crash.
type GrantRecoverer interface {
	RecoverGrantRaw(ctx context.Context, v *BlindVoucher, auth *RedeemAuthorization) (grantHash string, grantJSON []byte, found bool, err error)
}

var (
	persistHookMu sync.RWMutex
	persistHook   func(path string) error
)

// SetPersistHook installs an optional deterministic persistence failure hook
// invoked before writing a Wallet or RedemptionJournal file to disk (intended
// for unit and fault-injection tests; does not rely on chmod permissions).
// Call the returned restore function to clear the hook.
func SetPersistHook(fn func(path string) error) (restore func()) {
	persistHookMu.Lock()
	prev := persistHook
	persistHook = fn
	persistHookMu.Unlock()
	return func() {
		persistHookMu.Lock()
		persistHook = prev
		persistHookMu.Unlock()
	}
}

// RecoverySummary reports the outcome of ReconcilePending against VVA/Escrow.
type RecoverySummary struct {
	Checked         int
	RecoveredGrants int
	UnlockedUnspent int
	SyncedConfirmed int
}

// SyncEntries applies the journal's persisted redemption states onto entries
// in memory so vouchers that are CONFIRMED/REFUNDED (even if a prior wallet
// write failed) or PENDING can never be mistakenly reused as unspent.
func (j *RedemptionJournal) SyncEntries(entries []*WalletEntry) int {
	if j == nil || len(entries) == 0 {
		return 0
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	changed := 0
	for _, we := range entries {
		if we == nil || we.Voucher == nil {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(we.Voucher.Nullifier))
		je, ok := j.Entries[key]
		if !ok || je == nil {
			continue
		}
		switch je.Status {
		case JournalConfirmed, JournalRefunded:
			if !we.Spent || we.Pending {
				we.Spent = true
				we.Pending = false
				changed++
			}
		case JournalPending:
			if !we.Spent && !we.Pending {
				we.Pending = true
				changed++
			}
		case JournalUnspentRecovered:
			if !we.Spent && we.Pending {
				we.Pending = false
				changed++
			}
		}
	}
	return changed
}

// SyncWallet reconciles wallet against j (including any CONFIRMED entries whose
// final wallet write previously failed) and atomically persists walletPath if
// any entry changed.
func (j *RedemptionJournal) SyncWallet(wallet *Wallet, walletPath string) (int, error) {
	if j == nil || wallet == nil {
		return 0, nil
	}
	changed := j.SyncEntries(wallet.Entries)
	if changed > 0 && strings.TrimSpace(walletPath) != "" {
		if err := SaveWalletJSON(walletPath, wallet); err != nil {
			return changed, err
		}
	}
	return changed, nil
}

// ReconcilePending queries recoverer for every PENDING entry in j, updates j,
// AND synchronizes all CONFIRMED/UNSPENT_RECOVERED journal states onto wallet
// and walletPath atomically so crashed clients or prior wallet write failures
// never lose track of an Escrow-locked Grant or reuse an already-redeemed voucher.
func (j *RedemptionJournal) ReconcilePending(
	ctx context.Context,
	recoverer GrantRecoverer,
	wallet *Wallet,
	walletPath string,
) (RecoverySummary, error) {
	var sum RecoverySummary
	if j == nil {
		return sum, nil
	}
	pending := j.PendingEntries()
	walletDirty := false
	for _, e := range pending {
		if recoverer == nil {
			return sum, errors.New("blindvoucher: nil grant recoverer with pending journal entries")
		}
		sum.Checked++
		gh, gJSON, found, err := recoverer.RecoverGrantRaw(ctx, e.Voucher, e.Auth)
		if err != nil {
			return sum, err
		}
		if found {
			if err := j.RecordConfirmed(e.Nullifier, gh, gJSON); err != nil {
				return sum, err
			}
			sum.RecoveredGrants++
			if wallet != nil {
				for _, we := range wallet.Entries {
					if we != nil && we.Voucher != nil && strings.EqualFold(we.Voucher.Nullifier, e.Nullifier) {
						we.Pending = false
						we.Spent = true
						walletDirty = true
					}
				}
			}
		} else {
			if err := j.RecordUnspent(e.Nullifier); err != nil {
				return sum, err
			}
			sum.UnlockedUnspent++
			if wallet != nil {
				for _, we := range wallet.Entries {
					if we != nil && we.Voucher != nil && strings.EqualFold(we.Voucher.Nullifier, e.Nullifier) {
						we.Pending = false
						we.Spent = false
						walletDirty = true
					}
				}
			}
		}
	}
	// D-5: Always reconcile already-CONFIRMED (and UNSPENT_RECOVERED) journal
	// entries onto wallet so a prior RecordConfirmed-succeeded / Wallet-save-failed
	// crash can never cause a redeemed voucher to be treated as usable on restart!
	if wallet != nil {
		synced := j.SyncEntries(wallet.Entries)
		if synced > 0 {
			sum.SyncedConfirmed += synced
			walletDirty = true
		}
	}
	if walletDirty && wallet != nil && strings.TrimSpace(walletPath) != "" {
		if err := SaveWalletJSON(walletPath, wallet); err != nil {
			return sum, err
		}
	}
	return sum, nil
}

func (j *RedemptionJournal) persistLocked() error {
	if strings.TrimSpace(j.path) == "" {
		return nil
	}
	return writeFileAtomic0600(j.path, struct {
		Entries map[string]*JournalEntry `json:"entries"`
	}{Entries: j.Entries})
}

func writeFileAtomic0600(path string, v any) error {
	persistHookMu.RLock()
	hook := persistHook
	persistHookMu.RUnlock()
	if hook != nil {
		if err := hook(path); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".secret-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, path)
}

// LockWallet holds a separate inode across load, mutation and atomic rename.
// Close the returned file only when the wallet is no longer in use.
func LockWallet(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("wallet is in use, disconnect the client before editing")
	}
	return f, nil
}
