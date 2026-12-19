package escrow

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// Four canonical Transaction Journal states (EVM-3 Design v3 F5):
	TxStatusUnknown   = "UNKNOWN"   // Persisted pre-broadcast, broadcast timed out, or awaiting restart reconciliation
	TxStatusBroadcast = "BROADCAST" // Accepted by RPC eth_sendRawTransaction; awaiting receipt & block-hash confirmation
	TxStatusConfirmed = "CONFIRMED" // Receipt status == 1, confirmations reached, and canonical BlockHash verified
	TxStatusReverted  = "REVERTED"  // Included in a canonical block with receipt status == 0
)

var (
	// ErrIdempotencyConflict is returned when an existing RequestID is reused
	// with a different canonical PayloadHash (e.g., different account/amount).
	ErrIdempotencyConflict = errors.New("escrow/evm: idempotency key reused with conflicting payload")

	// ErrMissingIdempotencyKey is returned when EVM admin credit issuance is
	// invoked without a business RequestID / Idempotency-Key.
	ErrMissingIdempotencyKey = errors.New("escrow/evm: Idempotency-Key / request_id is required for EVM admin credit issuance")
)

// TxRevertedError represents a transaction that was mined on-chain with
// receipt status == 0 (distinct from RPC timeout / UNKNOWN).
type TxRevertedError struct {
	TxHash      string
	BlockNumber uint64
	BlockHash   string
}

func (e *TxRevertedError) Error() string {
	return fmt.Sprintf("escrow/evm: transaction %s reverted on-chain at block %d (%s)", e.TxHash, e.BlockNumber, e.BlockHash)
}

// DepositBalanceLookupError indicates that an Admin depositCredit transaction
// WAS confirmed on-chain, while the subsequent post-tx balance query failed.
// Callers MUST NOT interpret this as a failed deposit or a zero balance.
type DepositBalanceLookupError struct {
	TxHash string
	Err    error
}

func (e *DepositBalanceLookupError) Error() string {
	return fmt.Sprintf("escrow/evm: deposit tx %s confirmed on-chain, but balance lookup failed: %v", e.TxHash, e.Err)
}

func (e *DepositBalanceLookupError) Unwrap() error { return e.Err }

// TxRPCVerificationError indicates that an RPC failure prevented verifying an
// existing transaction's canonical receipt/confirmation state on-chain.
// Callers can distinguish this from CONFIRMED, pending/timeout (TxTimeoutError),
// and deterministic on-chain revert (TxRevertedError).
type TxRPCVerificationError struct {
	RequestID     string
	TxHash        string
	JournalStatus string
	Operation     string
	Err           error
}

func (e *TxRPCVerificationError) Error() string {
	if e.Operation != "" {
		return fmt.Sprintf("escrow/evm: unable to verify tx %s via RPC (op=%s request_id=%s journal_status=%s): %v",
			e.TxHash, e.Operation, e.RequestID, e.JournalStatus, e.Err)
	}
	return fmt.Sprintf("escrow/evm: unable to verify tx %s via RPC (request_id=%s journal_status=%s): %v",
		e.TxHash, e.RequestID, e.JournalStatus, e.Err)
}

func (e *TxRPCVerificationError) Unwrap() error { return e.Err }

const (
	// PersistFailurePreCommit means persistence failed BEFORE os.Rename replaced
	// the target file; previous disk state and rolled-back memory stay aligned.
	PersistFailurePreCommit = AtomicWritePhasePreCommit
	// PersistFailureDurabilityUnknown means os.Rename SUCCEEDED (new file is
	// visible to the OS), while parent directory Sync failed so crash/power-loss
	// durability is uncertain. Further journal writes are blocked until controlled
	// recovery (SyncAndReload) or process restart + on-chain reconciliation.
	PersistFailureDurabilityUnknown = AtomicWritePhaseDurabilityUnknown
)

// JournalPersistError indicates that durably persisting a Transaction Journal
// state transition failed. It includes FailureKind, RequestID, TransactionHash,
// observed on-chain state, and stage, and NEVER includes private keys or
// RawSignedTransaction.
type JournalPersistError struct {
	FailureKind  string // PersistFailurePreCommit | PersistFailureDurabilityUnknown
	RequestID    string
	TxHash       string
	OnChainState string
	Stage        string
	Err          error
}

// DurabilityUnknown reports whether os.Rename succeeded but parent directory
// Sync failed (or the journal is currently latched in degraded durability state).
func (e *JournalPersistError) DurabilityUnknown() bool {
	return e != nil && e.FailureKind == PersistFailureDurabilityUnknown
}

func (e *JournalPersistError) Error() string {
	kind := e.FailureKind
	if kind == "" {
		kind = PersistFailurePreCommit
	}
	return fmt.Sprintf("escrow/evm: journal persistence failed (kind=%s stage=%s request_id=%s tx_hash=%s on_chain_state=%s): %v",
		kind, e.Stage, e.RequestID, e.TxHash, e.OnChainState, e.Err)
}

func (e *JournalPersistError) Unwrap() error { return e.Err }

func wrapJournalPersistErr(rec *TxJournalRecord, onChainState, stage string, err error) error {
	var reqID, txHash string
	if rec != nil {
		reqID = rec.RequestID
		txHash = rec.TransactionHash
	}
	kind := PersistFailurePreCommit
	var existingJP *JournalPersistError
	if errors.As(err, &existingJP) && existingJP.FailureKind != "" {
		kind = existingJP.FailureKind
	} else {
		var awErr *AtomicWriteError
		if errors.As(err, &awErr) && awErr.Phase == AtomicWritePhaseDurabilityUnknown {
			kind = PersistFailureDurabilityUnknown
		}
	}
	return &JournalPersistError{
		FailureKind:  kind,
		RequestID:    reqID,
		TxHash:       txHash,
		OnChainState: onChainState,
		Stage:        stage,
		Err:          err,
	}
}

// TxJournalRecord is the durable 4-state record for one Ethereum write transaction.
// It NEVER stores plaintext private keys.
type TxJournalRecord struct {
	RequestID            string            `json:"request_id"`
	OperationType        string            `json:"operation_type"`
	PayloadHash          string            `json:"payload_hash"`
	ChainID              uint64            `json:"chain_id"`
	ContractAddress      string            `json:"contract_address"`
	SignerAddress        string            `json:"signer_address"`
	Nonce                uint64            `json:"nonce"`
	RawSignedTransaction string            `json:"raw_signed_transaction"`
	TransactionHash      string            `json:"transaction_hash"`
	Status               string            `json:"status"`
	BlockNumber          uint64            `json:"block_number,omitempty"`
	BlockHash            string            `json:"block_hash,omitempty"`
	ReceiptStatus        *uint64           `json:"receipt_status,omitempty"`
	ResultMeta           map[string]string `json:"result_meta,omitempty"`
	LastError            string            `json:"last_error,omitempty"`
	CreatedAt            int64             `json:"created_at"`
	UpdatedAt            int64             `json:"updated_at"`
}

func (r *TxJournalRecord) Clone() *TxJournalRecord {
	if r == nil {
		return nil
	}
	cp := *r
	if r.ReceiptStatus != nil {
		v := *r.ReceiptStatus
		cp.ReceiptStatus = &v
	}
	if len(r.ResultMeta) > 0 {
		cp.ResultMeta = make(map[string]string, len(r.ResultMeta))
		for k, v := range r.ResultMeta {
			cp.ResultMeta[k] = v
		}
	}
	return &cp
}

type txJournalFile struct {
	Version int                         `json:"version"`
	Records map[string]*TxJournalRecord `json:"records"`
}

// TxJournal persists pre-broadcast signed transactions and business RequestID
// idempotency mappings atomically (0600 + file Sync + parent dir Sync).
// When path == "", it operates in memory (suitable for ephemeral unit tests).
type TxJournal struct {
	mu                 sync.Mutex
	path               string
	records            map[string]*TxJournalRecord
	durabilityDegraded bool
	memoryAligned      bool
	durabilityErr      error
	writeOps           atomicWriteOps                   // injectable fileSync/rename/dirSync ops (tests only)
	readFileFn         func(string) ([]byte, error)     // injectable file read for deterministic reload fault tests
	persistHook        func(rec *TxJournalRecord) error // deterministic pre-write fault hook (tests only)
}

// OpenTxJournal loads or initializes a durable Transaction Journal at path.
// If path == "", an in-memory journal is returned.
func OpenTxJournal(path string) (*TxJournal, error) {
	path = strings.TrimSpace(path)
	j := &TxJournal{
		path:          path,
		records:       make(map[string]*TxJournalRecord),
		memoryAligned: true,
		writeOps:      defaultAtomicWriteOps(),
		readFileFn:    os.ReadFile,
	}
	if path == "" {
		return j, nil
	}
	if err := j.reloadFromDiskLocked(); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if mkErr := os.MkdirAll(filepath.Dir(path), 0o700); mkErr != nil {
				return nil, mkErr
			}
			return j, nil
		}
		return nil, err
	}
	return j, nil
}

func (j *TxJournal) reloadFromDiskLocked() error {
	if j.path == "" {
		return nil
	}
	readFn := j.readFileFn
	if readFn == nil {
		readFn = os.ReadFile
	}
	raw, err := readFn(j.path)
	if err != nil {
		return fmt.Errorf("escrow/evm: read tx journal %s: %w", j.path, err)
	}
	var jf txJournalFile
	if err := json.Unmarshal(raw, &jf); err != nil {
		return fmt.Errorf("escrow/evm: corrupt tx journal %s: %w", j.path, err)
	}
	loaded := make(map[string]*TxJournalRecord, len(jf.Records))
	for k, rec := range jf.Records {
		if rec == nil {
			continue
		}
		if rec.RequestID == "" {
			rec.RequestID = k
		}
		loaded[rec.RequestID] = rec
	}
	j.records = loaded
	return nil
}

// DurabilityDegraded reports whether a previous Put succeeded at os.Rename but
// failed parent-directory Sync (CommitDurabilityUnknown), blocking further
// mutations until SyncAndReload succeeds or the service restarts and reconciles.
func (j *TxJournal) DurabilityDegraded() (bool, error) {
	if j == nil {
		return false, nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.durabilityDegraded, j.durabilityErr
}

// DurabilityStatus reports the degraded latch, whether in-memory records are
// known to be aligned with the currently visible disk file, and the preserved
// error context (including any post-rename reload error).
func (j *TxJournal) DurabilityStatus() (degraded bool, memoryAligned bool, err error) {
	if j == nil {
		return false, true, nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.durabilityDegraded, j.memoryAligned, j.durabilityErr
}

// SyncAndReload performs controlled in-process recovery from a degraded
// CommitDurabilityUnknown state by re-syncing the parent directory and reloading
// the target journal file from disk.
//
// For persistent journals (path != ""), the degraded latch clears ONLY when:
//  1. parent directory Sync succeeds,
//  2. the target journal file actually EXISTS (os.ErrNotExist is rejected),
//  3. reading and JSON parsing succeed, and
//  4. in-memory records are replaced with the parsed disk records.
func (j *TxJournal) SyncAndReload() error {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	// In-memory journals (path == "") never perform OS Rename/DirSync operations
	// and therefore cannot experience the filesystem CommitDurabilityUnknown window.
	if j.path == "" {
		j.durabilityDegraded = false
		j.memoryAligned = true
		j.durabilityErr = nil
		return nil
	}
	syncFn := j.writeOps.syncDirFn
	if syncFn == nil {
		syncFn = syncDir
	}
	if err := syncFn(filepath.Dir(j.path)); err != nil {
		awErr := &AtomicWriteError{Phase: AtomicWritePhaseDurabilityUnknown, Path: j.path, Err: err}
		j.durabilityDegraded = true
		if j.durabilityErr != nil {
			j.durabilityErr = errors.Join(j.durabilityErr, fmt.Errorf("escrow/evm: SyncAndReload dir sync failed: %w", awErr))
		} else {
			j.durabilityErr = awErr
		}
		return j.durabilityErr
	}
	if err := j.reloadFromDiskLocked(); err != nil {
		// Never treat os.ErrNotExist (or any read/parse error) as successful
		// recovery on a persistent journal: keep durabilityDegraded=true and
		// preserve original error context alongside the reload failure.
		j.durabilityDegraded = true
		j.memoryAligned = false
		var rErr error
		if errors.Is(err, os.ErrNotExist) {
			rErr = fmt.Errorf("escrow/evm: SyncAndReload refused to unlock: journal file missing at %s: %w", j.path, err)
		} else {
			rErr = fmt.Errorf("escrow/evm: SyncAndReload reload failed (memory alignment unverified): %w", err)
		}
		if j.durabilityErr != nil {
			j.durabilityErr = errors.Join(j.durabilityErr, rErr)
		} else {
			j.durabilityErr = rErr
		}
		return j.durabilityErr
	}
	j.durabilityDegraded = false
	j.memoryAligned = true
	j.durabilityErr = nil
	return nil
}

// Path returns the backing file path (empty for in-memory journals).
func (j *TxJournal) Path() string {
	if j == nil {
		return ""
	}
	return j.path
}

// Get returns a defensive copy of the journal record for requestID.
func (j *TxJournal) Get(requestID string) (*TxJournalRecord, bool) {
	if j == nil {
		return nil, false
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	rec, ok := j.records[requestID]
	if !ok {
		return nil, false
	}
	return rec.Clone(), true
}

// Put atomically persists rec to the journal.
func (j *TxJournal) Put(rec *TxJournalRecord) error {
	if j == nil || rec == nil {
		return errors.New("escrow/evm: nil journal or record")
	}
	if strings.TrimSpace(rec.RequestID) == "" {
		return errors.New("escrow/evm: journal record request_id is required")
	}
	switch rec.Status {
	case TxStatusUnknown, TxStatusBroadcast, TxStatusConfirmed, TxStatusReverted:
	default:
		return fmt.Errorf("escrow/evm: invalid journal status %q", rec.Status)
	}
	now := time.Now().UTC().Unix()
	cp := rec.Clone()
	if cp.CreatedAt == 0 {
		cp.CreatedAt = now
	}
	cp.UpdatedAt = now
	cp.SignerAddress = strings.ToLower(strings.TrimSpace(cp.SignerAddress))
	cp.ContractAddress = strings.ToLower(strings.TrimSpace(cp.ContractAddress))
	cp.TransactionHash = strings.ToLower(strings.TrimSpace(cp.TransactionHash))

	j.mu.Lock()
	defer j.mu.Unlock()
	if j.durabilityDegraded {
		return &JournalPersistError{
			FailureKind:  PersistFailureDurabilityUnknown,
			RequestID:    cp.RequestID,
			TxHash:       cp.TransactionHash,
			OnChainState: cp.Status,
			Stage:        "journal_durability_degraded",
			Err:          j.durabilityErr,
		}
	}
	prev, hadPrev := j.records[cp.RequestID]
	j.records[cp.RequestID] = cp
	if err := j.persistLocked(cp); err != nil {
		var awErr *AtomicWriteError
		if errors.As(err, &awErr) && awErr.Phase == AtomicWritePhaseDurabilityUnknown {
			// os.Rename ALREADY replaced the target file; do NOT roll memory back
			// to prev. Attempt to reload the currently visible disk file, never
			// ignoring reload errors, and keep durabilityDegraded=true regardless.
			j.durabilityDegraded = true
			if rErr := j.reloadFromDiskLocked(); rErr != nil {
				combined := errors.Join(err, fmt.Errorf("escrow/evm: post-rename journal reload failed (memory alignment unverified): %w", rErr))
				j.memoryAligned = false
				j.durabilityErr = combined
				return combined
			}
			j.memoryAligned = true
			j.durabilityErr = err
			return err
		}
		// Pre-commit failure (before os.Rename): disk still holds prev -> safe rollback.
		if hadPrev {
			j.records[cp.RequestID] = prev
		} else {
			delete(j.records, cp.RequestID)
		}
		return err
	}
	return nil
}

// OpenRecordsForSigner returns all UNKNOWN / BROADCAST records for signerAddr
// sorted in ascending Nonce order (oldest first for safe sequential recovery).
func (j *TxJournal) OpenRecordsForSigner(signerAddr EVMAddress) []*TxJournalRecord {
	if j == nil {
		return nil
	}
	want := strings.ToLower(signerAddr.Hex())
	j.mu.Lock()
	defer j.mu.Unlock()
	var out []*TxJournalRecord
	for _, rec := range j.records {
		if rec == nil {
			continue
		}
		if !strings.EqualFold(rec.SignerAddress, want) {
			continue
		}
		if rec.Status == TxStatusUnknown || rec.Status == TxStatusBroadcast {
			out = append(out, rec.Clone())
		}
	}
	sort.Slice(out, func(i, k int) bool {
		if out[i].Nonce != out[k].Nonce {
			return out[i].Nonce < out[k].Nonce
		}
		return out[i].CreatedAt < out[k].CreatedAt
	})
	return out
}

// AllRecords returns defensive copies of all journal entries sorted by CreatedAt, RequestID.
func (j *TxJournal) AllRecords() []*TxJournalRecord {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	out := make([]*TxJournalRecord, 0, len(j.records))
	for _, rec := range j.records {
		if rec != nil {
			out = append(out, rec.Clone())
		}
	}
	sort.Slice(out, func(i, k int) bool {
		if out[i].CreatedAt != out[k].CreatedAt {
			return out[i].CreatedAt < out[k].CreatedAt
		}
		return out[i].RequestID < out[k].RequestID
	})
	return out
}

func (j *TxJournal) persistLocked(updated *TxJournalRecord) error {
	if j.persistHook != nil {
		if err := j.persistHook(updated.Clone()); err != nil {
			return err
		}
	}
	if j.path == "" {
		return nil
	}
	raw, err := json.MarshalIndent(txJournalFile{
		Version: 1,
		Records: j.records,
	}, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writeFileAtomic0600WithOps(j.path, raw, j.writeOps)
}

// ComputeTxPayloadHash computes a canonical, domain-separated SHA-256 fingerprint
// over the business operation and normalized parameters so reusing a RequestID
// with different parameters is deterministically rejected.
func ComputeTxPayloadHash(opType string, chainID uint64, contractAddr, signerAddr EVMAddress, fields ...string) string {
	h := sha256.New()
	writePart := func(s string) {
		_, _ = h.Write([]byte(strconv.Itoa(len(s))))
		_, _ = h.Write([]byte(":"))
		_, _ = h.Write([]byte(s))
		_, _ = h.Write([]byte("|"))
	}
	writePart("dvpn-sim/evm-tx-payload/v1")
	writePart(strings.TrimSpace(opType))
	writePart(strconv.FormatUint(chainID, 10))
	writePart(strings.ToLower(contractAddr.Hex()))
	writePart(strings.ToLower(signerAddr.Hex()))
	for _, f := range fields {
		writePart(f)
	}
	return hex.EncodeToString(h.Sum(nil))
}
