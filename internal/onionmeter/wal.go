package onionmeter

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

const (
	// DefaultReceiptBatchSize is the default batch threshold before flushing
	// queued dual-signed LinkReceipts to the JSONL WAL with a single Sync().
	DefaultReceiptBatchSize = 16
)

var (
	walHookMu sync.RWMutex
	walHook   func(stage, path string) error
)

// SetWALPersistHook installs an optional deterministic fault-injection hook
// for ReceiptWAL tests (stages: "before_write", "after_partial_write", "before_sync").
// Returning a non-nil error aborts persistence before confirming the batch.
func SetWALPersistHook(fn func(stage, path string) error) (restore func()) {
	walHookMu.Lock()
	prev := walHook
	walHook = fn
	walHookMu.Unlock()
	return func() {
		walHookMu.Lock()
		walHook = prev
		walHookMu.Unlock()
	}
}

func invokeWALHook(stage, path string) error {
	walHookMu.RLock()
	h := walHook
	walHookMu.RUnlock()
	if h != nil {
		return h(stage, path)
	}
	return nil
}

type walIndexEntry struct {
	offset     int64
	length     int
	seq        uint64
	cumBytes   uint64
	cumPackets uint64
	digestHex  string
}

// ReceiptWAL is an append-only JSONL write-ahead log for dual-signed
// LinkReceipts (one JSON object per line, flushed in batches with a single
// file Sync()).
//
// Properties (D-9.1):
//   - Authoritative on-disk archive for settled/archived dual-signed receipts.
//   - Idempotent deduplication by (GrantHash, Seq, Digest).
//   - Automatic torn-tail truncation repair on OpenReceiptWAL().
//   - Compact on-disk offset index so SenderMeter's small memory hot cache can
//     fall back to WAL lookup for arbitrarily old archived Grants without
//     retaining thousands of full LinkReceipt structs in RAM.
type ReceiptWAL struct {
	mu       sync.Mutex
	path     string
	file     *os.File
	size     int64
	seenKeys map[string]struct{}      // "grantHash|seq|digestHex" -> present
	byGrant  map[string]walIndexEntry // lowercase grantHash -> latest archived entry
}

func receiptDedupKey(grantHash string, seq uint64, digestHex string) string {
	return fmt.Sprintf("%s|%d|%s", strings.ToLower(strings.TrimSpace(grantHash)), seq, strings.ToLower(strings.TrimSpace(digestHex)))
}

// OpenReceiptWAL opens (or creates) a JSONL ReceiptWAL at path, repairs any
// incomplete trailing line left by a mid-write crash, and builds the compact
// GrantHash -> file-offset index.
func OpenReceiptWAL(path string) (*ReceiptWAL, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("onionmeter: receipt WAL path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}

	wal := &ReceiptWAL{
		path:     path,
		file:     f,
		seenKeys: make(map[string]struct{}),
		byGrant:  make(map[string]walIndexEntry),
	}
	if err := wal.recoverAndIndexLocked(); err != nil {
		_ = f.Close()
		return nil, err
	}
	return wal, nil
}

func (w *ReceiptWAL) recoverAndIndexLocked() error {
	if _, err := w.file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	reader := bufio.NewReader(w.file)
	var validOffset int64
	var needsTruncate bool

	for {
		lineStart := validOffset
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			hasNewline := line[len(line)-1] == '\n'
			trimmed := bytes.TrimSpace(line)
			if !hasNewline {
				// Incomplete trailing line from a crash before write finished -> truncate tail!
				needsTruncate = true
				break
			}
			if len(trimmed) == 0 {
				validOffset += int64(len(line))
				continue
			}
			var r LinkReceipt
			if jerr := json.Unmarshal(trimmed, &r); jerr != nil {
				// Corrupt tail record -> truncate at start of corrupt line.
				needsTruncate = true
				break
			}
			if verr := r.VerifyDualSigned(); verr != nil {
				needsTruncate = true
				break
			}
			dig, derr := r.Digest()
			if derr != nil {
				needsTruncate = true
				break
			}
			digHex := hex.EncodeToString(dig)
			gh := strings.ToLower(strings.TrimSpace(r.GrantHash))
			w.seenKeys[receiptDedupKey(gh, r.Seq, digHex)] = struct{}{}
			prev, exists := w.byGrant[gh]
			if !exists || r.Seq >= prev.seq {
				w.byGrant[gh] = walIndexEntry{
					offset:     lineStart,
					length:     len(line),
					seq:        r.Seq,
					cumBytes:   r.CumBytes,
					cumPackets: r.CumPackets,
					digestHex:  digHex,
				}
			}
			validOffset += int64(len(line))
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}
	}

	if needsTruncate {
		if err := w.file.Truncate(validOffset); err != nil {
			return fmt.Errorf("onionmeter: truncate corrupt WAL tail: %w", err)
		}
		if err := w.file.Sync(); err != nil {
			return fmt.Errorf("onionmeter: sync repaired WAL: %w", err)
		}
	}
	if _, err := w.file.Seek(validOffset, io.SeekStart); err != nil {
		return err
	}
	w.size = validOffset
	return nil
}

// AppendBatch validates, deduplicates by (GrantHash, Seq, Digest), appends all
// new dual-signed receipts to the JSONL WAL in a single write, and performs one
// atomic Sync() for the entire batch.
// If any write or Sync() fails, the file is truncated back to its pre-batch
// offset and an error is returned so the caller sends ZERO confirmations.
func (w *ReceiptWAL) AppendBatch(receipts []*LinkReceipt) error {
	if w == nil || len(receipts) == 0 {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return errors.New("onionmeter: receipt WAL is closed")
	}

	type stagedItem struct {
		key   string
		gh    string
		entry walIndexEntry
		line  []byte
	}
	var staged []stagedItem
	batchSeen := make(map[string]struct{}, len(receipts))

	var buf bytes.Buffer
	baseOffset := w.size
	for _, r := range receipts {
		if r == nil {
			continue
		}
		if err := r.VerifyDualSigned(); err != nil {
			return fmt.Errorf("onionmeter: refuse to archive unverified receipt: %w", err)
		}
		dig, err := r.Digest()
		if err != nil {
			return err
		}
		digHex := hex.EncodeToString(dig)
		gh := strings.ToLower(strings.TrimSpace(r.GrantHash))
		key := receiptDedupKey(gh, r.Seq, digHex)
		if _, dup := w.seenKeys[key]; dup {
			continue
		}
		if _, dup := batchSeen[key]; dup {
			continue
		}
		raw, err := json.Marshal(r)
		if err != nil {
			return err
		}
		line := append(raw, '\n')
		batchSeen[key] = struct{}{}
		staged = append(staged, stagedItem{
			key: key,
			gh:  gh,
			entry: walIndexEntry{
				offset:     baseOffset + int64(buf.Len()),
				length:     len(line),
				seq:        r.Seq,
				cumBytes:   r.CumBytes,
				cumPackets: r.CumPackets,
				digestHex:  digHex,
			},
			line: line,
		})
		buf.Write(line)
	}
	if len(staged) == 0 {
		return nil
	}

	if err := invokeWALHook("before_write", w.path); err != nil {
		return err
	}
	if _, err := w.file.Seek(w.size, io.SeekStart); err != nil {
		return err
	}
	payload := buf.Bytes()
	// Optional partial-write fault injection: write half the batch, then fail
	// without calling Sync(), verifying caller sends ZERO confirms and reopen
	// repairs the torn tail cleanly.
	if err := invokeWALHook("after_partial_write", w.path); err != nil {
		half := len(payload) / 2
		if half > 0 {
			_, _ = w.file.Write(payload[:half])
		}
		return err
	}
	if _, err := w.file.Write(payload); err != nil {
		_ = w.file.Truncate(w.size)
		_, _ = w.file.Seek(w.size, io.SeekStart)
		return err
	}
	if err := invokeWALHook("before_sync", w.path); err != nil {
		_ = w.file.Truncate(w.size)
		_, _ = w.file.Seek(w.size, io.SeekStart)
		return err
	}
	if err := w.file.Sync(); err != nil {
		_ = w.file.Truncate(w.size)
		_, _ = w.file.Seek(w.size, io.SeekStart)
		return err
	}

	w.size += int64(len(payload))
	for _, it := range staged {
		w.seenKeys[it.key] = struct{}{}
		prev, exists := w.byGrant[it.gh]
		if !exists || it.entry.seq >= prev.seq {
			w.byGrant[it.gh] = it.entry
		}
	}
	return nil
}

// LookupByGrant reads the latest archived dual-signed LinkReceipt for grantHash
// directly from the WAL file using its compact offset index (D-9.1 authoritative
// fallback when SenderMeter's small hot dedup cache misses).
func (w *ReceiptWAL) LookupByGrant(grantHash string) (*LinkReceipt, bool) {
	if w == nil {
		return nil, false
	}
	gh := strings.ToLower(strings.TrimSpace(grantHash))
	if gh == "" {
		return nil, false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil, false
	}
	ent, ok := w.byGrant[gh]
	if !ok {
		return nil, false
	}
	r, err := w.readEntryLocked(ent)
	if err != nil {
		return nil, false
	}
	return r, true
}

// AllReceipts returns the latest archived dual-signed LinkReceipt for every
// Grant recorded in the WAL, deterministically sorted by GrantHash.
func (w *ReceiptWAL) AllReceipts() ([]*LinkReceipt, error) {
	if w == nil {
		return nil, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil, errors.New("onionmeter: receipt WAL is closed")
	}
	keys := make([]string, 0, len(w.byGrant))
	for k := range w.byGrant {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*LinkReceipt, 0, len(keys))
	for _, k := range keys {
		r, err := w.readEntryLocked(w.byGrant[k])
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// EntryCount returns the number of unique (GrantHash, Seq, Digest) records
// persisted in the WAL.
func (w *ReceiptWAL) EntryCount() int {
	if w == nil {
		return 0
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.seenKeys)
}

func (w *ReceiptWAL) readEntryLocked(ent walIndexEntry) (*LinkReceipt, error) {
	buf := make([]byte, ent.length)
	if _, err := w.file.ReadAt(buf, ent.offset); err != nil {
		return nil, err
	}
	var r LinkReceipt
	if err := json.Unmarshal(bytes.TrimSpace(buf), &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Close flushes and closes the underlying WAL file.
func (w *ReceiptWAL) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}
