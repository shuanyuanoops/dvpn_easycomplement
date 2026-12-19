package evidence

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Store file names inside the data directory. Only these files are created;
// nothing in them is a local path.
const (
	recordsFile   = "evidence.jsonl"
	requestsFile  = "requests.jsonl"
	conflictsFile = "conflicts.jsonl"
)

type requestEntry struct {
	RequestID  string `json:"request_id"`
	NodeID     string `json:"node_id"`
	BodyHash   string `json:"body_hash"`
	EvidenceID string `json:"evidence_id"`
	At         string `json:"at"`
}

// Store is an append-only JSONL evidence store with in-memory indexes. It
// survives a restart by replaying the JSONL files; no external database is
// required. Every write is fsynced before Append returns.
type Store struct {
	mu    sync.RWMutex
	dir   string
	files *storeFiles

	records     []Record
	byID        map[string]int
	byIdentity  map[string]int
	byRequest   map[string]requestEntry
	bySession   map[string][]int
	byEpoch     map[int64][]int
	byLink      map[string][]int
	byDirection map[string][]int
	conflicts   []Conflict

	now func() time.Time
}

type storeFiles struct {
	records   *os.File
	requests  *os.File
	conflicts *os.File
}

// OpenStore opens (or creates) an evidence store in dir and replays its files.
func OpenStore(dir string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("evidence: store directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("evidence: create store directory: %w", err)
	}
	s := &Store{
		dir:         dir,
		byID:        map[string]int{},
		byIdentity:  map[string]int{},
		byRequest:   map[string]requestEntry{},
		bySession:   map[string][]int{},
		byEpoch:     map[int64][]int{},
		byLink:      map[string][]int{},
		byDirection: map[string][]int{},
		now:         time.Now,
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	files, err := openStoreFiles(dir)
	if err != nil {
		return nil, err
	}
	s.files = files
	return s, nil
}

func openStoreFiles(dir string) (*storeFiles, error) {
	open := func(name string) (*os.File, error) {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("evidence: open %s: %w", name, err)
		}
		return f, nil
	}
	var out storeFiles
	var err error
	if out.records, err = open(recordsFile); err != nil {
		return nil, err
	}
	if out.requests, err = open(requestsFile); err != nil {
		out.records.Close()
		return nil, err
	}
	if out.conflicts, err = open(conflictsFile); err != nil {
		out.records.Close()
		out.requests.Close()
		return nil, err
	}
	return &out, nil
}

func (s *Store) load() error {
	if err := loadJSONL(filepath.Join(s.dir, recordsFile), func(line []byte) error {
		var rec Record
		if err := json.Unmarshal(line, &rec); err != nil {
			return fmt.Errorf("decode record: %w", err)
		}
		if rec.Version != Version {
			return fmt.Errorf("record version %d, want %d", rec.Version, Version)
		}
		if rec.EvidenceID == "" || rec.Identity == "" || !rec.Type.Valid() {
			return errors.New("record is missing evidence_id/identity/type")
		}
		if _, ok := s.byID[rec.EvidenceID]; ok {
			return fmt.Errorf("duplicate evidence_id %s", rec.EvidenceID)
		}
		s.indexLocked(rec)
		return nil
	}); err != nil {
		return fmt.Errorf("evidence: load %s: %w", recordsFile, err)
	}
	if err := loadJSONL(filepath.Join(s.dir, requestsFile), func(line []byte) error {
		var req requestEntry
		if err := json.Unmarshal(line, &req); err != nil {
			return fmt.Errorf("decode request: %w", err)
		}
		if req.RequestID != "" {
			s.byRequest[req.RequestID] = req
		}
		return nil
	}); err != nil {
		return fmt.Errorf("evidence: load %s: %w", requestsFile, err)
	}
	if err := loadJSONL(filepath.Join(s.dir, conflictsFile), func(line []byte) error {
		var c Conflict
		if err := json.Unmarshal(line, &c); err != nil {
			return fmt.Errorf("decode conflict: %w", err)
		}
		s.conflicts = append(s.conflicts, c)
		return nil
	}); err != nil {
		return fmt.Errorf("evidence: load %s: %w", conflictsFile, err)
	}
	return nil
}

func loadJSONL(path string, fn func([]byte) error) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	line := 0
	for sc.Scan() {
		line++
		b := strings.TrimSpace(sc.Text())
		if b == "" {
			continue
		}
		if err := fn([]byte(b)); err != nil {
			return fmt.Errorf("line %d: %w", line, err)
		}
	}
	return sc.Err()
}

func (s *Store) indexLocked(rec Record) {
	idx := len(s.records)
	s.records = append(s.records, rec)
	s.byID[rec.EvidenceID] = idx
	if _, exists := s.byIdentity[rec.Identity]; !exists {
		s.byIdentity[rec.Identity] = idx
	}
	s.bySession[rec.Session] = append(s.bySession[rec.Session], idx)
	s.byEpoch[rec.Epoch] = append(s.byEpoch[rec.Epoch], idx)
	if rec.LinkID != "" {
		s.byLink[rec.LinkID] = append(s.byLink[rec.LinkID], idx)
	}
	if rec.Direction != "" {
		s.byDirection[rec.Direction] = append(s.byDirection[rec.Direction], idx)
	}
}

// appendLine writes one JSON value and fsyncs it.
func appendLine(f *os.File, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if _, err := f.Write(b); err != nil {
		return err
	}
	return f.Sync()
}

// Append persists one record. The request id and evidence identity are checked
// under one lock, so two concurrent retries cannot both create a record.
func (s *Store) Append(rec Record, meta RequestMeta) (AppendResult, error) {
	if !rec.Type.Valid() || rec.EvidenceID == "" || rec.Identity == "" {
		return AppendResult{}, errors.New("evidence: invalid record")
	}
	if rec.BodyHash == "" || rec.Session == "" {
		return AppendResult{}, errors.New("evidence: record has no body hash/session")
	}
	if meta.RequestID == "" || meta.NodeID == "" || meta.BodyHash == "" {
		return AppendResult{}, errors.New("evidence: request metadata is incomplete")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	if prev, ok := s.byRequest[meta.RequestID]; ok {
		if prev.BodyHash == meta.BodyHash {
			res := AppendResult{Duplicate: true}
			if idx, ok := s.byID[prev.EvidenceID]; ok {
				res.Record = s.records[idx]
			}
			return res, nil
		}
		c := Conflict{
			At: FormatTime(now), Kind: "request-id-reuse", Session: rec.Session,
			RequestID: meta.RequestID, NodeID: meta.NodeID,
			ExistingEvidenceID: prev.EvidenceID, ExistingBodyHash: prev.BodyHash,
			IncomingBodyHash: meta.BodyHash,
			Detail:           "same request id submitted with a different body",
		}
		if err := s.recordConflictLocked(c); err != nil {
			return AppendResult{}, err
		}
		return AppendResult{Conflict: true, Detail: c.Detail}, nil
	}
	if idx, ok := s.byIdentity[rec.Identity]; ok {
		existing := s.records[idx]
		if existing.BodyHash == rec.BodyHash {
			entry := requestEntry{
				RequestID: meta.RequestID, NodeID: meta.NodeID, BodyHash: meta.BodyHash,
				EvidenceID: existing.EvidenceID, At: FormatTime(now),
			}
			if err := appendLine(s.files.requests, entry); err != nil {
				return AppendResult{}, fmt.Errorf("evidence: persist request: %w", err)
			}
			s.byRequest[entry.RequestID] = entry
			return AppendResult{Record: existing, Duplicate: true}, nil
		}
		c := Conflict{
			At: FormatTime(now), Kind: "evidence-conflict", Identity: rec.Identity,
			Session: rec.Session, RequestID: meta.RequestID, NodeID: meta.NodeID,
			ExistingEvidenceID: existing.EvidenceID, IncomingEvidenceID: rec.EvidenceID,
			ExistingBodyHash: existing.BodyHash, IncomingBodyHash: rec.BodyHash,
			Detail: "same evidence identity submitted with different content",
		}
		if err := s.recordConflictLocked(c); err != nil {
			return AppendResult{}, err
		}
		return AppendResult{Conflict: true, Detail: c.Detail}, nil
	}
	if err := appendLine(s.files.records, rec); err != nil {
		return AppendResult{}, fmt.Errorf("evidence: persist record: %w", err)
	}
	s.indexLocked(rec)
	entry := requestEntry{
		RequestID: meta.RequestID, NodeID: meta.NodeID, BodyHash: meta.BodyHash,
		EvidenceID: rec.EvidenceID, At: FormatTime(now),
	}
	if err := appendLine(s.files.requests, entry); err != nil {
		return AppendResult{Record: rec}, fmt.Errorf("evidence: persist request: %w", err)
	}
	s.byRequest[entry.RequestID] = entry
	return AppendResult{Record: rec}, nil
}

func (s *Store) recordConflictLocked(c Conflict) error {
	if err := appendLine(s.files.conflicts, c); err != nil {
		return fmt.Errorf("evidence: persist conflict: %w", err)
	}
	s.conflicts = append(s.conflicts, c)
	return nil
}

// RequestEntry looks up a persisted request id.
func (s *Store) RequestEntry(requestID string) (requestEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.byRequest[requestID]
	return e, ok
}

// Records returns every stored record in append order.
func (s *Store) Records() []Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]Record(nil), s.records...)
}

// RecordByID returns one record.
func (s *Store) RecordByID(id string) (Record, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	idx, ok := s.byID[id]
	if !ok {
		return Record{}, false
	}
	return s.records[idx], true
}

func (s *Store) byIndexes(indexes []int) []Record {
	out := make([]Record, 0, len(indexes))
	for _, idx := range indexes {
		if idx >= 0 && idx < len(s.records) {
			out = append(out, s.records[idx])
		}
	}
	return out
}

// BySession returns the evidence for one session in append order.
func (s *Store) BySession(session string) []Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.byIndexes(s.bySession[session])
}

// ByEpoch returns the evidence for one epoch.
func (s *Store) ByEpoch(epoch int64) []Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.byIndexes(s.byEpoch[epoch])
}

// ByLink returns the evidence for one link id.
func (s *Store) ByLink(linkID string) []Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.byIndexes(s.byLink[linkID])
}

// ByDirection returns the evidence for one direction.
func (s *Store) ByDirection(direction string) []Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.byIndexes(s.byDirection[direction])
}

// Conflicts returns a copy of the conflict log.
func (s *Store) Conflicts() []Conflict {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]Conflict(nil), s.conflicts...)
}

// ConflictsForSession returns conflicts whose session matches. Empty session in
// a conflict (rare) is not returned.
func (s *Store) ConflictsForSession(session string) []Conflict {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Conflict, 0)
	for _, c := range s.conflicts {
		if c.Session == session {
			out = append(out, c)
		}
	}
	return out
}

// Count returns the number of stored records.
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.records)
}

// PruneBefore removes records received before the cutoff from the in-memory
// index and rewrites the three JSONL files. It implements a simple evidence
// retention policy. All timestamps are RFC3339Nano.
func (s *Store) PruneBefore(cutoff time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	keep := make([]Record, 0, len(s.records))
	keepIDs := map[string]bool{}
	removed := 0
	for _, rec := range s.records {
		at, err := ParseTime(rec.ReceivedAt)
		if err == nil && at.Before(cutoff) {
			removed++
			continue
		}
		keep = append(keep, rec)
		keepIDs[rec.EvidenceID] = true
	}
	if removed == 0 {
		return 0, nil
	}
	reqKeep := make([]requestEntry, 0, len(s.byRequest))
	for _, e := range s.byRequest {
		if keepIDs[e.EvidenceID] {
			reqKeep = append(reqKeep, e)
		}
	}
	sort.Slice(reqKeep, func(i, j int) bool { return reqKeep[i].At < reqKeep[j].At })
	confKeep := make([]Conflict, 0, len(s.conflicts))
	for _, c := range s.conflicts {
		at, err := ParseTime(c.At)
		if err == nil && at.Before(cutoff) {
			continue
		}
		confKeep = append(confKeep, c)
	}
	if err := s.rewriteLocked(keep, reqKeep, confKeep); err != nil {
		return 0, err
	}
	return removed, nil
}

func (s *Store) rewriteLocked(records []Record, requests []requestEntry, conflicts []Conflict) error {
	recLines := make([][]byte, 0, len(records))
	for _, r := range records {
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		recLines = append(recLines, b)
	}
	reqLines := make([][]byte, 0, len(requests))
	for _, r := range requests {
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		reqLines = append(reqLines, b)
	}
	confLines := make([][]byte, 0, len(conflicts))
	for _, c := range conflicts {
		b, err := json.Marshal(c)
		if err != nil {
			return err
		}
		confLines = append(confLines, b)
	}
	// Close the append handles, rewrite atomically, reopen.
	if s.files != nil {
		s.files.records.Close()
		s.files.requests.Close()
		s.files.conflicts.Close()
		s.files = nil
	}
	reopenOnErr := func(err error) error {
		if files, rerr := openStoreFiles(s.dir); rerr == nil {
			s.files = files
		}
		return err
	}
	write := func(name string, lines [][]byte) error {
		path := filepath.Join(s.dir, name)
		tmp := path + ".tmp"
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		bw := bufio.NewWriter(f)
		for _, line := range lines {
			if _, err := bw.Write(line); err != nil {
				f.Close()
				return err
			}
			if err := bw.WriteByte('\n'); err != nil {
				f.Close()
				return err
			}
		}
		if err := bw.Flush(); err != nil {
			f.Close()
			return err
		}
		if err := f.Sync(); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		return os.Rename(tmp, path)
	}
	if err := write(recordsFile, recLines); err != nil {
		return reopenOnErr(err)
	}
	if err := write(requestsFile, reqLines); err != nil {
		return reopenOnErr(err)
	}
	if err := write(conflictsFile, confLines); err != nil {
		return reopenOnErr(err)
	}
	// Rebuild indexes.
	s.records = nil
	s.byID = map[string]int{}
	s.byIdentity = map[string]int{}
	s.bySession = map[string][]int{}
	s.byEpoch = map[int64][]int{}
	s.byLink = map[string][]int{}
	s.byDirection = map[string][]int{}
	s.byRequest = map[string]requestEntry{}
	for _, rec := range records {
		s.indexLocked(rec)
	}
	for _, r := range requests {
		s.byRequest[r.RequestID] = r
	}
	s.conflicts = append([]Conflict(nil), conflicts...)
	files, err := openStoreFiles(s.dir)
	if err != nil {
		return err
	}
	s.files = files
	return nil
}

// Close closes the append handles. The store cannot be used afterwards.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.files == nil {
		return nil
	}
	err1 := s.files.records.Close()
	err2 := s.files.requests.Close()
	err3 := s.files.conflicts.Close()
	s.files = nil
	for _, err := range []error{err1, err2, err3} {
		if err != nil {
			return err
		}
	}
	return nil
}

// Dir returns the store directory. It is for the operator, never for a report.
func (s *Store) Dir() string { return s.dir }
