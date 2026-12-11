package observer

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"
)

// Store is an append-only JSONL persistence layer for signed observer reports.
// It keeps an in-memory index for GET queries and appends one compact JSON
// object per line. The store never contains payload or address fields.
type Store struct {
	mu      sync.Mutex
	path    string
	file    *os.File
	reports []Report
	index   map[string]int
}

// OpenStore opens (or creates) a JSONL report file and loads existing reports.
// The file is created with mode 0600. A malformed non-final line is an error;
// a torn final line from an interrupted append is ignored.
func OpenStore(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("observer: store path is required")
	}
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("observer: read store %q: %w", path, err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("observer: open store %q: %w", path, err)
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return nil, fmt.Errorf("observer: chmod store %q: %w", path, err)
	}
	s := &Store{
		path:  path,
		file:  f,
		index: map[string]int{},
	}
	if len(data) > 0 {
		if err := s.load(data); err != nil {
			f.Close()
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) load(data []byte) error {
	hasFinalNewline := bytes.HasSuffix(data, []byte("\n"))
	lines := bytes.Split(data, []byte("\n"))
	for i, raw := range lines {
		line := bytes.TrimSpace(raw)
		if len(line) == 0 {
			continue
		}
		var r Report
		if err := json.Unmarshal(line, &r); err != nil {
			// Only the last line may be a partial append.
			if i == len(lines)-1 && !hasFinalNewline {
				break
			}
			return fmt.Errorf("observer: store line %d is invalid JSON: %w", i+1, err)
		}
		if err := r.Validate(); err != nil {
			return fmt.Errorf("observer: store line %d: %w", i+1, err)
		}
		if err := checkReportHashes(r); err != nil {
			return fmt.Errorf("observer: store line %d: %w", i+1, err)
		}
		if _, ok := s.index[r.ReportHash]; ok {
			continue
		}
		s.index[r.ReportHash] = len(s.reports)
		s.reports = append(s.reports, r)
	}
	return nil
}

func checkReportHashes(r Report) error {
	wantSample, err := r.ComputeSampleHash()
	if err != nil {
		return err
	}
	if r.SampleHash != wantSample {
		return errors.New("observer: sample_hash does not match the observation fields")
	}
	wantReport, err := r.ComputeReportHash()
	if err != nil {
		return err
	}
	if r.ReportHash != wantReport {
		return errors.New("observer: report_hash does not match the report body")
	}
	return nil
}

// Append validates and appends a report. A duplicate report hash is not
// written twice. The report must already be signed; signature verification is
// the caller's responsibility (the HTTP server verifies before calling).
func (s *Store) Append(r Report) (bool, error) {
	if err := r.Validate(); err != nil {
		return false, err
	}
	if len(r.Signature) != 64 {
		return false, errors.New("observer: refusing to store an unsigned report")
	}
	if err := checkReportHashes(r); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return false, errors.New("observer: store is closed")
	}
	if _, ok := s.index[r.ReportHash]; ok {
		return false, nil
	}
	b, err := json.Marshal(r)
	if err != nil {
		return false, fmt.Errorf("observer: encode report: %w", err)
	}
	b = append(b, '\n')
	if _, err := s.file.Write(b); err != nil {
		return false, fmt.Errorf("observer: append report: %w", err)
	}
	if err := s.file.Sync(); err != nil {
		return false, fmt.Errorf("observer: sync report: %w", err)
	}
	s.index[r.ReportHash] = len(s.reports)
	s.reports = append(s.reports, r)
	return true, nil
}

// Filter selects reports for GET /v1/report. Zero values mean no filter.
type Filter struct {
	ObserverID       string
	ObservationPoint ObservationPoint
	InterfaceID      string
	Direction        Direction
	Status           Status
	Since            int64 // include reports whose WindowEnd is >= Since
	Until            int64 // include reports whose WindowStart is <= Until
	Limit            int   // 0 means no limit
}

// List returns matching reports in deterministic window order.
func (s *Store) List(f Filter) []Report {
	s.mu.Lock()
	out := make([]Report, 0, len(s.reports))
	for _, r := range s.reports {
		if f.ObserverID != "" && r.ObserverID != f.ObserverID {
			continue
		}
		if f.ObservationPoint != "" && r.ObservationPoint != f.ObservationPoint {
			continue
		}
		if f.InterfaceID != "" && r.InterfaceID != f.InterfaceID {
			continue
		}
		if f.Direction != "" && r.Direction != f.Direction {
			continue
		}
		if f.Status != "" && r.Status != f.Status {
			continue
		}
		if f.Since > 0 && r.WindowEnd < f.Since {
			continue
		}
		if f.Until > 0 && r.WindowStart > f.Until {
			continue
		}
		out = append(out, r)
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].WindowStart != out[j].WindowStart {
			return out[i].WindowStart < out[j].WindowStart
		}
		if out[i].WindowEnd != out[j].WindowEnd {
			return out[i].WindowEnd < out[j].WindowEnd
		}
		return out[i].ReportHash < out[j].ReportHash
	})
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out
}

// Len returns the number of stored reports.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.reports)
}

// Close closes the JSONL file.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return nil
	}
	err := s.file.Close()
	s.file = nil
	return err
}

// Path returns the JSONL path for local diagnostics. It is deliberately not
// exposed by the HTTP API.
func (s *Store) Path() string { return s.path }
