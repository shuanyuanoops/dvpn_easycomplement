package observer

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

// MaxReportBodyBytes bounds a POST /v1/report body. Reports are tiny metadata
// documents; a large body is never needed.
const MaxReportBodyBytes = 1 << 20 // 1 MiB

// ServerConfig wires the observer HTTP API to its identity and JSONL store.
type ServerConfig struct {
	ObserverID string
	PublicKey  ed25519.PublicKey
	Store      *Store
	Started    time.Time
	Now        func() time.Time
	// LastError, when set, is surfaced in /health. It must be path-free.
	LastError func() string
}

// Server exposes the observer's signed reports over HTTP.
type Server struct {
	id        string
	pub       ed25519.PublicKey
	store     *Store
	started   time.Time
	now       func() time.Time
	lastError func() string
}

// NewServer validates and constructs the HTTP handler owner.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.ObserverID == "" {
		return nil, errors.New("observer: server has no observer id")
	}
	if len(cfg.PublicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("observer: server public key is %d bytes", len(cfg.PublicKey))
	}
	if cfg.Store == nil {
		return nil, errors.New("observer: server has no store")
	}
	if cfg.Started.IsZero() {
		cfg.Started = time.Now()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Server{
		id:        cfg.ObserverID,
		pub:       append(ed25519.PublicKey(nil), cfg.PublicKey...),
		store:     cfg.Store,
		started:   cfg.Started,
		now:       cfg.Now,
		lastError: cfg.LastError,
	}, nil
}

// Handler returns the HTTP mux for /health and /v1/report.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.health)
	mux.HandleFunc("/v1/report", s.report)
	return mux
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	body := map[string]any{
		"ok":                  true,
		"status":              "ok",
		"service":             "observer",
		"observer_id":         s.id,
		"observer_pub":        hex.EncodeToString(s.pub),
		"report_version":      Version,
		"evidence_level":      EvidenceSysfsCounters,
		"sampling":            SamplingFullInterfaceCounters,
		"payload_capture":     false,
		"capture_drops":       "unavailable",
		"reports_stored":      s.store.Len(),
		"uptime_seconds":      int64(s.now().Sub(s.started).Seconds()),
		"settlement_eligible": false,
	}
	if s.lastError != nil {
		if msg := s.lastError(); msg != "" {
			body["last_error"] = msg
		}
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) report(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		s.postReport(w, r)
	case http.MethodGet:
		s.getReports(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		writeError(w, http.StatusMethodNotAllowed, fmt.Errorf("method %s not allowed", r.Method))
	}
}

func (s *Server) postReport(w http.ResponseWriter, r *http.Request) {
	var report Report
	if err := decodeJSON(w, r, &report); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if report.ObserverID != s.id {
		writeError(w, http.StatusForbidden, errors.New("observer_id does not match this observer"))
		return
	}
	if err := report.Verify(s.pub); err != nil {
		writeError(w, http.StatusUnauthorized, fmt.Errorf("report verification failed: %w", err))
		return
	}
	inserted, err := s.store.Append(report)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	status := http.StatusCreated
	if !inserted {
		status = http.StatusOK
	}
	writeJSON(w, status, map[string]any{
		"ok":          true,
		"duplicate":   !inserted,
		"report_hash": report.ReportHash,
		"report":      report,
	})
}

func (s *Server) getReports(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := Filter{
		ObserverID:  q.Get("observer_id"),
		InterfaceID: q.Get("interface_id"),
		Limit:       1000,
	}
	if v := q.Get("observation_point"); v != "" {
		point := ObservationPoint(v)
		if point != PointExitTUN && point != PointExitPublic {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid observation_point %q", v))
			return
		}
		filter.ObservationPoint = point
	}
	if v := q.Get("direction"); v != "" {
		dir := Direction(v)
		if dir != Forward && dir != Reverse {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid direction %q", v))
			return
		}
		filter.Direction = dir
	}
	if v := q.Get("status"); v != "" {
		status := Status(v)
		if status != StatusObserved && status != StatusIncomplete && status != StatusUnavailable {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid status %q", v))
			return
		}
		filter.Status = status
	}
	var err error
	if v := q.Get("since"); v != "" {
		filter.Since, err = strconv.ParseInt(v, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid since %q", v))
			return
		}
	}
	if v := q.Get("until"); v != "" {
		filter.Until, err = strconv.ParseInt(v, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid until %q", v))
			return
		}
	}
	if v := q.Get("limit"); v != "" {
		filter.Limit, err = strconv.Atoi(v)
		if err != nil || filter.Limit < 0 {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid limit %q", v))
			return
		}
		if filter.Limit > 10000 {
			filter.Limit = 10000
		}
	}
	reports := s.store.List(filter)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"observer_id": s.id,
		"count":       len(reports),
		"reports":     reports,
	})
}

func requireMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method {
		return true
	}
	w.Header().Set("Allow", method)
	writeError(w, http.StatusMethodNotAllowed, fmt.Errorf("method %s not allowed", r.Method))
	return false
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	body := http.MaxBytesReader(w, r.Body, MaxReportBodyBytes)
	dec := json.NewDecoder(body)
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("request body must contain exactly one JSON object")
	}
	return nil
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]any{"ok": false, "error": err.Error()})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
