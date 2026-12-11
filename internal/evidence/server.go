package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Evidence HTTP paths. The request signature binds method + path, so a
// submission cannot be replayed against a different endpoint.
const (
	PathReceipt      = "/v1/evidence/receipt"
	PathExitMeter    = "/v1/evidence/exit-meter"
	PathSessionEvent = "/v1/evidence/session-event"
	PathManifest     = "/v1/evidence/manifest"
	// PathSessionBase is the GET prefix for one session view.
	PathSessionBase = "/v1/evidence/"
	pathSessionBase = PathSessionBase
	pathHealth      = "/healthz"
)

// Defaults for the collector.
const (
	DefaultTimeWindow = 5 * time.Minute
	DefaultNonceTTL   = 10 * time.Minute
	DefaultMaxBody    = 1 << 20 // 1 MiB; one batch receipt is far smaller
)

// ServerConfig configures the evidence collector HTTP server.
type ServerConfig struct {
	// Registry is the registered-node identity set. Required.
	Registry *Registry
	// Store persists evidence. Required.
	Store *Store
	// TimeWindow is the maximum absolute clock skew accepted. Default 5m.
	TimeWindow time.Duration
	// NonceTTL bounds the replay cache. Default 10m.
	NonceTTL time.Duration
	// MaxBody bounds one request body in bytes. Default 1 MiB.
	MaxBody int64
	// Now overrides the clock in tests.
	Now func() time.Time
}

// Server is the collector HTTP handler. It is an internal module of the
// auditor process, not a second audit service.
type Server struct {
	registry *Registry
	store    *Store
	window   time.Duration
	maxBody  int64
	nonces   *nonceCache
	now      func() time.Time
}

// NewServer validates cfg and returns a collector.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Registry == nil {
		return nil, fmt.Errorf("evidence: collector needs a node registry")
	}
	if cfg.Store == nil {
		return nil, fmt.Errorf("evidence: collector needs a store")
	}
	if cfg.TimeWindow <= 0 {
		cfg.TimeWindow = DefaultTimeWindow
	}
	if cfg.NonceTTL <= 0 {
		cfg.NonceTTL = DefaultNonceTTL
	}
	if cfg.MaxBody <= 0 {
		cfg.MaxBody = DefaultMaxBody
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Server{
		registry: cfg.Registry,
		store:    cfg.Store,
		window:   cfg.TimeWindow,
		maxBody:  cfg.MaxBody,
		nonces:   newNonceCache(cfg.NonceTTL, 0),
		now:      cfg.Now,
	}, nil
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler { return http.HandlerFunc(s.ServeHTTP) }

// ServeHTTP routes the small evidence API.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == pathHealth:
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "records": s.store.Count()})
	case r.Method == http.MethodPost && isPostEndpoint(r.URL.Path):
		s.handlePost(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, pathSessionBase):
		s.handleGet(w, r)
	default:
		if isPostEndpoint(r.URL.Path) {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		writeError(w, http.StatusNotFound, "unknown evidence endpoint")
	}
}

func isPostEndpoint(path string) bool {
	switch path {
	case PathReceipt, PathExitMeter, PathSessionEvent, PathManifest:
		return true
	default:
		return false
	}
}

func endpointType(path string) (EvidenceType, bool) {
	switch path {
	case PathReceipt:
		return TypeBatchReceipt, true
	case PathExitMeter:
		return TypeExitMeter, true
	case PathSessionEvent:
		return TypeSessionEvent, true
	case PathManifest:
		return TypeManifest, true
	default:
		return "", false
	}
}

// readBounded reads at most max+1 bytes and rejects an oversized body.
func (s *Server) readBounded(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, s.maxBody+1)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) || int64(len(body)) > s.maxBody {
			writeError(w, http.StatusRequestEntityTooLarge,
				fmt.Sprintf("body is larger than the %d-byte limit", s.maxBody))
			return nil, false
		}
		writeError(w, http.StatusBadRequest, "read body: "+err.Error())
		return nil, false
	}
	if int64(len(body)) > s.maxBody {
		writeError(w, http.StatusRequestEntityTooLarge,
			fmt.Sprintf("body is larger than the %d-byte limit", s.maxBody))
		return nil, false
	}
	return body, true
}

func headerMap(r *http.Request) map[string]string {
	return map[string]string{
		HeaderNode:      r.Header.Get(HeaderNode),
		HeaderTimestamp: r.Header.Get(HeaderTimestamp),
		HeaderNonce:     r.Header.Get(HeaderNonce),
		HeaderRequestID: r.Header.Get(HeaderRequestID),
		HeaderSignature: r.Header.Get(HeaderSignature),
	}
}

func (s *Server) authenticate(w http.ResponseWriter, r *http.Request, body []byte) (authInfo, bool) {
	info, err := VerifyRequest(s.registry, r.Method, r.URL.Path, body, headerMap(r), s.now(), s.window)
	if err != nil {
		if ae, ok := err.(*AuthError); ok {
			writeError(w, ae.Status, ae.Reason)
			return authInfo{}, false
		}
		writeError(w, http.StatusUnauthorized, err.Error())
		return authInfo{}, false
	}
	if !s.nonces.accept(info.NodeID, info.Nonce, s.now()) {
		writeError(w, http.StatusUnauthorized, "nonce replay rejected")
		return authInfo{}, false
	}
	return info, true
}

type appendResponse struct {
	OK         bool         `json:"ok"`
	RequestID  string       `json:"request_id"`
	EvidenceID string       `json:"evidence_id,omitempty"`
	Type       EvidenceType `json:"evidence_type,omitempty"`
	Session    string       `json:"session,omitempty"`
	Duplicate  bool         `json:"duplicate,omitempty"`
	Conflict   bool         `json:"conflict,omitempty"`
	Detail     string       `json:"detail,omitempty"`
}

func (s *Server) handlePost(w http.ResponseWriter, r *http.Request) {
	t, ok := endpointType(r.URL.Path)
	if !ok {
		writeError(w, http.StatusNotFound, "unknown evidence endpoint")
		return
	}
	body, ok := s.readBounded(w, r)
	if !ok {
		return
	}
	info, ok := s.authenticate(w, r, body)
	if !ok {
		return
	}
	parsed, err := ParseEvidence(t, body)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rec := Record{
		Version:      Version,
		EvidenceID:   EvidenceID(evidenceIdentity(parsed), parsed.BodyHash),
		Identity:     evidenceIdentity(parsed),
		Type:         parsed.Type,
		SourceNodeID: info.NodeID,
		Session:      parsed.Session,
		FlowID:       parsed.FlowID,
		LinkID:       parsed.LinkID,
		Direction:    parsed.Direction,
		Epoch:        parsed.Epoch,
		BatchID:      parsed.BatchID,
		BodyHash:     parsed.BodyHash,
		ReceivedAt:   FormatTime(s.now()),
		Signature:    parsed.Signature,
		RequestID:    info.RequestID,
		Body:         parsed.Body,
	}
	res, err := s.store.Append(rec, RequestMeta{
		RequestID: info.RequestID,
		NodeID:    info.NodeID,
		BodyHash:  parsed.BodyHash,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := appendResponse{
		OK:        !res.Conflict,
		RequestID: info.RequestID,
		Type:      rec.Type,
		Session:   rec.Session,
		Duplicate: res.Duplicate,
		Conflict:  res.Conflict,
		Detail:    res.Detail,
	}
	if res.Record.EvidenceID != "" {
		out.EvidenceID = res.Record.EvidenceID
	}
	if res.Conflict {
		writeJSON(w, http.StatusConflict, out)
		return
	}
	if res.Duplicate {
		w.Header().Set("X-Evidence-Idempotent", "true")
	}
	writeJSON(w, http.StatusOK, out)
}

// SessionCounts summarizes one session view.
type SessionCounts struct {
	Records       int `json:"records"`
	Receipts      int `json:"receipts"`
	ExitMeters    int `json:"exit_meters"`
	SessionEvents int `json:"session_events"`
	Manifests     int `json:"manifests"`
}

// SessionView is the GET /v1/evidence/{session} response. It contains only
// stored evidence documents and counts; no local path is ever included.
type SessionView struct {
	Session   string        `json:"session"`
	Epoch     int64         `json:"epoch,omitempty"`
	LinkID    string        `json:"link_id,omitempty"`
	Direction string        `json:"direction,omitempty"`
	Epochs    []int64       `json:"epochs,omitempty"`
	Counts    SessionCounts `json:"counts"`
	Records   []Record      `json:"records"`
	Conflicts []Conflict    `json:"conflicts,omitempty"`
}

func (s *Server) handleGet(w http.ResponseWriter, r *http.Request) {
	body, ok := s.readBounded(w, r)
	if !ok {
		return
	}
	if _, ok := s.authenticate(w, r, body); !ok {
		return
	}
	raw := strings.TrimPrefix(r.URL.Path, pathSessionBase)
	session, err := url.PathUnescape(raw)
	if err != nil || session == "" || strings.Contains(session, "/") {
		writeError(w, http.StatusBadRequest, "invalid session id")
		return
	}
	q := r.URL.Query()
	link := q.Get("link")
	direction := q.Get("direction")
	var epoch int64
	if v := q.Get("epoch"); v != "" {
		if _, err := fmt.Sscanf(v, "%d", &epoch); err != nil {
			writeError(w, http.StatusBadRequest, "epoch must be an integer")
			return
		}
	}
	all := s.store.BySession(session)
	view := SessionView{Session: session, Epoch: epoch, LinkID: link, Direction: direction}
	seenEpoch := map[int64]bool{}
	for _, rec := range all {
		if epoch != 0 && rec.Epoch != epoch {
			continue
		}
		if link != "" && rec.LinkID != link {
			continue
		}
		if direction != "" && rec.Direction != direction {
			continue
		}
		view.Records = append(view.Records, rec)
		if !seenEpoch[rec.Epoch] {
			seenEpoch[rec.Epoch] = true
			view.Epochs = append(view.Epochs, rec.Epoch)
		}
		switch rec.Type {
		case TypeBatchReceipt:
			view.Counts.Receipts++
		case TypeExitMeter:
			view.Counts.ExitMeters++
		case TypeSessionEvent:
			view.Counts.SessionEvents++
		case TypeManifest:
			view.Counts.Manifests++
		}
	}
	view.Counts.Records = len(view.Records)
	view.Conflicts = s.store.ConflictsForSession(session)
	writeJSON(w, http.StatusOK, view)
}

// BodyHashHex is exported for callers that want to log the request body hash
// without exposing the body.
func BodyHashHex(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": msg})
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeError(w, http.StatusMethodNotAllowed, "method not allowed")
}
