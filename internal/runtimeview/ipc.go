package runtimeview

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// TelemetryTokenHeader authenticates child-process telemetry writes.
	TelemetryTokenHeader = "X-DVPN-Telemetry-Token"
	// TelemetryTokenEnv passes the per-process secret via env (never CLI args).
	TelemetryTokenEnv = "DVPN_TELEMETRY_TOKEN"
)

// TelemetryEnvelope is sent by onion-client or onion-relay over UDS (preferred,
// works across Linux network namespaces) or loopback HTTP to the Lab Supervisor.
type TelemetryEnvelope struct {
	RunID     string          `json:"run_id"`
	SenderID  string          `json:"sender_id"`
	Role      string          `json:"role"` // "client" or "relay"
	EventType string          `json:"event_type"`
	SentAt    time.Time       `json:"sent_at"`
	Client    *ClientSnapshot `json:"client,omitempty"`
	Relay     *RelaySnapshot  `json:"relay,omitempty"`
	Error     string          `json:"error,omitempty"`
}

type registeredSender struct {
	senderID string
	role     string
	token    string
}

// TelemetryServer receives authenticated structured snapshots from managed
// child processes over Unix Domain Socket (0600) or loopback TCP.
type TelemetryServer struct {
	endpoint string
	ln       net.Listener
	srv      *http.Server
	mu       sync.RWMutex
	senders  map[string]registeredSender // senderID -> registration
	onEnv    func(TelemetryEnvelope)
}

// NewTelemetryServer creates and starts a telemetry receiver listening on
// unix:///abs/path.sock (mode 0600, parent 0700) or http://127.0.0.1:<port>.
func NewTelemetryServer(endpoint string, onEnv func(TelemetryEnvelope)) (*TelemetryServer, error) {
	ep := strings.TrimSpace(endpoint)
	if ep == "" {
		return nil, errors.New("runtimeview: telemetry endpoint is required")
	}
	var ln net.Listener
	var err error
	var actualEndpoint string

	switch {
	case strings.HasPrefix(ep, "unix://"):
		sockPath := strings.TrimPrefix(ep, "unix://")
		if len(sockPath) > 107 {
			return nil, fmt.Errorf("runtimeview: Unix socket path %q is %d bytes (max 107 bytes for Linux sockaddr_un including NUL); shorten --run-root or DVPN_LAB_ROOT", sockPath, len(sockPath))
		}
		if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
			return nil, fmt.Errorf("runtimeview: mkdir socket dir: %w", err)
		}
		_ = os.Remove(sockPath)
		ln, err = net.Listen("unix", sockPath)
		if err != nil {
			return nil, fmt.Errorf("runtimeview: listen unix %s: %w", sockPath, err)
		}
		if err := os.Chmod(sockPath, 0o600); err != nil {
			_ = ln.Close()
			return nil, fmt.Errorf("runtimeview: chmod unix socket: %w", err)
		}
		actualEndpoint = "unix://" + sockPath
	case strings.HasPrefix(ep, "http://127.0.0.1:"):
		addr := strings.TrimPrefix(ep, "http://")
		ln, err = net.Listen("tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("runtimeview: listen tcp %s: %w", addr, err)
		}
		actualEndpoint = "http://" + ln.Addr().String()
	default:
		return nil, fmt.Errorf("runtimeview: telemetry endpoint must use unix:// or http://127.0.0.1:..., got %q", ep)
	}

	ts := &TelemetryServer{
		endpoint: actualEndpoint,
		ln:       ln,
		senders:  make(map[string]registeredSender),
		onEnv:    onEnv,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/telemetry", ts.handleIngest)
	ts.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
	}
	go func() {
		_ = ts.srv.Serve(ln)
	}()
	return ts, nil
}

// Endpoint returns the resolved endpoint URI (unix://... or http://127.0.0.1:...).
func (s *TelemetryServer) Endpoint() string {
	return s.endpoint
}

// RegisterSender authorizes one process identity (senderID + role) with its
// unique per-process random token.
func (s *TelemetryServer) RegisterSender(senderID, role, token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.senders[strings.TrimSpace(senderID)] = registeredSender{
		senderID: strings.TrimSpace(senderID),
		role:     strings.TrimSpace(role),
		token:    strings.TrimSpace(token),
	}
}

// UnregisterSender revokes a sender token after process stop.
func (s *TelemetryServer) UnregisterSender(senderID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.senders, strings.TrimSpace(senderID))
}

// Close shuts down the telemetry listener and removes the UDS socket file.
func (s *TelemetryServer) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	err := s.srv.Shutdown(ctx)
	if strings.HasPrefix(s.endpoint, "unix://") {
		_ = os.Remove(strings.TrimPrefix(s.endpoint, "unix://"))
	}
	return err
}

func (s *TelemetryServer) handleIngest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	tok := strings.TrimSpace(r.Header.Get(TelemetryTokenHeader))
	if tok == "" {
		http.Error(w, "missing telemetry token", http.StatusUnauthorized)
		return
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, 512<<10))
	if err != nil {
		http.Error(w, "read body failed", http.StatusBadRequest)
		return
	}
	var env TelemetryEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		http.Error(w, "invalid telemetry json", http.StatusBadRequest)
		return
	}
	env.SenderID = strings.TrimSpace(env.SenderID)
	env.Role = strings.TrimSpace(env.Role)
	if env.SenderID == "" || (env.Role != "client" && env.Role != "relay") {
		http.Error(w, "invalid sender_id or role", http.StatusBadRequest)
		return
	}

	s.mu.RLock()
	reg, ok := s.senders[env.SenderID]
	s.mu.RUnlock()
	if !ok || len(reg.token) == 0 || subtle.ConstantTimeCompare([]byte(tok), []byte(reg.token)) != 1 {
		http.Error(w, "unauthorized telemetry sender", http.StatusForbidden)
		return
	}
	if reg.role != env.Role {
		http.Error(w, "telemetry sender role mismatch", http.StatusForbidden)
		return
	}
	if env.Role == "client" {
		if env.Relay != nil {
			http.Error(w, "client sender cannot publish relay snapshot", http.StatusForbidden)
			return
		}
		if env.Client != nil {
			env.Client.ClientID = env.SenderID
			env.Client.LastError = SanitizeString(env.Client.LastError)
		}
	} else if env.Role == "relay" {
		if env.Client != nil {
			http.Error(w, "relay sender cannot publish client snapshot", http.StatusForbidden)
			return
		}
		if env.Relay != nil {
			env.Relay.RelayID = env.SenderID
			env.Relay.LastError = SanitizeString(env.Relay.LastError)
		}
	}
	env.Error = SanitizeString(env.Error)
	if err := AuditNoSecrets(env, reg.token); err != nil {
		http.Error(w, "telemetry payload failed secret audit", http.StatusBadRequest)
		return
	}
	if s.onEnv != nil {
		s.onEnv(env)
	}
	w.WriteHeader(http.StatusAccepted)
}

// TelemetryPublisher sends structured snapshots from a managed child process
// (onion-client / onion-relay) to the Lab Supervisor without blocking data flow.
type TelemetryPublisher struct {
	endpoint string
	target   string
	token    string
	runID    string
	senderID string
	role     string
	client   *http.Client
}

// NewTelemetryPublisher initializes a non-blocking publisher for unix:// or
// http://127.0.0.1:... endpoints. Returns nil, nil when endpoint is empty.
func NewTelemetryPublisher(endpoint, token, runID, senderID, role string) (*TelemetryPublisher, error) {
	ep := strings.TrimSpace(endpoint)
	if ep == "" {
		return nil, nil
	}
	tok := strings.TrimSpace(token)
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv(TelemetryTokenEnv))
	}
	if tok == "" {
		return nil, errors.New("runtimeview: telemetry token required (set DVPN_TELEMETRY_TOKEN)")
	}
	tr := &http.Transport{
		Proxy: nil,
	}
	var targetURL string
	switch {
	case strings.HasPrefix(ep, "unix://"):
		sockPath := strings.TrimPrefix(ep, "unix://")
		dialer := &net.Dialer{Timeout: 1200 * time.Millisecond}
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", sockPath)
		}
		targetURL = "http://unix/v1/telemetry"
	case strings.HasPrefix(ep, "http://127.0.0.1:"):
		targetURL = strings.TrimRight(ep, "/") + "/v1/telemetry"
	default:
		return nil, fmt.Errorf("runtimeview: unsupported telemetry endpoint %q", ep)
	}
	return &TelemetryPublisher{
		endpoint: ep,
		target:   targetURL,
		token:    tok,
		runID:    strings.TrimSpace(runID),
		senderID: strings.TrimSpace(senderID),
		role:     strings.TrimSpace(role),
		client: &http.Client{
			Transport: tr,
			Timeout:   1500 * time.Millisecond,
		},
	}, nil
}

// SendClient emits a ClientSnapshot envelope. Safe to call on nil receiver.
func (p *TelemetryPublisher) SendClient(eventType string, snap *ClientSnapshot) error {
	if p == nil {
		return nil
	}
	env := TelemetryEnvelope{
		RunID:     p.runID,
		SenderID:  p.senderID,
		Role:      p.role,
		EventType: eventType,
		SentAt:    time.Now().UTC(),
		Client:    snap,
	}
	return p.post(env)
}

// SendRelay emits a RelaySnapshot envelope. Safe to call on nil receiver.
func (p *TelemetryPublisher) SendRelay(eventType string, snap *RelaySnapshot) error {
	if p == nil {
		return nil
	}
	env := TelemetryEnvelope{
		RunID:     p.runID,
		SenderID:  p.senderID,
		Role:      p.role,
		EventType: eventType,
		SentAt:    time.Now().UTC(),
		Relay:     snap,
	}
	return p.post(env)
}

func (p *TelemetryPublisher) post(env TelemetryEnvelope) error {
	raw, err := json.Marshal(env)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, p.target, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(TelemetryTokenHeader, p.token)
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("runtimeview: telemetry post status %d", resp.StatusCode)
	}
	return nil
}
