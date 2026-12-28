package scenario

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"time"

	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/lab/auth"
	"dvpn-sim/internal/lab/marketui"
	"dvpn-sim/internal/lab/supervisor"
	"dvpn-sim/internal/runtimeview"
	"dvpn-sim/web"
)

// Server serves the loopback-only Lab Supervisor API, SSE streams, and the three
// role-separated static web UIs (/lab, /client, /relay/{id}).
type Server struct {
	mgr    *Manager
	mux    *http.ServeMux
	market *marketui.Handler
}

// NewServer constructs the complete HTTP handler for dvpn-lab.
func NewServer(mgr *Manager) *Server {
	var mh *marketui.Handler
	if svc, err := marketui.NewDefaultService(); err == nil {
		mh = marketui.NewHandler(svc, mgr.Auth(), mgr.Bus(), mgr.ActiveRunID)
	}
	s := &Server{
		mgr:    mgr,
		mux:    http.NewServeMux(),
		market: mh,
	}
	s.registerRoutes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Strict security headers: same-origin only, NO Access-Control-Allow-Origin: *.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Cache-Control", "no-store")
	s.mux.ServeHTTP(w, r)
}

// ListenLoopback enforces GPT.md §10: UI/Supervisor ONLY listens on 127.0.0.1.
func ListenLoopback(addr string) (net.Listener, error) {
	a := strings.TrimSpace(addr)
	if a == "" {
		a = "127.0.0.1:0"
	}
	host, _, err := net.SplitHostPort(a)
	if err != nil {
		return nil, fmt.Errorf("invalid listen address %q: %w", a, err)
	}
	ip := net.ParseIP(host)
	if !strings.EqualFold(host, "localhost") && (ip == nil || !ip.IsLoopback()) {
		return nil, fmt.Errorf("refusing non-loopback listen address %q (127.0.0.1 required)", a)
	}
	return net.Listen("tcp", a)
}

func (s *Server) registerRoutes() {
	// Static shared assets (CSS/JS).
	sharedSub, _ := fs.Sub(web.Assets, "shared")
	s.mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.FS(sharedSub))))

	// Portal & role-separated HTML entry pages.
	s.mux.HandleFunc("/", s.handlePortalPage)
	s.mux.HandleFunc("/lab", s.handleLabPage)
	s.mux.HandleFunc("/lab/", s.handleLabAsset)
	s.mux.HandleFunc("/client", s.handleClientPage)
	s.mux.HandleFunc("/client/", s.handleClientAsset)
	s.mux.HandleFunc("/dest", s.handleDestPage)
	s.mux.HandleFunc("/dest/", s.handleDestAsset)
	s.mux.HandleFunc("/auditor", s.handleAuditorPage)
	s.mux.HandleFunc("/auditor/", s.handleAuditorAsset)
	s.mux.HandleFunc("/relay/", s.handleRelayRoute)

	// Explicit login endpoint (used in -strict-auth mode or manual role switching).
	s.mux.HandleFunc("/api/auth/login", s.handleAuthLogin)

	// Unified role-filtered SSE stream (GPT.md §7.4).
	s.mux.HandleFunc("/api/events", s.handleSharedEvents)

	// Lab Console API (strictly auth.ScopeLab).
	s.mux.HandleFunc("/api/lab/session", s.requireRole(auth.ScopeLab, false, s.handleSessionInfo))
	s.mux.HandleFunc("/api/lab/status", s.requireRole(auth.ScopeLab, false, s.handleLabStatus))
	s.mux.HandleFunc("/api/lab/metrics", s.requireRole(auth.ScopeLab, false, s.handleLabMetrics))
	s.mux.HandleFunc("/api/lab/runs", s.requireRole(auth.ScopeLab, false, s.handleLabRuns))
	s.mux.HandleFunc("/api/lab/runs/", s.handleLabRunAction)
	s.mux.HandleFunc("/api/lab/events", s.requireRole(auth.ScopeLab, false, s.handleRoleEvents))

	// Client UI API (strictly auth.ScopeClient).
	s.mux.HandleFunc("/api/client/session", s.requireRole(auth.ScopeClient, false, s.handleSessionInfo))
	s.mux.HandleFunc("/api/client/state", s.requireRole(auth.ScopeClient, false, s.handleClientState))
	s.mux.HandleFunc("/api/client/users", s.requireRole(auth.ScopeClient, true, s.handleClientCreateUser))
	s.mux.HandleFunc("/api/client/users/select", s.requireRole(auth.ScopeClient, true, s.handleClientSelectUser))
	s.mux.HandleFunc("/api/client/connect", s.requireRole(auth.ScopeClient, true, s.handleClientConnect))
	s.mux.HandleFunc("/api/client/disconnect", s.requireRole(auth.ScopeClient, true, s.handleClientDisconnect))
	s.mux.HandleFunc("/api/client/traffic", s.requireRole(auth.ScopeClient, true, s.handleClientTraffic))
	s.mux.HandleFunc("/api/client/vouchers/buy", s.requireRole(auth.ScopeClient, true, s.handleClientBuyVouchers))
	s.mux.HandleFunc("/api/client/wallet/recover", s.requireRole(auth.ScopeClient, true, s.handleClientRecover))
	s.mux.HandleFunc("/api/client/refunds/claim", s.requireRole(auth.ScopeClient, true, s.handleClientRefunds))
	s.mux.HandleFunc("/api/client/events", s.requireRole(auth.ScopeClient, false, s.handleRoleEvents))

	// Destination / Bob Peer Client UI API (strictly auth.ScopeDest).
	s.mux.HandleFunc("/api/dest/session", s.requireRole(auth.ScopeDest, false, s.handleSessionInfo))
	s.mux.HandleFunc("/api/dest/state", s.requireRole(auth.ScopeDest, false, s.handleDestState))
	s.mux.HandleFunc("/api/dest/reply", s.requireRole(auth.ScopeDest, true, s.handleDestReply))
	s.mux.HandleFunc("/api/dest/events", s.requireRole(auth.ScopeDest, false, s.handleRoleEvents))

	// Independent Read-Only Auditor UI API (strictly auth.ScopeAuditor, ZERO write endpoints!).
	s.mux.HandleFunc("/api/auditor/session", s.requireRole(auth.ScopeAuditor, false, s.handleSessionInfo))
	s.mux.HandleFunc("/api/auditor/chain", s.requireRole(auth.ScopeAuditor, false, s.handleChain))
	s.mux.HandleFunc("/api/auditor/state", s.requireRole(auth.ScopeAuditor, false, s.handleAuditorState))
	s.mux.HandleFunc("/api/auditor/events", s.requireRole(auth.ScopeAuditor, false, s.handleRoleEvents))

	// Relay UI API (strictly isolated per relay: auth.RelayScope(id)).
	s.mux.HandleFunc("/api/relay/", s.handleRelayAPI)

	// Isolated Bandwidth Market & Smart Routing UI/API (strictly auth.ScopeMarket).
	if s.market != nil {
		s.market.RegisterRoutes(s.mux)
	}
}

// -----------------------------------------------------------------------------
// Static Pages & Role-Scoped Session Cookie Bootstrap
// -----------------------------------------------------------------------------

func serveEmbedFile(w http.ResponseWriter, path, contentType string) {
	raw, err := web.Assets.ReadFile(path)
	if err != nil {
		http.Error(w, "asset not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Server) handlePortalPage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	serveEmbedFile(w, "portal/index.html", "text/html; charset=utf-8")
}

func (s *Server) handleLabPage(w http.ResponseWriter, r *http.Request) {
	if !s.mgr.Auth().StrictAuth() {
		_ = s.mgr.Auth().IssueRoleCookie(w, auth.ScopeLab)
	}
	serveEmbedFile(w, "lab/index.html", "text/html; charset=utf-8")
}

func (s *Server) handleLabAsset(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, "/lab/")
	if rel == "" || rel == "index.html" {
		s.handleLabPage(w, r)
		return
	}
	if rel == "lab.js" {
		serveEmbedFile(w, "lab/lab.js", "application/javascript; charset=utf-8")
		return
	}
	http.NotFound(w, r)
}

func (s *Server) handleClientPage(w http.ResponseWriter, r *http.Request) {
	if !s.mgr.Auth().StrictAuth() {
		_ = s.mgr.Auth().IssueRoleCookie(w, auth.ScopeClient)
	}
	serveEmbedFile(w, "client/index.html", "text/html; charset=utf-8")
}

func (s *Server) handleClientAsset(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, "/client/")
	if rel == "" || rel == "index.html" {
		s.handleClientPage(w, r)
		return
	}
	if rel == "client.js" {
		serveEmbedFile(w, "client/client.js", "application/javascript; charset=utf-8")
		return
	}
	http.NotFound(w, r)
}

func (s *Server) handleDestPage(w http.ResponseWriter, r *http.Request) {
	if !s.mgr.Auth().StrictAuth() {
		_ = s.mgr.Auth().IssueRoleCookie(w, auth.ScopeDest)
	}
	serveEmbedFile(w, "dest/index.html", "text/html; charset=utf-8")
}

func (s *Server) handleDestAsset(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, "/dest/")
	if rel == "" || rel == "index.html" {
		s.handleDestPage(w, r)
		return
	}
	if rel == "dest.js" {
		serveEmbedFile(w, "dest/dest.js", "application/javascript; charset=utf-8")
		return
	}
	http.NotFound(w, r)
}

func (s *Server) handleDestState(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	s.recordPerf("GET /api/dest/state", w, func(cw http.ResponseWriter) {
		writeAPIJSON(cw, http.StatusOK, s.mgr.DestStateView(r.Context()))
	})
}

func (s *Server) handleDestReply(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		RunID string `json:"run_id"`
		Reply string `json:"reply"`
		Clear bool   `json:"clear"`
	}
	if err := decodeAPIJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	res, err := s.mgr.DestUpdatePeerConfig(r.Context(), req.RunID, req.Reply, req.Clear)
	if err != nil {
		writeStructuredLabErr(w, err)
		return
	}
	writeAPIJSON(w, http.StatusOK, res)
}

func (s *Server) handleAuditorPage(w http.ResponseWriter, r *http.Request) {
	if !s.mgr.Auth().StrictAuth() {
		_ = s.mgr.Auth().IssueRoleCookie(w, auth.ScopeAuditor)
	}
	serveEmbedFile(w, "auditor/index.html", "text/html; charset=utf-8")
}

func (s *Server) handleAuditorAsset(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, "/auditor/")
	if rel == "" || rel == "index.html" {
		s.handleAuditorPage(w, r)
		return
	}
	if rel == "chain" {
		if !s.mgr.Auth().StrictAuth() {
			_ = s.mgr.Auth().IssueRoleCookie(w, auth.ScopeAuditor)
		}
		serveEmbedFile(w, "auditor/chain.html", "text/html; charset=utf-8")
		return
	}
	if rel == "chain.js" {
		serveEmbedFile(w, "auditor/chain.js", "application/javascript")
		return
	}
	if rel == "auditor.js" {
		serveEmbedFile(w, "auditor/auditor.js", "application/javascript; charset=utf-8")
		return
	}
	http.NotFound(w, r)
}

func (s *Server) handleAuditorState(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	s.recordPerf("GET /api/auditor/state", w, func(cw http.ResponseWriter) {
		writeAPIJSON(cw, http.StatusOK, s.mgr.AuditorStateView(r.Context()))
	})
}

func (s *Server) handleRelayRoute(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, "/relay/")
	if rel == "relay.js" {
		serveEmbedFile(w, "relay/relay.js", "application/javascript; charset=utf-8")
		return
	}
	relayID := strings.Trim(rel, "/")
	if relayID == "" {
		http.Redirect(w, r, "/relay/relay-1", http.StatusFound)
		return
	}
	if !s.mgr.knownRelay(relayID) {
		http.NotFound(w, r)
		return
	}
	if !s.mgr.Auth().StrictAuth() {
		_ = s.mgr.Auth().IssueRoleCookie(w, auth.RelayScope(relayID))
	}
	serveEmbedFile(w, "relay/index.html", "text/html; charset=utf-8")
}

// -----------------------------------------------------------------------------
// Auth Middleware & Shared Endpoints
// -----------------------------------------------------------------------------

type roleHandler func(w http.ResponseWriter, r *http.Request, sess *auth.Session)

func (s *Server) requireRole(scope string, isWrite bool, next roleHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, code, msg := s.mgr.Auth().AuthorizeScope(r, scope)
		if code != 0 {
			writeAPIError(w, code, msg)
			return
		}
		if isWrite || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
			if wcode, wmsg := s.mgr.Auth().VerifyWrite(r, sess); wcode != 0 {
				writeAPIError(w, wcode, wmsg)
				return
			}
		}
		next(w, r, sess)
	}
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		Scope string `json:"scope"`
		Token string `json:"token"`
	}
	if err := decodeAPIJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	sess, err := s.mgr.Auth().AuthenticateLogin(req.Scope, req.Token)
	if err != nil {
		writeAPIError(w, http.StatusUnauthorized, err.Error())
		return
	}
	_ = s.mgr.Auth().IssueRoleCookie(w, sess.Scope)
	writeAPIJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"scope":      sess.Scope,
		"csrf_token": sess.CSRFToken,
		"run_id":     s.mgr.ActiveRunID(),
	})
}

func (s *Server) handleSessionInfo(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	writeAPIJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"scope":       sess.Scope,
		"csrf_token":  sess.CSRFToken,
		"run_id":      s.mgr.ActiveRunID(),
		"strict_auth": s.mgr.Auth().StrictAuth(),
	})
}

func (s *Server) handleSharedEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	sess, code, msg := s.mgr.Auth().AuthorizeAny(r)
	if code != 0 {
		writeAPIError(w, code, msg)
		return
	}
	s.mgr.Bus().ServeSSE(w, r, sess.Scope)
}

func (s *Server) handleRoleEvents(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	s.mgr.Bus().ServeSSE(w, r, sess.Scope)
}

// -----------------------------------------------------------------------------
// Lab Console Endpoints
// -----------------------------------------------------------------------------

func (s *Server) handleLabStatus(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	s.recordPerf("GET /api/lab/status", w, func(cw http.ResponseWriter) {
		writeAPIJSON(cw, http.StatusOK, s.mgr.LabStatusView(r.Context()))
	})
}

func (s *Server) handleLabMetrics(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	s.recordPerf("GET /api/lab/metrics", w, func(cw http.ResponseWriter) {
		writeAPIJSON(cw, http.StatusOK, map[string]any{
			"ok":           true,
			"run_id":       s.mgr.ActiveRunID(),
			"updated_at":   time.Now().UTC(),
			"perf_metrics": s.mgr.perf.Snapshot(),
			"bus_stats":    s.mgr.Bus().Stats(),
		})
	})
}

func (s *Server) handleLabRuns(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	switch r.Method {
	case http.MethodGet:
		s.recordPerf("GET /api/lab/runs", w, func(cw http.ResponseWriter) {
			runs, err := supervisor.ListRuns(s.mgr.Config().RunRoot)
			if err != nil {
				writeAPIError(cw, http.StatusInternalServerError, err.Error())
				return
			}
			writeAPIJSON(cw, http.StatusOK, map[string]any{
				"active_run_id": s.mgr.ActiveRunID(),
				"runs":          runs,
			})
		})
	case http.MethodPost:
		if code, msg := s.mgr.Auth().VerifyWrite(r, sess); code != 0 {
			writeAPIError(w, code, msg)
			return
		}
		var req struct {
			Profile     string `json:"profile"`
			PaddingMode string `json:"padding_mode"`
		}
		if err := decodeAPIJSON(r, &req); err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid JSON request")
			return
		}
		if req.Profile == "" {
			req.Profile = ProfileSchemeAEVMLocal
		}
		if req.PaddingMode == "" {
			req.PaddingMode = "fixed"
		}
		m, err := s.mgr.CreateRun(req.Profile, req.PaddingMode)
		if err != nil {
			writeStructuredLabErr(w, err)
			return
		}
		writeAPIJSON(w, http.StatusCreated, m)
	default:
		writeAPIError(w, http.StatusMethodNotAllowed, "GET or POST required")
	}
}

func (s *Server) handleLabRunAction(w http.ResponseWriter, r *http.Request) {
	sess, code, msg := s.mgr.Auth().AuthorizeScope(r, auth.ScopeLab)
	if code != 0 {
		writeAPIError(w, code, msg)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/lab/runs/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) < 2 {
		writeAPIError(w, http.StatusNotFound, "missing run action")
		return
	}
	runID := parts[0]
	action := strings.Join(parts[1:], "/")

	if r.Method != http.MethodGet {
		if wcode, wmsg := s.mgr.Auth().VerifyWrite(r, sess); wcode != 0 {
			writeAPIError(w, wcode, wmsg)
			return
		}
	}

	switch action {
	case "report":
		if r.Method != http.MethodGet {
			writeAPIError(w, http.StatusMethodNotAllowed, "GET required")
			return
		}
		rep, err := s.mgr.GetReport(runID)
		if err != nil {
			writeAPIError(w, http.StatusNotFound, err.Error())
			return
		}
		writeAPIJSON(w, http.StatusOK, rep)

	case "start":
		if r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var opts StartOptions
		if err := decodeAPIJSON(r, &opts); err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid JSON request")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
		defer cancel()
		if err := s.mgr.StartRun(ctx, runID, opts); err != nil {
			writeStructuredLabErr(w, err)
			return
		}
		writeAPIJSON(w, http.StatusOK, s.mgr.LabStatusView(r.Context()))

	case "stop":
		if r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		if err := s.mgr.StopRun(runID); err != nil {
			writeStructuredLabErr(w, err)
			return
		}
		writeAPIJSON(w, http.StatusOK, s.mgr.LabStatusView(r.Context()))

	case "scenario":
		if r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var req struct {
			Name string `json:"name"`
		}
		if err := decodeAPIJSON(r, &req); err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid JSON request")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), s.mgr.AcceptanceTimeout(180*time.Second))
		defer cancel()
		rep, err := s.mgr.RunScenario(ctx, runID, req.Name)
		if err != nil {
			writeStructuredLabErr(w, err)
			return
		}
		writeAPIJSON(w, http.StatusOK, rep)

	case "admin/credits":
		if r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var req struct {
			Account   string `json:"account"`
			Amount    uint64 `json:"amount"`
			RequestID string `json:"request_id"`
		}
		if err := decodeAPIJSON(r, &req); err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.RequestID == "" {
			req.RequestID = strings.TrimSpace(r.Header.Get("X-Request-Id"))
		}
		res, err := s.mgr.AdminIssueCredits(r.Context(), runID, req.RequestID, req.Account, req.Amount)
		if err != nil {
			writeStructuredLabErr(w, err)
			return
		}
		writeAPIJSON(w, http.StatusOK, res)

	case "admin/pause":
		if r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var req struct {
			Paused bool `json:"paused"`
		}
		if err := decodeAPIJSON(r, &req); err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := s.mgr.AdminSetPaused(r.Context(), runID, req.Paused)
		if err != nil {
			writeStructuredLabErr(w, err)
			return
		}
		writeAPIJSON(w, http.StatusOK, res)

	default:
		writeAPIError(w, http.StatusNotFound, "unknown run action: "+action)
	}
}

// -----------------------------------------------------------------------------
// Client UI Endpoints
// -----------------------------------------------------------------------------

func (s *Server) handleClientState(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	s.recordPerf("GET /api/client/state", w, func(cw http.ResponseWriter) {
		writeAPIJSON(cw, http.StatusOK, s.mgr.ClientStateView(r.Context()))
	})
}

func (s *Server) handleClientCreateUser(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		RunID string `json:"run_id"`
		Name  string `json:"name"`
	}
	if err := decodeAPIJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	u, err := s.mgr.ClientCreateUser(r.Context(), req.RunID, req.Name)
	if err != nil {
		writeStructuredLabErr(w, err)
		return
	}
	writeAPIJSON(w, http.StatusCreated, map[string]any{"ok": true, "user": u})
}

func (s *Server) handleClientSelectUser(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		RunID  string `json:"run_id"`
		UserID string `json:"user_id"`
	}
	if err := decodeAPIJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	u, err := s.mgr.ClientSelectUser(r.Context(), req.RunID, req.UserID)
	if err != nil {
		writeStructuredLabErr(w, err)
		return
	}
	writeAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "user": u})
}

func (s *Server) handleClientConnect(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		RunID        string `json:"run_id"`
		GrantTTLSec  int    `json:"grant_ttl_sec"`
		RefreshRoute bool   `json:"refresh_route"`
		GrantBytes   uint64 `json:"grant_bytes"`
	}
	if err := decodeAPIJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	resp, err := s.mgr.ClientConnectWithCap(r.Context(), req.RunID, req.GrantTTLSec, req.RefreshRoute, req.GrantBytes)
	if err != nil {
		writeStructuredLabErr(w, err)
		return
	}
	writeAPIJSON(w, http.StatusOK, resp)
}

func (s *Server) handleClientDisconnect(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		RunID string `json:"run_id"`
	}
	if err := decodeAPIJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	if err := s.mgr.ClientDisconnect(r.Context(), req.RunID); err != nil {
		writeStructuredLabErr(w, err)
		return
	}
	writeAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "connected": false})
}

func (s *Server) handleClientTraffic(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		RunID        string `json:"run_id"`
		PayloadBytes int    `json:"payload_bytes"`
		Target       string `json:"target"`
		Message      string `json:"message"`
		To           string `json:"to"`
		FromLabel    string `json:"from_label"`
		AppEncrypt   bool   `json:"app_encrypt"`
	}
	if err := decodeAPIJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	resp, err := s.mgr.ClientSendTargetTraffic(r.Context(), req.RunID, DPTrafficReq{
		PayloadBytes: req.PayloadBytes,
		Target:       req.Target,
		Message:      req.Message,
		To:           req.To,
		FromLabel:    req.FromLabel,
		AppEncrypt:   req.AppEncrypt,
	})
	if err != nil {
		writeStructuredLabErr(w, err)
		return
	}
	writeAPIJSON(w, http.StatusOK, resp)
}

func (s *Server) handleClientBuyVouchers(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		RunID     string `json:"run_id"`
		RequestID string `json:"request_id"`
		Count     uint32 `json:"count"`
		Source    string `json:"source"`
	}
	if err := decodeAPIJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.RequestID == "" {
		req.RequestID = strings.TrimSpace(r.Header.Get("X-Request-Id"))
	}
	if req.Count == 0 {
		req.Count = 5
	}
	res, err := s.mgr.ClientBuyVouchersFrom(r.Context(), req.RunID, req.RequestID, req.Count, req.Source)
	if err != nil {
		writeStructuredLabErr(w, err)
		return
	}
	writeAPIJSON(w, http.StatusOK, res)
}

func (s *Server) handleClientRecover(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		RunID string `json:"run_id"`
	}
	if err := decodeAPIJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	res, err := s.mgr.ClientRecoverWallet(r.Context(), req.RunID)
	if err != nil {
		writeStructuredLabErr(w, err)
		return
	}
	writeAPIJSON(w, http.StatusOK, res)
}

func (s *Server) handleClientRefunds(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		RunID string `json:"run_id"`
	}
	if err := decodeAPIJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	res, err := s.mgr.ClientClaimRefunds(r.Context(), req.RunID)
	if err != nil {
		writeStructuredLabErr(w, err)
		return
	}
	writeAPIJSON(w, http.StatusOK, res)
}

// -----------------------------------------------------------------------------
// Relay UI Endpoints (strictly isolated per relay: /api/relay/{id}/*)
// -----------------------------------------------------------------------------

func (s *Server) handleRelayAPI(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/relay/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) != 2 {
		writeAPIError(w, http.StatusNotFound, "expected /api/relay/{id}/{action}")
		return
	}
	relayID := parts[0]
	action := parts[1]
	if !s.mgr.knownRelay(relayID) {
		writeAPIError(w, http.StatusNotFound, "unknown relay_id")
		return
	}

	requiredScope := auth.RelayScope(relayID)
	sess, code, msg := s.mgr.Auth().AuthorizeScope(r, requiredScope)
	if code != 0 {
		writeAPIError(w, code, msg)
		return
	}
	if r.Method != http.MethodGet {
		if wcode, wmsg := s.mgr.Auth().VerifyWrite(r, sess); wcode != 0 {
			writeAPIError(w, wcode, wmsg)
			return
		}
	}

	switch action {
	case "session":
		s.handleSessionInfo(w, r, sess)
	case "events":
		s.handleRoleEvents(w, r, sess)
	case "state":
		if r.Method != http.MethodGet {
			writeAPIError(w, http.StatusMethodNotAllowed, "GET required")
			return
		}
		s.recordPerf("GET /api/relay/{id}/state", w, func(cw http.ResponseWriter) {
			view, err := s.mgr.RelayStateView(r.Context(), relayID)
			if err != nil {
				writeAPIError(cw, http.StatusBadRequest, err.Error())
				return
			}
			writeAPIJSON(cw, http.StatusOK, view)
		})
	case "control":
		if r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var req struct {
			RunID  string `json:"run_id"`
			Action string `json:"action"`
		}
		if err := decodeAPIJSON(r, &req); err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.mgr.RelayControl(r.Context(), req.RunID, relayID, req.Action); err != nil {
			writeStructuredLabErr(w, err)
			return
		}
		view, _ := s.mgr.RelayStateView(r.Context(), relayID)
		writeAPIJSON(w, http.StatusOK, view)
	case "settle":
		if r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var req struct {
			RunID string `json:"run_id"`
		}
		if err := decodeAPIJSON(r, &req); err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid JSON request")
			return
		}
		res, err := s.mgr.RelaySettle(r.Context(), req.RunID, relayID)
		if err != nil {
			writeStructuredLabErr(w, err)
			return
		}
		writeAPIJSON(w, http.StatusOK, res)
	default:
		writeAPIError(w, http.StatusNotFound, "unknown relay action: "+action)
	}
}

type countingResponseWriter struct {
	http.ResponseWriter
	bytes int
}

func (w *countingResponseWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.bytes += n
	return n, err
}

func (s *Server) recordPerf(route string, w http.ResponseWriter, fn func(http.ResponseWriter)) {
	start := time.Now()
	cw := &countingResponseWriter{ResponseWriter: w}
	fn(cw)
	s.mgr.perf.Record(route, time.Since(start), cw.bytes)
}

func decodeAPIJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, (1<<20)+1))
	if err != nil {
		return err
	}
	if len(raw) > 1<<20 {
		return errors.New("request exceeds limit")
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	return json.Unmarshal(raw, dst)
}

func writeAPIJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeAPIError(w http.ResponseWriter, code int, msg string) {
	writeAPIJSON(w, code, map[string]any{
		"ok":    false,
		"error": runtimeview.SanitizeString(msg),
	})
}

func writeStructuredLabErr(w http.ResponseWriter, err error) {
	var rpcErr *escrow.TxRPCVerificationError
	if errors.As(err, &rpcErr) {
		writeAPIJSON(w, http.StatusBadGateway, map[string]any{
			"ok":             false,
			"status":         "UNVERIFIED",
			"request_id":     rpcErr.RequestID,
			"tx_hash":        rpcErr.TxHash,
			"journal_status": rpcErr.JournalStatus,
			"error":          runtimeview.SanitizeString(rpcErr.Error()),
		})
		return
	}
	var toErr *escrow.TxTimeoutError
	if errors.As(err, &toErr) {
		writeAPIJSON(w, http.StatusGatewayTimeout, map[string]any{
			"ok":      false,
			"status":  escrow.TxStatusUnknown,
			"tx_hash": toErr.TxHash,
			"error":   runtimeview.SanitizeString(toErr.Error()),
		})
		return
	}
	if errors.Is(err, escrow.ErrIdempotencyConflict) || errors.Is(err, errBusy) || errors.Is(err, errFresh) || errors.Is(err, errOnline) {
		writeAPIError(w, http.StatusConflict, err.Error())
		return
	}
	writeAPIError(w, http.StatusBadRequest, err.Error())
}
