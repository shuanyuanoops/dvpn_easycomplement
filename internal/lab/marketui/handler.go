package marketui

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strings"

	"dvpn-sim/internal/lab/auth"
	"dvpn-sim/internal/lab/events"
	"dvpn-sim/internal/runtimeview"
	"dvpn-sim/web"
)

// Handler serves the role-isolated /market UI and /api/market/* endpoints.
// It can be mounted onto an existing scenario.Server mux or run standalone
// via NewStandaloneHandler.
type Handler struct {
	svc     *Service
	auth    *auth.Manager
	bus     *events.Bus
	runIDFn func() string
}

// NewHandler wires a Service with auth.Manager (enforcing auth.ScopeMarket)
// and an optional events.Bus for ScopeMarket SSE streaming.
func NewHandler(svc *Service, authMgr *auth.Manager, bus *events.Bus, runIDFn func() string) *Handler {
	if svc != nil && bus != nil {
		svc.SetEventBus(bus, runIDFn)
	}
	return &Handler{
		svc:     svc,
		auth:    authMgr,
		bus:     bus,
		runIDFn: runIDFn,
	}
}

// RegisterRoutes mounts the /market UI assets and /api/market/* API routes onto mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/market", h.handleMarketPage)
	mux.HandleFunc("/market/", h.handleMarketAsset)

	mux.HandleFunc("/api/market/session", h.requireMarket(false, h.handleSession))
	mux.HandleFunc("/api/market/state", h.requireMarket(false, h.handleState))
	mux.HandleFunc("/api/market/events", h.requireMarket(false, h.handleEvents))
	mux.HandleFunc("/api/market/strategy", h.requireMarket(true, h.handleStrategy))
	mux.HandleFunc("/api/market/quote", h.requireMarket(true, h.handleQuote))
	mux.HandleFunc("/api/market/simulate-fault", h.requireMarket(true, h.handleSimulateFault))
	mux.HandleFunc("/api/market/benchmark", h.requireMarket(true, h.handleBenchmark))
}

// NewStandaloneHandler builds a complete loopback-only HTTP handler for
// cmd/marketui with /static/, / -> /market redirect, POST /api/auth/login
// (strictly restricted to auth.ScopeMarket), and all /market + /api/market/* routes.
func NewStandaloneHandler(svc *Service, authMgr *auth.Manager, bus *events.Bus) http.Handler {
	mux := http.NewServeMux()
	sharedSub, _ := fs.Sub(web.Assets, "shared")
	mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.FS(sharedSub))))

	h := NewHandler(svc, authMgr, bus, func() string { return "market-sandbox" })
	h.RegisterRoutes(mux)

	mux.HandleFunc("/api/auth/login", h.handleStandaloneLogin)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, "/market", http.StatusFound)
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		mux.ServeHTTP(w, r)
	})
}

// ListenLoopback enforces loopback-only binding (127.0.0.1 / ::1 / localhost),
// rejecting wildcard or remote bind addresses such as 0.0.0.0.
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

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Cache-Control", "no-store")
}

func isLoopbackHostHeader(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return false
	}
	if strings.Contains(h, ":") {
		parsedHost, _, err := net.SplitHostPort(h)
		if err != nil {
			return false
		}
		h = parsedHost
	}
	if strings.EqualFold(h, "localhost") || h == "127.0.0.1" || h == "::1" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func serveEmbedAsset(w http.ResponseWriter, path, contentType string) {
	setSecurityHeaders(w)
	raw, err := web.Assets.ReadFile(path)
	if err != nil {
		http.Error(w, "asset not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (h *Handler) handleMarketPage(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)
	if !isLoopbackHostHeader(r.Host) {
		writeAPIError(w, http.StatusForbidden, "non-loopback Host header rejected")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeAPIError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	if h.auth != nil && !h.auth.StrictAuth() {
		_ = h.auth.IssueRoleCookie(w, auth.ScopeMarket)
	}
	serveEmbedAsset(w, "market/index.html", "text/html; charset=utf-8")
}

func (h *Handler) handleMarketAsset(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)
	if !isLoopbackHostHeader(r.Host) {
		writeAPIError(w, http.StatusForbidden, "non-loopback Host header rejected")
		return
	}
	rel := strings.TrimPrefix(r.URL.Path, "/market/")
	if rel == "" || rel == "index.html" {
		h.handleMarketPage(w, r)
		return
	}
	if rel == "market.js" {
		serveEmbedAsset(w, "market/market.js", "application/javascript; charset=utf-8")
		return
	}
	http.NotFound(w, r)
}

func (h *Handler) handleStandaloneLogin(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)
	if !isLoopbackHostHeader(r.Host) {
		writeAPIError(w, http.StatusForbidden, "non-loopback Host header rejected")
		return
	}
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		Scope string `json:"scope"`
		Token string `json:"token"`
	}
	if err := decodeAPIJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	// Standalone marketui strictly rejects any scope != auth.ScopeMarket!
	if strings.TrimSpace(req.Scope) != auth.ScopeMarket {
		writeAPIError(w, http.StatusForbidden, "standalone marketui only accepts scope market")
		return
	}
	sess, err := h.auth.AuthenticateLogin(auth.ScopeMarket, req.Token)
	if err != nil {
		writeAPIError(w, http.StatusUnauthorized, err.Error())
		return
	}
	_ = h.auth.IssueRoleCookie(w, auth.ScopeMarket)
	writeAPIJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"scope":      sess.Scope,
		"csrf_token": sess.CSRFToken,
		"run_id":     h.runID(),
	})
}

type authedMarketHandler func(w http.ResponseWriter, r *http.Request, sess *auth.Session)

func (h *Handler) requireMarket(isWrite bool, next authedMarketHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		if h.auth == nil || h.svc == nil {
			writeAPIError(w, http.StatusServiceUnavailable, "marketui not initialized")
			return
		}
		sess, code, msg := h.auth.AuthorizeScope(r, auth.ScopeMarket)
		if code != 0 {
			writeAPIError(w, code, msg)
			return
		}
		if isWrite || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
			if wcode, wmsg := h.auth.VerifyWrite(r, sess); wcode != 0 {
				writeAPIError(w, wcode, wmsg)
				return
			}
		}
		next(w, r, sess)
	}
}

func (h *Handler) runID() string {
	if h.runIDFn != nil {
		if id := strings.TrimSpace(h.runIDFn()); id != "" {
			return id
		}
	}
	return "market-sandbox"
}

func (h *Handler) handleSession(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	writeAPIJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"scope":       sess.Scope,
		"csrf_token":  sess.CSRFToken,
		"run_id":      h.runID(),
		"strict_auth": h.auth.StrictAuth(),
	})
}

func (h *Handler) handleState(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	// Strictly lock-free read-only atomic load: 0 RPCs, 0 disk reads, 0 rebuilds.
	writeAPIJSON(w, http.StatusOK, h.svc.Snapshot())
}

func (h *Handler) handleEvents(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	if h.bus == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "event stream unavailable")
		return
	}
	h.bus.ServeSSE(w, r, sess.Scope)
}

func (h *Handler) handleStrategy(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req StrategyRequest
	if err := decodeAPIJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	res, err := h.svc.UpdateStrategy(r.Context(), req)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeAPIJSON(w, http.StatusOK, res)
}

func (h *Handler) handleQuote(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req QuoteRequest
	if err := decodeAPIJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	res, err := h.svc.UpdateQuote(r.Context(), req)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeAPIJSON(w, http.StatusOK, res)
}

func (h *Handler) handleSimulateFault(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req SimulateFaultRequest
	if err := decodeAPIJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	res, err := h.svc.SimulateFault(r.Context(), req)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeAPIJSON(w, http.StatusOK, res)
}

func (h *Handler) handleBenchmark(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req BenchmarkRequest
	if err := decodeAPIJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	res, err := h.svc.RunBenchmark(r.Context(), req)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeAPIJSON(w, http.StatusOK, res)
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
