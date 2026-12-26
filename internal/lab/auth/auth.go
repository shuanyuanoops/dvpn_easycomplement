package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	ScopeLab     = "lab"
	ScopeClient  = "client"
	ScopeDest    = "dest"
	ScopeAuditor = "auditor"
	ScopeMarket  = "market"

	CSRFHeader = "X-CSRF-Token"
)

// RelayScope returns the isolated scope string for one relay node.
func RelayScope(relayID string) string {
	return "relay:" + strings.TrimSpace(relayID)
}

// Session represents one role-isolated local UI/API principal.
type Session struct {
	Scope      string
	CookieName string
	CookiePath string
	Token      string
	CSRFToken  string
}

// Manager issues and verifies per-role session credentials strictly in memory.
// Tokens are NEVER embedded in HTML, URLs, browser localStorage, logs, or reports.
type Manager struct {
	mu         sync.RWMutex
	strictAuth bool
	byScope    map[string]*Session
	byToken    map[string]*Session
}

// NewManager creates random cryptographically secure sessions for Lab Console,
// Client UI, and each individual Relay UI (relay-1, relay-2, relay-3, ...).
func NewManager(relayIDs []string, strictAuth bool) (*Manager, error) {
	m := &Manager{
		strictAuth: strictAuth,
		byScope:    make(map[string]*Session),
		byToken:    make(map[string]*Session),
	}
	if err := m.addRole(ScopeLab, "dvpn_lab_session", "/api/lab"); err != nil {
		return nil, err
	}
	if err := m.addRole(ScopeClient, "dvpn_client_session", "/api/client"); err != nil {
		return nil, err
	}
	if err := m.addRole(ScopeDest, "dvpn_dest_session", "/api/dest"); err != nil {
		return nil, err
	}
	if err := m.addRole(ScopeAuditor, "dvpn_auditor_session", "/api/auditor"); err != nil {
		return nil, err
	}
	if err := m.addRole(ScopeMarket, "dvpn_market_session", "/api/market"); err != nil {
		return nil, err
	}
	for _, rid := range relayIDs {
		rid = strings.TrimSpace(rid)
		if rid == "" {
			continue
		}
		cookieName := "dvpn_relay_" + strings.ReplaceAll(rid, "-", "_") + "_session"
		if err := m.addRole(RelayScope(rid), cookieName, "/api/relay/"+rid); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (m *Manager) addRole(scope, cookieName, cookiePath string) error {
	tok, err := randomHex(32)
	if err != nil {
		return err
	}
	csrf, err := randomHex(24)
	if err != nil {
		return err
	}
	s := &Session{
		Scope:      scope,
		CookieName: cookieName,
		CookiePath: cookiePath,
		Token:      tok,
		CSRFToken:  csrf,
	}
	m.byScope[scope] = s
	m.byToken[tok] = s
	return nil
}

// StrictAuth reports whether HTML entry pages require explicit token login
// instead of issuing a Path-scoped HttpOnly cookie on loopback demo visit.
func (m *Manager) StrictAuth() bool {
	return m.strictAuth
}

// TokenFor returns the in-memory Bearer token for a given scope (for tests / local CLI).
func (m *Manager) TokenFor(scope string) (string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.byScope[scope]
	if !ok {
		return "", false
	}
	return s.Token, true
}

// CSRFFor returns the CSRF token bound to a given scope.
func (m *Manager) CSRFFor(scope string) (string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.byScope[scope]
	if !ok {
		return "", false
	}
	return s.CSRFToken, true
}

// AllSecretTokens returns all active session/CSRF tokens so secret-audit tests
// can verify none ever appear in logs, HTML, API responses, or reports.
func (m *Manager) AllSecretTokens() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, 0, len(m.byScope)*2)
	for _, s := range m.byScope {
		out = append(out, s.Token, s.CSRFToken)
	}
	return out
}

// WriteAccessFile0600 writes role tokens strictly to a 0600 local file inside
// the run's 0700 keys/ directory (never served over HTTP) for CLI/strict-auth use.
func (m *Manager) WriteAccessFile0600(path string) error {
	m.mu.RLock()
	doc := make(map[string]string, len(m.byScope))
	for scope, s := range m.byScope {
		doc[scope] = s.Token
	}
	m.mu.RUnlock()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// IssueRoleCookie sets ONLY the single role's Path-scoped HttpOnly SameSite=Strict
// session cookie on w. Never sets cookies for any other role.
func (m *Manager) IssueRoleCookie(w http.ResponseWriter, scope string) error {
	m.mu.RLock()
	s, ok := m.byScope[scope]
	m.mu.RUnlock()
	if !ok {
		return fmt.Errorf("unknown auth scope %q", scope)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     s.CookieName,
		Value:    s.Token,
		Path:     s.CookiePath,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	return nil
}

// AuthenticateLogin validates a role token submitted via POST /api/auth/login
// and returns the matched Session.
func (m *Manager) AuthenticateLogin(scope, token string) (*Session, error) {
	m.mu.RLock()
	s, ok := m.byScope[strings.TrimSpace(scope)]
	m.mu.RUnlock()
	if !ok {
		return nil, errors.New("unknown role scope")
	}
	tok := strings.TrimSpace(token)
	if len(tok) == 0 || subtle.ConstantTimeCompare([]byte(tok), []byte(s.Token)) != 1 {
		return nil, errors.New("invalid role token")
	}
	return s, nil
}

// AuthorizeScope enforces that r is authenticated specifically for requiredScope.
// Missing credentials -> 401; credentials belonging to another role or invalid -> 403.
func (m *Manager) AuthorizeScope(r *http.Request, requiredScope string) (*Session, int, string) {
	if !isLoopbackHost(r.Host) {
		return nil, http.StatusForbidden, "non-loopback Host header rejected"
	}
	m.mu.RLock()
	want, exists := m.byScope[requiredScope]
	m.mu.RUnlock()
	if !exists {
		return nil, http.StatusNotFound, "unknown role scope"
	}

	// 1. Check Authorization: Bearer <token>
	if tok := extractBearer(r); tok != "" {
		if subtle.ConstantTimeCompare([]byte(tok), []byte(want.Token)) == 1 {
			return want, 0, ""
		}
		return nil, http.StatusForbidden, "token is not authorized for scope " + requiredScope
	}

	// 2. Check the exact role-scoped HttpOnly cookie first.
	if c, err := r.Cookie(want.CookieName); err == nil && strings.TrimSpace(c.Value) != "" {
		if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(c.Value)), []byte(want.Token)) == 1 {
			return want, 0, ""
		}
		return nil, http.StatusForbidden, "invalid session cookie for scope " + requiredScope
	}

	// 3. If the caller presented ANY OTHER role's cookie, explicitly return 403 (cross-role attempt).
	m.mu.RLock()
	for scope, s := range m.byScope {
		if scope == requiredScope {
			continue
		}
		if c, err := r.Cookie(s.CookieName); err == nil && strings.TrimSpace(c.Value) != "" {
			m.mu.RUnlock()
			return nil, http.StatusForbidden, "cross-role session forbidden for scope " + requiredScope
		}
	}
	m.mu.RUnlock()

	return nil, http.StatusUnauthorized, "authentication required for scope " + requiredScope
}

// AuthorizeAny identifies the single authenticated role session on shared routes
// such as GET /api/events. Unauthenticated requests return 401.
func (m *Manager) AuthorizeAny(r *http.Request) (*Session, int, string) {
	if !isLoopbackHost(r.Host) {
		return nil, http.StatusForbidden, "non-loopback Host header rejected"
	}
	if tok := extractBearer(r); tok != "" {
		m.mu.RLock()
		for _, s := range m.byScope {
			if subtle.ConstantTimeCompare([]byte(tok), []byte(s.Token)) == 1 {
				m.mu.RUnlock()
				return s, 0, ""
			}
		}
		m.mu.RUnlock()
		return nil, http.StatusForbidden, "invalid Bearer token"
	}
	var matched []*Session
	m.mu.RLock()
	for _, s := range m.byScope {
		if c, err := r.Cookie(s.CookieName); err == nil && strings.TrimSpace(c.Value) != "" {
			if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(c.Value)), []byte(s.Token)) == 1 {
				matched = append(matched, s)
			}
		}
	}
	m.mu.RUnlock()
	if len(matched) == 0 {
		return nil, http.StatusUnauthorized, "authentication required"
	}
	if len(matched) == 1 {
		return matched[0], 0, ""
	}
	// If multiple role cookies are present, require explicit ?scope= selection matching one of them.
	wantScope := strings.TrimSpace(r.URL.Query().Get("scope"))
	for _, s := range matched {
		if s.Scope == wantScope {
			return s, 0, ""
		}
	}
	return nil, http.StatusForbidden, "ambiguous multi-role session; use role-scoped endpoint"
}

// VerifyWrite enforces same-origin Host/Origin checks and per-session CSRF token
// validation on all state-mutating HTTP requests.
func (m *Manager) VerifyWrite(r *http.Request, sess *Session) (int, string) {
	if sess == nil {
		return http.StatusUnauthorized, "missing session"
	}
	if !isLoopbackHost(r.Host) {
		return http.StatusForbidden, "non-loopback Host header rejected"
	}
	// Check Origin header (if sent by browser) matches exact Host.
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !strings.EqualFold(u.Host, r.Host) || (u.Scheme != "http" && u.Scheme != "https") {
			return http.StatusForbidden, "cross-origin write rejected"
		}
	} else if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		u, err := url.Parse(ref)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			return http.StatusForbidden, "cross-origin referer rejected"
		}
	}
	// Require CSRF token whenever authenticated via cookie (and verify if provided with Bearer).
	csrf := strings.TrimSpace(r.Header.Get(CSRFHeader))
	usingBearer := extractBearer(r) != ""
	if !usingBearer || csrf != "" {
		if len(csrf) == 0 || subtle.ConstantTimeCompare([]byte(csrf), []byte(sess.CSRFToken)) != 1 {
			return http.StatusForbidden, "missing or invalid X-CSRF-Token"
		}
	}
	return 0, ""
}

func extractBearer(r *http.Request) string {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(h) >= 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func isLoopbackHost(host string) bool {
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

// AddRelay creates a separate cookie scope for a vetted local relay.
func (m *Manager) AddRelay(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.byScope[RelayScope(id)]; ok {
		return nil
	}
	return m.addRole(RelayScope(id), "dvpn_relay_"+strings.ReplaceAll(id, "-", "_")+"_session", "/api/relay/"+id)
}
