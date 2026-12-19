package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRoleIsolationAndCSRF(t *testing.T) {
	mgr, err := NewManager([]string{"relay-1", "relay-2", "relay-3"}, false)
	if err != nil {
		t.Fatal(err)
	}
	labTok, _ := mgr.TokenFor(ScopeLab)
	cliTok, _ := mgr.TokenFor(ScopeClient)
	r1Tok, _ := mgr.TokenFor(RelayScope("relay-1"))
	r2Tok, _ := mgr.TokenFor(RelayScope("relay-2"))

	// Unauthenticated -> 401
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:17800/api/client/state", nil)
	if _, code, _ := mgr.AuthorizeScope(req, ScopeClient); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth, got %d", code)
	}

	// Client token accessing relay-1 or lab -> 403
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:17800/api/relay/relay-1/state", nil)
	req.Header.Set("Authorization", "Bearer "+cliTok)
	if _, code, _ := mgr.AuthorizeScope(req, RelayScope("relay-1")); code != http.StatusForbidden {
		t.Fatalf("expected 403 client->relay-1, got %d", code)
	}
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:17800/api/lab/status", nil)
	req.Header.Set("Authorization", "Bearer "+cliTok)
	if _, code, _ := mgr.AuthorizeScope(req, ScopeLab); code != http.StatusForbidden {
		t.Fatalf("expected 403 client->lab, got %d", code)
	}

	// Relay-1 token accessing relay-2 or client or lab -> 403
	for _, target := range []string{RelayScope("relay-2"), ScopeClient, ScopeLab} {
		req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:17800/api/test", nil)
		req.Header.Set("Authorization", "Bearer "+r1Tok)
		if _, code, _ := mgr.AuthorizeScope(req, target); code != http.StatusForbidden {
			t.Fatalf("expected 403 relay-1->%s, got %d", target, code)
		}
	}

	// Matching token succeeds
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:17800/api/relay/relay-2/state", nil)
	req.Header.Set("Authorization", "Bearer "+r2Tok)
	if sess, code, _ := mgr.AuthorizeScope(req, RelayScope("relay-2")); code != 0 || sess == nil {
		t.Fatalf("expected relay-2 auth pass, got code=%d", code)
	}

	// Non-loopback Host header rejected
	req = httptest.NewRequest(http.MethodGet, "http://evil.example.com/api/lab/status", nil)
	req.Header.Set("Authorization", "Bearer "+labTok)
	if _, code, _ := mgr.AuthorizeScope(req, ScopeLab); code != http.StatusForbidden {
		t.Fatalf("expected 403 non-loopback host, got %d", code)
	}

	// Cookie write without CSRF rejected; with CSRF + same-origin allowed; cross-origin rejected
	rec := httptest.NewRecorder()
	if err := mgr.IssueRoleCookie(rec, ScopeClient); err != nil {
		t.Fatal(err)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].Path != "/api/client" {
		t.Fatalf("unexpected cookie attributes: %+v", cookies)
	}

	postReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:17800/api/client/connect", nil)
	postReq.AddCookie(cookies[0])
	sess, code, _ := mgr.AuthorizeScope(postReq, ScopeClient)
	if code != 0 || sess == nil {
		t.Fatalf("cookie auth failed: %d", code)
	}
	if wcode, _ := mgr.VerifyWrite(postReq, sess); wcode != http.StatusForbidden {
		t.Fatalf("expected 403 missing CSRF, got %d", wcode)
	}

	postReq.Header.Set(CSRFHeader, sess.CSRFToken)
	postReq.Header.Set("Origin", "http://evil.local:9999")
	if wcode, _ := mgr.VerifyWrite(postReq, sess); wcode != http.StatusForbidden {
		t.Fatalf("expected 403 cross-origin write, got %d", wcode)
	}

	postReq.Header.Set("Origin", "http://127.0.0.1:17800")
	if wcode, msg := mgr.VerifyWrite(postReq, sess); wcode != 0 {
		t.Fatalf("expected valid same-origin CSRF write to pass, got %d %s", wcode, msg)
	}
}
