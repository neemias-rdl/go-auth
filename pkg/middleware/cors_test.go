package middleware

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestCORS(t *testing.T) {
	const allowedOrigin = "https://app.example.com"

	tests := []struct {
		name          string
		method        string
		origin        string
		preflight     bool
		wantStatus    int
		wantNext      bool
		wantAllowed   bool
		wantPreflight bool
	}{
		{name: "no origin", method: http.MethodGet, wantStatus: http.StatusOK, wantNext: true},
		{name: "allowed origin", method: http.MethodPost, origin: allowedOrigin, wantStatus: http.StatusOK, wantNext: true, wantAllowed: true},
		{name: "allowed origin, other case", method: http.MethodGet, origin: "https://APP.example.com", wantStatus: http.StatusOK, wantNext: true, wantAllowed: true},
		{name: "disallowed origin", method: http.MethodPost, origin: "https://evil.example.com", wantStatus: http.StatusOK, wantNext: true},
		{name: "allowed preflight", method: http.MethodOptions, origin: allowedOrigin, preflight: true, wantStatus: http.StatusNoContent, wantAllowed: true, wantPreflight: true},
		{name: "disallowed preflight", method: http.MethodOptions, origin: "https://evil.example.com", preflight: true, wantStatus: http.StatusForbidden},
		{name: "options without request method", method: http.MethodOptions, origin: allowedOrigin, wantStatus: http.StatusOK, wantNext: true, wantAllowed: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			called := false
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true })
			h := CORS([]string{allowedOrigin})(next)

			req := httptest.NewRequest(tt.method, "/auth/me", nil)
			if tt.origin != "" {
				req.Header.Set("Origin", tt.origin)
			}
			if tt.preflight {
				req.Header.Set("Access-Control-Request-Method", http.MethodPost)
				req.Header.Set("Access-Control-Request-Headers", "content-type")
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			res := rec.Result()

			if res.StatusCode != tt.wantStatus {
				t.Errorf("status = %d, want %d", res.StatusCode, tt.wantStatus)
			}
			if called != tt.wantNext {
				t.Errorf("next called = %v, want %v", called, tt.wantNext)
			}
			if !slices.Contains(res.Header.Values("Vary"), "Origin") {
				t.Errorf("Vary = %v, want Origin", res.Header.Values("Vary"))
			}

			gotOrigin := res.Header.Get("Access-Control-Allow-Origin")
			if tt.wantAllowed {
				if gotOrigin != tt.origin || res.Header.Get("Access-Control-Allow-Credentials") != "true" {
					t.Errorf("allow-origin = %q, credentials = %q", gotOrigin, res.Header.Get("Access-Control-Allow-Credentials"))
				}
			} else if gotOrigin != "" {
				t.Errorf("allow-origin = %q, want none", gotOrigin)
			}

			if tt.wantAllowed && !tt.wantPreflight && res.Header.Get("Access-Control-Expose-Headers") != "X-Session-Token, Retry-After" {
				t.Errorf("expose-headers = %q", res.Header.Get("Access-Control-Expose-Headers"))
			}
			if tt.wantPreflight {
				if res.Header.Get("Access-Control-Allow-Methods") != "GET, POST, PUT, DELETE" ||
					res.Header.Get("Access-Control-Allow-Headers") != "Content-Type, Authorization" ||
					res.Header.Get("Access-Control-Max-Age") != "600" {
					t.Errorf("preflight headers = %v", res.Header)
				}
			}
		})
	}
}

func TestCORSDisabled(t *testing.T) {
	h := CORS(nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	req := httptest.NewRequest(http.MethodOptions, "/auth/login", nil)
	req.Header.Set("Origin", "https://app.example.com")
	req.Header.Set("Access-Control-Request-Method", http.MethodPost)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("status = %d, allow-origin = %q", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}
}
