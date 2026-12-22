package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"go-auth/internal/account"
	"go-auth/internal/authz"
	"go-auth/internal/hashing"
	"go-auth/internal/ratelimit"
	"go-auth/internal/session"
	"go-auth/internal/store/storetest"
	"go-auth/internal/token"
	"go-auth/pkg/middleware"
)

type fakePinger struct{ err error }

func (p *fakePinger) Ping(context.Context) error { return p.err }

type recordingMailer struct {
	mu     sync.Mutex
	tokens map[string]string
	sends  int
}

func (m *recordingMailer) Send(_ context.Context, to, _, body string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sends++
	if _, rest, ok := strings.Cut(body, "token="); ok {
		m.tokens[to] = strings.Fields(rest)[0]
	}
	return nil
}

func (m *recordingMailer) token(t *testing.T, to string) string {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.tokens[to]
	if !ok {
		t.Fatalf("no verification email for %s", to)
	}
	return tok
}

type harness struct {
	t      *testing.T
	srv    *httptest.Server
	clock  time.Time
	db     *fakePinger
	mailer *recordingMailer
	authz  *authz.Service
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, clock: time.Now().UTC().Truncate(time.Second), db: &fakePinger{}, mailer: &recordingMailer{tokens: map[string]string{}}}
	now := func() time.Time { return h.clock }

	st := storetest.New()
	st.Now = now
	hasher, err := hashing.New(hashing.Params{Memory: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32})
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := token.New(bytes.Repeat([]byte{1}, token.MinPepperLen))
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.New(st, tokens, session.DefaultConfig, now)
	if err != nil {
		t.Fatal(err)
	}
	accounts, err := account.New(st, hasher, account.Verification{
		Tokens:  tokens,
		Mailer:  h.mailer,
		BaseURL: &url.URL{Scheme: "http", Host: "localhost"},
		TTL:     time.Hour,
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	h.authz, err = authz.New(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.authz.Seed(context.Background()); err != nil {
		t.Fatal(err)
	}

	cookie := middleware.CookieConfig{Name: "session", Secure: false}
	limiter, err := ratelimit.New(st, tokens, ratelimit.DefaultConfig, now)
	if err != nil {
		t.Fatal(err)
	}
	loopback := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	h.srv = httptest.NewServer(New(accounts, sessions, h.authz, limiter, h.db, cookie, loopback).Routes())
	t.Cleanup(h.srv.Close)
	return h
}

func (h *harness) client() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar}
}

func (h *harness) do(c *http.Client, method, path string, body any, headers ...string) (*http.Response, map[string]any) {
	h.t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, h.srv.URL+path, r)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := c.Do(req)
	if err != nil {
		h.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

func (h *harness) expect(c *http.Client, method, path string, body any, want int) map[string]any {
	h.t.Helper()
	resp, out := h.do(c, method, path, body)
	if resp.StatusCode != want {
		h.t.Fatalf("%s %s = %d %v, want %d", method, path, resp.StatusCode, out, want)
	}
	data, _ := out["data"].(map[string]any)
	return data
}

func verifyPath(tok string) string {
	return "/auth/verify?token=" + url.QueryEscape(tok)
}

// signup registers and verifies an account through the API.
func (h *harness) signup(c *http.Client, email, password string) map[string]any {
	h.t.Helper()
	reg := h.expect(c, "POST", "/auth/register", creds(email, password), http.StatusCreated)
	h.expect(c, "GET", verifyPath(h.mailer.token(h.t, reg["email"].(string))), nil, http.StatusOK)
	return reg
}

func creds(email, password string) map[string]string {
	return map[string]string{"email": email, "password": password}
}

func TestRegisterLoginMeLogout(t *testing.T) {
	h := newHarness(t)
	c := h.client()

	reg := h.expect(c, "POST", "/auth/register", creds("Alice@Example.com", "secret"), http.StatusCreated)
	if reg["email"] != "alice@example.com" || reg["verified"] != false {
		t.Fatalf("register = %v", reg)
	}
	h.expect(c, "GET", "/auth/me", nil, http.StatusUnauthorized)
	h.expect(c, "GET", verifyPath(h.mailer.token(t, "alice@example.com")), nil, http.StatusOK)

	login := h.expect(c, "POST", "/auth/login", creds("alice@example.com", "secret"), http.StatusOK)
	if login["account"].(map[string]any)["id"] != reg["id"] {
		t.Fatalf("login = %v", login)
	}
	me := h.expect(c, "GET", "/auth/me", nil, http.StatusOK)
	if me["id"] != reg["id"] || me["verified"] != true {
		t.Fatalf("me = %v, want id %v", me, reg["id"])
	}

	h.expect(c, "POST", "/auth/logout", nil, http.StatusNoContent)
	h.expect(c, "GET", "/auth/me", nil, http.StatusUnauthorized)
}

func TestBearerToken(t *testing.T) {
	h := newHarness(t)
	c := &http.Client{}
	h.signup(c, "alice@example.com", "secret")
	resp, _ := h.do(c, "POST", "/auth/login", creds("alice@example.com", "secret"))
	if resp.StatusCode != http.StatusOK || len(resp.Cookies()) == 0 {
		t.Fatalf("login = %d, cookies %v", resp.StatusCode, resp.Cookies())
	}
	tok := resp.Cookies()[0].Value

	resp, _ = h.do(c, "GET", "/auth/me", nil, "Authorization", "Bearer "+tok)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bearer me = %d", resp.StatusCode)
	}
	resp, _ = h.do(c, "GET", "/auth/me", nil, "Authorization", "Bearer nope")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad bearer = %d", resp.StatusCode)
	}
}

func TestErrorStatuses(t *testing.T) {
	h := newHarness(t)
	c := h.client()
	h.expect(c, "POST", "/auth/register", creds("alice@example.com", "secret"), http.StatusCreated)

	resp, out := h.do(c, "POST", "/auth/login", creds("alice@example.com", "wrong"))
	if resp.StatusCode != http.StatusUnauthorized || out["error"] != "invalid credentials" || out["data"] != nil {
		t.Fatalf("error envelope = %d %v", resp.StatusCode, out)
	}

	h.expect(c, "POST", "/auth/register", creds("ALICE@example.com", "x"), http.StatusConflict)
	h.expect(c, "POST", "/auth/register", creds("not-an-email", "x"), http.StatusBadRequest)
	h.expect(c, "POST", "/auth/register", creds("bob@example.com", ""), http.StatusBadRequest)
	h.expect(c, "POST", "/auth/login", creds("alice@example.com", "wrong"), http.StatusUnauthorized)
	h.expect(c, "POST", "/auth/login", creds("bob@example.com", "secret"), http.StatusUnauthorized)
	h.expect(c, "POST", "/auth/register", map[string]string{"email": "a@b.c", "password": "x", "admin": "true"}, http.StatusBadRequest)

	req, _ := http.NewRequest("POST", h.srv.URL+"/auth/login", strings.NewReader(`{"email":"alice@example.com","password":"secret"}`))
	req.Header.Set("Content-Type", "text/plain")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain login = %d, want 415", resp.StatusCode)
	}

	resp, _ = h.do(c, "GET", "/auth/login", nil)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET login = %d, want 405", resp.StatusCode)
	}
}

func TestChangePasswordIssuesNewSession(t *testing.T) {
	h := newHarness(t)
	c, other := h.client(), h.client()
	h.signup(c, "alice@example.com", "old-secret")
	h.expect(c, "POST", "/auth/login", creds("alice@example.com", "old-secret"), http.StatusOK)
	h.expect(other, "POST", "/auth/login", creds("alice@example.com", "old-secret"), http.StatusOK)

	h.expect(c, "POST", "/auth/password", map[string]string{"current_password": "wrong", "new_password": "new-secret"}, http.StatusUnauthorized)
	h.expect(c, "POST", "/auth/password", map[string]string{"current_password": "old-secret", "new_password": "new-secret"}, http.StatusOK)

	h.expect(c, "GET", "/auth/me", nil, http.StatusOK)
	h.expect(other, "GET", "/auth/me", nil, http.StatusUnauthorized)
	h.expect(other, "POST", "/auth/login", creds("alice@example.com", "old-secret"), http.StatusUnauthorized)
	h.expect(other, "POST", "/auth/login", creds("alice@example.com", "new-secret"), http.StatusOK)
}

func TestLogoutAll(t *testing.T) {
	h := newHarness(t)
	a, b := h.client(), h.client()
	h.signup(a, "alice@example.com", "secret")
	h.expect(a, "POST", "/auth/login", creds("alice@example.com", "secret"), http.StatusOK)
	h.expect(b, "POST", "/auth/login", creds("alice@example.com", "secret"), http.StatusOK)

	h.expect(a, "POST", "/auth/logout-all", nil, http.StatusNoContent)
	h.expect(a, "GET", "/auth/me", nil, http.StatusUnauthorized)
	h.expect(b, "GET", "/auth/me", nil, http.StatusUnauthorized)
}

func TestDeactivate(t *testing.T) {
	h := newHarness(t)
	a, b := h.client(), h.client()
	h.signup(a, "alice@example.com", "secret")
	h.expect(a, "POST", "/auth/login", creds("alice@example.com", "secret"), http.StatusOK)
	h.expect(b, "POST", "/auth/login", creds("alice@example.com", "secret"), http.StatusOK)

	h.expect(a, "POST", "/auth/deactivate", map[string]string{"password": "wrong"}, http.StatusUnauthorized)
	h.expect(a, "GET", "/auth/me", nil, http.StatusOK)

	h.expect(a, "POST", "/auth/deactivate", map[string]string{"password": "secret"}, http.StatusNoContent)
	h.expect(a, "GET", "/auth/me", nil, http.StatusUnauthorized)
	h.expect(b, "GET", "/auth/me", nil, http.StatusUnauthorized)
	h.expect(a, "POST", "/auth/login", creds("alice@example.com", "secret"), http.StatusForbidden)
}

func TestRotationUpdatesCookie(t *testing.T) {
	h := newHarness(t)
	c := h.client()
	h.signup(c, "alice@example.com", "secret")
	h.expect(c, "POST", "/auth/login", creds("alice@example.com", "secret"), http.StatusOK)
	before := c.Jar.Cookies(mustURL(t, h.srv.URL))[0].Value

	h.clock = h.clock.Add(session.DefaultConfig.RotateEvery)
	resp, _ := h.do(c, "GET", "/auth/me", nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Session-Token") == "" {
		t.Fatalf("rotation response = %d, token header %q", resp.StatusCode, resp.Header.Get("X-Session-Token"))
	}
	after := c.Jar.Cookies(mustURL(t, h.srv.URL))[0].Value
	if after == before || after != resp.Header.Get("X-Session-Token") {
		t.Fatal("cookie not updated after rotation")
	}

	h.clock = h.clock.Add(session.DefaultConfig.RotationGrace)
	h.expect(c, "GET", "/auth/me", nil, http.StatusOK)
}

func TestHealth(t *testing.T) {
	h := newHarness(t)
	c := h.client()

	data := h.expect(c, "GET", "/healthz", nil, http.StatusOK)
	if data["status"] != "ok" {
		t.Fatalf("health = %v", data)
	}

	h.db.err = errors.New("connection refused")
	resp, out := h.do(c, "GET", "/healthz", nil)
	if resp.StatusCode != http.StatusServiceUnavailable || out["error"] != "database unavailable" {
		t.Fatalf("unhealthy = %d %v", resp.StatusCode, out)
	}
}

func TestEmailVerification(t *testing.T) {
	h := newHarness(t)
	c := h.client()
	h.expect(c, "POST", "/auth/register", creds("alice@example.com", "secret"), http.StatusCreated)
	first := h.mailer.token(t, "alice@example.com")

	resp, out := h.do(c, "POST", "/auth/login", creds("alice@example.com", "secret"))
	if resp.StatusCode != http.StatusForbidden || out["error"] != "email not verified" || len(resp.Cookies()) != 0 {
		t.Fatalf("unverified login = %d %v", resp.StatusCode, out)
	}
	h.expect(c, "POST", "/auth/login", creds("alice@example.com", "wrong"), http.StatusUnauthorized)

	h.expect(c, "POST", "/auth/verify/resend", map[string]string{"email": "alice@example.com"}, http.StatusAccepted)
	second := h.mailer.token(t, "alice@example.com")
	if second == first {
		t.Fatal("resend did not issue a new token")
	}
	h.expect(c, "GET", verifyPath(first), nil, http.StatusBadRequest)

	data := h.expect(c, "GET", verifyPath(second), nil, http.StatusOK)
	if data["verified"] != true {
		t.Fatalf("verify = %v", data)
	}
	h.expect(c, "GET", verifyPath(second), nil, http.StatusBadRequest)
	h.expect(c, "POST", "/auth/login", creds("alice@example.com", "secret"), http.StatusOK)
}

func TestVerifyRejectsBadTokens(t *testing.T) {
	h := newHarness(t)
	c := h.client()
	h.expect(c, "POST", "/auth/register", creds("alice@example.com", "secret"), http.StatusCreated)

	for _, path := range []string{"/auth/verify", verifyPath("nope"), verifyPath(strings.Repeat("A", 43))} {
		resp, out := h.do(c, "GET", path, nil)
		if resp.StatusCode != http.StatusBadRequest || out["error"] != "invalid or expired verification link" {
			t.Errorf("GET %s = %d %v", path, resp.StatusCode, out)
		}
	}

	h.clock = h.clock.Add(time.Hour)
	h.expect(c, "GET", verifyPath(h.mailer.token(t, "alice@example.com")), nil, http.StatusBadRequest)
}

func TestResendVerificationDoesNotRevealAccounts(t *testing.T) {
	h := newHarness(t)
	c := h.client()
	h.signup(c, "verified@example.com", "secret")
	sends := h.mailer.sends

	for _, email := range []string{"unknown@example.com", "verified@example.com"} {
		h.expect(c, "POST", "/auth/verify/resend", map[string]string{"email": email}, http.StatusAccepted)
	}
	if h.mailer.sends != sends {
		t.Fatalf("sent %d extra emails", h.mailer.sends-sends)
	}
	h.expect(c, "POST", "/auth/verify/resend", map[string]string{"email": "not-an-email"}, http.StatusBadRequest)
	h.expect(c, "POST", "/auth/verify/resend", map[string]string{"email": "a@b.c", "extra": "x"}, http.StatusBadRequest)
}
