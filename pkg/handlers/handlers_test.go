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
	"net/url"
	"strings"
	"testing"
	"time"

	"go-auth/internal/account"
	"go-auth/internal/hashing"
	"go-auth/internal/session"
	"go-auth/internal/store/storetest"
	"go-auth/internal/token"
	"go-auth/pkg/middleware"
)

type fakePinger struct{ err error }

func (p *fakePinger) Ping(context.Context) error { return p.err }

type autoVerifyMailer struct {
	t        *testing.T
	accounts **account.Service
}

func (m autoVerifyMailer) Send(ctx context.Context, _, _, body string) error {
	_, rest, ok := strings.Cut(body, "token=")
	if !ok {
		m.t.Fatal("no token in email")
	}
	return (*m.accounts).VerifyEmail(ctx, strings.Fields(rest)[0])
}

type harness struct {
	t     *testing.T
	srv   *httptest.Server
	clock time.Time
	db    *fakePinger
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, clock: time.Now().UTC().Truncate(time.Second), db: &fakePinger{}}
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
	var accounts *account.Service
	accounts, err = account.New(st, hasher, account.Verification{
		Tokens:  tokens,
		Mailer:  autoVerifyMailer{t: t, accounts: &accounts},
		BaseURL: &url.URL{Scheme: "http", Host: "localhost"},
		TTL:     time.Hour,
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	cookie := middleware.CookieConfig{Name: "session", Secure: false}
	h.srv = httptest.NewServer(New(accounts, sessions, h.db, cookie).Routes())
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

func creds(email, password string) map[string]string {
	return map[string]string{"email": email, "password": password}
}

func TestRegisterLoginMeLogout(t *testing.T) {
	h := newHarness(t)
	c := h.client()

	reg := h.expect(c, "POST", "/auth/register", creds("Alice@Example.com", "secret"), http.StatusCreated)
	if reg["email"] != "alice@example.com" {
		t.Fatalf("register = %v", reg)
	}
	h.expect(c, "GET", "/auth/me", nil, http.StatusUnauthorized)

	login := h.expect(c, "POST", "/auth/login", creds("alice@example.com", "secret"), http.StatusOK)
	if login["account"].(map[string]any)["id"] != reg["id"] {
		t.Fatalf("login = %v", login)
	}
	me := h.expect(c, "GET", "/auth/me", nil, http.StatusOK)
	if me["id"] != reg["id"] {
		t.Fatalf("me = %v, want id %v", me, reg["id"])
	}

	h.expect(c, "POST", "/auth/logout", nil, http.StatusNoContent)
	h.expect(c, "GET", "/auth/me", nil, http.StatusUnauthorized)
}

func TestBearerToken(t *testing.T) {
	h := newHarness(t)
	c := &http.Client{}
	h.expect(c, "POST", "/auth/register", creds("alice@example.com", "secret"), http.StatusCreated)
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
	h.expect(c, "POST", "/auth/register", creds("alice@example.com", "old-secret"), http.StatusCreated)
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
	h.expect(a, "POST", "/auth/register", creds("alice@example.com", "secret"), http.StatusCreated)
	h.expect(a, "POST", "/auth/login", creds("alice@example.com", "secret"), http.StatusOK)
	h.expect(b, "POST", "/auth/login", creds("alice@example.com", "secret"), http.StatusOK)

	h.expect(a, "POST", "/auth/logout-all", nil, http.StatusNoContent)
	h.expect(a, "GET", "/auth/me", nil, http.StatusUnauthorized)
	h.expect(b, "GET", "/auth/me", nil, http.StatusUnauthorized)
}

func TestDeactivate(t *testing.T) {
	h := newHarness(t)
	a, b := h.client(), h.client()
	h.expect(a, "POST", "/auth/register", creds("alice@example.com", "secret"), http.StatusCreated)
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
	h.expect(c, "POST", "/auth/register", creds("alice@example.com", "secret"), http.StatusCreated)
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
