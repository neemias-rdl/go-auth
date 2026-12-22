package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"go-auth/internal/ratelimit"
)

var limits = ratelimit.DefaultConfig

// from sends the request as if a trusted proxy had received it from ip.
func (h *harness) from(ip, method, path string, body any) int {
	h.t.Helper()
	resp, _ := h.do(&http.Client{}, method, path, body, "X-Forwarded-For", ip)
	return resp.StatusCode
}

func testIP(i int) string {
	return fmt.Sprintf("203.0.113.%d", i+1)
}

func testEmail(i int) string {
	return fmt.Sprintf("user%d@example.com", i)
}

func TestIPLimits(t *testing.T) {
	tests := []struct {
		name   string
		method string
		path   string
		body   func(i int) any
		rule   ratelimit.Rule
		status int
	}{
		{"login", "POST", "/auth/login", func(i int) any { return creds(testEmail(i), "x") }, limits.LoginIP, 401},
		{"login, invalid email", "POST", "/auth/login", func(int) any { return creds("nope", "x") }, limits.LoginIP, 401},
		{"register", "POST", "/auth/register", func(i int) any { return creds(testEmail(i), "x") }, limits.RegisterIP, 201},
		{"resend", "POST", "/auth/verify/resend", func(i int) any { return map[string]string{"email": testEmail(i)} }, limits.ResendIP, 202},
		{"verify", "GET", "/auth/verify?token=nope", func(int) any { return nil }, limits.VerifyIP, 400},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			for i := range tt.rule.Limit {
				if got := h.from(testIP(0), tt.method, tt.path, tt.body(i)); got != tt.status {
					t.Fatalf("request %d = %d, want %d", i+1, got, tt.status)
				}
			}
			last := tt.body(tt.rule.Limit)
			if got := h.from(testIP(0), tt.method, tt.path, last); got != http.StatusTooManyRequests {
				t.Fatalf("over the limit = %d, want 429", got)
			}
			if got := h.from("6.6.6.6, "+testIP(0), tt.method, tt.path, last); got != http.StatusTooManyRequests {
				t.Errorf("with a spoofed address = %d, want 429", got)
			}
			if got := h.from(testIP(1), tt.method, tt.path, last); got != tt.status {
				t.Errorf("another client = %d, want %d", got, tt.status)
			}
			h.clock = h.clock.Add(tt.rule.Window)
			if got := h.from(testIP(0), tt.method, tt.path, tt.body(tt.rule.Limit+1)); got != tt.status {
				t.Errorf("after the window = %d, want %d", got, tt.status)
			}
		})
	}
}

func TestLimitedResponse(t *testing.T) {
	h := newHarness(t)
	c := h.client()
	for range limits.LoginIPEmail.Limit {
		h.expect(c, "POST", "/auth/login", creds("alice@example.com", "wrong"), http.StatusUnauthorized)
	}
	h.clock = h.clock.Add(time.Minute)

	// A different spelling of the same email shares the counter.
	resp, out := h.do(c, "POST", "/auth/login", creds(" ALICE@example.com", "wrong"))
	if resp.StatusCode != http.StatusTooManyRequests || out["error"] != "too many requests" || resp.Header.Get("Retry-After") != "840" {
		t.Fatalf("got %d %v, Retry-After %q", resp.StatusCode, out, resp.Header.Get("Retry-After"))
	}
	h.expect(c, "POST", "/auth/login", creds("bob@example.com", "wrong"), http.StatusUnauthorized)
}

func TestSuccessfulLoginClearsThePairLimit(t *testing.T) {
	h := newHarness(t)
	c := h.client()
	h.signup(c, "alice@example.com", "secret")
	for range 2 {
		for range limits.LoginIPEmail.Limit - 1 {
			h.expect(c, "POST", "/auth/login", creds("alice@example.com", "wrong"), http.StatusUnauthorized)
		}
		h.expect(c, "POST", "/auth/login", creds("alice@example.com", "secret"), http.StatusOK)
	}
}

func TestLoginEmailLimitAcrossIPs(t *testing.T) {
	h := newHarness(t)
	body := creds("alice@example.com", "wrong")

	// One client can't use up the account's limit on its own.
	for range limits.LoginIP.Limit {
		h.from(testIP(200), "POST", "/auth/login", body)
	}
	for i := range limits.LoginEmail.Limit - limits.LoginIPEmail.Limit {
		if got := h.from(testIP(i), "POST", "/auth/login", body); got != http.StatusUnauthorized {
			t.Fatalf("client %d = %d, want 401", i, got)
		}
	}
	if got := h.from(testIP(199), "POST", "/auth/login", body); got != http.StatusTooManyRequests {
		t.Fatalf("over the account limit = %d, want 429", got)
	}
}

func TestResendEmailLimit(t *testing.T) {
	h := newHarness(t)
	h.expect(h.client(), "POST", "/auth/register", creds("alice@example.com", "secret"), http.StatusCreated)
	sends := h.mailer.sends

	for _, email := range []string{"alice@example.com", "unknown@example.com"} {
		body := map[string]string{"email": email}
		for i := range limits.ResendEmail.Limit {
			if got := h.from(testIP(i), "POST", "/auth/verify/resend", body); got != http.StatusAccepted {
				t.Fatalf("%s: resend %d = %d, want 202", email, i+1, got)
			}
		}
		if got := h.from(testIP(100), "POST", "/auth/verify/resend", body); got != http.StatusTooManyRequests {
			t.Fatalf("%s: over the limit = %d, want 429", email, got)
		}
	}
	if got := h.mailer.sends - sends; got != limits.ResendEmail.Limit {
		t.Fatalf("sent %d emails, want %d", got, limits.ResendEmail.Limit)
	}
}

func TestPasswordChecksShareAUserLimit(t *testing.T) {
	h := newHarness(t)
	c := h.client()
	h.signup(c, "alice@example.com", "secret")
	h.expect(c, "POST", "/auth/login", creds("alice@example.com", "secret"), http.StatusOK)

	change := map[string]string{"current_password": "wrong", "new_password": "new"}
	for range limits.PasswordUser.Limit - 1 {
		h.expect(c, "POST", "/auth/password", change, http.StatusUnauthorized)
	}
	h.expect(c, "POST", "/auth/deactivate", map[string]string{"password": "wrong"}, http.StatusUnauthorized)
	h.expect(c, "POST", "/auth/deactivate", map[string]string{"password": "secret"}, http.StatusTooManyRequests)
	h.expect(c, "POST", "/auth/password", change, http.StatusTooManyRequests)
	h.expect(c, "GET", "/auth/me", nil, http.StatusOK)
}

func TestClientKey(t *testing.T) {
	h := &Handler{trustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	tests := []struct{ name, remote, want string }{
		{"ipv4", "198.51.100.9:1234", "198.51.100.9"},
		{"ipv4 in ipv6", "[::ffff:198.51.100.9]:1234", "198.51.100.9"},
		{"ipv6", "[2001:db8:1:2:3:4:5:6]:1234", "2001:db8:1:2::/64"},
		{"ipv6 with a zone", "[fe80::1%eth0]:1234", "fe80::/64"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = tt.remote
			if got := h.clientKey(r); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}
