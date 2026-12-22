package app

import (
	"encoding/base64"
	"errors"
	netmail "net/mail"
	"slices"
	"testing"
	"time"

	"go-auth/internal/mail"
	"go-auth/internal/ratelimit"
	"go-auth/internal/session"
)

var pepper = base64.StdEncoding.EncodeToString(make([]byte, 32))

func env(vars map[string]string) func(string) string {
	return func(k string) string { return vars[k] }
}

func TestLoadConfigDefaults(t *testing.T) {
	cfg, err := LoadConfig(env(map[string]string{"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper}))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Addr != ":8080" || !cfg.Cookie.Secure || cfg.Cookie.Name != "__Host-session" || len(cfg.TokenPepper) != 32 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.Session != session.DefaultConfig {
		t.Fatalf("session config = %+v", cfg.Session)
	}
	if cfg.BaseURL.String() != "http://localhost:8080" || cfg.VerificationTTL != 24*time.Hour {
		t.Fatalf("base url = %v, ttl = %v", cfg.BaseURL, cfg.VerificationTTL)
	}
	if cfg.RateLimit != ratelimit.DefaultConfig || !cfg.RateLimit.Enabled {
		t.Fatalf("rate limit config = %+v", cfg.RateLimit)
	}
	if cfg.CORSAllowedOrigins != nil {
		t.Fatalf("cors origins = %v, want none", cfg.CORSAllowedOrigins)
	}
	if cfg.BootstrapAdminEmail != "" {
		t.Fatalf("bootstrap admin = %q, want none", cfg.BootstrapAdminEmail)
	}
	if cfg.SMTPEnabled() || cfg.SMTP.Port != "587" || !cfg.SMTP.RequireTLS {
		t.Fatalf("smtp defaults = %+v", cfg.SMTP)
	}
}

func TestLoadConfigMailOverrides(t *testing.T) {
	cfg, err := LoadConfig(env(map[string]string{
		"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper,
		"APP_BASE_URL": "https://auth.example.com/", "VERIFICATION_TTL": "2h",
		"SMTP_HOST": "smtp.example.com", "SMTP_PORT": "2525", "SMTP_USER": "u", "SMTP_PASSWORD": "p",
		"SMTP_FROM": "Go Auth <no-reply@example.com>", "SMTP_REQUIRE_TLS": "false",
	}))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.BaseURL.String() != "https://auth.example.com" || cfg.VerificationTTL != 2*time.Hour {
		t.Fatalf("base url = %v, ttl = %v", cfg.BaseURL, cfg.VerificationTTL)
	}
	want := mail.SMTPConfig{
		Host: "smtp.example.com", Port: "2525", User: "u", Password: "p",
		From: netmail.Address{Name: "Go Auth", Address: "no-reply@example.com"},
	}
	if !cfg.SMTPEnabled() || cfg.SMTP != want {
		t.Fatalf("smtp = %+v, want %+v", cfg.SMTP, want)
	}
}

func TestLoadConfigOverrides(t *testing.T) {
	cfg, err := LoadConfig(env(map[string]string{
		"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper, "ADDR": "127.0.0.1:9000", "COOKIE_SECURE": "false",
		"TRUSTED_PROXIES": "172.18.0.0/16", "RATE_LIMIT_ENABLED": "false",
	}))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if len(cfg.TrustedProxies) != 1 || cfg.TrustedProxies[0].String() != "172.18.0.0/16" {
		t.Fatalf("trusted proxies = %v", cfg.TrustedProxies)
	}
	if cfg.RateLimit.Enabled {
		t.Fatal("rate limiting is still enabled")
	}
	if cfg.Addr != "127.0.0.1:9000" || cfg.Cookie.Secure || cfg.Cookie.Name != "session" {
		t.Fatalf("overrides not applied: %+v", cfg)
	}
}

func TestLoadConfigCORSOrigins(t *testing.T) {
	cfg, err := LoadConfig(env(map[string]string{
		"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper,
		"CORS_ALLOWED_ORIGINS": " https://App.Example.com/ , http://localhost:5173,,https://app.example.com",
	}))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	want := []string{"https://app.example.com", "http://localhost:5173"}
	if !slices.Equal(cfg.CORSAllowedOrigins, want) {
		t.Fatalf("cors origins = %v, want %v", cfg.CORSAllowedOrigins, want)
	}
}

func TestLoadConfigErrors(t *testing.T) {
	tests := []struct {
		name string
		vars map[string]string
		want error
	}{
		{"missing database url", map[string]string{"TOKEN_PEPPER": pepper}, ErrMissingDatabaseURL},
		{"missing pepper", map[string]string{"DATABASE_URL": "postgres://x"}, ErrInvalidPepper},
		{"weak pepper", map[string]string{"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": "tokenpepper"}, ErrInvalidPepper},
		{"bad trusted proxies", map[string]string{"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper, "TRUSTED_PROXIES": "nope"}, ErrInvalidProxies},
		{"bad rate limit flag", map[string]string{"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper, "RATE_LIMIT_ENABLED": "maybe"}, ErrInvalidRateLimitFlag},
		{"bad cookie flag", map[string]string{"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper, "COOKIE_SECURE": "maybe"}, ErrInvalidCookieFlag},
		{"relative base url", map[string]string{"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper, "APP_BASE_URL": "/auth"}, ErrInvalidBaseURL},
		{"non-http base url", map[string]string{"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper, "APP_BASE_URL": "ftp://x"}, ErrInvalidBaseURL},
		{"cors wildcard", map[string]string{"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper, "CORS_ALLOWED_ORIGINS": "*"}, ErrInvalidCORSOrigins},
		{"cors wildcard host", map[string]string{"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper, "CORS_ALLOWED_ORIGINS": "https://*"}, ErrInvalidCORSOrigins},
		{"cors origin with path", map[string]string{"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper, "CORS_ALLOWED_ORIGINS": "https://app.example.com/app"}, ErrInvalidCORSOrigins},
		{"cors origin with query", map[string]string{"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper, "CORS_ALLOWED_ORIGINS": "https://app.example.com?a=1"}, ErrInvalidCORSOrigins},
		{"cors origin with credentials", map[string]string{"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper, "CORS_ALLOWED_ORIGINS": "https://u:p@app.example.com"}, ErrInvalidCORSOrigins},
		{"cors non-http origin", map[string]string{"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper, "CORS_ALLOWED_ORIGINS": "ftp://app.example.com"}, ErrInvalidCORSOrigins},
		{"cors bare host", map[string]string{"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper, "CORS_ALLOWED_ORIGINS": "app.example.com"}, ErrInvalidCORSOrigins},
		{"base url with query", map[string]string{"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper, "APP_BASE_URL": "https://x?a=1"}, ErrInvalidBaseURL},
		{"bad verification ttl", map[string]string{"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper, "VERIFICATION_TTL": "-1h"}, ErrInvalidVerifyTTL},
		{"smtp host without from", map[string]string{"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper, "SMTP_HOST": "smtp.example.com"}, ErrMissingSMTPFrom},
		{"bad smtp from", map[string]string{"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper, "SMTP_FROM": "nope"}, ErrInvalidSMTPFrom},
		{"bad smtp port", map[string]string{"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper, "SMTP_PORT": "70000"}, ErrInvalidSMTPPort},
		{"bad bootstrap admin email", map[string]string{"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper, "BOOTSTRAP_ADMIN_EMAIL": "nope"}, ErrInvalidAdminEmail},
		{"bad smtp tls flag", map[string]string{"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper, "SMTP_REQUIRE_TLS": "maybe"}, ErrInvalidSMTPTLSFlag},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := LoadConfig(env(tc.vars)); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestLoadConfigBootstrapAdmin(t *testing.T) {
	cfg, err := LoadConfig(env(map[string]string{
		"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper, "BOOTSTRAP_ADMIN_EMAIL": " Admin@Example.com ",
	}))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.BootstrapAdminEmail != "admin@example.com" {
		t.Fatalf("bootstrap admin = %q", cfg.BootstrapAdminEmail)
	}
}
