package app

import (
	"encoding/base64"
	"errors"
	"testing"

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
}

func TestLoadConfigOverrides(t *testing.T) {
	cfg, err := LoadConfig(env(map[string]string{
		"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper, "ADDR": "127.0.0.1:9000", "COOKIE_SECURE": "false",
		"TRUSTED_PROXIES": "172.18.0.0/16",
	}))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if len(cfg.TrustedProxies) != 1 || cfg.TrustedProxies[0].String() != "172.18.0.0/16" {
		t.Fatalf("trusted proxies = %v", cfg.TrustedProxies)
	}
	if cfg.Addr != "127.0.0.1:9000" || cfg.Cookie.Secure || cfg.Cookie.Name != "session" {
		t.Fatalf("overrides not applied: %+v", cfg)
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
		{"bad cookie flag", map[string]string{"DATABASE_URL": "postgres://x", "TOKEN_PEPPER": pepper, "COOKIE_SECURE": "maybe"}, ErrInvalidCookieFlag},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := LoadConfig(env(tc.vars)); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}
