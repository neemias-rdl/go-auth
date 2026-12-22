package ratelimit

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"go-auth/internal/store/storetest"
	"go-auth/internal/token"
)

var testRule = Rule{Name: "test", Limit: 2, Window: time.Minute}

type harness struct {
	*Service
	store *storetest.Store
	clock time.Time
}

func newHarness(t *testing.T, cfg Config) *harness {
	t.Helper()
	tokens, err := token.New(bytes.Repeat([]byte{1}, token.MinPepperLen))
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{store: storetest.New(), clock: time.Unix(1_700_000_000, 0)}
	h.Service, err = New(h.store, tokens, cfg, func() time.Time { return h.clock })
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *harness) mustHit(t *testing.T, rule Rule, subject ...string) {
	t.Helper()
	if err := h.Hit(t.Context(), rule, subject...); err != nil {
		t.Fatalf("hit %s %v: %v", rule.Name, subject, err)
	}
}

func TestHitLimitsUntilTheWindowEnds(t *testing.T) {
	h := newHarness(t, DefaultConfig)
	h.mustHit(t, testRule, "a")
	h.clock = h.clock.Add(20 * time.Second)
	h.mustHit(t, testRule, "a")

	limited, ok := errors.AsType[*LimitedError](h.Hit(t.Context(), testRule, "a"))
	if !ok || limited.Rule != "test" || limited.RetryAfter != 40*time.Second {
		t.Fatalf("got %+v, want test limited for 40s", limited)
	}

	h.clock = h.clock.Add(40 * time.Second)
	h.mustHit(t, testRule, "a")
}

func TestCountersAreIndependent(t *testing.T) {
	h := newHarness(t, DefaultConfig)
	other := Rule{Name: "other", Limit: 2, Window: time.Minute}
	for range 2 {
		h.mustHit(t, testRule, "a", "b")
		h.mustHit(t, testRule, "ab")
		h.mustHit(t, testRule, "a")
		h.mustHit(t, other, "a", "b")
	}
	if err := h.Hit(t.Context(), testRule, "a", "b"); err == nil {
		t.Fatal("third hit was allowed")
	}
}

func TestReset(t *testing.T) {
	h := newHarness(t, DefaultConfig)
	for range 5 {
		h.mustHit(t, testRule, "a")
		if err := h.Reset(t.Context(), testRule, "a"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCleanupKeepsOpenWindows(t *testing.T) {
	h := newHarness(t, DefaultConfig)
	h.mustHit(t, testRule, "old")
	h.clock = h.clock.Add(testRule.Window)
	h.mustHit(t, testRule, "new")

	n, err := h.Cleanup(t.Context())
	if err != nil || n != 1 || len(h.store.RateLimits) != 1 {
		t.Fatalf("deleted %d, left %d, err %v; want 1, 1, nil", n, len(h.store.RateLimits), err)
	}
}

func TestKeysDontContainTheSubject(t *testing.T) {
	h := newHarness(t, DefaultConfig)
	h.mustHit(t, testRule, "alice@example.com")
	for key := range h.store.RateLimits {
		if strings.Contains(key, "alice") {
			t.Fatalf("key %q contains the email", key)
		}
	}
}

func TestDisabled(t *testing.T) {
	cfg := DefaultConfig
	cfg.Enabled = false
	h := newHarness(t, cfg)
	for range testRule.Limit + 1 {
		h.mustHit(t, testRule, "a")
	}
	if len(h.store.RateLimits) != 0 {
		t.Fatal("a disabled limiter wrote counters")
	}
}

func TestConfigValidate(t *testing.T) {
	if err := DefaultConfig.Validate(); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		edit func(*Config)
	}{
		{"no name", func(c *Config) { c.LoginIP.Name = "" }},
		{"zero limit", func(c *Config) { c.LoginIP.Limit = 0 }},
		{"zero window", func(c *Config) { c.LoginIP.Window = 0 }},
		{"duplicate name", func(c *Config) { c.LoginIP.Name = c.VerifyIP.Name }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig
			tc.edit(&cfg)
			if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("err = %v, want %v", err, ErrInvalidConfig)
			}
		})
	}
}
