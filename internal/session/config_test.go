package session

import (
	"errors"
	"testing"
	"time"
)

func TestConfigValidate(t *testing.T) {
	with := func(mod func(*Config)) Config {
		c := DefaultConfig
		mod(&c)
		return c
	}

	tests := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{"default", DefaultConfig, false},
		{"zero idle", with(func(c *Config) { c.IdleTTL = 0 }), true},
		{"negative absolute", with(func(c *Config) { c.AbsoluteTTL = -time.Hour }), true},
		{"zero rotate", with(func(c *Config) { c.RotateEvery = 0 }), true},
		{"zero grace", with(func(c *Config) { c.RotationGrace = 0 }), true},
		{"zero touch", with(func(c *Config) { c.TouchInterval = 0 }), true},
		{"zero retention", with(func(c *Config) { c.Retention = 0 }), true},
		{"idle equals absolute", with(func(c *Config) { c.IdleTTL = c.AbsoluteTTL }), true},
		{"rotate equals idle", with(func(c *Config) { c.RotateEvery = c.IdleTTL }), true},
		{"grace equals rotate", with(func(c *Config) { c.RotationGrace = c.RotateEvery }), true},
		{"touch equals idle", with(func(c *Config) { c.TouchInterval = c.IdleTTL }), true},
		{"tight but valid", Config{
			IdleTTL: 4 * time.Second, AbsoluteTTL: 5 * time.Second, RotateEvery: 3 * time.Second,
			RotationGrace: time.Second, TouchInterval: time.Second, Retention: time.Second,
		}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if tc.wantErr != (err != nil) {
				t.Fatalf("Validate() = %v, wantErr %v", err, tc.wantErr)
			}
			if err != nil && !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("Validate() = %v, want ErrInvalidConfig", err)
			}
		})
	}
}
