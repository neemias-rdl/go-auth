// Package ratelimit counts attempts in fixed windows shared by every app instance.
package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go-auth/internal/store/db"
	"go-auth/internal/token"
)

var ErrNilDependency = errors.New("ratelimit: store and token hasher are required")

type Store interface {
	HitRateLimit(ctx context.Context, arg db.HitRateLimitParams) (db.HitRateLimitRow, error)
	ResetRateLimit(ctx context.Context, key []byte) error
	DeleteExpiredRateLimits(ctx context.Context, now time.Time) (int64, error)
}

type LimitedError struct {
	Rule       string
	RetryAfter time.Duration
}

func (e *LimitedError) Error() string {
	return "ratelimit: " + e.Rule + " limit reached"
}

type Service struct {
	store  Store
	tokens *token.Hasher
	cfg    Config
	now    func() time.Time
}

func New(store Store, tokens *token.Hasher, cfg Config, now func() time.Time) (*Service, error) {
	if store == nil || tokens == nil {
		return nil, ErrNilDependency
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	return &Service{store: store, tokens: tokens, cfg: cfg, now: now}, nil
}

func (s *Service) Config() Config {
	return s.cfg
}

func (s *Service) Hit(ctx context.Context, rule Rule, subject ...string) error {
	if !s.cfg.Enabled {
		return nil
	}
	now := s.now()
	row, err := s.store.HitRateLimit(ctx, db.HitRateLimitParams{
		Key:       s.key(rule, subject),
		ExpiresAt: now.Add(rule.Window),
		Now:       now,
	})
	if err != nil {
		return fmt.Errorf("ratelimit: hit %s: %w", rule.Name, err)
	}
	if int(row.Hits) > rule.Limit {
		return &LimitedError{Rule: rule.Name, RetryAfter: row.ExpiresAt.Sub(now)}
	}
	return nil
}

func (s *Service) Reset(ctx context.Context, rule Rule, subject ...string) error {
	if !s.cfg.Enabled {
		return nil
	}
	if err := s.store.ResetRateLimit(ctx, s.key(rule, subject)); err != nil {
		return fmt.Errorf("ratelimit: reset %s: %w", rule.Name, err)
	}
	return nil
}

func (s *Service) Cleanup(ctx context.Context) (int64, error) {
	n, err := s.store.DeleteExpiredRateLimits(ctx, s.now())
	if err != nil {
		return 0, fmt.Errorf("ratelimit: cleanup: %w", err)
	}
	return n, nil
}

func (s *Service) key(rule Rule, subject []string) []byte {
	return s.tokens.HashKey(append([]string{"ratelimit", rule.Name}, subject...)...)
}
