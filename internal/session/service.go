package session

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"go-auth/internal/store/db"
	"go-auth/internal/token"
)

var (
	ErrInvalidSession = errors.New("session: invalid session")
	ErrNilDependency  = errors.New("session: store and token hasher are required")
)

const maxGraceHops = 3

type Store interface {
	db.Querier
	WithTx(ctx context.Context, fn func(q db.Querier) error) error
}

type Session struct {
	UserID     uuid.UUID
	StartedAt  time.Time
	LastSeenAt time.Time
	ExpiresAt  time.Time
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

func (s *Service) Create(ctx context.Context, userID uuid.UUID) (string, Session, error) {
	sessionToken, hash, err := s.tokens.GenerateToken()

	if err != nil {
		return "", Session{}, fmt.Errorf("session: generate token: %w", err)
	}

	now := s.now()
	row, err := s.store.CreateSession(ctx, db.CreateSessionParams{
		SessionIDHash: hash,
		UserID:        userID,
		Now:           now,
		ExpiresAt:     now.Add(s.cfg.AbsoluteTTL),
	})

	if err != nil {
		return "", Session{}, fmt.Errorf("session: create: %w", err)
	}

	return sessionToken, toSession(row), nil
}

func (s *Service) Authenticate(ctx context.Context, sessionToken string) (Session, string, error) {
	hash, err := s.tokens.Hash(sessionToken)

	if err != nil {
		return Session{}, "", ErrInvalidSession
	}

	now := s.now()

	row, err := s.lookup(ctx, s.store, hash, now)
	if err != nil {
		return Session{}, "", err
	}

	if row.ReplacedBy != nil {
		successor, err := s.resolveSuccessor(ctx, row, now)
		if err != nil {
			return Session{}, "", err
		}
		return toSession(successor), "", nil
	}

	if now.Sub(row.RotatedAt) >= s.cfg.RotateEvery {
		return s.rotate(ctx, hash, now)
	}

	touched, err := s.store.TouchSession(ctx, db.TouchSessionParams{
		Now:           now,
		SessionIDHash: hash,
		TouchCutoff:   now.Add(-s.cfg.TouchInterval),
	})
	if err != nil {
		return Session{}, "", fmt.Errorf("session: touch: %w", err)
	}
	if touched > 0 {
		row.LastSeenAt = now
	}
	return toSession(row), "", nil
}

func (s *Service) Rotate(ctx context.Context, sessionToken string) (string, Session, error) {
	hash, err := s.tokens.Hash(sessionToken)
	if err != nil {
		return "", Session{}, ErrInvalidSession
	}
	now := s.now()

	row, err := s.lookup(ctx, s.store, hash, now)
	if err != nil {
		return "", Session{}, err
	}
	if row.ReplacedBy != nil {
		return "", Session{}, ErrInvalidSession
	}

	sess, rotatedToken, err := s.rotate(ctx, hash, now)
	if err != nil {
		return "", Session{}, err
	}
	if rotatedToken == "" {
		return "", Session{}, ErrInvalidSession
	}
	return rotatedToken, sess, nil
}

func (s *Service) End(ctx context.Context, sessionToken string) error {
	hash, err := s.tokens.Hash(sessionToken)
	if err != nil {
		return ErrInvalidSession
	}
	if _, err := s.store.RevokeSessionChain(ctx, db.RevokeSessionChainParams{
		Now:           s.now(),
		SessionIDHash: hash,
	}); err != nil {
		return fmt.Errorf("session: revoke: %w", err)
	}
	return nil
}

func (s *Service) EndAll(ctx context.Context, userID uuid.UUID) error {
	if _, err := s.store.RevokeUserSessions(ctx, db.RevokeUserSessionsParams{
		Now:    s.now(),
		UserID: userID,
	}); err != nil {
		return fmt.Errorf("session: revoke user sessions: %w", err)
	}
	return nil
}

func (s *Service) Cleanup(ctx context.Context) (int64, error) {
	n, err := s.store.DeleteDeadSessions(ctx, s.now().Add(-s.cfg.Retention))
	if err != nil {
		return 0, fmt.Errorf("session: cleanup: %w", err)
	}
	return n, nil
}

func (s *Service) lookup(ctx context.Context, q db.Querier, hash []byte, now time.Time) (db.Session, error) {
	row, err := q.GetSessionForAuth(ctx, db.GetSessionForAuthParams{
		SessionIDHash: hash,
		Now:           now,
		IdleCutoff:    now.Add(-s.cfg.IdleTTL),
		GraceCutoff:   now.Add(-s.cfg.RotationGrace),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return db.Session{}, ErrInvalidSession
	}
	if err != nil {
		return db.Session{}, fmt.Errorf("session: lookup: %w", err)
	}
	return row, nil
}

func (s *Service) resolveSuccessor(ctx context.Context, row db.Session, now time.Time) (db.Session, error) {
	for range maxGraceHops {
		next, err := s.lookup(ctx, s.store, row.ReplacedBy, now)
		if err != nil {
			return db.Session{}, err
		}
		if next.ReplacedBy == nil {
			return next, nil
		}
		row = next
	}
	return db.Session{}, ErrInvalidSession
}

func (s *Service) rotate(ctx context.Context, hash []byte, now time.Time) (sess Session, rotatedToken string, err error) {
	err = s.store.WithTx(ctx, func(q db.Querier) error {
		locked, err := q.GetSessionForUpdate(ctx, hash)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidSession
		}
		if err != nil {
			return fmt.Errorf("session: lock: %w", err)
		}
		if locked.ReplacedBy != nil || locked.RevokedAt != nil {
			sess = toSession(locked)
			return nil
		}

		newToken, newHash, err := s.tokens.GenerateToken()
		if err != nil {
			return fmt.Errorf("session: generate token: %w", err)
		}
		row, err := q.RotateSession(ctx, db.RotateSessionParams{NewHash: newHash, Now: now, OldHash: hash})
		if err != nil {
			return fmt.Errorf("session: rotate: %w", err)
		}
		if _, err := q.MarkReplaced(ctx, db.MarkReplacedParams{Now: now, NewHash: newHash, OldHash: hash}); err != nil {
			return fmt.Errorf("session: mark replaced: %w", err)
		}
		sess, rotatedToken = toSession(row), newToken
		return nil
	})
	if err != nil {
		return Session{}, "", err
	}
	return sess, rotatedToken, nil
}

func toSession(row db.Session) Session {
	return Session{
		UserID:     row.UserID,
		StartedAt:  row.StartedAt,
		LastSeenAt: row.LastSeenAt,
		ExpiresAt:  row.ExpiresAt,
	}
}
