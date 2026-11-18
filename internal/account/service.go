package account

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"go-auth/internal/hashing"
	"go-auth/internal/store/db"
)

var ErrNilDependency = errors.New("account: store, hasher and verification dependencies are required")

const uniqueViolation = "23505"

type Store interface {
	db.Querier
	WithTx(ctx context.Context, fn func(q db.Querier) error) error
}

type Service struct {
	store     Store
	hasher    *hashing.Hasher
	verify    Verification
	now       func() time.Time
	dummyHash string
}

func New(store Store, hasher *hashing.Hasher, verify Verification, now func() time.Time) (*Service, error) {
	if store == nil || hasher == nil || !verify.valid() {
		return nil, ErrNilDependency
	}
	if now == nil {
		now = time.Now
	}
	dummyHash, err := hasher.Hash(rand.Text())
	if err != nil {
		return nil, fmt.Errorf("account: dummy hash: %w", err)
	}
	return &Service{store: store, hasher: hasher, verify: verify, now: now, dummyHash: dummyHash}, nil
}

func (s *Service) Register(ctx context.Context, email, password string) (Account, error) {
	email, err := NormalizeEmail(email)
	if err != nil {
		return Account{}, err
	}

	if err := validatePassword(password); err != nil {
		return Account{}, err
	}

	hashed, err := s.hasher.Hash(password)
	if err != nil {
		return Account{}, fmt.Errorf("account: hash password: %w", err)
	}

	var (
		u        db.User
		rawToken string
	)

	err = s.store.WithTx(ctx, func(q db.Querier) error {
		var err error
		u, err = q.CreateUser(ctx, db.CreateUserParams{Email: email, HashedPassword: hashed})
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == uniqueViolation {
			return ErrEmailTaken
		}
		if err != nil {
			return fmt.Errorf("account: create: %w", err)
		}
		rawToken, err = s.issueVerificationToken(ctx, q, u.ID)
		return err
	})
	if err != nil {
		return Account{}, err
	}

	s.sendVerification(ctx, u.Email, rawToken)
	return toAccount(u), nil
}

// Unknown emails still run one argon2 verification so timing doesn't reveal
// which emails are registered.
func (s *Service) VerifyCredentials(ctx context.Context, email, password string) (Account, error) {
	if validatePassword(password) != nil {
		return Account{}, ErrInvalidCredentials
	}
	normalized, err := NormalizeEmail(email)
	if err != nil {
		s.burnVerify(password)
		return Account{}, ErrInvalidCredentials
	}

	u, err := s.store.GetUserByEmail(ctx, normalized)
	if errors.Is(err, pgx.ErrNoRows) {
		s.burnVerify(password)
		return Account{}, ErrInvalidCredentials
	}
	if err != nil {
		return Account{}, fmt.Errorf("account: lookup: %w", err)
	}

	ok, needsRehash, err := s.hasher.Verify(password, u.HashedPassword)
	if err != nil {
		return Account{}, fmt.Errorf("account: verify: %w", err)
	}
	if !ok {
		return Account{}, ErrInvalidCredentials
	}
	if u.DeactivatedAt != nil {
		return Account{}, ErrDeactivated
	}
	if u.VerifiedAt == nil {
		return Account{}, ErrUnverified
	}

	if needsRehash {
		s.rehash(ctx, u.ID, password)
	}
	return toAccount(u), nil
}

func (s *Service) ChangePassword(ctx context.Context, userID uuid.UUID, currentPassword, newPassword string) error {
	u, err := s.getUser(ctx, s.store, userID)
	if err != nil {
		return err
	}
	if u.DeactivatedAt != nil {
		return ErrDeactivated
	}

	ok, _, err := s.hasher.Verify(currentPassword, u.HashedPassword)
	if errors.Is(err, hashing.ErrPasswordTooLong) {
		return ErrInvalidCredentials
	}
	if err != nil {
		return fmt.Errorf("account: verify: %w", err)
	}
	if !ok {
		return ErrInvalidCredentials
	}

	if err := validatePassword(newPassword); err != nil {
		return err
	}
	hashed, err := s.hasher.Hash(newPassword)
	if err != nil {
		return fmt.Errorf("account: hash password: %w", err)
	}

	now := s.now()
	return s.store.WithTx(ctx, func(q db.Querier) error {
		n, err := q.UpdateUserPassword(ctx, db.UpdateUserPasswordParams{HashedPassword: hashed, Now: now, ID: userID})
		if err != nil {
			return fmt.Errorf("account: update password: %w", err)
		}
		if n == 0 {
			return ErrDeactivated
		}
		if _, err := q.RevokeUserSessions(ctx, db.RevokeUserSessionsParams{Now: now, UserID: userID}); err != nil {
			return fmt.Errorf("account: revoke sessions: %w", err)
		}
		return nil
	})
}

func (s *Service) Deactivate(ctx context.Context, userID uuid.UUID) error {
	now := s.now()
	return s.store.WithTx(ctx, func(q db.Querier) error {
		n, err := q.DeactivateUser(ctx, db.DeactivateUserParams{Now: now, ID: userID})
		if err != nil {
			return fmt.Errorf("account: deactivate: %w", err)
		}
		if n == 0 {
			_, err := s.getUser(ctx, q, userID)
			return err
		}
		if _, err := q.RevokeUserSessions(ctx, db.RevokeUserSessionsParams{Now: now, UserID: userID}); err != nil {
			return fmt.Errorf("account: revoke sessions: %w", err)
		}
		return nil
	})
}

func (s *Service) Get(ctx context.Context, userID uuid.UUID) (Account, error) {
	u, err := s.getUser(ctx, s.store, userID)
	if err != nil {
		return Account{}, err
	}
	return toAccount(u), nil
}

func (s *Service) getUser(ctx context.Context, q db.Querier, userID uuid.UUID) (db.User, error) {
	u, err := q.GetUserByID(ctx, userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return db.User{}, ErrNotFound
	}
	if err != nil {
		return db.User{}, fmt.Errorf("account: lookup: %w", err)
	}
	return u, nil
}

func (s *Service) burnVerify(password string) {
	_, _, _ = s.hasher.Verify(password, s.dummyHash)
}

// Best effort: a failed rehash must not fail an otherwise valid login.
func (s *Service) rehash(ctx context.Context, userID uuid.UUID, password string) {
	hashed, err := s.hasher.Hash(password)
	if err != nil {
		return
	}
	_, _ = s.store.UpdateUserPassword(ctx, db.UpdateUserPasswordParams{HashedPassword: hashed, Now: s.now(), ID: userID})
}
