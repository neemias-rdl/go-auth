package storetest

import (
	"bytes"
	"context"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"go-auth/internal/store/db"
)

func (f *Store) CreateUser(_ context.Context, arg db.CreateUserParams) (db.User, error) {
	for _, u := range f.Users {
		if strings.EqualFold(u.Email, arg.Email) {
			return db.User{}, &pgconn.PgError{Code: "23505", ConstraintName: "users_email_lower_key"}
		}
	}
	now := f.now()
	u := &db.User{
		ID:             uuid.New(),
		Email:          arg.Email,
		HashedPassword: arg.HashedPassword,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	f.Users[u.ID] = u
	return *u, nil
}

func (f *Store) GetUserByID(_ context.Context, id uuid.UUID) (db.User, error) {
	u, ok := f.Users[id]
	if !ok {
		return db.User{}, pgx.ErrNoRows
	}
	return *u, nil
}

func (f *Store) GetUserByEmail(_ context.Context, email string) (db.User, error) {
	for _, u := range f.Users {
		if strings.EqualFold(u.Email, email) {
			return *u, nil
		}
	}
	return db.User{}, pgx.ErrNoRows
}

func (f *Store) UpdateUserPassword(_ context.Context, arg db.UpdateUserPasswordParams) (int64, error) {
	u, ok := f.Users[arg.ID]
	if !ok || u.DeactivatedAt != nil {
		return 0, nil
	}
	u.HashedPassword, u.UpdatedAt = arg.HashedPassword, arg.Now
	return 1, nil
}

func (f *Store) DeactivateUser(_ context.Context, arg db.DeactivateUserParams) (int64, error) {
	u, ok := f.Users[arg.ID]
	if !ok || u.DeactivatedAt != nil {
		return 0, nil
	}
	now := arg.Now
	u.DeactivatedAt, u.UpdatedAt = &now, now
	return 1, nil
}

func (f *Store) SetVerificationToken(_ context.Context, arg db.SetVerificationTokenParams) (int64, error) {
	u, ok := f.Users[arg.ID]
	if !ok || u.VerifiedAt != nil || u.DeactivatedAt != nil {
		return 0, nil
	}
	expires := arg.ExpiresAt
	u.VerificationTokenHash = append([]byte(nil), arg.TokenHash...)
	u.VerificationExpiresAt, u.UpdatedAt = &expires, arg.Now
	return 1, nil
}

func (f *Store) VerifyUserByTokenHash(_ context.Context, arg db.VerifyUserByTokenHashParams) (int64, error) {
	for _, u := range f.Users {
		if u.VerificationTokenHash == nil || !bytes.Equal(u.VerificationTokenHash, arg.TokenHash) {
			continue
		}
		if u.VerifiedAt != nil || u.DeactivatedAt != nil ||
			u.VerificationExpiresAt == nil || !u.VerificationExpiresAt.After(arg.Now) {
			return 0, nil
		}
		now := arg.Now
		u.VerifiedAt, u.UpdatedAt = &now, now
		u.VerificationTokenHash, u.VerificationExpiresAt = nil, nil
		return 1, nil
	}
	return 0, nil
}

func (f *Store) userActive(id uuid.UUID) bool {
	u, ok := f.Users[id]
	return !ok || u.DeactivatedAt == nil
}
