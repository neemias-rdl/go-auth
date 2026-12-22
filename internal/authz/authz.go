package authz

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"go-auth/internal/store/db"
)

const PermManage = "permissions.manage"

var Builtin = []string{PermManage}

var (
	ErrNilDependency      = errors.New("authz: store is required")
	ErrInvalidKey         = errors.New("authz: invalid permission key")
	ErrPermissionNotFound = errors.New("authz: permission not found")
	ErrPermissionExists   = errors.New("authz: permission already exists")
	ErrBuiltinPermission  = errors.New("authz: built-in permission cannot be deleted")
	ErrUserNotFound       = errors.New("authz: user not found")
)

const uniqueViolation = "23505"

var keyPattern = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)

const maxKeyLen = 100

type Store interface {
	db.Querier
	WithTx(ctx context.Context, fn func(q db.Querier) error) error
}

type Service struct {
	store Store
}

func New(store Store) (*Service, error) {
	if store == nil {
		return nil, ErrNilDependency
	}
	return &Service{store: store}, nil
}

func ValidKey(key string) bool {
	return len(key) <= maxKeyLen && keyPattern.MatchString(key)
}

func (s *Service) Has(ctx context.Context, userID uuid.UUID, key string) (bool, error) {
	ok, err := s.store.UserHasPermission(ctx, db.UserHasPermissionParams{UserID: userID, Key: key})
	if err != nil {
		return false, fmt.Errorf("authz: check permission: %w", err)
	}
	return ok, nil
}

func (s *Service) List(ctx context.Context, userID uuid.UUID) ([]string, error) {
	keys, err := s.store.ListUserPermissionKeys(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("authz: list user permissions: %w", err)
	}
	return keys, nil
}

func (s *Service) ListForUser(ctx context.Context, userID uuid.UUID) ([]string, error) {
	if err := userExists(ctx, s.store, userID); err != nil {
		return nil, err
	}
	return s.List(ctx, userID)
}

func (s *Service) ListPermissions(ctx context.Context) ([]string, error) {
	perms, err := s.store.ListPermissions(ctx)
	if err != nil {
		return nil, fmt.Errorf("authz: list permissions: %w", err)
	}
	keys := make([]string, len(perms))
	for i, p := range perms {
		keys[i] = p.Key
	}
	return keys, nil
}

func (s *Service) CreatePermission(ctx context.Context, key string) error {
	if !ValidKey(key) {
		return ErrInvalidKey
	}
	_, err := s.store.CreatePermission(ctx, key)
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == uniqueViolation {
		return ErrPermissionExists
	}
	if err != nil {
		return fmt.Errorf("authz: create permission: %w", err)
	}
	return nil
}

// DeletePermission removes the permission and every grant of it.
func (s *Service) DeletePermission(ctx context.Context, key string) error {
	if slices.Contains(Builtin, key) {
		return ErrBuiltinPermission
	}
	return s.store.WithTx(ctx, func(q db.Querier) error {
		p, err := getPermission(ctx, q, key)
		if err != nil {
			return err
		}
		if err := q.DeletePermission(ctx, p.ID); err != nil {
			return fmt.Errorf("authz: delete permission: %w", err)
		}
		return nil
	})
}

func (s *Service) Grant(ctx context.Context, userID uuid.UUID, key string) error {
	return s.store.WithTx(ctx, func(q db.Querier) error {
		p, err := getPermission(ctx, q, key)
		if err != nil {
			return err
		}
		if err := userExists(ctx, q, userID); err != nil {
			return err
		}
		if err := q.GrantPermission(ctx, db.GrantPermissionParams{UserID: userID, PermissionID: p.ID}); err != nil {
			return fmt.Errorf("authz: grant: %w", err)
		}
		return nil
	})
}

func (s *Service) Revoke(ctx context.Context, userID uuid.UUID, key string) error {
	return s.store.WithTx(ctx, func(q db.Querier) error {
		p, err := getPermission(ctx, q, key)
		if err != nil {
			return err
		}
		if err := userExists(ctx, q, userID); err != nil {
			return err
		}
		if err := q.RevokePermission(ctx, db.RevokePermissionParams{UserID: userID, PermissionID: p.ID}); err != nil {
			return fmt.Errorf("authz: revoke: %w", err)
		}
		return nil
	})
}

func (s *Service) Seed(ctx context.Context) error {
	for _, key := range Builtin {
		err := s.CreatePermission(ctx, key)
		if err != nil && !errors.Is(err, ErrPermissionExists) {
			return err
		}
	}
	return nil
}

func (s *Service) GrantByEmail(ctx context.Context, email, key string) error {
	u, err := s.store.GetUserByEmail(ctx, email)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUserNotFound
	}
	if err != nil {
		return fmt.Errorf("authz: get user: %w", err)
	}
	return s.Grant(ctx, u.ID, key)
}

func getPermission(ctx context.Context, q db.Querier, key string) (db.Permission, error) {
	if !ValidKey(key) {
		return db.Permission{}, ErrPermissionNotFound
	}
	p, err := q.GetPermissionByKey(ctx, key)
	if errors.Is(err, pgx.ErrNoRows) {
		return db.Permission{}, ErrPermissionNotFound
	}
	if err != nil {
		return db.Permission{}, fmt.Errorf("authz: get permission: %w", err)
	}
	return p, nil
}

func userExists(ctx context.Context, q db.Querier, userID uuid.UUID) error {
	_, err := q.GetUserByID(ctx, userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUserNotFound
	}
	if err != nil {
		return fmt.Errorf("authz: get user: %w", err)
	}
	return nil
}
