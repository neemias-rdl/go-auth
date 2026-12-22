package storetest

import (
	"context"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"go-auth/internal/store/db"
)

type grant struct {
	user, perm uuid.UUID
}

func (f *Store) CreatePermission(_ context.Context, key string) (db.Permission, error) {
	for _, p := range f.Permissions {
		if p.Key == key {
			return db.Permission{}, &pgconn.PgError{Code: "23505", ConstraintName: "permissions_key_key"}
		}
	}
	p := &db.Permission{ID: uuid.New(), Key: key}
	f.Permissions[p.ID] = p
	return *p, nil
}

func (f *Store) GetPermissionByKey(_ context.Context, key string) (db.Permission, error) {
	for _, p := range f.Permissions {
		if p.Key == key {
			return *p, nil
		}
	}
	return db.Permission{}, pgx.ErrNoRows
}

func (f *Store) ListPermissions(context.Context) ([]db.Permission, error) {
	out := []db.Permission{}
	for _, p := range f.Permissions {
		out = append(out, *p)
	}
	slices.SortFunc(out, func(a, b db.Permission) int { return strings.Compare(a.Key, b.Key) })
	return out, nil
}

func (f *Store) DeletePermission(_ context.Context, id uuid.UUID) error {
	delete(f.Permissions, id)
	for g := range f.Grants {
		if g.perm == id {
			delete(f.Grants, g)
		}
	}
	return nil
}

func (f *Store) GrantPermission(_ context.Context, arg db.GrantPermissionParams) error {
	if _, ok := f.Permissions[arg.PermissionID]; !ok {
		return &pgconn.PgError{Code: "23503"}
	}
	f.Grants[grant{arg.UserID, arg.PermissionID}] = struct{}{}
	return nil
}

func (f *Store) RevokePermission(_ context.Context, arg db.RevokePermissionParams) error {
	delete(f.Grants, grant{arg.UserID, arg.PermissionID})
	return nil
}

func (f *Store) ListUserPermissionKeys(_ context.Context, userID uuid.UUID) ([]string, error) {
	keys := []string{}
	for g := range f.Grants {
		if g.user == userID {
			keys = append(keys, f.Permissions[g.perm].Key)
		}
	}
	slices.Sort(keys)
	return keys, nil
}

func (f *Store) UserHasPermission(_ context.Context, arg db.UserHasPermissionParams) (bool, error) {
	for g := range f.Grants {
		if g.user == arg.UserID && f.Permissions[g.perm].Key == arg.Key {
			return true, nil
		}
	}
	return false, nil
}
