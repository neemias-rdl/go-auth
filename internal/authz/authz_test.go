package authz

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"

	"go-auth/internal/store/db"
	"go-auth/internal/store/storetest"
)

func newService(t *testing.T) (*Service, *storetest.Store) {
	t.Helper()
	st := storetest.New()
	s, err := New(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Seed(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s, st
}

func addUser(t *testing.T, st *storetest.Store, email string) uuid.UUID {
	t.Helper()
	u, err := st.CreateUser(context.Background(), db.CreateUserParams{Email: email, HashedPassword: "x"})
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

func TestNewRequiresStore(t *testing.T) {
	if _, err := New(nil); !errors.Is(err, ErrNilDependency) {
		t.Fatalf("err = %v", err)
	}
}

func TestValidKey(t *testing.T) {
	for key, want := range map[string]bool{
		"users.read":         true,
		"permissions.manage": true,
		"a.b.c":              true,
		"billing_v2.refund":  true,
		"users":              false,
		"Users.read":         false,
		"users.":             false,
		".read":              false,
		"users read":         false,
		"users.*":            false,
		"1users.read":        false,
		"":                   false,
	} {
		if got := ValidKey(key); got != want {
			t.Errorf("ValidKey(%q) = %v, want %v", key, got, want)
		}
	}
}

func TestSeedIsIdempotent(t *testing.T) {
	s, _ := newService(t)
	ctx := context.Background()
	if err := s.Seed(ctx); err != nil {
		t.Fatal(err)
	}
	keys, err := s.ListPermissions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(keys, Builtin) {
		t.Fatalf("keys = %v, want %v", keys, Builtin)
	}
}

func TestGrantRevoke(t *testing.T) {
	s, st := newService(t)
	ctx := context.Background()
	user := addUser(t, st, "a@example.com")
	other := addUser(t, st, "b@example.com")

	if err := s.CreatePermission(ctx, "users.read"); err != nil {
		t.Fatal(err)
	}
	if err := s.Grant(ctx, user, "users.read"); err != nil {
		t.Fatal(err)
	}
	if err := s.Grant(ctx, user, "users.read"); err != nil {
		t.Fatalf("second grant: %v", err)
	}

	if ok, _ := s.Has(ctx, user, "users.read"); !ok {
		t.Fatal("user should have users.read")
	}
	if ok, _ := s.Has(ctx, other, "users.read"); ok {
		t.Fatal("other user should not have users.read")
	}
	if ok, _ := s.Has(ctx, user, PermManage); ok {
		t.Fatal("user should not have permissions.manage")
	}
	if keys, _ := s.ListForUser(ctx, user); !slices.Equal(keys, []string{"users.read"}) {
		t.Fatalf("keys = %v", keys)
	}

	if err := s.Revoke(ctx, user, "users.read"); err != nil {
		t.Fatal(err)
	}
	if err := s.Revoke(ctx, user, "users.read"); err != nil {
		t.Fatalf("second revoke: %v", err)
	}
	if ok, _ := s.Has(ctx, user, "users.read"); ok {
		t.Fatal("revoked permission still held")
	}
}

func TestErrors(t *testing.T) {
	s, st := newService(t)
	ctx := context.Background()
	user := addUser(t, st, "a@example.com")

	tests := []struct {
		name string
		err  error
		want error
	}{
		{"create invalid", s.CreatePermission(ctx, "Bad Key"), ErrInvalidKey},
		{"create duplicate", s.CreatePermission(ctx, PermManage), ErrPermissionExists},
		{"grant unknown permission", s.Grant(ctx, user, "users.read"), ErrPermissionNotFound},
		{"grant invalid key", s.Grant(ctx, user, "nope"), ErrPermissionNotFound},
		{"grant unknown user", s.Grant(ctx, uuid.New(), PermManage), ErrUserNotFound},
		{"revoke unknown permission", s.Revoke(ctx, user, "users.read"), ErrPermissionNotFound},
		{"revoke unknown user", s.Revoke(ctx, uuid.New(), PermManage), ErrUserNotFound},
		{"delete builtin", s.DeletePermission(ctx, PermManage), ErrBuiltinPermission},
		{"delete unknown", s.DeletePermission(ctx, "users.read"), ErrPermissionNotFound},
		{"grant by unknown email", s.GrantByEmail(ctx, "x@example.com", PermManage), ErrUserNotFound},
	}
	for _, tt := range tests {
		if !errors.Is(tt.err, tt.want) {
			t.Errorf("%s: err = %v, want %v", tt.name, tt.err, tt.want)
		}
	}
	if _, err := s.ListForUser(ctx, uuid.New()); !errors.Is(err, ErrUserNotFound) {
		t.Errorf("list unknown user: err = %v", err)
	}
}

func TestDeletePermissionRemovesGrants(t *testing.T) {
	s, st := newService(t)
	ctx := context.Background()
	user := addUser(t, st, "a@example.com")

	if err := s.CreatePermission(ctx, "users.read"); err != nil {
		t.Fatal(err)
	}
	if err := s.Grant(ctx, user, "users.read"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeletePermission(ctx, "users.read"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.Has(ctx, user, "users.read"); ok {
		t.Fatal("grant survived permission deletion")
	}
}

func TestGrantByEmail(t *testing.T) {
	s, st := newService(t)
	ctx := context.Background()
	user := addUser(t, st, "admin@example.com")

	if err := s.GrantByEmail(ctx, "admin@example.com", PermManage); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.Has(ctx, user, PermManage); !ok {
		t.Fatal("admin should have permissions.manage")
	}
}
