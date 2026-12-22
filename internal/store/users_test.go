package store

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"go-auth/internal/store/db"
)

// TestListAndSearchUsers runs against a real database in a throwaway schema.
func TestListAndSearchUsers(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx := context.Background()
	schema := fmt.Sprintf("users_test_%d", os.Getpid())

	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	sub, err := fs.Sub(migrationFiles, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := migrate(ctx, pool, sub); err != nil {
		t.Fatal(err)
	}

	q := db.New(pool)
	for _, email := range []string{"Bob@example.com", "a_b@example.com", "alice@example.com", "axb@example.com"} {
		if _, err := q.CreateUser(ctx, db.CreateUserParams{Email: email, HashedPassword: "x"}); err != nil {
			t.Fatal(err)
		}
	}

	// Walks one row at a time, so paging must neither skip nor repeat a user in
	// whatever collation the database uses.
	var listed []string
	for after := ""; len(listed) <= 4; {
		users, err := q.ListUsers(ctx, db.ListUsersParams{AfterEmail: after, MaxRows: 1})
		if err != nil {
			t.Fatal(err)
		}
		if len(users) == 0 {
			break
		}
		after = users[0].Email
		listed = append(listed, after)
	}
	slices.Sort(listed)
	if want := []string{"Bob@example.com", "a_b@example.com", "alice@example.com", "axb@example.com"}; !slices.Equal(listed, want) {
		t.Fatalf("listed %v, want %v", listed, want)
	}

	for query, want := range map[string][]string{
		"BOB": {"Bob@example.com"},
		"a_b": {"a_b@example.com"},
		"%":   {},
	} {
		users, err := q.SearchUsers(ctx, db.SearchUsersParams{Query: query, MaxRows: 10})
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, u := range users {
			got = append(got, u.Email)
		}
		if !slices.Equal(got, want) {
			t.Errorf("search %q: got %v, want %v", query, got, want)
		}
	}
}
