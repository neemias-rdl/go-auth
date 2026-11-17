package store

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestLoadMigrations(t *testing.T) {
	ok := fstest.MapFS{
		"0002_b.sql": {Data: []byte("SELECT 2")},
		"0001_a.sql": {Data: []byte("SELECT 1")},
		"README.md":  {Data: []byte("ignored")},
	}
	ms, err := loadMigrations(ok)
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 2 || ms[0].version != "0001_a" || ms[1].version != "0002_b" {
		t.Fatalf("got %+v", ms)
	}

	for name, fsys := range map[string]fstest.MapFS{
		"bad name":  {"1_a.sql": {Data: []byte("x")}},
		"duplicate": {"0001_a.sql": {Data: []byte("x")}, "0001_b.sql": {Data: []byte("y")}},
		"uppercase": {"0001_A.sql": {Data: []byte("x")}},
	} {
		if _, err := loadMigrations(fsys); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestEmbeddedMigrationsLoad(t *testing.T) {
	sub, err := fs.Sub(migrationFiles, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	ms, err := loadMigrations(sub)
	if err != nil || len(ms) == 0 || ms[0].version != "0001_init" {
		t.Fatalf("got %v, %v", ms, err)
	}
}

// TestMigrate runs against a real database in a throwaway schema.
func TestMigrate(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx := context.Background()
	schema := fmt.Sprintf("migrate_test_%d", os.Getpid())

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

	fsys := fstest.MapFS{
		"0001_a.sql": {Data: []byte("CREATE TABLE a (id INT); CREATE TABLE b (id INT);")},
	}

	// Concurrent runs must apply each migration exactly once.
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		total int
	)
	for range 4 {
		wg.Go(func() {
			got, err := migrate(ctx, pool, fsys)
			if err != nil {
				t.Error(err)
			}
			mu.Lock()
			total += len(got)
			mu.Unlock()
		})
	}
	wg.Wait()
	if total != 1 {
		t.Fatalf("applied %d times, want 1", total)
	}

	fsys["0002_c.sql"] = &fstest.MapFile{Data: []byte("CREATE TABLE c (id INT)")}
	got, err := migrate(ctx, pool, fsys)
	if err != nil || len(got) != 1 || got[0] != "0002_c" {
		t.Fatalf("got %v, %v", got, err)
	}

	// A failing migration rolls back entirely.
	fsys["0003_bad.sql"] = &fstest.MapFile{Data: []byte("CREATE TABLE d (id INT); SELECT nope;")}
	if _, err := migrate(ctx, pool, fsys); err == nil {
		t.Fatal("want error")
	}
	var exists bool
	if err := pool.QueryRow(ctx, "SELECT to_regclass('d') IS NOT NULL").Scan(&exists); err != nil || exists {
		t.Fatalf("table d exists=%v err=%v", exists, err)
	}
	delete(fsys, "0003_bad.sql")

	// Editing an applied migration is rejected.
	fsys["0001_a.sql"] = &fstest.MapFile{Data: []byte("CREATE TABLE a (id BIGINT);")}
	if _, err := migrate(ctx, pool, fsys); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("want checksum error, got %v", err)
	}
}
