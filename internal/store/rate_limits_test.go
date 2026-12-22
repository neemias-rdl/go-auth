package store

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"go-auth/internal/store/db"
)

// TestRateLimits runs against a real database in a throwaway schema.
func TestRateLimits(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx := context.Background()
	schema := fmt.Sprintf("rate_limits_test_%d", os.Getpid())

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

	var persistence string
	if err := pool.QueryRow(ctx, "SELECT relpersistence::text FROM pg_class WHERE oid = 'rate_limits'::regclass").Scan(&persistence); err != nil {
		t.Fatal(err)
	}
	if persistence != "u" {
		t.Errorf("relpersistence = %q, want u (unlogged)", persistence)
	}

	q := db.New(pool)
	key := []byte("key")
	now := time.Now().UTC().Truncate(time.Second)
	end := now.Add(time.Minute)

	// Parallel hits must each see a different count, or some would slip past the limit.
	const hits = 50
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		seen = make(map[int32]bool)
	)
	for range hits {
		wg.Go(func() {
			row, err := q.HitRateLimit(ctx, db.HitRateLimitParams{Key: key, ExpiresAt: end, Now: now})
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			seen[row.Hits] = true
		})
	}
	wg.Wait()
	if len(seen) != hits || !seen[1] || !seen[hits] {
		t.Fatalf("got %d distinct counts, want 1 to %d", len(seen), hits)
	}

	later := end.Add(time.Minute)
	row, err := q.HitRateLimit(ctx, db.HitRateLimitParams{Key: key, ExpiresAt: later, Now: end.Add(-time.Second)})
	if err != nil || row.Hits != hits+1 || !row.ExpiresAt.Equal(end) {
		t.Fatalf("open window: got %+v, %v", row, err)
	}
	row, err = q.HitRateLimit(ctx, db.HitRateLimitParams{Key: key, ExpiresAt: later, Now: end})
	if err != nil || row.Hits != 1 || !row.ExpiresAt.Equal(later) {
		t.Fatalf("expired window: got %+v, %v", row, err)
	}

	if n, err := q.DeleteExpiredRateLimits(ctx, end); err != nil || n != 0 {
		t.Fatalf("cleanup of an open window: deleted %d, %v", n, err)
	}
	if n, err := q.DeleteExpiredRateLimits(ctx, later); err != nil || n != 1 {
		t.Fatalf("cleanup of an expired window: deleted %d, %v", n, err)
	}
}
